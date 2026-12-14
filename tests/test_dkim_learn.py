"""Known DKIM selectors learned from DMARC reports and used by the DNS check."""
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app import dkim_learn, dns_watch, hygiene, ingest, jobs
from app import settings as app_settings
from app.models import DkimSelector, Domain, Record, Report
from tests.conftest import configure

NOW = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
KEY = "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA"


def report_xml(domain, rid, begin, records):
    """records: (count, header_from, [(d, selector, result), ...])"""
    rows = []
    for count, hf, sigs in records:
        dk = "".join(f"<dkim><domain>{d}</domain><selector>{s}</selector><result>{r}</result></dkim>" for d, s, r in sigs)
        rows.append(f"""<record><row><source_ip>192.0.2.1</source_ip><count>{count}</count>
          <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row>
          <identifiers><header_from>{hf}</header_from></identifiers>
          <auth_results>{dk}<spf><domain>{hf}</domain><result>pass</result></spf></auth_results></record>""")
    end = begin + timedelta(days=1)
    return f"""<?xml version="1.0"?><feedback><report_metadata><org_name>google.com</org_name>
      <report_id>{rid}</report_id><date_range><begin>{int(begin.timestamp())}</begin><end>{int(end.timestamp())}</end>
      </date_range></report_metadata><policy_published><domain>{domain}</domain><p>reject</p></policy_published>
      {''.join(rows)}</feedback>""".encode()


def zone_lookup(zone):
    def lookup(name, rtype="TXT"):
        return list(zone.get((name.rstrip(".").lower(), rtype), []))
    return lookup


def sel(db, domain_name):
    d = db.scalar(select(Domain).where(Domain.name == domain_name))
    return {(k.signing_domain, k.selector): k for k in dkim_learn.for_domain(db, d)}


def test_reports_teach_selectors(db):
    configure(db)
    begin = NOW - timedelta(days=3)
    ingest.ingest_upload(db, report_xml("example.com", "r1", begin, [
        (10, "example.com", [("example.com", "selector1", "pass"), ("example.onmicrosoft.com", "selector1-example-com", "pass")]),
        (4, "example.com", [("example.com", "Selector1", "fail")]),
        (2, "news.example.com", [("news.example.com", "k1", "pass")]),
        (5, "example.com", [("sendgrid.net", "s1", "pass")]),  # a third party's own signature
    ]), "r1.xml")
    got = sel(db, "example.com")
    assert set(got) == {("example.com", "selector1"), ("news.example.com", "k1")}
    s1 = got[("example.com", "selector1")]
    assert (s1.messages, s1.passed, s1.source) == (14, 10, "reports")
    assert s1.key_name == "selector1._domainkey.example.com"

    # a later report adds to the counts and moves last seen
    ingest.ingest_upload(db, report_xml("example.com", "r2", begin + timedelta(days=1), [
        (6, "example.com", [("example.com", "selector1", "pass")])]), "r2.xml")
    s1 = sel(db, "example.com")[("example.com", "selector1")]
    assert (s1.messages, s1.passed) == (20, 16)
    assert dkim_learn._aware(s1.last_seen) == begin + timedelta(days=2)
    assert dkim_learn._aware(s1.first_seen) == begin

    # a duplicate report is not counted twice
    ingest.ingest_upload(db, report_xml("example.com", "r2", begin + timedelta(days=1), [
        (6, "example.com", [("example.com", "selector1", "pass")])]), "r2.xml")
    assert sel(db, "example.com")[("example.com", "selector1")].messages == 20


def test_backfill_from_stored_reports_is_idempotent(db):
    configure(db)
    d = Domain(name="example.com")
    db.add(d)
    db.flush()
    rep = Report(domain_id=d.id, org_name="x", report_id="old", date_begin=NOW - timedelta(days=5),
                 date_end=NOW - timedelta(days=4), policy_domain="example.com")
    rep.records.append(Record(source_ip="192.0.2.1", count=7, header_from="example.com",
                              dkim_results=[{"domain": "example.com", "selector": "google", "result": "pass"}]))
    db.add(rep)
    db.commit()
    assert not app_settings.load(db, use_cache=False).dkim_selectors_learned
    jobs.learn_dkim_selectors(db)
    jobs.learn_dkim_selectors(db)
    assert app_settings.load(db, use_cache=False).dkim_selectors_learned
    k = sel(db, "example.com")[("example.com", "google")]
    assert (k.messages, k.passed) == (7, 7)


def test_dns_check_uses_learned_selectors_and_probes_others(db):
    configure(db)
    s = app_settings.load(db, use_cache=False)
    ingest.ingest_upload(db, report_xml("example.com", "r1", NOW - timedelta(days=2), [
        (10, "example.com", [("example.com", "selector1", "pass")]),
        (3, "example.com", [("example.com", "oldkey", "fail")]),
        (2, "news.example.com", [("news.example.com", "k1", "pass")])]), "a.xml")
    ingest.ingest_upload(db, report_xml("other.example", "r2", NOW - timedelta(days=2), []), "b.xml")
    zone = {("selector1._domainkey.example.com", "TXT"): [KEY],
            ("selector1._domainkey.other.example", "TXT"): [KEY]}
    ex = db.scalar(select(Domain).where(Domain.name == "example.com"))
    other = db.scalar(select(Domain).where(Domain.name == "other.example"))

    snap, _ = dns_watch.check_domain(db, s, ex, zone_lookup(zone), NOW)
    db.commit()
    assert snap.records["selector1._domainkey.example.com TXT"] == [KEY]
    assert snap.records["oldkey._domainkey.example.com TXT"] == []
    assert snap.records["k1._domainkey.news.example.com TXT"] == []
    assert sorted(p["key"] for p in snap.problems if p["key"].startswith("dkim:")) == ["dkim:k1@news.example.com", "dkim:oldkey"]
    got = sel(db, "example.com")
    assert got[("news.example.com", "k1")].key_status == "missing"
    assert got[("example.com", "selector1")].key_status == "ok"
    assert got[("example.com", "oldkey")].key_status == "missing"

    # other.example has no signed mail in its reports: selectors learned on example.com are probed,
    # and only the ones with a key are kept
    assert set(dkim_learn.probe_list(db, other)) == {f"{x}._domainkey.other.example" for x in ("selector1", "oldkey", "k1")}
    snap, _ = dns_watch.check_domain(db, s, other, zone_lookup(zone), NOW)
    db.commit()
    assert "selector1._domainkey.other.example TXT" in snap.records
    assert "oldkey._domainkey.other.example TXT" not in snap.records
    assert not [p for p in snap.problems if p["key"].startswith("dkim:")]
    found = sel(db, "other.example")[("other.example", "selector1")]
    assert (found.source, found.key_status) == ("dns", "ok")
    # ...and it counts as a published key for mail hygiene
    row = next(r for r in hygiene.rows(db, s, None, None) if r.domain.name == "other.example")
    assert row.checks["dkim"] is True

    # a found key that goes away shows as a DNS change, not a problem
    del zone[("selector1._domainkey.other.example", "TXT")]
    snap, changes = dns_watch.check_domain(db, s, other, zone_lookup(zone), NOW + timedelta(days=1))
    db.commit()
    assert [(c.name, c.new) for c in changes] == [("selector1._domainkey.other.example", [])]
    assert not [p for p in snap.problems if p["key"].startswith("dkim:")]
    assert sel(db, "other.example")[("other.example", "selector1")].key_status == "missing"


def test_retired_selectors_are_not_checked(db):
    configure(db)
    ingest.ingest_upload(db, report_xml("example.com", "r1", NOW - timedelta(days=200), [
        (10, "example.com", [("example.com", "ancient", "pass")])]), "a.xml")
    d = db.scalar(select(Domain).where(Domain.name == "example.com"))
    assert dkim_learn.active(db, d, NOW) == []
    assert dkim_learn.active(db, d, NOW - timedelta(days=150)) == ["ancient._domainkey.example.com"]


def test_domain_page_and_checker_show_learned_selectors(client, db):
    ingest.ingest_upload(db, report_xml("example.com", "r1", NOW - timedelta(days=2), [
        (10, "example.com", [("example.com", "selector2", "pass")])]), "a.xml")
    ingest.ingest_upload(db, report_xml("other.example", "r2", NOW - timedelta(days=2), [
        (10, "other.example", [("other.example", "mykey", "pass")])]), "b.xml")
    page = client.get("/domains/example.com").text
    assert "DKIM selectors" in page and "selector2._domainkey.example.com" in page and "Not checked" in page
    # the checker also tries selectors learned on other domains
    from app import routes_tools

    assert routes_tools.probe_selectors(db, "example.com")[:2] == ["selector2", "mykey"]
    assert "mykey" in routes_tools.probe_selectors(db, "unknown.example")


def test_deleting_a_domain_removes_its_selectors(db):
    configure(db)
    ingest.ingest_upload(db, report_xml("example.com", "r1", NOW, [
        (1, "example.com", [("example.com", "s1", "pass")])]), "a.xml")
    from app import routes_customers

    d = db.scalar(select(Domain).where(Domain.name == "example.com"))
    routes_customers.delete_domain_data(db, d)
    assert db.scalar(select(DkimSelector)) is None
