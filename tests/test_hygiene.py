"""Mail hygiene card and page."""
from datetime import datetime, timedelta, timezone

from conftest import configure

from app import hygiene
from app import settings as app_settings
from app.models import DnsSnapshot, Domain, HygieneDay, Record, Report


def seed(db):
    now = datetime.now(timezone.utc)
    a, b, c = Domain(name="a.example"), Domain(name="b.example"), Domain(name="c.example")
    db.add_all([a, b, c])
    db.flush()
    db.add(DnsSnapshot(domain_id=a.id, records={
        "a.example SPF": ["v=spf1 -all"], "_dmarc.a.example TXT": ["v=DMARC1; p=reject"], "a.example DS": ["1234 13 2 ab"],
        "_mta-sts.a.example TXT": ["v=STSv1; id=1"], "_smtp._tls.a.example TXT": ["v=TLSRPTv1; rua=mailto:x@y"]}, problems=[]))
    db.add(DnsSnapshot(domain_id=b.id, records={
        "b.example SPF": ["v=spf1 include:x -all"], "_dmarc.b.example TXT": ["v=DMARC1; p=none"], "b.example DS": [],
        "_mta-sts.b.example TXT": [], "_smtp._tls.b.example TXT": []},
        problems=[{"key": "spf:Too many lookups", "text": "SPF on b.example: too many lookups"}]))
    r = Report(domain_id=a.id, org_name="g", report_id="1", date_begin=now - timedelta(days=2), date_end=now - timedelta(days=1),
               policy_domain=a.name, p="reject")
    r.records.append(Record(source_ip="192.0.2.1", count=10, dkim_aligned=True, dmarc_pass=True))
    r2 = Report(domain_id=b.id, org_name="g", report_id="2", date_begin=now - timedelta(days=2), date_end=now - timedelta(days=1),
                policy_domain=b.name, p="none")
    r2.records.append(Record(source_ip="192.0.2.1", count=10, dkim_aligned=False, dmarc_pass=True, spf_aligned=True))
    db.add_all([r, r2])
    db.commit()


def test_rows_and_summary(db):
    configure(db)
    seed(db)
    s = app_settings.load(db, use_cache=False)
    rs = {r.domain.name: r for r in hygiene.rows(db, s, None, None)}
    a, b = rs["a.example"].checks, rs["b.example"].checks
    assert {k: a[k] for k in ("spf", "dkim", "dmarc", "dnssec", "mta_sts", "tlsrpt", "dmarc_record", "reporting", "passing")} == \
        dict.fromkeys(("spf", "dkim", "dmarc", "dnssec", "mta_sts", "tlsrpt", "dmarc_record", "reporting", "passing"), True)
    assert a["bimi"] is None and a["mx"] is None and a["tls_ok"] is None  # not looked up / no TLS data
    assert {k: b[k] for k in ("spf", "dkim", "dmarc", "dnssec", "mta_sts", "tlsrpt")} == \
        dict.fromkeys(("spf", "dkim", "dmarc", "dnssec", "mta_sts", "tlsrpt"), False)
    assert b["dmarc_record"] and b["passing"]
    c = rs["c.example"].checks
    assert c["reporting"] is False  # never sent a report
    assert {v for k, v in c.items() if k != "reporting"} == {None}
    assert "BIMI" in [h["label"] for h in hygiene.summary(list(rs.values()), s)]
    summ = {h["key"]: h for h in hygiene.summary(list(rs.values()), s)}
    assert summ["spf"]["ok"] == 1 and summ["spf"]["checked"] == 2 and summ["spf"]["total"] == 3 and summ["spf"]["level"] == "warn"


def test_dashboard_card_and_page(client, db):
    configure(db)
    seed(db)
    dash = client.get("/dashboard").text
    assert "Mail hygiene" in dash and "DMARC enforced" in dash and "DNSSEC" in dash and "1 of 2 domains" in dash
    page = client.get("/hygiene?missing=dnssec").text
    assert "b.example" in page and "a.example" not in page.split("<tbody>")[1]


def test_history_backfill_record_and_charts(client, db):
    configure(db)
    seed(db)
    now = datetime.now(timezone.utc)
    a = db.query(Domain).filter_by(name="a.example").one()
    # an older check of a.example without DNSSEC or SPF: the history should show them arriving
    db.add(DnsSnapshot(domain_id=a.id, checked_at=now - timedelta(days=5), problems=[],
                       records={"_dmarc.a.example TXT": ["v=DMARC1; p=reject"], "a.example DS": [], "a.example SPF": []}))
    for sn in db.query(DnsSnapshot).filter(DnsSnapshot.checked_at > now - timedelta(minutes=5)):
        sn.checked_at = now - timedelta(days=2)
    db.commit()
    s = app_settings.load(db, use_cache=False)
    added = hygiene.backfill(db, s, now)
    assert added == 5 + 2  # a: 5 days back, b: 2 days back (today is recorded separately)
    assert hygiene.backfill(db, s, now) == 0  # idempotent
    assert hygiene.record_day(db, s, now) == 3
    assert hygiene.record_day(db, s, now) == 3  # replaces today's rows
    assert db.query(HygieneDay).filter_by(day=now.date()).count() == 3
    pts = hygiene.history(db, [a.id], now - timedelta(days=6), now)
    assert len(pts) == 7 and pts[0].rate("dnssec") is None
    assert pts[1].rate("dnssec") == 0 and pts[-1].rate("dnssec") == 100
    assert pts[-1].rate("reporting") == 100
    dash = client.get("/dashboard").text
    assert "Over time" in dash and "DMARC enforced" in dash
    page = client.get("/hygiene?range=7d").text
    assert "Over time" in page and "rate-chart" in page and "Show the numbers as a table" in page


def test_rua_with_size_limit_counts_as_ours():
    from app.dns_guide import _has_uri

    assert _has_uri("v=DMARC1; p=none; rua=mailto:other@x.example,mailto:DMARC@mon.example!10m", "rua", "dmarc@mon.example")
    assert not _has_uri("v=DMARC1; p=none; rua=mailto:other@x.example", "rua", "dmarc@mon.example")
