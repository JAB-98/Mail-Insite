"""Mail hygiene card and page."""
from datetime import datetime, timedelta, timezone

from conftest import configure

from app import hygiene
from app import settings as app_settings
from app.models import DnsSnapshot, Domain, Record, Report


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
    assert set(rs["c.example"].checks.values()) == {None}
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
