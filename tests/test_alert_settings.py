"""Customisable alerts: DNS types, per-type email/ticket channels and per customer/domain switches."""
from datetime import timedelta

from conftest import configure
from sqlalchemy import select
from test_alerts import EMAIL, NOW, FakeSMTP, add_domain, add_report

from app import alerts, notify
from app import settings as app_settings
from app.models import Alert, Customer, DnsSnapshot, Domain

PROBLEMS = [
    {"key": "TXT:_dmarc.example.com", "level": "critical", "text": "DMARC record missing at _dmarc.example.com",
     "status": "missing"},
    {"key": "TXT:_smtp._tls.example.com", "level": "warning", "text": "TLS-RPT record missing"},
    {"key": "TXT:example.com._report._dmarc.reports.example.net", "level": "warning", "text": "Delegated reporting missing"},
    {"key": "spf:missing", "level": "warning", "text": "No SPF record on example.com"},
    {"key": "dkim:s1", "level": "warning", "text": "DKIM selector s1 has no key"},
]


def snap(db, d):
    db.add(DnsSnapshot(domain_id=d.id, checked_at=NOW, records={}, problems=PROBLEMS))
    db.commit()


def test_dns_problems_are_split_by_type_and_legacy_dns_means_all(db):
    configure(db, alert_rules="dns")
    snap(db, add_domain(db))
    alerts.run(db, app_settings.load(db, use_cache=False), NOW)
    kinds = sorted(a.kind for a in db.scalars(select(Alert)))
    assert kinds == ["dns_dkim", "dns_dmarc_missing", "dns_report", "dns_spf", "dns_tlsrpt"]

    # turn SPF and DKIM off: those alerts close quietly, the rest stay open
    configure(db, alert_rules="dns_dmarc_missing,dns_report,dns_tlsrpt")
    res = alerts.run(db, app_settings.load(db, use_cache=False), NOW + timedelta(minutes=15))
    assert res["resolved"] == 0
    closed = {a.kind: a.resolved_by for a in db.scalars(select(Alert).where(Alert.resolved_at.is_not(None)))}
    assert closed == {"dns_spf": "off", "dns_dkim": "off"}


def test_legacy_dns_alert_is_taken_over(db):
    configure(db, alert_rules="dns_dmarc_missing")
    d = add_domain(db)
    snap(db, d)
    db.add(Alert(key="dns:example.com:TXT:_dmarc.example.com", kind="dns", severity="critical", title="old",
                 domain_id=d.id, first_seen=NOW, last_seen=NOW))
    db.commit()
    assert alerts.run(db, app_settings.load(db, use_cache=False), NOW)["new"] == 0
    assert db.scalar(select(Alert)).kind == "dns_dmarc_missing"


def test_customer_and_domain_switches(db):
    configure(db, alert_rules="dns,pass", alert_min_messages=10)
    cust = Customer(name="Acme", alerts_off="dns")
    db.add(cust)
    a, b = add_domain(db, "a.example", cust), add_domain(db, "b.example", cust)
    for d in (a, b):
        snap(db, d)
        add_report(db, d, NOW - timedelta(days=1), [("198.51.100.7", 50, False)], rid=f"r-{d.name}")
    b.alert_overrides = "dns:on,dmarc:off"
    db.commit()
    alerts.run(db, app_settings.load(db, use_cache=False), NOW)
    got = {(x.domain.name, alerts.RULE_GROUP[x.kind]) for x in db.scalars(select(Alert))}
    assert got == {("a.example", "dmarc"), ("b.example", "dns")}
    assert not a.alerts_on("dns") and a.alerts_on("dmarc") and b.alerts_on("dns") and not b.alerts_on("dmarc")
    assert a.alerts_on("system")


def test_email_and_ticket_per_type(db, monkeypatch):
    FakeSMTP.sent = []
    monkeypatch.setattr(notify, "SMTP_FACTORY", FakeSMTP)
    configure(db, alerts_enabled=True, alert_rules="dns", alert_email_skip="dns_spf,dns_dkim,dns_report,dns_tlsrpt",
              alert_email_min_severity="info", **EMAIL)
    snap(db, add_domain(db))
    alerts.run(db, app_settings.load(db, use_cache=False), NOW)
    emailed = [x.kind for x in db.scalars(select(Alert)) if x.emailed_at]
    assert emailed == ["dns_dmarc_missing"] and "DMARC record missing" in FakeSMTP.sent[0][1]["Subject"]
    s = app_settings.load(db, use_cache=False)
    assert s.rule_channel("dns_spf", "ticket") and not s.rule_channel("dns_spf", "email")


def test_settings_customer_and_domain_forms(client, db):
    page = client.get("/settings?tab=alerts").text
    assert "DNS records" in page and 'name="ticket_dns_spf"' in page and 'name="email_tls"' in page
    form = {"rule_pass": "on", "email_pass": "on", "rule_tls": "on", "ticket_tls": "on", "dns_check_hours": "24"}
    assert client.post("/settings/alerts", data=form, follow_redirects=False).status_code == 303
    s = app_settings.load(db, use_cache=False)
    assert s.rule_on("pass") and s.rule_on("tls") and not s.rule_on("dns_dmarc_missing")
    assert s.rule_channel("pass", "email") and not s.rule_channel("pass", "ticket")
    assert s.rule_channel("tls", "ticket") and not s.rule_channel("tls", "email")

    cust = Customer(name="Acme")
    db.add(cust)
    db.commit()
    d = add_domain(db, "a.example", cust)
    r = client.post(f"/customers/{cust.id}/edit", data={"name": "Acme", "dmarc_on": "on", "tlsrpt_on": "on",
                                                        "alerts_dmarc": "on"}, follow_redirects=False)
    assert r.status_code == 303
    db.refresh(cust)
    assert cust.alerts_off == "dns,tls"
    assert 'name="alerts_dns"' in client.get(f"/customers/{cust.id}").text
    r = client.post("/domains/a.example/monitoring", data={"alerts_dns": "on", "alerts_tls": "", "alerts_dmarc": "off"},
                    follow_redirects=False)
    assert r.status_code == 303
    d = db.scalar(select(Domain).where(Domain.name == "a.example"))
    db.refresh(d)
    assert d.alert_overrides == "dmarc:off,dns:on" and d.alerts_on("dns") and not d.alerts_on("tls")
    assert "Same as Acme (off)" in client.get("/domains/a.example").text


def test_dmarc_record_missing_and_not_reporting_are_separate(db):
    assert alerts.dns_rule("TXT:_dmarc.x.example", {"status": "missing"}) == "dns_dmarc_missing"
    assert alerts.dns_rule("TXT:_dmarc.x.example", {"status": "update"}) == "dns_dmarc_rua"
    # snapshots from before the status was stored: decided from the text
    assert alerts.dns_rule("TXT:_dmarc.x.example", {"text": "DMARC record at _dmarc.x.example doesn't send reports here"}) == "dns_dmarc_rua"
    assert alerts.dns_rule("TXT:_dmarc.x.example", {"text": "DMARC record missing at _dmarc.x.example"}) == "dns_dmarc_missing"
    configure(db, alert_rules="dns_dmarc_rua")
    d = add_domain(db, "a.example")
    db.add(DnsSnapshot(domain_id=d.id, checked_at=NOW, records={}, problems=[
        {"key": "TXT:_dmarc.a.example", "level": "warning", "status": "update",
         "text": "DMARC record at _dmarc.a.example doesn't send reports here"}]))
    db.commit()
    alerts.run(db, app_settings.load(db, use_cache=False), NOW)
    assert [a.kind for a in db.scalars(select(Alert))] == ["dns_dmarc_rua"]


def test_old_dmarc_rule_setting_carries_over(db):
    configure(db, alert_rules="dns_dmarc", alert_email_skip="dns_dmarc")
    s = app_settings.load(db, use_cache=False)
    assert s.rule_on("dns_dmarc_missing") and s.rule_on("dns_dmarc_rua") and not s.rule_on("dns_spf")
    assert not s.rule_channel("dns_dmarc_rua", "email") and s.rule_channel("dns_dmarc_rua", "ticket")
