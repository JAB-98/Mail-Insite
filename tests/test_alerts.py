"""DNS change tracking, alert rules, email/Autotask delivery and the tunnel connector."""
import json
import os
import stat
import sys
import time
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from conftest import configure
from sqlalchemy import select

from app import alerts, dns_watch, jobs, notify
from app import settings as app_settings
from app.models import Alert, Customer, DnsChange, DnsSnapshot, Domain, IncomingMessage, Record, Report

NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)


def zone_lookup(zone):
    def lookup(name, rtype="TXT"):
        return list(zone.get((name.rstrip(".").lower(), rtype), []))
    return lookup


GOOD_ZONE = {
    ("example.com", "MX"): ["10 mx1.example.com."],
    ("example.com", "TXT"): ["v=spf1 ip4:192.0.2.0/24 -all", "google-site-verification=abc"],
    ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:dmarc@reports.example.net"],
    ("example.com._report._dmarc.reports.example.net", "TXT"): ["v=DMARC1"],
    ("*._report._dmarc.reports.example.net", "TXT"): ["v=DMARC1"],
}


@pytest.fixture()
def fresh_alerts():
    alerts.JOB_ERRORS.clear()
    yield
    alerts.JOB_ERRORS.clear()


def add_domain(db, name="example.com", customer=None):
    d = Domain(name=name, customer=customer)
    db.add(d)
    db.commit()
    return d


def add_report(db, domain, begin, rows, rid=None):
    rep = Report(domain_id=domain.id, org_name="google.com", report_id=rid or f"r{begin:%Y%m%d}{len(rows)}",
                 date_begin=begin, date_end=begin + timedelta(days=1), policy_domain=domain.name, p="reject")
    db.add(rep)
    db.flush()
    for ip, count, ok in rows:
        db.add(Record(report_pk=rep.id, source_ip=ip, count=count, dmarc_pass=ok, dkim_aligned=ok, spf_aligned=ok,
                      header_from=domain.name))
    db.commit()
    return rep


# ================================================================== DNS tracking

def test_dns_snapshot_changes_and_problems(db):
    configure(db)
    s = app_settings.load(db, use_cache=False)
    d = add_domain(db)
    zone = dict(GOOD_ZONE)
    snap, changes = dns_watch.check_domain(db, s, d, zone_lookup(zone), NOW)
    db.commit()
    assert changes == []
    assert snap.records["example.com SPF"] == ["v=spf1 ip4:192.0.2.0/24 -all"]
    assert snap.records["example.com MX"] == ["10 mx1.example.com"]
    assert not [p for p in snap.problems if p["key"].startswith("TXT:_dmarc")], snap.problems

    # SPF edited, DMARC record removed
    zone[("example.com", "TXT")] = ["v=spf1 include:spf.protection.outlook.com -all"]
    zone[("spf.protection.outlook.com", "TXT")] = ["v=spf1 ip4:40.92.0.0/15 -all"]
    del zone[("_dmarc.example.com", "TXT")]
    snap2, changes = dns_watch.check_domain(db, s, d, zone_lookup(zone), NOW + timedelta(days=1))
    db.commit()
    got = {(c.name, c.rtype) for c in changes}
    assert got == {("example.com", "SPF"), ("_dmarc.example.com", "TXT")}
    dmarc = [p for p in snap2.problems if p["key"].startswith("TXT:_dmarc")]
    assert dmarc and dmarc[0]["level"] == "critical" and "missing" in dmarc[0]["text"]

    # a failed lookup is not reported as a change
    def broken(name, rtype="TXT"):
        from app import dmarc_record as dr
        raise dr.DnsError("timeout")
    snap3, changes = dns_watch.check_domain(db, s, d, broken, NOW + timedelta(days=2))
    assert changes == [] and snap3.error


def test_dns_history_page_and_prune(client, db):
    d = add_domain(db)
    s = app_settings.load(db, use_cache=False)
    for i in range(dns_watch.KEEP_SNAPSHOTS + 5):
        db.add(DnsSnapshot(domain_id=d.id, checked_at=NOW + timedelta(hours=i), records={}, problems=[]))
    db.add(DnsChange(domain_id=d.id, detected_at=NOW, name="example.com", rtype="SPF",
                     old=["v=spf1 -all"], new=["v=spf1 mx -all"]))
    db.commit()
    dns_watch.prune(db)
    assert db.query(DnsSnapshot).count() == dns_watch.KEEP_SNAPSHOTS
    page = client.get("/domains/example.com/dns-history")
    assert page.status_code == 200 and "v=spf1 mx -all" in page.text
    assert s.dns_check_hours == 24


# ================================================================== rules and state

def test_ingest_error_and_dns_change_are_one_off_events(db, fresh_alerts):
    configure(db)
    d = add_domain(db)
    db.add(IncomingMessage(status="error", subject="Report domain: example.com", mail_from="x@y", error="bad zip"))
    db.add(DnsChange(domain_id=d.id, detected_at=NOW, name="_dmarc.example.com", rtype="TXT",
                     old=["v=DMARC1; p=reject"], new=[]))
    db.commit()
    alerts.record_job_error("DNS check", "RuntimeError: boom")
    s = app_settings.load(db, use_cache=False)
    res = alerts.run(db, s, NOW)
    kinds = sorted(a.kind for a in db.scalars(select(Alert)))
    assert kinds == ["dns_change", "ingest", "job"] and res["new"] == 3 and res["open"] == 0
    change = db.scalar(select(Alert).where(Alert.kind == "dns_change"))
    assert change.severity == "warning" and "removed" in change.title and change.resolved_by == "event"
    # second run: watermarks stop repeats
    s = app_settings.load(db, use_cache=False)
    assert alerts.run(db, s, NOW + timedelta(minutes=15))["new"] == 0


def test_pass_rate_condition_opens_and_clears(db, fresh_alerts):
    configure(db, alert_min_messages=10, alert_rules="pass,no_reports")
    cust = Customer(name="Acme")
    db.add(cust)
    d = add_domain(db, customer=cust)
    add_report(db, d, NOW - timedelta(days=2), [("192.0.2.1", 30, True), ("198.51.100.7", 70, False)])
    s = app_settings.load(db, use_cache=False)
    assert alerts.run(db, s, NOW)["new"] == 1
    a = db.scalar(select(Alert))
    assert a.kind == "pass" and "30.0%" in a.title and a.severity == "critical" and a.customer_id == cust.id
    # still failing: same alert, not a new one
    assert alerts.run(db, s, NOW + timedelta(minutes=15))["new"] == 0
    # the data ages out of the window: alert clears
    res = alerts.run(db, s, NOW + timedelta(days=9))
    db.refresh(a)
    assert res["resolved"] == 1 and a.resolved_by == "cleared"
    # and reports stopped arriving is raised instead
    assert db.scalar(select(Alert).where(Alert.kind == "no_reports")) is not None


def test_failing_sender_and_dismiss(client, db, fresh_alerts):
    app_settings.save(db, alert_rules="sender", alert_sender_min=20)
    d = add_domain(db)
    add_report(db, d, NOW - timedelta(days=1), [("203.0.113.9", 40, False), ("192.0.2.1", 500, True)])
    s = app_settings.load(db, use_cache=False)
    alerts.run(db, s, NOW)
    a = db.scalar(select(Alert).where(Alert.kind == "sender"))
    assert a is not None and "203.0.113.9" in a.detail
    page = client.get("/alerts")
    assert page.status_code == 200 and "failing DMARC" in page.text
    r = client.post(f"/alerts/{a.id}/resolve", follow_redirects=False)
    assert r.status_code == 303
    db.refresh(a)
    assert a.resolved_by == "user"
    # dismissed: stays quiet on the next run even though it still fails
    assert alerts.run(db, s, NOW + timedelta(minutes=15))["new"] == 0


def test_jobs_tick_runs_dns_and_alerts(db, fresh_alerts, monkeypatch):
    from app import integrations

    configure(db, alert_rules="dns,dns_change")
    add_domain(db)
    monkeypatch.setattr(integrations, "LOOKUP", zone_lookup(GOOD_ZONE))
    jobs.tick(NOW)
    s = app_settings.load(db, use_cache=False)
    assert s.jobs_last_dns and s.jobs_last_alerts
    assert db.query(DnsSnapshot).count() == 1
    # not due again 10 minutes later
    jobs.tick(NOW + timedelta(minutes=10))
    assert db.query(DnsSnapshot).count() == 1
    # the hygiene history was recorded with the DNS check
    from app.models import Domain, HygieneDay

    assert db.query(HygieneDay).count() == 1 and app_settings.load(db, use_cache=False).hygiene_backfilled
    # a domain added later is checked on the next 15-minute run, not the next day
    db.add(Domain(name="new.example"))
    db.commit()
    jobs.tick(NOW + timedelta(minutes=20))
    assert db.query(DnsSnapshot).count() == 2
    assert db.query(HygieneDay).count() == 2
    # a crashing DNS job becomes a job alert
    monkeypatch.setattr(dns_watch, "run_all", lambda *a, **k: 1 / 0)
    configure(db, alert_rules="job")
    jobs.tick(NOW + timedelta(days=2))
    job = db.scalar(select(Alert).where(Alert.kind == "job"))
    assert job is not None and "ZeroDivisionError" in job.detail


# ================================================================== delivery

class FakeSMTP:
    sent: list = []

    def __init__(self, host, port, security):
        self.host, self.port, self.security = host, port, security
        self.logged_in = None

    def login(self, user, pw):
        self.logged_in = (user, pw)

    def send_message(self, msg, from_addr, to_addrs):
        FakeSMTP.sent.append((self, msg, from_addr, to_addrs))

    def quit(self):
        pass


def autotask_transport(calls):
    def handler(request: httpx.Request):
        calls.append(request)
        if request.url.path.endswith("/zoneInformation"):
            return httpx.Response(200, json={"url": "https://webservices99.autotask.net/ATServicesRest/"})
        if request.headers.get("Secret") != "s3cret":
            return httpx.Response(401, json={"errors": []})
        if request.method == "POST" and request.url.path.endswith("/Tickets"):
            return httpx.Response(200, json={"itemId": 4242})
        if request.url.path.endswith("/Tickets/4242"):
            return httpx.Response(200, json={"item": {"id": 4242, "ticketNumber": "T20261120.0001"}})
        if request.url.path.endswith("/Notes"):
            return httpx.Response(200, json={"itemId": 1})
        if request.url.path.endswith("/Companies/0"):
            return httpx.Response(200, json={"item": {"id": 0}})
        return httpx.Response(404, json={"errors": ["not found"]})
    return httpx.MockTransport(handler)


AUTOTASK = dict(autotask_enabled=True, autotask_username="api@example.com", autotask_secret="s3cret",
                autotask_integration_code="CODE", autotask_company_id="0", autotask_queue_id="29683", autotask_note_on_resolve=True)
EMAIL = dict(alert_email_enabled=True, alert_email_to="noc@example.com, ops@example.com", relay_host="smtp.example.com",
             relay_username="relay@example.com", relay_password="pw", alert_email_resolved=True)


def test_delivery_email_and_autotask(db, fresh_alerts, monkeypatch):
    calls = []
    FakeSMTP.sent = []
    monkeypatch.setattr(notify, "SMTP_FACTORY", FakeSMTP)
    monkeypatch.setattr(notify, "AUTOTASK_TRANSPORT", autotask_transport(calls))
    configure(db, alerts_enabled=True, alert_min_messages=10, alert_rules="pass", **EMAIL, **AUTOTASK)
    cust = Customer(name="Acme", autotask_company_id="175")
    db.add(cust)
    d = add_domain(db, customer=cust)
    add_report(db, d, NOW - timedelta(days=2), [("198.51.100.7", 70, False), ("192.0.2.1", 30, True)])
    s = app_settings.load(db, use_cache=False)
    alerts.run(db, s, NOW)
    a = db.scalar(select(Alert))
    assert a.emailed_at and a.autotask_ticket_id == "4242" and a.autotask_ticket_number == "T20261120.0001", a.notify_error
    smtp, msg, sender, to = FakeSMTP.sent[0]
    assert to == ["noc@example.com", "ops@example.com"] and smtp.logged_in == ("relay@example.com", "pw")
    assert "pass rate" in msg["Subject"] and msg["Auto-Submitted"] == "auto-generated"
    post = next(c for c in calls if c.method == "POST")
    assert str(post.url) == "https://webservices99.autotask.net/ATServicesRest/V1.0/Tickets"
    body = json.loads(post.content)
    assert body["companyID"] == 175 and body["queueID"] == 29683 and body["priority"] == 2
    assert post.headers["ApiIntegrationCode"] == "CODE"

    # resolve: a note on the ticket and a "resolved" email
    alerts.run(db, s, NOW + timedelta(days=9))
    assert any(c.url.path.endswith("/Tickets/4242/Notes") for c in calls)
    assert "resolved" in FakeSMTP.sent[-1][1]["Subject"]


def test_delivery_failures_are_recorded(db, fresh_alerts, monkeypatch):
    calls = []
    monkeypatch.setattr(notify, "AUTOTASK_TRANSPORT", autotask_transport(calls))
    configure(db, alerts_enabled=True, alert_rules="job", **{**AUTOTASK, "autotask_secret": "wrong"})
    alerts.record_job_error("Alerts", "boom")
    alerts.run(db, app_settings.load(db, use_cache=False), NOW)
    a = db.scalar(select(Alert))
    assert "401" in a.notify_error and a.autotask_ticket_id is None
    with pytest.raises(notify.NotifyError, match="relay"):
        notify.send_email(app_settings.load(db, use_cache=False), "x", "y")


def test_settings_alert_sections_and_test_buttons(client, db, monkeypatch):
    calls = []
    FakeSMTP.sent = []
    monkeypatch.setattr(notify, "SMTP_FACTORY", FakeSMTP)
    monkeypatch.setattr(notify, "AUTOTASK_TRANSPORT", autotask_transport(calls))
    r = client.post("/settings/alerts", data={"alerts_enabled": "on", "rule_pass": "on", "rule_dns_spf": "on",
                                              "email_pass": "on", "ticket_dns_spf": "on",
                                              "alert_pass_threshold": "95", "dns_check_hours": "12"}, follow_redirects=False)
    assert r.status_code == 303
    s = app_settings.load(db, use_cache=False)
    assert s.alerts_enabled and s.alert_rules == "pass,dns_spf,!itglue" and s.alert_pass_threshold == 95 and s.dns_check_hours == 12

    r = client.post("/settings/email", data={"alert_email_enabled": "on", "alert_email_to": "not-an-address"})
    assert r.status_code == 400 and "Not an email address" in r.text
    r = client.post("/settings/email", data={"alert_email_enabled": "on", "alert_email_to": "noc@example.com",
                                             "relay_host": "smtp.example.com", "relay_port": "465", "relay_security": "ssl",
                                             "relay_password": "pw"}, follow_redirects=False)
    assert r.status_code == 303
    r = client.post("/settings/alerts/test-email", follow_redirects=False)
    assert "Test%20email%20sent" in r.headers["location"] and FakeSMTP.sent[-1][0].security == "ssl"

    r = client.post("/settings/autotask", data={"autotask_enabled": "on", "autotask_company_id": "abc"})
    assert r.status_code == 400 and "must be a number" in r.text
    r = client.post("/settings/autotask", data={"autotask_enabled": "on", "autotask_company_id": "0",
                                                "autotask_username": "api@example.com", "autotask_secret": "s3cret",
                                                "autotask_integration_code": "CODE"}, follow_redirects=False)
    assert r.status_code == 303
    r = client.post("/settings/alerts/test-autotask", data={"ticket": "1"}, follow_redirects=False)
    assert "T20261120.0001" in r.headers["location"]
    s = app_settings.load(db, use_cache=False)
    assert s.autotask_zone_url.startswith("https://webservices99")
    page = client.get("/settings").text
    assert "s3cret" not in page and "CODE" not in page.replace("CODE_", "")


# ================================================================== tunnel

def test_tunnel_settings_and_connector(client, db, tmp_path, monkeypatch):
    from app import tunnel

    token = "eyJhIjoiYWJjIiwidCI6ImRlZiIsInMiOiJnaGkifQ" + "x" * 30
    r = client.post("/settings/tunnel", data={"tunnel_enabled": "on", "tunnel_token": "nope"})
    assert r.status_code == 400
    r = client.post("/settings/tunnel", data={"tunnel_enabled": "auto",
                                              "tunnel_token": f"cloudflared service install {token}",
                                              "tunnel_hostname": "https://dmarc.example.com/", "use_as_public_url": "on"},
                    follow_redirects=False)
    assert r.status_code == 303
    s = app_settings.load(db, use_cache=False)
    assert s.tunnel_enabled and s.tunnel_token == token and s.public_url == "https://dmarc.example.com"
    assert token not in client.get("/settings").text

    # fake cloudflared: prints its token source and a connection line, then waits
    fake = tmp_path / "cloudflared"
    fake.write_text(f"#!{sys.executable}\nimport os, sys, time\n"
                    "print('args', ' '.join(sys.argv[1:]))\n"
                    "print('token', len(os.environ.get('TUNNEL_TOKEN', '')))\n"
                    "print('INF Registered tunnel connection connIndex=0', flush=True)\n"
                    "time.sleep(30)\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("CLOUDFLARED_BIN", str(fake))
    t = tunnel.Tunnel()
    try:
        t.reconcile(True, token)
        end = time.monotonic() + 10
        while time.monotonic() < end and not t.status()["connected"]:
            time.sleep(0.1)
        st = t.status()
        assert st["running"] and st["connected"]
        assert any(line == f"token {len(token)}" for line in st["log"])
        assert not any(token in line for line in st["log"])  # never on the command line
        pid = t.proc.pid
        t.reconcile(True, token)  # no change: same process
        assert t.proc.pid == pid
    finally:
        t.reconcile(False, "")
    assert not t.running and os.environ.get("TUNNEL_TOKEN") is None
