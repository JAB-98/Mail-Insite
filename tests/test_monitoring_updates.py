"""Per-customer / per-domain DMARC and TLS-RPT switches, and updates from the web."""
import json
from datetime import datetime, timedelta, timezone

import httpx
from conftest import configure
from sqlalchemy import select
from test_alerts import NOW, add_report, zone_lookup
from test_app import sample_email

from app import alerts, dns_guide, ingest, updates
from app import settings as app_settings
from app.models import Alert, Customer, Domain, Report


def test_switch_inheritance():
    c = Customer(name="Acme", dmarc_on=True, tlsrpt_on=False)
    d = Domain(name="example.com", customer=c)
    assert d.monitors("dmarc") and not d.monitors("tlsrpt")
    d.tlsrpt_on = True  # domain overrides the customer
    assert d.monitors("tlsrpt")
    c.dmarc_on = False
    assert not d.monitors("dmarc")
    d.dmarc_on = True
    assert d.monitors("dmarc")
    s = app_settings.Settings(dmarc_enabled=False)
    assert not d.monitors("dmarc", s)  # off globally wins
    assert Domain(name="loose.example").monitors("dmarc")  # no customer: on


def test_ingest_skips_switched_off_domain(db):
    configure(db)
    c = Customer(name="Acme", dmarc_on=False)
    db.add_all([c, Domain(name="example.com", customer=c)])
    db.commit()
    raw, _ = sample_email("xml")
    inc = ingest.ingest_email(db, raw, "x@google.com", ["d@x"])
    assert inc.status == "ignored" and "turned off for example.com" in inc.error
    assert db.scalar(select(Report)) is None
    # turned back on for this domain only: stored
    dom = db.scalar(select(Domain))
    dom.dmarc_on = True
    db.commit()
    raw, _ = sample_email("xml", day_offset=2)
    assert ingest.ingest_email(db, raw, "x@google.com", ["d@x"]).status == "ok"


def test_dns_guide_and_alerts_respect_switches(db):
    configure(db, alert_rules="pass", alert_min_messages=10)
    s = app_settings.load(db, use_cache=False)
    c = Customer(name="Acme", tlsrpt_on=False)
    d = Domain(name="example.com", customer=c, dmarc_on=False)
    db.add_all([c, d])
    db.commit()
    _, guide = dns_guide.customer_guide(s, [d], zone_lookup({}))
    assert guide["example.com"] == []
    d.dmarc_on = None
    _, guide = dns_guide.customer_guide(s, [d], zone_lookup({}))
    names = [r.name for r in guide["example.com"]]
    assert "_dmarc.example.com" in names and "_smtp._tls.example.com" not in names

    d.dmarc_on = False
    db.commit()
    add_report(db, d, NOW - timedelta(days=2), [("198.51.100.7", 90, False), ("192.0.2.1", 10, True)])
    alerts.run(db, s, NOW)
    assert db.scalar(select(Alert)) is None
    d.dmarc_on = True
    db.commit()
    alerts.run(db, s, NOW + timedelta(minutes=15))
    assert db.scalar(select(Alert)).kind == "pass"


def test_switches_from_the_web(client, db):
    c = Customer(name="Acme")
    db.add_all([c, Domain(name="example.com", customer=c)])
    db.commit()
    r = client.post(f"/customers/{c.id}/edit", data={"name": "Acme", "dmarc_on": "on"}, follow_redirects=False)
    assert r.status_code == 303
    db.refresh(c)
    assert c.dmarc_on and not c.tlsrpt_on
    page = client.get("/domains/example.com").text
    assert "Same as Acme (off)" in page and "Monitoring is off for this domain: TLS-RPT" in page
    r = client.post("/domains/example.com/monitoring", data={"dmarc": "off", "tlsrpt": "on"}, follow_redirects=False)
    assert r.status_code == 303
    d = db.scalar(select(Domain))
    db.refresh(d)
    assert d.dmarc_on is False and d.tlsrpt_on is True
    client.post("/domains/example.com/monitoring", data={"dmarc": "", "tlsrpt": ""})
    db.refresh(d)
    assert d.dmarc_on is None and d.tlsrpt_on is None


# ================================================================== updates

def github(version="9.9.0", signed=True, status=200):
    assets = [{"name": f"mail-insite-{version}.tar.gz"}]
    if signed:
        assets += [{"name": "SHA256SUMS"}, {"name": "SHA256SUMS.sig"}]

    def handler(req: httpx.Request):
        assert req.url.scheme == "https" and req.url.path.endswith("/releases/latest")
        if status != 200:
            return httpx.Response(status)
        return httpx.Response(200, json={"tag_name": f"v{version}", "name": "Add things",
                                         "published_at": "2026-12-01T10:00:00Z", "assets": assets})
    return httpx.MockTransport(handler)


def trust(monkeypatch, tmp_path, content='releases@mail-insite namespaces="mail-insite-release" ssh-ed25519 AAAAC3Nz\n'):
    f = tmp_path / "allowed_signers"
    f.write_text(content)
    monkeypatch.setattr(updates, "TRUST_FILE", f)
    return f


def test_update_check_and_docker_notice(client, db, monkeypatch):
    monkeypatch.setattr(updates, "HTTP_TRANSPORT", github())
    monkeypatch.setenv("INSTALL_METHOD", "docker")
    r = client.post("/settings/updates/check", follow_redirects=False)
    assert "9.9.0" in r.headers["location"]
    s = app_settings.load(db, use_cache=False)
    assert s.update_latest_version == "9.9.0" and s.update_latest_message == "Add things"
    page = client.get("/settings?tab=updates").text
    assert "Version 9.9.0 is available" in page and "docker compose pull" in page and "Update now" not in page
    # cached: no second request within 6 hours
    monkeypatch.setattr(updates, "HTTP_TRANSPORT", github("10.0.0"))
    assert updates.check(db, s).version == "9.9.0"


def test_update_now_on_lxc(client, db, monkeypatch, tmp_path):
    monkeypatch.setenv("INSTALL_METHOD", "lxc")
    trust(monkeypatch, tmp_path)
    for name in ("REQUEST_FILE", "STATUS_FILE", "LOG_FILE"):
        monkeypatch.setattr(updates, name, tmp_path / getattr(updates, name).name)
    assert "Update now" in client.get("/settings?tab=updates").text
    r = client.post("/settings/updates/install", follow_redirects=False)
    assert "Update%20started" in r.headers["location"]
    req = json.loads(updates.REQUEST_FILE.read_text())
    assert req["by"] == "admin"
    assert client.get("/settings/updates/status").json()["state"] == "requested"
    # the root runner reports progress through files
    updates.REQUEST_FILE.unlink()
    updates.STATUS_FILE.write_text('{"state": "ok", "at": "2026-12-01T11:00:00+00:00"}')
    updates.LOG_FILE.write_text("Fetched abc1234\nUpdate finished\n")
    st = client.get("/settings/updates/status").json()
    assert st["state"] == "ok" and "Update finished" in st["log"]
    # viewers can't start updates
    from conftest import add_user, login
    add_user(db, "viewer1")
    login(client, "viewer1")
    assert client.post("/settings/updates/install", follow_redirects=False).status_code in (303, 403)
    assert not updates.REQUEST_FILE.exists()


def test_automatic_update_only_for_new_versions(db, monkeypatch, tmp_path):
    from app import config, jobs

    monkeypatch.setenv("INSTALL_METHOD", "lxc")
    trust(monkeypatch, tmp_path)
    monkeypatch.setattr(updates, "REQUEST_FILE", tmp_path / "update-request")
    monkeypatch.setattr(updates, "STATUS_FILE", tmp_path / "update-status")
    monkeypatch.setattr(config, "APP_VERSION", "1.2.0")
    configure(db, update_auto=True)
    monkeypatch.setattr(updates, "HTTP_TRANSPORT", github("1.2.0"))
    jobs.check_updates(db, app_settings.load(db, use_cache=False))
    assert not updates.REQUEST_FILE.exists()
    app_settings.save(db, update_checked_at=(datetime.now(timezone.utc) - timedelta(days=1)).isoformat())
    monkeypatch.setattr(updates, "HTTP_TRANSPORT", github("1.3.0"))
    jobs.check_updates(db, app_settings.load(db, use_cache=False))
    assert json.loads(updates.REQUEST_FILE.read_text())["by"] == "automatic"


def test_unsigned_or_missing_release_is_not_installable(db, monkeypatch, tmp_path):
    monkeypatch.setattr(updates, "HTTP_TRANSPORT", github("2.0.0", signed=False))
    latest = updates.fetch_latest()
    assert latest.version == "2.0.0" and "not signed" in latest.error
    monkeypatch.setattr(updates, "HTTP_TRANSPORT", github(status=404))
    assert "No release" in updates.fetch_latest().error


def test_web_update_needs_a_signing_key(monkeypatch, tmp_path):
    import pytest

    monkeypatch.setenv("INSTALL_METHOD", "lxc")
    monkeypatch.setattr(updates, "REQUEST_FILE", tmp_path / "update-request")
    monkeypatch.setattr(updates, "STATUS_FILE", tmp_path / "update-status")
    monkeypatch.setattr(updates, "TRUST_FILE", tmp_path / "missing")
    assert not updates.can_update_here()
    trust(monkeypatch, tmp_path, "# comments only\n\n")
    assert not updates.can_update_here()
    with pytest.raises(RuntimeError, match="signing key"):
        updates.request_update("admin")
    assert not updates.REQUEST_FILE.exists()
    trust(monkeypatch, tmp_path)
    assert updates.can_update_here()
