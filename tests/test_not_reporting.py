"""Domains and customers not sending DMARC reports."""
from datetime import datetime, timedelta, timezone

from conftest import configure

from app import settings as app_settings
from app import stats
from app.models import Customer, DnsSnapshot, Domain, Report


def add(db, name, cust=None, days_ago=None):
    d = Domain(name=name, customer=cust)
    db.add(d)
    db.flush()
    if days_ago is not None:
        end = datetime.now(timezone.utc) - timedelta(days=days_ago)
        db.add(Report(domain_id=d.id, org_name="google.com", report_id=f"r-{name}", date_begin=end - timedelta(days=1),
                      date_end=end, policy_domain=name, p="none"))
    db.commit()
    return d


def test_reporting_status_and_page(client, db):
    configure(db, alert_no_report_days=3)
    acme = Customer(name="Acme")
    db.add(acme)
    db.commit()
    add(db, "ok.example", acme, days_ago=1)
    silent = add(db, "silent.example", acme, days_ago=6)
    add(db, "never.example", acme)
    add(db, "off.example", Customer(name="Off", dmarc_on=False))
    db.add(DnsSnapshot(domain_id=silent.id, records={}, problems=[
        {"key": "TXT:_dmarc.silent.example", "status": "update", "text": "doesn't send reports here"}]))
    db.commit()
    s = app_settings.load(db, use_cache=False)
    rows = {r.domain.name: r for r in stats.reporting_status(db, s)}
    assert set(rows) == {"ok.example", "silent.example", "never.example"}
    assert rows["ok.example"].state == "ok" and rows["never.example"].state == "never"
    assert rows["silent.example"].state == "silent" and rows["silent.example"].days_silent == 6
    assert rows["silent.example"].record == "elsewhere" and rows["ok.example"].record == "unknown"
    # a longer threshold makes the silent domain count as reporting
    assert {r.state for r in stats.reporting_status(db, s, silent_days=7)} == {"ok", "never"}

    page = client.get("/not-reporting").text
    assert "silent.example" in page and "never.example" in page and "ok.example" not in page
    assert "Not sending reports here" in page and "By customer" in page and "Silent 6 days" in page
    assert "Show domains" not in page and "nr-toggle" in page and "2 domains" in page
    assert "ok.example" in client.get("/not-reporting?show=all").text
    assert "silent.example" not in client.get("/not-reporting?days=14").text
    dash = client.get("/dashboard").text
    assert "of 3 domains sending DMARC reports" in dash and "1 never reported" in dash
