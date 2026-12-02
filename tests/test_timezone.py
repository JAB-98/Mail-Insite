"""Time zone setting: times are shown in the chosen zone."""
from datetime import datetime, timezone

from conftest import configure

from app import settings as app_settings
from app import timefmt
from app.models import IncomingMessage


def test_fmt_converts_utc():
    s = app_settings.Settings(time_zone="Pacific/Auckland")
    t = datetime(2026, 12, 1, 23, 30, tzinfo=timezone.utc)  # NZDT is UTC+13
    assert timefmt.fmt(t, s) == "2026-12-02 12:30"
    assert timefmt.fmt(t.replace(tzinfo=None), s) == "2026-12-02 12:30"  # naive = UTC
    assert timefmt.fmt("2026-12-01T23:30:00+00:00", s, with_zone=True) == "2026-12-02 12:30 NZDT"
    assert timefmt.fmt(t, app_settings.Settings(time_zone="Europe/London")) == "2026-12-01 23:30"
    assert timefmt.fmt(None, s) == "" and timefmt.fmt("not a date", s) == "not a date"
    assert timefmt.zone_name(app_settings.Settings(time_zone="Mars/Base")) == timefmt.server_zone()
    assert "Pacific/Auckland" in timefmt.all_zones()


def test_setting_applies_to_pages(client, db):
    configure(db)
    db.add(IncomingMessage(received_at=datetime(2026, 12, 1, 23, 30, tzinfo=timezone.utc), mailbox="dmarc",
                           mail_from="x@google.com", rcpt_to="d@x", subject="Report", size=10, status="ok"))
    db.commit()
    r = client.post("/settings/timezone", data={"time_zone": "Pacific/Auckland"}, follow_redirects=False)
    assert r.status_code == 303 and "Pacific/Auckland" in r.headers["location"]
    assert "2026-12-02 12:30" in client.get("/ingest").text
    client.post("/settings/timezone", data={"time_zone": "Europe/London"})
    assert "2026-12-01 23:30" in client.get("/ingest").text
    page = client.post("/settings/timezone", data={"time_zone": "Nowhere/Land"})
    assert page.status_code == 400 and "Unknown time zone" in page.text
    assert 'id="timezone"' in client.get("/settings").text
