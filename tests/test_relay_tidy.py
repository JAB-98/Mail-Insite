"""Background tidy-up of old relayed records."""
from datetime import datetime, timedelta, timezone

from conftest import configure
from sqlalchemy import func, select

from app import jobs, relays
from app import settings as app_settings
from app.models import Domain, Record, Report

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def add(db, d, days_ago, rows, rid):
    end = NOW - timedelta(days=days_ago)
    r = Report(domain_id=d.id, org_name="g", report_id=rid, date_begin=end - timedelta(days=1), date_end=end, policy_domain=d.name)
    for ok, relayed in rows:
        r.records.append(Record(source_ip="192.0.2.1", count=5, dmarc_pass=ok, relayed=relayed))
    db.add(r)


def seed(db):
    d = Domain(name="a.example")
    db.add(d)
    db.flush()
    add(db, d, 200, [(False, True)], "old-only-relayed")
    add(db, d, 200, [(True, False), (False, True), (False, False)], "old-mixed")
    add(db, d, 10, [(False, True)], "recent")
    db.commit()


def counts(db):
    return (db.scalar(select(func.count()).select_from(Record).where(Record.relayed.is_(True))),
            db.scalar(select(func.count()).select_from(Report)))


def test_tidy_deletes_only_old_relayed(db):
    configure(db, relay_mode=True, relay_keep_days=90)
    seed(db)
    assert relays.tidy(db, app_settings.load(db, use_cache=False), NOW) == (2, 1)
    assert counts(db) == (1, 2)
    assert db.scalar(select(func.count()).select_from(Record)) == 3  # passing and non-relayed failures kept


def test_tidy_off_when_disabled(db):
    configure(db, relay_mode=True, relay_keep_days=0)
    seed(db)
    assert relays.tidy(db, app_settings.load(db, use_cache=False), NOW) == (0, 0)
    configure(db, relay_mode=False, relay_keep_days=90)
    assert relays.tidy(db, app_settings.load(db, use_cache=False), NOW) == (0, 0)
    assert counts(db) == (3, 3)


def test_daily_job(db, monkeypatch):
    configure(db, relay_mode=True, relay_keep_days=90, setup_complete=True)
    seed(db)
    monkeypatch.setattr(relays, "recompute", lambda db, s, ids=None: 0)
    monkeypatch.setattr(jobs, "enrich_senders", lambda db, now=None: 0)
    monkeypatch.setattr(jobs, "run_alerts", lambda db, s, now=None: {})
    monkeypatch.setattr(jobs, "check_updates", lambda db, s: None)
    monkeypatch.setattr(jobs.dbmod, "SessionLocal", lambda: db)
    monkeypatch.setattr(db, "close", lambda: None)
    jobs.tick(NOW, force="alerts")
    assert counts(db) == (1, 2)
    assert app_settings.load(db, use_cache=False).jobs_last_relay_tidy.startswith("2026-12-01")


def test_settings_form(client, db):
    configure(db)
    r = client.post("/settings/relays", data={"relay_mode": "on", "relay_sources": "203.0.113.0/24", "relay_keep_days": "30"},
                    follow_redirects=False)
    assert r.status_code == 303
    s = app_settings.load(db, use_cache=False)
    assert s.relay_keep_days == 30 and s.relay_mode
    assert "Save and tidy up now" in client.get("/settings?tab=mail").text
