"""Background jobs in the web process: DNS checks, sender look-ups and alerts.

Every minute the loop checks what is due:
* DNS check of every domain, every `dns_check_hours` (default daily);
* reverse-DNS/network look-ups for new sending IPs, every 15 minutes;
* alert rules and notifications, every 15 minutes;
* relayed records older than `relay_keep_days` deleted, once a day (relay mode only);
* DNS check of newly added domains, and the mail hygiene history (every 6 hours), every 15 minutes;
* IT Glue domain check of linked customers, every `itglue_check_hours` (default daily).
A failing job is logged and becomes a "Background job failed" alert.
"""
from __future__ import annotations

import logging
import threading
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select

from . import alerts, dns_watch, integrations, senders
from . import db as dbmod
from . import settings as app_settings
from .models import Customer, Record, Report, SourceInfo

log = logging.getLogger("dmarc.jobs")
ALERT_EVERY = timedelta(minutes=15)
_lock = threading.Lock()


def _parse(ts: str) -> datetime | None:
    try:
        return datetime.fromisoformat(ts) if ts else None
    except ValueError:
        return None


def _due(last: str, every: timedelta, now: datetime) -> bool:
    t = _parse(last)
    return t is None or now - t >= every


def run_dns(db, s, now=None) -> tuple[int, int]:
    now = now or datetime.now(timezone.utc)
    res = dns_watch.run_all(db, s, integrations.LOOKUP, now)
    app_settings.save(db, jobs_last_dns=now.isoformat(timespec="seconds"))
    log.info("DNS check: %s domains, %s changes", *res)
    run_hygiene(db, app_settings.load(db, use_cache=False), now)
    return res


def run_hygiene(db, s, now=None) -> None:
    """Back-fill the hygiene history once, then store today's results."""
    from . import hygiene

    now = now or datetime.now(timezone.utc)
    if not s.hygiene_backfilled:
        n = hygiene.backfill(db, s, now)
        app_settings.save(db, hygiene_backfilled=True)
        log.info("Mail hygiene history: back-filled %s domain-days", n)
    hygiene.record_day(db, s, now)
    app_settings.save(db, jobs_last_hygiene=now.isoformat(timespec="seconds"))


def learn_dkim_selectors(db) -> None:
    """Learn DKIM selectors once from the reports stored before selectors were learned on arrival."""
    from . import dkim_learn

    n_dom, n_sel = dkim_learn.backfill(db)
    app_settings.save(db, dkim_selectors_learned=True)
    log.info("DKIM selectors: learned %s from the reports of %s domains", n_sel, n_dom)


def enrich_senders(db, now=None, limit: int = 300) -> int:
    """Look up the busiest sending IPs of the last 30 days that we know nothing about yet."""
    now = now or datetime.now(timezone.utc)
    known = select(SourceInfo.ip)
    q = (select(Record.source_ip).join(Report, Record.report_pk == Report.id)
         .where(Report.date_begin >= now - timedelta(days=30), Record.source_ip.not_in(known))
         .group_by(Record.source_ip).order_by(func.sum(Record.count).desc()).limit(limit))
    ips = list(db.scalars(q))
    if ips:
        senders.describe(db, ips, integrations.LOOKUP, budget=60)
    return len(ips)


def run_itglue(db, s, now=None) -> dict:
    from . import itglue_check

    now = now or datetime.now(timezone.utc)
    if not db.scalar(select(func.count()).select_from(Customer).where(Customer.itglue_org_id.is_not(None))):
        app_settings.save(db, jobs_last_itglue=now.isoformat(timespec="seconds"))
        return {}
    res = itglue_check.run(db, s)
    app_settings.save(db, jobs_last_itglue=now.isoformat(timespec="seconds"))
    log.info("IT Glue check: %s customers with changes", len(itglue_check.open_items(res)))
    return res


def run_alerts(db, s, now=None) -> dict:
    now = now or datetime.now(timezone.utc)
    res = alerts.run(db, s, now)
    app_settings.save(db, jobs_last_alerts=now.isoformat(timespec="seconds"))
    if res["new"] or res["resolved"]:
        log.info("Alerts: %s new, %s resolved, %s open", res["new"], res["resolved"], res["open"])
    return res


def check_updates(db, s) -> None:
    """Look for a new version (cached for 6 hours); install it when automatic updates are on."""
    from . import config, updates

    latest = updates.check(db, s)
    if latest.error or not s.update_auto or not updates.can_update_here():
        return
    if updates._version_tuple(latest.version) > updates._version_tuple(config.APP_VERSION):
        log.info("Installing version %s automatically", latest.version)
        updates.request_update("automatic")


def tick(now: datetime | None = None, force: str | None = None) -> None:
    """One pass of the scheduler. force='dns' or 'alerts' runs that job now."""
    now = now or datetime.now(timezone.utc)
    with _lock, dbmod.SessionLocal() as db:
        s = app_settings.load(db, use_cache=False)
        if not s.setup_complete:
            return
        if not s.dkim_selectors_learned:
            try:
                learn_dkim_selectors(db)
                s = app_settings.load(db, use_cache=False)
            except Exception as exc:
                db.rollback()
                log.exception("Learning DKIM selectors failed")
                alerts.record_job_error("DKIM selectors", f"{exc.__class__.__name__}: {exc}")
        if force == "dns" or (force is None and _due(s.jobs_last_dns, timedelta(hours=max(1, s.dns_check_hours or 24)), now)):
            try:
                run_dns(db, s, now)
            except Exception as exc:
                db.rollback()
                log.exception("DNS check failed")
                alerts.record_job_error("DNS check", f"{exc.__class__.__name__}: {exc}")
        if s.itglue_api_key and (force == "itglue" or (force is None and (s.itglue_check_hours or 0) > 0
                                                         and _due(s.jobs_last_itglue, timedelta(hours=s.itglue_check_hours), now))):
            try:
                run_itglue(db, s, now)
            except Exception as exc:
                db.rollback()
                log.exception("IT Glue check failed")
                alerts.record_job_error("IT Glue check", f"{exc.__class__.__name__}: {exc}")
        if force == "alerts" or (force is None and _due(s.jobs_last_alerts, ALERT_EVERY, now)):
            try:
                # domains added since the last daily check (IT Glue import, new reports) get checked now
                n, _ = dns_watch.run_all(db, s, integrations.LOOKUP, now, only_new=100)
                if n:
                    log.info("DNS check of %s new domains", n)
                s = app_settings.load(db, use_cache=False)
                if n or not s.hygiene_backfilled or _due(s.jobs_last_hygiene, timedelta(hours=6), now):
                    run_hygiene(db, s, now)
            except Exception as exc:
                db.rollback()
                log.exception("Mail hygiene history failed")
                alerts.record_job_error("Mail hygiene", f"{exc.__class__.__name__}: {exc}")
            try:
                enrich_senders(db, now)
            except Exception as exc:
                db.rollback()
                log.exception("Sender look-ups failed")
                alerts.record_job_error("Sender look-ups", f"{exc.__class__.__name__}: {exc}")
            try:
                from . import relays

                relays.recompute(db, app_settings.load(db, use_cache=False))
                s = app_settings.load(db, use_cache=False)
                if s.relay_mode and (s.relay_keep_days or 0) > 0 and _due(s.jobs_last_relay_tidy, timedelta(days=1), now):
                    n, reps = relays.tidy(db, s, now)
                    app_settings.save(db, jobs_last_relay_tidy=now.isoformat(timespec="seconds"))
                    if n:
                        log.info("Relay tidy-up: deleted %s relayed records and %s empty reports", n, reps)
            except Exception as exc:
                db.rollback()
                log.exception("Relay marking failed")
                alerts.record_job_error("Relay mode", f"{exc.__class__.__name__}: {exc}")
            try:
                from .ingest import purge_raw

                s = app_settings.load(db, use_cache=False)
                n = purge_raw(db, max(1, min(30, s.raw_retention_days or 14)))
                if n:
                    log.info("Deleted %s raw emails past the retention period", n)
            except Exception as exc:
                db.rollback()
                log.exception("Raw email purge failed")
                alerts.record_job_error("Raw email purge", f"{exc.__class__.__name__}: {exc}")
            try:
                check_updates(db, app_settings.load(db, use_cache=False))
            except Exception:
                db.rollback()
                log.warning("Update check failed", exc_info=True)
            try:
                s = app_settings.load(db, use_cache=False)
                run_alerts(db, s, now)
            except Exception as exc:
                db.rollback()
                log.exception("Alert run failed")
                alerts.record_job_error("Alerts", f"{exc.__class__.__name__}: {exc}")


def start(stop: threading.Event, interval: int = 60) -> None:
    def loop():
        if stop.wait(30):
            return
        while True:
            try:
                tick()
            except Exception:
                log.exception("Scheduler error")
            if stop.wait(interval):
                return

    threading.Thread(target=loop, name="jobs", daemon=True).start()
