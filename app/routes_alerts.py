"""Alerts page, manual job runs, per-domain DNS history, and alert channel tests."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from . import access, alerts, dns_watch, integrations, jobs, notify
from . import settings as app_settings
from .models import Alert, DnsChange, Domain
from .templating import get_db, render

router = APIRouter()


def _scoped(q, request: Request, db: Session):
    scope = access.domain_scope(request, db)
    if scope is not None:
        cs = access.customer_scope(request) or [-1]
        q = q.where(or_(Alert.domain_id.in_(scope or [-1]), Alert.customer_id.in_(cs)))
    return q


@router.get("/alerts", response_class=HTMLResponse)
def alerts_page(request: Request, db: Session = Depends(get_db)):
    since = datetime.now(timezone.utc) - timedelta(days=30)
    open_q = _scoped(select(Alert).where(Alert.resolved_at.is_(None)), request, db)
    open_alerts = sorted(db.scalars(open_q), key=lambda a: (-notify.SEVERITY_RANK.get(a.severity, 1), a.first_seen))
    recent = list(db.scalars(_scoped(select(Alert).where(Alert.resolved_at.is_not(None), Alert.first_seen >= since)
                                     .order_by(Alert.first_seen.desc()).limit(200), request, db)))
    return render(request, "alerts.html", open_alerts=open_alerts, recent=recent, rules=alerts.KIND_LABELS,
                  msg=request.query_params.get("msg"))


@router.post("/alerts/{aid}/resolve")
def resolve(aid: int, request: Request, db: Session = Depends(get_db)):
    a = db.get(Alert, aid)
    if a is None or a not in list(db.scalars(_scoped(select(Alert).where(Alert.id == aid), request, db))):
        raise HTTPException(404)
    me = access.current_user(request)
    a.resolved_at, a.resolved_by = datetime.now(timezone.utc), "user"
    db.commit()
    return RedirectResponse(f"/alerts?msg=Dismissed. It stays quiet for a week ({me.username if me else ''}).", status_code=303)


@router.post("/alerts/run")
def run_now(request: Request):
    if access.customer_scope(request) is not None:
        raise HTTPException(403)
    jobs.tick(force="alerts")
    return RedirectResponse("/alerts?msg=Checks finished.", status_code=303)


@router.post("/alerts/run-dns")
def run_dns_now(request: Request):
    if access.customer_scope(request) is not None:
        raise HTTPException(403)
    jobs.tick(force="dns")
    jobs.tick(force="alerts")
    return RedirectResponse("/alerts?msg=DNS check of every domain finished.", status_code=303)


@router.get("/domains/{name}/dns-history", response_class=HTMLResponse)
def dns_history(name: str, request: Request, db: Session = Depends(get_db)):
    dom = db.scalar(select(Domain).where(Domain.name == name.lower()))
    if dom is None:
        raise HTTPException(404)
    access.check_domain_allowed(request, db, dom)
    changes = list(db.scalars(select(DnsChange).where(DnsChange.domain_id == dom.id)
                              .order_by(DnsChange.detected_at.desc()).limit(200)))
    return render(request, "dns_history.html", domain=dom, snap=dns_watch.latest(db, dom.id), changes=changes,
                  msg=request.query_params.get("msg"))


@router.post("/domains/{name}/dns-check")
def dns_check_one(name: str, request: Request, db: Session = Depends(get_db)):
    dom = db.scalar(select(Domain).where(Domain.name == name.lower()))
    if dom is None:
        raise HTTPException(404)
    access.check_domain_allowed(request, db, dom)
    _, changes = dns_watch.check_domain(db, request.state.settings, dom, integrations.LOOKUP)
    db.commit()
    return RedirectResponse(f"/domains/{dom.name}/dns-history?msg=Checked. {len(changes)} change(s) since the last check.",
                            status_code=303)


# ------------------------------------------------------------------ channel tests (admin)

@router.post("/settings/alerts/test-email")
def test_email(request: Request, db: Session = Depends(get_db)):
    s = app_settings.load(db, use_cache=False)
    try:
        notify.send_email(s, f"[{s.app_name}] Test alert email",
                          f"This is a test from {s.app_name}. Alert emails will look like this.\n\n{s.public_url or ''}/alerts")
        msg = "Test email sent to " + s.alert_email_to
    except notify.NotifyError as exc:
        msg = f"Test email failed: {exc}"
    return RedirectResponse(f"/settings?section=alerts&msg={quote(msg)}#alerts", status_code=303)


@router.post("/settings/alerts/test-autotask")
async def test_autotask(request: Request, db: Session = Depends(get_db)):
    s = app_settings.load(db, use_cache=False)
    form = await request.form()
    try:
        with notify.Autotask(s) as at:
            zone = at.check()
            if not s.autotask_zone_url:
                app_settings.save(db, autotask_zone_url=zone)
            msg = f"Autotask connection works ({zone})."
            if form.get("ticket") == "1":
                tid, number = at.create_ticket(f"[{s.app_name}] Test ticket", "Test ticket from the alert settings. You can close it.", None)
                msg = f"Test ticket {number or tid} created in Autotask."
    except notify.NotifyError as exc:
        msg = f"Autotask test failed: {exc}"
    except ValueError as exc:
        msg = f"Autotask test failed: a numeric ID is not a number ({exc})."
    return RedirectResponse(f"/settings?section=alerts&msg={quote(msg)}#alerts", status_code=303)
