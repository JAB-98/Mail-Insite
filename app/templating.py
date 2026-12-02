"""Shared Jinja setup, DB/settings dependencies and render helper."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from jinja2 import pass_context

from . import config, stats, timefmt
from . import db as dbmod
from . import settings as app_settings

BASE = Path(__file__).parent
templates = Jinja2Templates(directory=BASE / "templates")


def get_db():
    with dbmod.SessionLocal() as db:
        yield db


def fmt_pct(v):
    return "–" if v is None else f"{v:.1f}%"


def fmt_int(v):
    return f"{int(v):,}"


def pct_class(v):
    if v is None:
        return "muted"
    if v >= 98:
        return "good"
    if v >= 90:
        return "warn"
    return "bad"


@pass_context
def fmt_local(ctx, value, pattern: str = timefmt.FMT):
    """{{ some_utc_time|local }}: the time in the zone chosen in Settings."""
    return timefmt.fmt(value, ctx.get("s"), pattern)


@pass_context
def zone_label(ctx) -> str:
    return timefmt.zone_name(ctx.get("s"))


templates.env.filters.update(pct=fmt_pct, num=fmt_int, pct_class=pct_class, local=fmt_local)
templates.env.globals.update(
    RANGES=list(stats.RANGES),
    zone_label=zone_label,
    DOMAIN_SORTS=stats.DOMAIN_SORTS,
    BUILD={
        "version": config.APP_VERSION,
        "commit": config.BUILD_COMMIT[:7],
        "date": config.BUILD_DATE[:10],
        "source": config.SOURCE_URL,
    },
    YEAR=datetime.now(timezone.utc).year,
)


def _alert_rules():
    from .alerts import RULES

    return RULES


def _alert_groups():
    from .alerts import GROUPS

    return GROUPS


def _domain_alert_groups():
    from .alerts import DOMAIN_GROUPS

    return DOMAIN_GROUPS


def render(request: Request, name: str, status_code: int = 200, **ctx) -> HTMLResponse:
    s = getattr(request.state, "settings", None)
    if s is None:
        with dbmod.SessionLocal() as db:
            s = app_settings.load(db)
    ctx.setdefault("s", s)
    ctx.setdefault("dmarc_on", s.dmarc_enabled)
    ctx.setdefault("tls_on", s.tlsrpt_enabled)
    ctx.setdefault("user", getattr(request.state, "user", None))
    ctx.setdefault("me", getattr(request.state, "user_obj", None))
    ctx.setdefault("ALERT_RULES", _alert_rules())
    ctx.setdefault("ALERT_GROUPS", _alert_groups())
    ctx.setdefault("DOMAIN_ALERT_GROUPS", _domain_alert_groups())
    ctx.setdefault("open_alert_count", _open_alerts(request))
    ctx.setdefault("NOW_LOCAL", timefmt.fmt(datetime.now(timezone.utc), s, "%d %b %Y"))
    if name == "settings.html":
        ctx.setdefault("NOW", datetime.now(timezone.utc))
        ctx.setdefault("server_zone", timefmt.server_zone())
        ctx.setdefault("time_zones", timefmt.all_zones())
    return templates.TemplateResponse(request, name, ctx, status_code=status_code)


def _open_alerts(request: Request) -> int:
    """Open alerts the signed-in user can see, for the nav badge."""
    if getattr(request.state, "user_obj", None) is None:
        return 0
    from sqlalchemy import func, or_, select

    from . import access
    from .models import Alert

    try:
        with dbmod.SessionLocal() as db:
            q = select(func.count(Alert.id)).where(Alert.resolved_at.is_(None))
            scope = access.domain_scope(request, db)
            if scope is not None:
                q = q.where(or_(Alert.domain_id.in_(scope or [-1]), Alert.customer_id.in_(access.customer_scope(request) or [-1])))
            return db.scalar(q) or 0
    except Exception:
        return 0
