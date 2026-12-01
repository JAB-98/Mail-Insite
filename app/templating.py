"""Shared Jinja setup, DB/settings dependencies and render helper."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from . import config, stats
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


templates.env.filters.update(pct=fmt_pct, num=fmt_int, pct_class=pct_class)
templates.env.globals.update(
    RANGES=list(stats.RANGES),
    BUILD={
        "version": config.APP_VERSION,
        "commit": config.BUILD_COMMIT[:7],
        "date": config.BUILD_DATE[:10],
        "source": config.SOURCE_URL,
    },
    YEAR=datetime.now(timezone.utc).year,
)


def render(request: Request, name: str, status_code: int = 200, **ctx) -> HTMLResponse:
    s = getattr(request.state, "settings", None)
    if s is None:
        with dbmod.SessionLocal() as db:
            s = app_settings.load(db)
    ctx.setdefault("s", s)
    ctx.setdefault("user", getattr(request.state, "user", None))
    ctx.setdefault("me", getattr(request.state, "user_obj", None))
    return templates.TemplateResponse(request, name, ctx, status_code=status_code)
