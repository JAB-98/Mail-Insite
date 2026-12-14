"""Login, first-run setup wizard, settings, branding, About, mail server DNS and certificates."""
from __future__ import annotations

import logging
import re
import secrets
import threading
from datetime import datetime, timezone
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import access, auth, certs, config, dns_guide
from . import db as dbmod
from . import settings as app_settings
from .dmarc_record import is_valid_domain, normalise_domain
from .models import User, utcnow
from .templating import get_db, render

router = APIRouter()
log = logging.getLogger("dmarc.admin")

HEX_COLOR = re.compile(r"^#[0-9a-fA-F]{6}$")
LOCAL_PART = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
MAX_LOGO = 512 * 1024
LOGO_TYPES = {"image/png", "image/svg+xml", "image/jpeg", "image/webp", "image/gif"}


# Simple brute-force protection: at most 10 failed attempts per client IP per 15 minutes.
_failures: dict[str, list[float]] = {}
_FAIL_WINDOW, _FAIL_MAX = 900, 10


def _throttled(request: Request) -> bool:
    import time

    ip = request.client.host if request.client else "?"
    now = time.monotonic()
    recent = [t for t in _failures.get(ip, []) if now - t < _FAIL_WINDOW]
    _failures[ip] = recent
    return len(recent) >= _FAIL_MAX


def _record_failure(request: Request) -> None:
    import time

    now = time.monotonic()
    if len(_failures) > 10000:  # many addresses: drop the ones with nothing recent so memory stays bounded
        for ip in [ip for ip, ts in _failures.items() if not ts or now - ts[-1] >= _FAIL_WINDOW]:
            del _failures[ip]
    _failures.setdefault(request.client.host if request.client else "?", []).append(now)


# Checked against when the user name doesn't exist, so a wrong name takes as long as a wrong password.
_DUMMY_HASH = auth.hash_password("not-a-real-password")


def _settings(request: Request) -> app_settings.Settings:
    return request.state.settings


def _login_response(url: str, s: app_settings.Settings, user: User, request: Request, via: str = "local",
                    expires: float | None = None) -> RedirectResponse:
    resp = RedirectResponse(url, status_code=303)
    set_session_cookie(resp, request, auth.make_session(s.session_secret, user, via, s.session_hours, expires))
    return resp


def set_session_cookie(resp, request: Request, value: str) -> None:
    """HttpOnly, SameSite=Lax (links from alert emails still work), Secure over HTTPS.
    No max-age: the cookie is dropped when the browser closes, and the signed expiry inside it
    ends the session after the configured hours either way."""
    resp.set_cookie(auth.COOKIE, value, httponly=True, samesite="lax", secure=request.url.scheme == "https", path="/")


# ------------------------------------------------------------------ re-authentication

@router.get("/reauth", response_class=HTMLResponse)
def reauth_page(request: Request, next: str = "/settings", error: str = ""):
    me = access.current_user(request)
    if me is None:
        return RedirectResponse("/login?next=" + quote(_safe_path(next), safe=""), status_code=303)
    via = (getattr(request.state, "session", None) or {}).get("via", "local")
    return render(request, "reauth.html", next=_safe_path(next), error=error or None, sso=(via == "saml" or not me.password_hash))


@router.post("/reauth")
def reauth(request: Request, password: str = Form(""), next: str = Form("/settings"), db: Session = Depends(get_db)):
    s = _settings(request)
    me = access.current_user(request)
    sess = getattr(request.state, "session", None)
    if me is None or sess is None:
        return RedirectResponse("/login", status_code=303)
    if _throttled(request):
        return render(request, "reauth.html", next=_safe_path(next), sso=False, status_code=429,
                      error="Too many failed attempts. Try again in 15 minutes.")
    user = db.get(User, me.id)
    if not (user and user.password_hash and auth.verify_password(password, user.password_hash)):
        _record_failure(request)
        return render(request, "reauth.html", next=_safe_path(next), sso=False, status_code=401, error="Wrong password.")
    resp = RedirectResponse(_safe_path(next), status_code=303)
    set_session_cookie(resp, request, auth.make_session(s.session_secret, user, sess.get("via", "local"), s.session_hours,
                                                        expires=float(sess["exp"])))
    return resp


def _safe_path(p: str) -> str:
    return auth.safe_local_path(p)


def migrate_legacy_admin(db: Session) -> None:
    """Earlier versions kept a single admin in settings; move it to the users table."""
    if db.scalar(select(func.count(User.id))):
        return
    s = app_settings.load(db, use_cache=False)
    if s.admin_password_hash:
        db.add(User(username=s.admin_user or "admin", password_hash=s.admin_password_hash, role="admin"))
        db.commit()
        app_settings.save(db, admin_password_hash="")


def _has_users(db: Session) -> bool:
    return bool(db.scalar(select(func.count(User.id))))


# ------------------------------------------------------------------ login

@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request, next: str = "/", error: str = ""):
    s = _settings(request)
    if not s.setup_complete:
        return RedirectResponse("/setup", status_code=303)
    return render(request, "login.html", next=next, error=error or None)


@router.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...), next: str = Form("/"),
          db: Session = Depends(get_db)):
    s = _settings(request)
    if not s.local_login_enabled:
        return render(request, "login.html", next=next, error="Local sign-in is turned off. Use SSO.", status_code=403)
    if _throttled(request):
        return render(request, "login.html", next=next, error="Too many failed attempts. Try again in 15 minutes.", status_code=429)
    user = db.scalar(select(User).where(func.lower(User.username) == username.strip().lower()))
    ok = auth.verify_password(password, user.password_hash if user and user.password_hash else _DUMMY_HASH)
    if user and user.active and user.password_hash and ok:
        user.last_login_at = utcnow()
        db.commit()
        target = auth.safe_local_path(next)
        return _login_response(target, s, user, request)
    _record_failure(request)
    return render(request, "login.html", next=next, error="Wrong username or password.", status_code=401)


@router.post("/logout")
def logout():
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(auth.COOKIE)
    return resp


# ------------------------------------------------------------------ validation helpers

def _clean_mail_settings(form: dict) -> tuple[dict, list[str]]:
    errors, out = [], {}
    md = normalise_domain(form.get("mail_domain", ""))
    if md and not is_valid_domain(md):
        errors.append(f"'{md}' is not a valid mail domain.")
    out["mail_domain"] = md
    host = normalise_domain(form.get("smtp_hostname", ""))
    if host and not is_valid_domain(host):
        errors.append(f"'{host}' is not a valid host name.")
    out["smtp_hostname"] = host
    for key in ("dmarc_mailbox", "tlsrpt_mailbox"):
        v = form.get(key, "").strip().lower()
        if not LOCAL_PART.match(v):
            errors.append(f"Mailbox name '{v}' is not valid (letters, digits, . _ -).")
        out[key] = v
    if out.get("dmarc_mailbox") and out["dmarc_mailbox"] == out.get("tlsrpt_mailbox"):
        errors.append("The DMARC and TLS-RPT mailboxes must have different names.")
    out["dmarc_enabled"] = form.get("dmarc_enabled") == "on"
    out["tlsrpt_enabled"] = form.get("tlsrpt_enabled") == "on"
    out["reports_add_domains"] = form.get("reports_add_domains") == "on"
    out["public_ipv4"] = form.get("public_ipv4", "").strip()
    out["public_ipv6"] = form.get("public_ipv6", "").strip()
    if out["public_ipv4"] and not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", out["public_ipv4"]):
        errors.append("Public IPv4 address is not valid.")
    if out["public_ipv6"] and ":" not in out["public_ipv6"]:
        errors.append("Public IPv6 address is not valid.")
    return out, errors


async def _clean_brand(form, db: Session) -> tuple[dict, list[str]]:
    errors, out = [], {}
    out["app_name"] = (form.get("app_name") or "").strip()[:80] or "DMARC Monitor"
    color = (form.get("accent_color") or "").strip()
    if color and not HEX_COLOR.match(color):
        errors.append("Accent colour must look like #2370cd.")
        color = ""
    out["accent_color"] = color
    out["copyright_holder"] = (form.get("copyright_holder") or "").strip()[:120]
    out["footer_text"] = (form.get("footer_text") or "").strip()[:200]
    logo = form.get("logo")
    if form.get("remove_logo") == "on":
        app_settings.set_blob(db, "logo", None)
        out["logo_mime"] = ""
    elif logo is not None and getattr(logo, "filename", ""):
        data = await logo.read()
        mime = logo.content_type or ""
        if mime not in LOGO_TYPES:
            errors.append("Logo must be PNG, SVG, JPEG, WebP or GIF.")
        elif len(data) > MAX_LOGO:
            errors.append("Logo must be smaller than 512 KB.")
        elif data:
            app_settings.set_blob(db, "logo", data)
            out["logo_mime"] = mime
    return out, errors


def _clean_tls(form: dict) -> tuple[dict, list[str]]:
    errors, out = [], {}
    mode = form.get("tls_mode", "self-signed")
    out["tls_mode"] = mode if mode in ("letsencrypt", "self-signed", "off") else "self-signed"
    email = (form.get("letsencrypt_email") or "").strip()
    if email and not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
        errors.append("Let's Encrypt contact email is not valid.")
    out["letsencrypt_email"] = email
    out["letsencrypt_staging"] = form.get("letsencrypt_staging") == "on"
    ch = form.get("le_challenge", "http-01")
    out["le_challenge"] = ch if ch in ("http-01", "dns-cloudflare") else "http-01"
    if out["tls_mode"] == "letsencrypt" and not email:
        errors.append("Let's Encrypt needs a contact email.")
    return out, errors


def _int(form, key: str, default: int, lo: int, hi: int, label: str, errors: list[str]) -> int:
    raw = str(form.get(key, "") or "").strip()
    if not raw:
        return default
    try:
        v = int(raw)
    except ValueError:
        errors.append(f"{label} must be a whole number.")
        return default
    if not lo <= v <= hi:
        errors.append(f"{label} must be between {lo} and {hi}.")
    return min(max(v, lo), hi)


def _clean_alerts(form) -> tuple[dict, list[str]]:
    from .alerts import RULES

    errors: list[str] = []
    values = {
        "alerts_enabled": form.get("alerts_enabled") == "on",
        "alert_rules": ",".join((r if form.get(f"rule_{r}") == "on" else f"!{r}") for r in RULES
                                if form.get(f"rule_{r}") == "on" or r in app_settings.RULES_ON_UNLESS_OFF),
        "alert_email_skip": ",".join(r for r in RULES if form.get(f"email_{r}") != "on"),
        "alert_ticket_skip": ",".join(r for r in RULES if form.get(f"ticket_{r}") != "on"),
        "alert_pass_threshold": _int(form, "alert_pass_threshold", 90, 1, 100, "Pass-rate threshold", errors),
        "alert_pass_days": _int(form, "alert_pass_days", 7, 1, 90, "Pass-rate period", errors),
        "alert_min_messages": _int(form, "alert_min_messages", 100, 0, 10_000_000, "Minimum messages", errors),
        "alert_sender_min": _int(form, "alert_sender_min", 50, 1, 10_000_000, "Failing sender threshold", errors),
        "alert_tls_threshold": _int(form, "alert_tls_threshold", 5, 1, 100, "TLS failure threshold", errors),
        "alert_no_report_days": _int(form, "alert_no_report_days", 3, 1, 60, "Days without reports", errors),
        "dns_check_hours": _int(form, "dns_check_hours", 24, 1, 168, "DNS check interval", errors),
    }
    return values, errors


def _emails(raw: str) -> list[str]:
    return [a.strip() for a in re.split(r"[,;\s]+", raw or "") if a.strip()]


def _clean_email(form) -> tuple[dict, list[str]]:
    errors: list[str] = []
    to = _emails(form.get("alert_email_to", ""))
    bad = [a for a in to if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", a)]
    if bad:
        errors.append("Not an email address: " + ", ".join(bad))
    sev = form.get("alert_email_min_severity", "warning")
    sec = form.get("relay_security", "starttls")
    values = {
        "alert_email_enabled": form.get("alert_email_enabled") == "on",
        "alert_email_to": ", ".join(to),
        "alert_email_from": (form.get("alert_email_from") or "").strip(),
        "alert_email_min_severity": sev if sev in ("info", "warning", "critical") else "warning",
        "alert_email_resolved": form.get("alert_email_resolved") == "on",
        "relay_host": (form.get("relay_host") or "").strip(),
        "relay_port": _int(form, "relay_port", 587, 1, 65535, "SMTP port", errors),
        "relay_security": sec if sec in ("starttls", "ssl", "none") else "starttls",
        "relay_username": (form.get("relay_username") or "").strip(),
    }
    if (form.get("relay_password") or "").strip():
        values["relay_password"] = form["relay_password"]
    if form.get("clear_relay_password") == "on":
        values["relay_password"] = ""
    if values["alert_email_enabled"] and (not values["relay_host"] or not to):
        errors.append("Email alerts need an SMTP server and at least one recipient.")
    return values, errors


def _clean_autotask(form) -> tuple[dict, list[str]]:
    errors: list[str] = []
    sev = form.get("autotask_min_severity", "warning")
    values = {
        "autotask_enabled": form.get("autotask_enabled") == "on",
        "autotask_min_severity": sev if sev in ("info", "warning", "critical") else "warning",
        "autotask_username": (form.get("autotask_username") or "").strip(),
        "autotask_zone_url": (form.get("autotask_zone_url") or "").strip(),
        "autotask_priority": _int(form, "autotask_priority", 2, 1, 99, "Priority", errors),
        "autotask_status": _int(form, "autotask_status", 1, 1, 999, "Status", errors),
        "autotask_due_hours": _int(form, "autotask_due_hours", 24, 1, 720, "Due in hours", errors),
        "autotask_note_on_resolve": form.get("autotask_note_on_resolve") == "on",
    }
    for key, label in (("autotask_company_id", "Company ID"), ("autotask_queue_id", "Queue ID"),
                       ("autotask_ticket_type", "Ticket type"), ("autotask_issue_type", "Issue type"),
                       ("autotask_sub_issue_type", "Sub-issue type"), ("autotask_source", "Source")):
        v = (form.get(key) or "").strip()
        if v and not v.isdigit():
            errors.append(f"Autotask {label} must be a number (the ID from Autotask).")
        values[key] = v
    for key in ("autotask_secret", "autotask_integration_code"):
        if (form.get(key) or "").strip():
            values[key] = form[key].strip()
    if values["autotask_zone_url"] and not values["autotask_zone_url"].startswith("https://"):
        errors.append("The Autotask zone URL must start with https://")
    if values["autotask_enabled"] and not values["autotask_company_id"]:
        errors.append("Set the default Autotask company ID for tickets.")
    return values, errors


def _clean_tunnel(form, s) -> tuple[dict, list[str]]:
    from .tunnel import token_looks_valid

    errors: list[str] = []
    token = (form.get("tunnel_token") or "").strip()
    if token.startswith("cloudflared"):  # pasted the whole install command
        m = re.search(r"([A-Za-z0-9_\-=+/]{60,})\s*$", token)
        token = m.group(1) if m else token
    enabled = form.get("tunnel_enabled")
    values = {"tunnel_enabled": enabled == "on" or (enabled == "auto" and bool(token)),
              "tunnel_hostname": (form.get("tunnel_hostname") or "").strip().lower().removeprefix("https://").strip("/")}
    if token:
        if not token_looks_valid(token):
            errors.append("That doesn't look like a tunnel token. Copy it from Cloudflare Zero Trust, Networks, Tunnels, your tunnel, Install connector.")
        values["tunnel_token"] = token
    if form.get("clear_tunnel") == "on":
        values["tunnel_token"], values["tunnel_enabled"] = "", False
    if values["tunnel_enabled"] and not (token or s.tunnel_token):
        errors.append("Paste the tunnel token to turn the tunnel on.")
    if values["tunnel_hostname"] and form.get("use_as_public_url") == "on":
        values["public_url"] = "https://" + values["tunnel_hostname"]
    return values, errors


# ------------------------------------------------------------------ setup wizard

STEPS = ["account", "brand", "mail", "tls", "access", "dns"]


@router.get("/setup", response_class=HTMLResponse)
def setup(request: Request, step: str = "", db: Session = Depends(get_db)):
    s = _settings(request)
    if s.setup_complete:
        return RedirectResponse("/", status_code=303)
    if not _has_users(db) or not request.state.user:
        step = "account"
    elif step not in STEPS:
        step = "brand"
    ctx = {"step": step, "steps": STEPS, "errors": [], "cert": certs.cert_info(),
           "has_account": _has_users(db)}
    if step == "dns":
        ctx["records"] = dns_guide.server_records(s)
    ctx["tunnel"] = _tunnel_status()
    return render(request, "setup.html", **ctx)


def _update_info(s) -> dict:
    from . import updates

    return {"method": updates.install_method(), "available": updates.available(s), "can_update": updates.can_update_here(),
            "signed": updates.signing_key_installed(),
            "status": updates.status() if updates.can_update_here() else {"state": "idle", "log": ""},
            "version": config.APP_VERSION, "commit": config.BUILD_COMMIT, "repo": updates.repo()}


def _tunnel_status() -> dict:
    from .tunnel import TUNNEL

    return TUNNEL.status()


@router.post("/setup/account")
def setup_account(request: Request, code: str = Form(""), username: str = Form("admin"),
                  password: str = Form(""), password2: str = Form(""), db: Session = Depends(get_db)):
    s = _settings(request)
    if s.setup_complete:
        return RedirectResponse("/", status_code=303)
    errors = []
    if _has_users(db) and request.state.user:
        return RedirectResponse("/setup?step=brand", status_code=303)
    if _throttled(request):
        errors.append("Too many failed attempts. Try again in 15 minutes.")
    elif not auth.check_setup_code(code):
        _record_failure(request)
        errors.append("The setup code is wrong. Find it in the log: docker compose logs web (Docker) or journalctl -u mail-insite-web (LXC).")
    username = username.strip() or "admin"
    if len(password) < 10:
        errors.append("Use a password of at least 10 characters.")
    if password != password2:
        errors.append("The passwords do not match.")
    if errors:
        return render(request, "setup.html", step="account", steps=STEPS, errors=errors,
                      has_account=_has_users(db), status_code=400)
    user = db.scalar(select(User).where(func.lower(User.username) == username.lower()))
    if user is None:
        user = User(username=username, role="admin")
        db.add(user)
    user.password_hash, user.role, user.active, user.source, user.all_customers = (
        auth.hash_password(password), "admin", True, "local", True)
    db.commit()
    s = app_settings.load(db, use_cache=False)
    return _login_response("/setup?step=brand", s, user, request)


@router.post("/setup/{step}")
async def setup_step(step: str, request: Request, db: Session = Depends(get_db)):
    s = _settings(request)
    if s.setup_complete:
        return RedirectResponse("/", status_code=303)
    if not request.state.user:
        return RedirectResponse("/setup", status_code=303)
    form = await request.form()
    if step == "brand":
        values, errors = await _clean_brand(form, db)
    elif step == "mail":
        values, errors = _clean_mail_settings(dict(form))
        if not values.get("mail_domain"):
            errors.append("Enter the mail domain that will receive reports.")
    elif step == "tls":
        values, errors = _clean_tls(dict(form))
    elif step == "access":
        values, errors = {}, []
        if form.get("skip") != "1":
            values, errors = _clean_tunnel(form, s)
            url = (form.get("public_url") or "").strip().rstrip("/")
            if url and not re.match(r"^https?://[^/\s]+(/[^\s]*)?$", url):
                errors.append("Public URL must look like https://dmarc.example.com")
            elif url and "public_url" not in values:
                values["public_url"] = url
    elif step == "dns":
        app_settings.save(db, setup_complete=True)
        auth.clear_setup_code_file()
        return RedirectResponse("/?welcome=1", status_code=303)
    else:
        raise HTTPException(404)
    if errors:
        return render(request, "setup.html", step=step, steps=STEPS, errors=errors, form=dict(form), tunnel=_tunnel_status(),
                      cert=certs.cert_info(), has_account=True, status_code=400)
    app_settings.save(db, **values)
    s = app_settings.load(db, use_cache=False)
    if step == "tls":
        certs.ensure_certificate(s.mx_host, s.tls_mode)
        if s.tls_mode == "letsencrypt" and form.get("issue_now") == "on":
            _run_letsencrypt(db, s)
    nxt = STEPS[STEPS.index(step) + 1]
    return RedirectResponse(f"/setup?step={nxt}", status_code=303)


# ------------------------------------------------------------------ settings

@router.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request, db: Session = Depends(get_db)):
    s = app_settings.load(db, use_cache=False)
    request.state.settings = s
    return render(request, "settings.html", cert=certs.cert_info(), msg=request.query_params.get("msg"),
                  errors=[], section=request.query_params.get("section", ""), tab=request.query_params.get("tab", ""),
                  tunnel=_tunnel_status(),
                  upd=_update_info(s), secret_dates=app_settings.secret_dates(db))


@router.post("/settings/{section}")
async def save_settings(section: str, request: Request, db: Session = Depends(get_db)):
    s = _settings(request)
    form = await request.form()
    errors: list[str] = []
    values: dict = {}
    msg = "Saved."
    if section == "brand":
        values, errors = await _clean_brand(form, db)
    elif section == "mail":
        values, errors = _clean_mail_settings(dict(form))
        msg = "Saved. The SMTP server picks up mailbox changes within 30 seconds."
    elif section == "tls":
        values, errors = _clean_tls(dict(form))
        msg = "Saved. The SMTP server applies certificate changes within 30 seconds."
    elif section == "access":
        url = (form.get("public_url") or "").strip().rstrip("/")
        if url and not re.match(r"^https?://[^/\s]+(/[^\s]*)?$", url):
            errors.append("Public URL must look like https://dmarc.example.com")
        values = {"public_url": url, "local_login_enabled": form.get("local_login_enabled") == "on",
                  "session_hours": _int(form, "session_hours", 12, 1, 12, "Session length", errors),
                  "reauth_minutes": _int(form, "reauth_minutes", 15, 5, 120, "Re-authentication window", errors)}
        if not values["local_login_enabled"] and not s.saml_enabled:
            errors.append("Turn on SAML SSO before turning off local sign-in, or nobody can sign in.")
    elif section == "saml":
        from .saml import clean_saml_form

        values, errors = clean_saml_form(form, s)
        msg = "SAML settings saved."
    elif section == "integrations":
        from . import itglue_check

        values = {"itglue_region": form.get("itglue_region", "us") if form.get("itglue_region") in ("us", "eu", "au") else "us",
                  "itglue_ignore": "\n".join(itglue_check.patterns(form.get("itglue_ignore", "")))[:5000],
                  "itglue_check_hours": _int(form, "itglue_check_hours", 24, 0, 168, "IT Glue check interval", errors)}
        if form.get("itglue_api_key", "").strip():
            values["itglue_api_key"] = form["itglue_api_key"].strip()
        if form.get("clear_itglue") == "on":
            values["itglue_api_key"] = ""
        if form.get("cloudflare_api_token", "").strip():
            values["cloudflare_api_token"] = form["cloudflare_api_token"].strip()
        if form.get("clear_cloudflare") == "on":
            values["cloudflare_api_token"] = ""
        if form.get("cloudflare_zone_token", "").strip():
            values["cloudflare_zone_token"] = form["cloudflare_zone_token"].strip()
        if form.get("clear_cloudflare_zone") == "on":
            values["cloudflare_zone_token"] = ""
        from .cipp import GUID, clean_url

        url = (form.get("cipp_url") or "").strip()
        values["cipp_url"] = clean_url(url)
        if url and not values["cipp_url"]:
            errors.append("CIPP API URL must look like https://cipp-xxxx.azurewebsites.net")
        for k, label in (("cipp_tenant_id", "CIPP tenant ID"), ("cipp_client_id", "CIPP application (client) ID")):
            v = (form.get(k) or "").strip()
            if v and not GUID.match(v):
                errors.append(f"{label} must be a GUID, like 00000000-0000-0000-0000-000000000000")
            values[k] = v.lower()
        if form.get("cipp_client_secret", "").strip():
            values["cipp_client_secret"] = form["cipp_client_secret"].strip()
        if form.get("clear_cipp") == "on":
            values["cipp_client_secret"] = ""
    elif section == "alerts":
        values, errors = _clean_alerts(form)
        msg = "Alert settings saved."
    elif section == "email":
        values, errors = _clean_email(form)
        msg = "Email settings saved."
    elif section == "autotask":
        values, errors = _clean_autotask(form)
        msg = "Autotask settings saved."
    elif section == "privacy":
        values = {"store_raw_messages": form.get("store_raw_messages") == "on",
                  "raw_retention_days": _int(form, "raw_retention_days", 14, 1, 30, "Keep raw emails for", errors)}
        msg = "Privacy settings saved."
        if not values["store_raw_messages"] and not errors:
            from .ingest import purge_raw

            n = purge_raw(db)
            msg += f" {n} stored raw emails deleted." if n else ""
    elif section == "timezone":
        from . import timefmt

        tz = (form.get("time_zone") or "").strip()
        if tz and not timefmt.valid(tz):
            errors.append(f"Unknown time zone: {tz}. Use a name such as Pacific/Auckland.")
        values = {"time_zone": tz}
        msg = f"Time zone set to {tz or timefmt.server_zone()}."
    elif section == "relays":
        from . import relays

        parsed = relays.parse(form.get("relay_sources", ""))
        if parsed.invalid:
            errors.append("Not an IP address, range, service or host name: " + ", ".join(parsed.invalid[:5]))
        values = {"relay_mode": form.get("relay_mode") == "on", "relay_sources": (form.get("relay_sources") or "").strip()[:5000],
                  "relay_use_reasons": form.get("relay_use_reasons") == "on",
                  "relay_keep_days": _int(form, "relay_keep_days", 90, 0, 3650, "Keep relayed records", errors)}
        if not errors:
            app_settings.save(db, **values)
            s2 = app_settings.load(db, use_cache=False)
            n = relays.recompute(db, s2)
            msg = f"Relay settings saved. {n} failing records are now treated as relayed." if values["relay_mode"] else "Relay mode is off."
            if form.get("tidy_now") == "1" and values["relay_mode"]:
                gone, reps = relays.tidy(db, s2)
                app_settings.save(db, jobs_last_relay_tidy=datetime.now(timezone.utc).isoformat(timespec="seconds"))
                msg += f" Tidy-up deleted {gone} old relayed records" + (f" and {reps} empty reports." if reps else ".")
            return RedirectResponse(f"/settings?msg={quote(msg)}&section=relays#relays", status_code=303)
    elif section == "updates":
        values, errors = {"update_auto": form.get("update_auto") == "on"}, []
        msg = "Update settings saved."
    elif section == "tunnel":
        values, errors = _clean_tunnel(form, s)
        msg = "Tunnel settings saved. The connector starts or stops within a few seconds."
    elif section == "api-token":
        if form.get("revoke") == "1":
            app_settings.save(db, api_token="")
            return RedirectResponse("/settings?msg=API token revoked.&section=api#api", status_code=303)
        token = secrets.token_urlsafe(32)
        app_settings.save(db, api_token=token)
        s = app_settings.load(db, use_cache=False)
        request.state.settings = s
        # shown once, in this response only; only its hash is stored
        return render(request, "settings.html", cert=certs.cert_info(), errors=[], section="api", tunnel=_tunnel_status(),
                      upd=_update_info(s), new_token=token, secret_dates=app_settings.secret_dates(db),
                      msg="New API token created. Copy it now: it won't be shown again. The old one no longer works.")
    else:
        raise HTTPException(404)
    if errors:
        return render(request, "settings.html", cert=certs.cert_info(), msg=None, errors=errors,
                      section=section, tunnel=_tunnel_status(), upd=_update_info(s),
                      secret_dates=app_settings.secret_dates(db), status_code=400)
    app_settings.save(db, **values)
    if section == "tls":
        s = app_settings.load(db, use_cache=False)
        certs.ensure_certificate(s.mx_host, s.tls_mode)
    return RedirectResponse(f"/settings?msg={msg}&section={section}#{section}", status_code=303)


@router.post("/settings/tls/issue")
def issue_cert(request: Request, db: Session = Depends(get_db)):
    s = app_settings.load(db, use_cache=False)
    if s.tls_mode != "letsencrypt":
        return RedirectResponse("/settings?msg=Switch the certificate mode to Let's Encrypt first.&section=tls#tls", status_code=303)
    ok = _run_letsencrypt(db, s)
    msg = "Certificate issued." if ok else "Let's Encrypt request failed. See the output below."
    return RedirectResponse(f"/settings?msg={msg}&section=tls#tls", status_code=303)


@router.post("/settings/tls/self-signed")
def regenerate_self_signed(request: Request, db: Session = Depends(get_db)):
    s = app_settings.load(db, use_cache=False)
    certs.generate_self_signed(s.mx_host)
    return RedirectResponse("/settings?msg=New self-signed certificate created.&section=tls#tls", status_code=303)


def _run_letsencrypt(db: Session, s: app_settings.Settings, renew: bool = False) -> bool:
    info = certs.cert_info()
    if renew and info and info.is_letsencrypt and s.mx_host in info.names:
        ok, out = certs.renew_letsencrypt(s.mx_host, app_settings.zone_token(s) if s.le_challenge == "dns-cloudflare" else "")
    else:
        ok, out = certs.issue_letsencrypt(s.mx_host, s.letsencrypt_email, s.letsencrypt_staging,
                                          s.le_challenge, app_settings.zone_token(s))
    app_settings.save(db, le_last_run=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                      le_last_ok=ok, le_last_output=out)
    log.log(logging.INFO if ok else logging.WARNING, "Let's Encrypt %s: %s", "ok" if ok else "failed", out[-500:])
    return ok


def start_cert_maintenance(stop: threading.Event, interval: int = 12 * 3600) -> None:
    """Issue/renew the Let's Encrypt certificate twice a day (certbot only renews within 30 days of expiry)."""

    def loop():
        if stop.wait(60):
            return
        while True:
            try:
                with dbmod.SessionLocal() as db:
                    s = app_settings.load(db, use_cache=False)
                    if s.setup_complete and s.tls_mode == "letsencrypt" and s.mx_host and s.letsencrypt_email:
                        _run_letsencrypt(db, s, renew=True)
                    elif s.tls_mode != "off":
                        certs.ensure_certificate(s.mx_host, s.tls_mode)
            except Exception:
                log.exception("Certificate maintenance failed")
            if stop.wait(interval):
                return

    threading.Thread(target=loop, name="cert-maintenance", daemon=True).start()


# ------------------------------------------------------------------ misc pages

@router.get("/.well-known/acme-challenge/{token}")
def acme(token: str):
    data = certs.acme_challenge(token)
    if data is None:
        raise HTTPException(404)
    return Response(data, media_type="text/plain")


@router.get("/brand/logo")
def brand_logo(request: Request, db: Session = Depends(get_db)):
    s = _settings(request)
    data = app_settings.get_blob(db, "logo")
    if not data or not s.logo_mime:
        raise HTTPException(404)
    return Response(data, media_type=s.logo_mime, headers={
        "Cache-Control": "public, max-age=300",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
    })


@router.get("/about", response_class=HTMLResponse)
def about(request: Request):
    return render(request, "about.html")


@router.get("/mail-dns", response_class=HTMLResponse)
def mail_dns(request: Request):
    s = _settings(request)
    from . import integrations

    on_cf = bool(app_settings.zone_token(s) and s.mail_domain) and \
        integrations.cloudflare_status([s.mail_domain]).get(s.mail_domain)
    return render(request, "mail_dns.html", records=dns_guide.server_records(s, integrations.LOOKUP),
                  cert=certs.cert_info(), on_cf=on_cf,
                  ports=(config.SMTP_PUBLIC_PORT, config.SMTPS_PUBLIC_PORT))


@router.get("/mail-dns.zone", response_class=PlainTextResponse)
def mail_dns_zone(request: Request):
    s = _settings(request)
    return PlainTextResponse(
        dns_guide.zone_file(f"Mail server records for {s.mail_domain}", dns_guide.server_records(s, check=False)),
        headers={"Content-Disposition": f'attachment; filename="{s.mail_domain or "mail"}-dns-records.txt"'},
    )


# ------------------------------------------------------------------ updates

@router.post("/settings/updates/check")
def updates_check(request: Request, db: Session = Depends(get_db)):
    from . import updates

    s = app_settings.load(db, use_cache=False)
    latest = updates.check(db, s, force=True)
    s = app_settings.load(db, use_cache=False)
    msg = latest.error or updates.available(s) or f"You have the latest version ({config.APP_VERSION})."
    return RedirectResponse(f"/settings?section=updates&msg={quote(msg)}#updates", status_code=303)


@router.post("/settings/updates/install")
def updates_install(request: Request):
    from . import updates

    me = access.current_user(request)
    try:
        updates.request_update(me.username if me else "admin")
        msg = "Update started. This page shows its progress; the app restarts at the end."
    except (RuntimeError, OSError) as exc:
        msg = f"Couldn't start the update: {exc}"
    return RedirectResponse(f"/settings?section=updates&msg={quote(msg)}#updates", status_code=303)


@router.get("/settings/updates/status")
def updates_status():
    from fastapi.responses import JSONResponse

    from . import updates

    return JSONResponse(updates.status())


@router.post("/settings/raw-messages/purge")
def purge_raw_messages(db: Session = Depends(get_db)):
    from .ingest import purge_raw

    n = purge_raw(db)
    return RedirectResponse(f"/settings?section=privacy&msg={quote(f'{n} stored raw emails deleted.')}#privacy", status_code=303)
