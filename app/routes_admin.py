"""Login, first-run setup wizard, settings, branding, About, mail server DNS and certificates."""
from __future__ import annotations

import logging
import re
import secrets
import threading
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import auth, certs, config, dns_guide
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

    _failures.setdefault(request.client.host if request.client else "?", []).append(time.monotonic())


def _settings(request: Request) -> app_settings.Settings:
    return request.state.settings


def _login_response(url: str, s: app_settings.Settings, user: User, request: Request, via: str = "local") -> RedirectResponse:
    resp = RedirectResponse(url, status_code=303)
    resp.set_cookie(auth.COOKIE, auth.make_session(s.session_secret, user.id, via), max_age=auth.MAX_AGE,
                    httponly=True, samesite="lax", secure=request.url.scheme == "https")
    return resp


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
    if user and user.active and user.password_hash and auth.verify_password(password, user.password_hash):
        user.last_login_at = utcnow()
        db.commit()
        target = next if next.startswith("/") and not next.startswith("//") else "/"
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


# ------------------------------------------------------------------ setup wizard

STEPS = ["account", "brand", "mail", "tls", "dns"]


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
    return render(request, "setup.html", **ctx)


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
        errors.append("The setup code is wrong. Find it in the web container's log: docker compose logs web")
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
    app_settings.save(db, api_token=s.api_token or secrets.token_urlsafe(24))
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
    elif step == "dns":
        app_settings.save(db, setup_complete=True)
        return RedirectResponse("/?welcome=1", status_code=303)
    else:
        raise HTTPException(404)
    if errors:
        return render(request, "setup.html", step=step, steps=STEPS, errors=errors, form=dict(form),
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
                  errors=[], section=request.query_params.get("section", ""))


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
        values = {"public_url": url, "local_login_enabled": form.get("local_login_enabled") == "on"}
        if not values["local_login_enabled"] and not s.saml_enabled:
            errors.append("Turn on SAML SSO before turning off local sign-in, or nobody can sign in.")
    elif section == "saml":
        from .saml import clean_saml_form

        values, errors = clean_saml_form(form, s)
        msg = "SAML settings saved."
    elif section == "integrations":
        values = {"itglue_region": form.get("itglue_region", "us") if form.get("itglue_region") in ("us", "eu", "au") else "us"}
        if form.get("itglue_api_key", "").strip():
            values["itglue_api_key"] = form["itglue_api_key"].strip()
        if form.get("clear_itglue") == "on":
            values["itglue_api_key"] = ""
        if form.get("cloudflare_api_token", "").strip():
            values["cloudflare_api_token"] = form["cloudflare_api_token"].strip()
        if form.get("clear_cloudflare") == "on":
            values["cloudflare_api_token"] = ""
    elif section == "api-token":
        values = {"api_token": secrets.token_urlsafe(24)}
        msg = "New API token created. The old one no longer works."
    else:
        raise HTTPException(404)
    if errors:
        return render(request, "settings.html", cert=certs.cert_info(), msg=None, errors=errors,
                      section=section, status_code=400)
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
        ok, out = certs.renew_letsencrypt(s.mx_host, s.cloudflare_api_token if s.le_challenge == "dns-cloudflare" else "")
    else:
        ok, out = certs.issue_letsencrypt(s.mx_host, s.letsencrypt_email, s.letsencrypt_staging,
                                          s.le_challenge, s.cloudflare_api_token)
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

    on_cf = bool(s.cloudflare_api_token and s.mail_domain) and \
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
