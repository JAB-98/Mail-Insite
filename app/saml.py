"""SAML 2.0 single sign-on (service provider) using python3-saml.

Endpoints: /saml/login, /saml/acs (assertion consumer), /saml/metadata (SP metadata
to give your IdP). Users are matched by email (or NameID), created on first login
if allowed, and get their role from IdP groups.
"""
from __future__ import annotations

import logging
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse, Response
from itsdangerous import BadSignature, URLSafeTimedSerializer
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import settings as app_settings
from .models import ROLES, User, utcnow
from .templating import get_db

router = APIRouter()
log = logging.getLogger("dmarc.saml")
REQ_COOKIE = "dm_saml_req"


def base_url(s: app_settings.Settings, request: Request) -> str:
    return s.public_url or str(request.base_url).rstrip("/")


def sp_urls(s: app_settings.Settings, request: Request) -> dict:
    b = base_url(s, request)
    return {"entity_id": f"{b}/saml/metadata", "acs": f"{b}/saml/acs", "login": f"{b}/saml/login"}


def build_settings(s: app_settings.Settings, request: Request) -> dict:
    urls = sp_urls(s, request)
    sp = {
        "entityId": urls["entity_id"],
        "assertionConsumerService": {"url": urls["acs"], "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"},
        "NameIDFormat": "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
    }
    if s.saml_sp_cert and s.saml_sp_key:
        sp["x509cert"], sp["privateKey"] = s.saml_sp_cert, s.saml_sp_key
    return {
        "strict": True,
        "debug": False,
        "sp": sp,
        "idp": {
            "entityId": s.saml_idp_entity_id,
            "singleSignOnService": {"url": s.saml_idp_sso_url, "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"},
            "x509cert": s.saml_idp_cert,
        },
        "security": {
            "authnRequestsSigned": bool(s.saml_sp_cert and s.saml_sp_key),
            "wantAssertionsSigned": False,  # python3-saml still requires the response or the assertion to be signed
            "wantMessagesSigned": False,
            "wantNameId": True,
            "requestedAuthnContext": False,
            "signatureAlgorithm": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            "digestAlgorithm": "http://www.w3.org/2001/04/xmlenc#sha256",
        },
    }


def prepare_request(s: app_settings.Settings, request: Request, post: dict | None = None) -> dict:
    # Use the configured public URL so it works behind proxies / Cloudflare Tunnel.
    u = urlparse(base_url(s, request))
    https = u.scheme == "https"
    return {
        "https": "on" if https else "off",
        "http_host": u.hostname,
        "server_port": str(u.port or (443 if https else 80)),
        "script_name": request.url.path,
        "get_data": dict(request.query_params),
        "post_data": post or {},
    }


def _auth(s, request, post=None):
    from onelogin.saml2.auth import OneLogin_Saml2_Auth

    return OneLogin_Saml2_Auth(prepare_request(s, request, post), old_settings=build_settings(s, request))


def _signer(s):
    return URLSafeTimedSerializer(s.session_secret, salt="saml-request")


def _safe_next(url: str) -> str:
    return url if url.startswith("/") and not url.startswith("//") else "/"


def role_for_groups(s: app_settings.Settings, groups: list[str]) -> str | None:
    have = {g.strip().lower() for g in groups}

    def match(setting: str) -> bool:
        wanted = {g.strip().lower() for g in setting.split(",") if g.strip()}
        return bool(wanted & have)

    for role, setting in (("admin", s.saml_group_admin), ("editor", s.saml_group_editor), ("viewer", s.saml_group_viewer)):
        if match(setting):
            return role
    return s.saml_default_role if s.saml_default_role in ROLES else None


@router.get("/saml/login")
def saml_login(request: Request, next: str = "/", force: str = ""):
    s = request.state.settings
    if not s.saml_enabled:
        return RedirectResponse("/login?error=SSO is not enabled.", status_code=303)
    auth = _auth(s, request)
    # force=1: re-authentication for sensitive pages; the IdP must ask again (and re-run Conditional Access)
    url = auth.login(return_to=_safe_next(next), force_authn=force == "1")
    resp = RedirectResponse(url, status_code=303)
    resp.set_cookie(REQ_COOKIE, _signer(s).dumps(auth.get_last_request_id()), max_age=600, httponly=True,
                    samesite="none" if request.url.scheme == "https" else "lax", secure=request.url.scheme == "https")
    return resp


@router.post("/saml/acs")
async def saml_acs(request: Request, db: Session = Depends(get_db)):
    from .routes_admin import _login_response

    s = request.state.settings
    if not s.saml_enabled:
        return RedirectResponse("/login?error=SSO is not enabled.", status_code=303)
    form = dict(await request.form())
    try:
        request_id = _signer(s).loads(request.cookies.get(REQ_COOKIE, ""), max_age=600)
    except BadSignature:
        request_id = None
    if request_id is None:
        return RedirectResponse("/login?error=SSO sign-in expired or was started elsewhere. Please try again.", status_code=303)
    auth = _auth(s, request, form)
    auth.process_response(request_id=request_id)
    errors = auth.get_errors()
    if errors or not auth.is_authenticated():
        log.warning("SAML login failed: %s %s", errors, auth.get_last_error_reason())
        return RedirectResponse("/login?error=SSO sign-in failed. Check the SAML settings.", status_code=303)

    attrs = auth.get_attributes()

    def first(name: str) -> str:
        v = attrs.get(name) or []
        return str(v[0]).strip() if v else ""

    email = first(s.saml_attr_email) or auth.get_nameid()
    username = (email or auth.get_nameid() or "").strip().lower()
    groups = [str(g) for g in attrs.get(s.saml_attr_groups, [])]
    role = role_for_groups(s, groups)
    user = db.scalar(select(User).where(func.lower(User.username) == username))
    if user is None:
        if not s.saml_auto_create or role is None:
            log.info("SAML user %s refused (auto-create %s, role %s)", username, s.saml_auto_create, role)
            return RedirectResponse("/login?error=Your account has no access to this app. Ask an administrator.", status_code=303)
        user = User(username=username, source="saml", role=role, all_customers=True, active=True, role_from_idp=True)
        db.add(user)
    elif user.source == "saml" and user.role_from_idp:
        if role is None:
            return RedirectResponse("/login?error=Your account has no access to this app. Ask an administrator.", status_code=303)
        user.role = role
    if not user.active:
        return RedirectResponse("/login?error=Your account is disabled.", status_code=303)
    user.email = email or user.email
    user.display_name = first(s.saml_attr_name) or user.display_name
    user.last_login_at = utcnow()
    db.commit()
    # The session never outlives the IdP's own (SessionNotOnOrAfter), and is never longer than session_hours.
    resp = _login_response(_safe_next(form.get("RelayState", "/")), s, user, request, via="saml",
                           expires=auth.get_session_expiration())
    resp.delete_cookie(REQ_COOKIE)
    return resp


@router.get("/saml/metadata")
def saml_metadata(request: Request):
    from onelogin.saml2.settings import OneLogin_Saml2_Settings

    s = request.state.settings
    cfg = build_settings(s, request)
    if not cfg["idp"]["entityId"]:  # metadata is still useful before the IdP is configured
        cfg["idp"] = {"entityId": "urn:placeholder", "singleSignOnService": {"url": "https://placeholder.invalid"}, "x509cert": ""}
    meta = OneLogin_Saml2_Settings(cfg, sp_validation_only=True).get_sp_metadata()
    return Response(meta, media_type="application/xml")


def clean_saml_form(form, s: app_settings.Settings) -> tuple[dict, list[str]]:
    from onelogin.saml2.idp_metadata_parser import OneLogin_Saml2_IdPMetadataParser

    errors: list[str] = []
    out = {
        "saml_enabled": form.get("saml_enabled") == "on",
        "saml_button_label": (form.get("saml_button_label") or "Sign in with SSO").strip()[:60],
        "saml_idp_metadata_url": (form.get("saml_idp_metadata_url") or "").strip(),
        "saml_attr_email": (form.get("saml_attr_email") or "email").strip(),
        "saml_attr_name": (form.get("saml_attr_name") or "displayName").strip(),
        "saml_attr_groups": (form.get("saml_attr_groups") or "groups").strip(),
        "saml_group_admin": (form.get("saml_group_admin") or "").strip(),
        "saml_group_editor": (form.get("saml_group_editor") or "").strip(),
        "saml_group_viewer": (form.get("saml_group_viewer") or "").strip(),
        "saml_default_role": form.get("saml_default_role") if form.get("saml_default_role") in ROLES else "",
        "saml_auto_create": form.get("saml_auto_create") == "on",
        "saml_idp_entity_id": (form.get("saml_idp_entity_id") or "").strip(),
        "saml_idp_sso_url": (form.get("saml_idp_sso_url") or "").strip(),
        "saml_idp_cert": (form.get("saml_idp_cert") or "").strip(),
    }
    xml = (form.get("saml_idp_metadata_xml") or "").strip()
    parsed = None
    try:
        if xml:
            parsed = OneLogin_Saml2_IdPMetadataParser.parse(xml)
        elif out["saml_idp_metadata_url"] and form.get("fetch_metadata") == "on":
            parsed = OneLogin_Saml2_IdPMetadataParser.parse_remote(out["saml_idp_metadata_url"], timeout=10)
    except Exception as exc:
        errors.append(f"Could not read the IdP metadata: {exc}")
    if parsed:
        idp = parsed.get("idp", {})
        out["saml_idp_entity_id"] = idp.get("entityId", out["saml_idp_entity_id"])
        out["saml_idp_sso_url"] = idp.get("singleSignOnService", {}).get("url", out["saml_idp_sso_url"])
        out["saml_idp_cert"] = idp.get("x509cert") or (idp.get("x509certMulti", {}).get("signing") or [""])[0] or out["saml_idp_cert"]
    if out["saml_enabled"]:
        for key, label in (("saml_idp_entity_id", "IdP entity ID"), ("saml_idp_sso_url", "IdP sign-on URL"), ("saml_idp_cert", "IdP certificate")):
            if not out[key]:
                errors.append(f"{label} is required to turn on SSO (paste the IdP metadata to fill it in).")
        if not (s.public_url or "").startswith("https://"):
            errors.append("Set the public URL (https://…) under Access first; your IdP needs it.")
    return out, errors
