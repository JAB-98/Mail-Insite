"""Sessions, re-authentication, revocation, encrypted secrets, raw email and trusted proxies."""
import time
from datetime import datetime, timedelta, timezone

from conftest import PASSWORD, add_user, configure, login
from sqlalchemy import select, text
from test_app import sample_email

from app import auth, ingest, proxies, secretbox
from app import settings as app_settings
from app.models import Customer, IncomingMessage, User


class Clock:
    """Moves time.time() forward for the auth module (and itsdangerous)."""

    def __init__(self, monkeypatch):
        self.offset = 0.0
        real = time.time
        monkeypatch.setattr(time, "time", lambda: real() + self.offset)

    def forward(self, **kw):
        self.offset += timedelta(**kw).total_seconds()


# ------------------------------------------------------------------ sessions

def test_cookie_flags(db):
    from fastapi.testclient import TestClient

    from app.web import app

    configure(db)
    with TestClient(app, base_url="https://testserver") as c:
        r = c.post("/login", data={"username": "admin", "password": PASSWORD}, follow_redirects=False)
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie and "secure" in cookie
    assert "max-age" not in cookie and "expires" not in cookie  # browser-session cookie


def test_session_expires_after_configured_hours(client, db, monkeypatch):
    clock = Clock(monkeypatch)
    assert client.get("/", follow_redirects=False).status_code == 200
    clock.forward(hours=11, minutes=50)
    assert client.get("/", follow_redirects=False).status_code == 200
    clock.forward(minutes=20)  # past 12 hours
    assert client.get("/", follow_redirects=False).headers["location"].startswith("/login")
    # a shorter setting applies to new sign-ins
    app_settings.save(db, session_hours=8)
    login(client, "admin")
    clock.forward(hours=8, minutes=1)
    assert client.get("/", follow_redirects=False).status_code == 303


def test_session_hours_never_exceed_twelve(db):
    configure(db)
    u = db.scalar(select(User))
    data = auth.read_session("k", auth.make_session("k", u, hours=72))
    assert data["exp"] - data["iat"] <= 12 * 3600
    # an IdP's earlier SessionNotOnOrAfter wins
    soon = time.time() + 600
    assert auth.read_session("k", auth.make_session("k", u, "saml", expires=soon))["exp"] == int(soon)
    # cookies from before 1.4 (no expiry inside) don't count
    legacy = auth._serializer("k").dumps({"uid": u.id})
    assert auth.read_session("k", legacy) is None


def test_sensitive_pages_need_recent_sign_in(client, monkeypatch):
    clock = Clock(monkeypatch)
    assert client.get("/settings", follow_redirects=False).status_code == 200
    clock.forward(minutes=20)
    assert client.get("/", follow_redirects=False).status_code == 200  # dashboards are fine
    r = client.get("/settings", follow_redirects=False)
    assert r.headers["location"] == "/reauth?next=%2Fsettings"
    r = client.post("/settings/privacy", data={"raw_retention_days": "7"},
                    headers={"referer": "http://testserver/settings"}, follow_redirects=False)
    assert r.headers["location"] == "/reauth?next=%2Fsettings"
    assert client.get("/reauth?next=/settings").status_code == 200
    assert client.post("/reauth", data={"password": "wrong", "next": "/settings"}).status_code == 401
    r = client.post("/reauth", data={"password": PASSWORD, "next": "/settings"}, follow_redirects=False)
    assert r.headers["location"] == "/settings"
    assert client.get("/settings", follow_redirects=False).status_code == 200
    # an open redirect through next= is refused
    r = client.post("/reauth", data={"password": PASSWORD, "next": "//evil.example"}, follow_redirects=False)
    assert r.headers["location"] == "/"


def test_disabling_a_user_ends_their_sessions(client, db):
    add_user(db, "viewer1")
    login(client, "viewer1")
    assert client.get("/", follow_redirects=False).status_code == 200
    u = db.scalar(select(User).where(User.username == "viewer1"))
    u.active = False
    db.commit()
    assert client.get("/", follow_redirects=False).status_code == 303


def test_password_change_signs_out_other_sessions(db):
    from fastapi.testclient import TestClient

    from app.web import app

    configure(db)
    with TestClient(app) as a, TestClient(app) as b:
        login(a, "admin")
        login(b, "admin")
        r = a.post("/account/password", data={"current": PASSWORD, "new": "a much newer password",
                                              "new2": "a much newer password"}, follow_redirects=False)
        assert r.status_code == 303
        assert a.get("/", follow_redirects=False).status_code == 200  # this browser stays in
        assert b.get("/", follow_redirects=False).status_code == 303  # the other one is out
        login(b, "admin", "a much newer password")
        a.post("/account/sessions")
        assert a.get("/", follow_redirects=False).status_code == 200
        assert b.get("/", follow_redirects=False).status_code == 303


def test_admin_role_change_revokes_sessions(client, db):
    from fastapi.testclient import TestClient

    from app.web import app

    u = add_user(db, "editor1", role="editor")
    with TestClient(app) as other:
        login(other, "editor1")
        assert other.get("/", follow_redirects=False).status_code == 200
        r = client.post(f"/users/{u.id}/sign-out", follow_redirects=False)
        assert r.status_code == 303
        assert other.get("/", follow_redirects=False).status_code == 303


# ------------------------------------------------------------------ secrets

def test_secrets_are_encrypted_at_rest(db):
    configure(db, itglue_api_key="itg-secret-123", relay_password="relay-pw")
    raw = db.execute(text("SELECT value FROM settings WHERE key = 'itglue_api_key'")).scalar()
    assert "itg-secret-123" not in str(raw) and secretbox.PREFIX in str(raw)
    s = app_settings.load(db, use_cache=False)
    assert s.itglue_api_key == "itg-secret-123" and s.relay_password == "relay-pw"
    public = app_settings.as_public_dict(s)
    assert not any(k in public for k in app_settings.SECRET_FIELDS) and "api_token_hash" not in public
    assert "itglue_api_key" in app_settings.secret_dates(db)

    db.add(Customer(name="Acme", cloudflare_api_token="cf-token-xyz"))
    db.commit()
    raw = db.execute(text("SELECT cloudflare_api_token FROM customers")).scalar()
    assert raw.startswith(secretbox.PREFIX) and "cf-token-xyz" not in raw
    db.expire_all()
    assert db.scalar(select(Customer)).cloudflare_api_token == "cf-token-xyz"


def test_plaintext_secrets_are_migrated(db):
    configure(db, itglue_api_key="placeholder")
    db.execute(text("UPDATE settings SET value = :v WHERE key = 'itglue_api_key'"), {"v": '"legacy-plain"'})
    db.add(Customer(name="Acme"))
    db.commit()
    db.execute(text("UPDATE customers SET cloudflare_api_token = 'plain-cf'"))
    db.commit()
    db.expire_all()
    assert secretbox.migrate(db) >= 2
    assert "legacy-plain" not in str(db.execute(text("SELECT value FROM settings WHERE key='itglue_api_key'")).scalar())
    assert db.execute(text("SELECT cloudflare_api_token FROM customers")).scalar().startswith(secretbox.PREFIX)
    assert app_settings.load(db, use_cache=False).itglue_api_key == "legacy-plain"
    assert secretbox.migrate(db) == 0  # nothing left to do


def test_key_rotation(db, monkeypatch):
    from cryptography.fernet import Fernet

    old, new = Fernet.generate_key().decode(), Fernet.generate_key().decode()
    monkeypatch.setenv("MAIL_INSITE_SECRET_KEY", old)
    secretbox.reset()
    try:
        configure(db, itglue_api_key="rotate-me")
        monkeypatch.setenv("MAIL_INSITE_SECRET_KEY", f"{new},{old}")
        secretbox.reset()
        assert secretbox.migrate(db, rotate=True) >= 1
        monkeypatch.setenv("MAIL_INSITE_SECRET_KEY", new)  # old key gone
        secretbox.reset()
        assert app_settings.load(db, use_cache=False).itglue_api_key == "rotate-me"
    finally:
        secretbox.reset()


def test_api_token_is_hashed_and_shown_once(client, db):
    raw = db.execute(text("SELECT value FROM settings WHERE key = 'api_token_hash'")).scalar()
    assert "test-token" not in str(raw)
    client.cookies.clear()
    assert client.get("/api/domains", headers={"Authorization": "Bearer nope"}).status_code == 401
    assert client.get("/api/domains", headers={"Authorization": "Bearer test-token"}).status_code == 200
    login(client, "admin")
    page = client.post("/settings/api-token", data={}).text
    s = app_settings.load(db, use_cache=False)
    token = page.split('id="api-token" class="mono">')[1].split("<")[0]
    assert app_settings.hash_token(token) == s.api_token_hash
    assert token not in client.get("/settings").text  # never shown again
    client.cookies.clear()
    assert client.get("/api/domains", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    login(client, "admin")
    client.post("/settings/api-token", data={"revoke": "1"})
    assert app_settings.load(db, use_cache=False).api_token_hash == ""


# ------------------------------------------------------------------ raw email

def test_raw_email_off_by_default(db):
    configure(db)
    raw, _ = sample_email("xml")
    ingest.ingest_email(db, raw, "x@google.com", ["d@x"])
    assert db.scalar(select(IncomingMessage)).raw is None


def test_raw_email_encrypted_and_purged(client, db):
    app_settings.save(db, store_raw_messages=True, raw_retention_days=7)
    raw, _ = sample_email("xml")
    inc = ingest.ingest_email(db, raw, "x@google.com", ["d@x"])
    stored = bytes(db.execute(text("SELECT raw FROM incoming_messages")).scalar())
    assert stored.startswith(secretbox.PREFIX.encode()) and raw not in stored
    db.expire_all()
    assert db.get(IncomingMessage, inc.id).raw == raw
    assert client.get(f"/ingest/{inc.id}/raw").status_code == 200
    # viewers can't download raw mail
    add_user(db, "viewer1")
    login(client, "viewer1")
    assert client.get(f"/ingest/{inc.id}/raw", follow_redirects=False).status_code in (303, 403, 404)
    # retention: only older messages go
    assert ingest.purge_raw(db, 7) == 0
    db.execute(text("UPDATE incoming_messages SET received_at = :t"),
               {"t": datetime.now(timezone.utc) - timedelta(days=8)})
    db.commit()
    assert ingest.purge_raw(db, 7) == 1
    db.expire_all()
    assert db.get(IncomingMessage, inc.id).raw is None


def test_purge_button_and_switching_off(client, db):
    app_settings.save(db, store_raw_messages=True)
    raw, _ = sample_email("xml")
    ingest.ingest_email(db, raw, "x@google.com", ["d@x"])
    r = client.post("/settings/raw-messages/purge", follow_redirects=False)
    assert r.status_code == 303
    db.expire_all()
    assert db.scalar(select(IncomingMessage)).raw is None


# ------------------------------------------------------------------ trusted proxies

def test_trusted_proxies(monkeypatch):
    monkeypatch.delenv("TRUSTED_PROXIES", raising=False)
    monkeypatch.delenv("FORWARDED_ALLOW_IPS", raising=False)
    assert proxies.allow_string() == "127.0.0.1,::1"
    monkeypatch.setenv("TRUSTED_PROXIES", "10.0.0.5, cloudflare")
    allowed = proxies.allow_string().split(",")
    assert "10.0.0.5" in allowed and "173.245.48.0/20" in allowed and "2606:4700::/32" in allowed


def test_forwarded_headers_ignored_from_untrusted_clients():
    from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

    seen = {}

    async def app(scope, receive, send):
        seen.update(client=scope["client"][0], scheme=scope["scheme"])

    import asyncio

    def run(peer):
        mw = ProxyHeadersMiddleware(app, trusted_hosts=proxies.DEFAULT)
        scope = {"type": "http", "scheme": "http", "client": (peer, 1234),
                 "headers": [(b"x-forwarded-for", b"6.6.6.6"), (b"x-forwarded-proto", b"https")]}
        asyncio.run(mw(scope, None, None))
        return dict(seen)

    assert run("203.0.113.9") == {"client": "203.0.113.9", "scheme": "http"}
    assert run("127.0.0.1") == {"client": "6.6.6.6", "scheme": "https"}


def test_legacy_api_token_keeps_working(db):
    from app.models import Setting
    from app.web import _migrate_secrets

    configure(db)
    db.merge(Setting(key="api_token", value="old-plain-token"))
    db.commit()
    _migrate_secrets(db)
    assert db.get(Setting, "api_token").value == ""
    s = app_settings.load(db, use_cache=False)
    assert s.api_token_hash == app_settings.hash_token("old-plain-token")


def test_settings_tabs(client):
    page = client.get("/settings").text
    assert 'class="on" aria-current="page">Mail and certificate' in page and 'id="saml"' not in page
    page = client.get("/settings?tab=signin").text
    assert 'id="saml"' in page and 'id="mail"' not in page
    # saving a section returns to its tab
    r = client.post("/settings/privacy", data={"raw_retention_days": "7"}, follow_redirects=False)
    assert "section=privacy" in r.headers["location"]
    assert 'id="privacy"' in client.get(r.headers["location"]).text
    assert 'id="alerts"' in client.get("/settings?tab=alerts").text


# ------------------------------------------------------------------ hardening (security review 2026-12-03)

def test_archive_limits():
    import gzip
    import io
    import zipfile

    import pytest

    from app import config
    from app.parser import ReportParseError, payload_to_xml_documents

    xml = b"<feedback/>"
    # nested too deep: gzip(gzip(gzip(gzip(xml))))
    data = xml
    for _ in range(4):
        data = gzip.compress(data)
    with pytest.raises(ReportParseError):
        payload_to_xml_documents(data)
    assert payload_to_xml_documents(gzip.compress(gzip.compress(xml))) == [xml]
    # too many members
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for i in range(60):
            zf.writestr(f"r{i}.xml", xml)
    with pytest.raises(ReportParseError):
        payload_to_xml_documents(buf.getvalue())
    # members that each fit but together exceed the total allowance
    old = config.MAX_REPORT_BYTES
    config.MAX_REPORT_BYTES = 1000
    try:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for i in range(3):
                zf.writestr(f"r{i}.xml", b"<" + b"a" * 600 + b"/>")
        with pytest.raises(ReportParseError):
            payload_to_xml_documents(buf.getvalue())
    finally:
        config.MAX_REPORT_BYTES = old


def test_safe_local_path():
    from app.auth import safe_local_path

    assert safe_local_path("/domains?x=1") == "/domains?x=1"
    for bad in ("//evil.example", "/\\evil.example", "/\t/evil.example", "https://evil.example", "evil", ""):
        assert safe_local_path(bad) == "/"


def test_cross_site_posts_refused_and_headers(client, db):
    from conftest import configure

    configure(db)
    r = client.post("/logout", headers={"origin": "https://evil.example"}, follow_redirects=False)
    assert r.status_code == 403
    r = client.post("/logout", headers={"origin": "http://testserver"}, follow_redirects=False)
    assert r.status_code == 303
    r = client.post("/logout", headers={"referer": "https://sub.testserver.evil/x"}, follow_redirects=False)
    assert r.status_code == 403
    page = client.get("/dashboard")
    assert page.headers["x-frame-options"] == "DENY" and "frame-ancestors 'none'" in page.headers["content-security-policy"]
    assert page.headers["x-content-type-options"] == "nosniff"


def test_confirm_dialogs_do_not_run_names_as_script(client, db):
    from conftest import configure

    from app.models import Customer

    configure(db)
    db.add(Customer(name="x');alert(1);//"))
    db.commit()
    cid = db.query(Customer).one().id
    page = client.get(f"/customers/{cid}").text
    assert "confirm('" not in page and "confirm(this.dataset.confirm)" in page


def test_reports_for_unknown_or_invalid_domains(db):
    from conftest import configure
    from test_app import NS_XML

    from app import ingest
    from app import settings as app_settings
    from app.models import Domain

    configure(db)
    dom = NS_XML.split(b"<domain>")[1].split(b"</domain>")[0].decode()
    bad = NS_XML.replace(f"<domain>{dom}</domain>".encode(), b"<domain>not a domain/../x</domain>")
    inc = ingest.ingest_upload(db, bad, "bad.xml")
    assert inc.reports_new == 0 and "not a valid domain" in (inc.error or "")
    assert db.query(Domain).count() == 0
    # refusing new domains: unknown domain not created, known domain still stored
    app_settings.save(db, reports_add_domains=False)
    inc = ingest.ingest_upload(db, NS_XML, "x.xml")
    assert inc.reports_new == 0 and "not added here" in (inc.error or "") and db.query(Domain).count() == 0
    db.add(Domain(name=dom.lower()))
    db.commit()
    assert ingest.ingest_upload(db, NS_XML, "y.xml").reports_new == 1
