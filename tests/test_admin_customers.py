import smtplib
import ssl

from conftest import PASSWORD, configure
from fastapi.testclient import TestClient
from sqlalchemy import select

from app import auth, certs, dns_guide, settings
from app.models import Customer, Domain, IncomingMessage

# ------------------------------------------------------------------ setup wizard & auth

def test_first_run_wizard(db):
    from app.web import app

    with TestClient(app) as c:
        r = c.get("/", follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/setup"
        assert c.get("/api/domains").status_code == 503
        assert "Setup code" in c.get("/setup").text
        # wrong code
        r = c.post("/setup/account", data={"code": "NOPE", "username": "admin", "password": "x" * 12, "password2": "x" * 12})
        assert r.status_code == 400 and "setup code is wrong" in r.text
        r = c.post("/setup/account", data={"code": auth.setup_code(), "username": "jamie",
                                           "password": PASSWORD, "password2": PASSWORD}, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/setup?step=brand"
        r = c.post("/setup/brand", data={"app_name": "Arc Mail Watch", "accent_color": "#aa3300",
                                         "copyright_holder": "Arc Ltd"}, files={"logo": ("l.svg", b"<svg xmlns='http://www.w3.org/2000/svg'/>", "image/svg+xml")},
                   follow_redirects=False)
        assert r.headers["location"] == "/setup?step=mail"
        r = c.post("/setup/mail", data={"mail_domain": "not a domain", "dmarc_mailbox": "dmarc", "tlsrpt_mailbox": "tlsrpt"})
        assert r.status_code == 400
        r = c.post("/setup/mail", data={"mail_domain": "Reports.Example.NET", "smtp_hostname": "mx.reports.example.net",
                                        "dmarc_mailbox": "dmarc", "tlsrpt_mailbox": "tls", "dmarc_enabled": "on",
                                        "tlsrpt_enabled": "on", "public_ipv4": "203.0.113.5"}, follow_redirects=False)
        assert r.headers["location"] == "/setup?step=tls"
        r = c.post("/setup/tls", data={"tls_mode": "self-signed"}, follow_redirects=False)
        assert r.headers["location"] == "/setup?step=access"
        page = c.get("/setup?step=access").text
        assert "Cloudflare Tunnel" in page
        r = c.post("/setup/access", data={"public_url": "ftp://nope"})
        assert r.status_code == 400
        r = c.post("/setup/access", data={"public_url": "https://dmarc.example.net/"}, follow_redirects=False)
        assert r.headers["location"] == "/setup?step=dns"
        assert settings.load(db, use_cache=False).public_url == "https://dmarc.example.net"
        assert certs.cert_info().subject == "mx.reports.example.net"
        page = c.get("/setup?step=dns").text
        assert "*._report._dmarc.reports.example.net" in page and "203.0.113.5" in page
        r = c.post("/setup/dns", follow_redirects=False)
        assert r.headers["location"] == "/?welcome=1"
        home = c.get("/?welcome=1").text
        assert "Arc Mail Watch" in home and "© " in home and "Arc Ltd" in home and "--accent: #aa3300 !important" in home
        assert c.get("/brand/logo").headers["content-type"].startswith("image/svg+xml")
        s = settings.load(db, use_cache=False)
        assert s.dmarc_address == "dmarc@reports.example.net" and s.tlsrpt_address == "tls@reports.example.net"
        # setup can't be re-run
        assert c.get("/setup", follow_redirects=False).headers["location"] == "/"


def test_login_required_and_api_token(db):
    from app.web import app

    configure(db)
    with TestClient(app) as c:
        r = c.get("/customers", follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"].startswith("/login?next=")
        assert c.get("/api/domains").status_code == 401
        assert c.get("/api/domains", headers={"Authorization": "Bearer test-token"}).status_code == 200
        assert c.get("/healthz").status_code == 200
        bad = c.post("/login", data={"username": "admin", "password": "wrong"})
        assert bad.status_code == 401
        ok = c.post("/login", data={"username": "admin", "password": PASSWORD, "next": "/customers"}, follow_redirects=False)
        assert ok.headers["location"] == "/customers"
        assert c.get("/customers").status_code == 200
        c.post("/logout")
        assert c.get("/customers", follow_redirects=False).status_code == 303


def test_settings_toggle_features(db, client):
    r = client.post("/settings/mail", data={"mail_domain": "reports.example.net", "dmarc_mailbox": "dmarc",
                                            "tlsrpt_mailbox": "tlsrpt", "dmarc_enabled": "on"}, follow_redirects=False)
    assert r.status_code == 303
    s = settings.load(db, use_cache=False)
    assert s.dmarc_enabled and not s.tlsrpt_enabled
    assert s.mailbox_for("tlsrpt@reports.example.net") is None
    page = client.get("/tools/check").text
    assert "TLS-RPT</a>" not in page.split('class="tabs"')[1].split("</nav>")[0]
    r = client.post("/account/password", data={"current": "wrong", "new": "x" * 12, "new2": "x" * 12})
    assert r.status_code == 400
    r = client.post("/account/password", data={"current": PASSWORD, "new": "n" * 12, "new2": "n" * 12}, follow_redirects=False)
    assert r.status_code == 303
    old = settings.load(db, use_cache=False).api_token_hash
    page = client.post("/settings/api-token").text
    new_hash = settings.load(db, use_cache=False).api_token_hash
    assert new_hash and new_hash != old
    token = page.split('id="api-token" class="mono">')[1].split("<")[0]
    assert settings.hash_token(token) == new_hash  # shown once, stored only as a hash
    assert token not in client.get("/settings").text
    assert "Settings" in client.get("/settings").text
    assert "v" in client.get("/about").text


# ------------------------------------------------------------------ customers & DNS guide

ZONE = {
    ("_dmarc.acme.example", "TXT"): ["v=DMARC1; p=quarantine; rua=mailto:other@vendor.example"],
    ("_smtp._tls.acme.example", "TXT"): ["v=TLSRPTv1; rua=mailto:tlsrpt@reports.example.net"],
    ("acme.example._report._dmarc.reports.example.net", "TXT"): ["v=DMARC1;"],
    ("reports.example.net", "MX"): ["10 mx.reports.example.net"],
}


def fake_lookup(name, rtype):
    return ZONE.get((name, rtype))


def test_dns_guide_customer_records():
    s = settings.Settings(mail_domain="reports.example.net")
    recs = {r.name: r for r in dns_guide.customer_records(s, "acme.example", fake_lookup, wildcard_ok=False)}
    d = recs["_dmarc.acme.example"]
    assert d.status == "update"
    assert d.value == "v=DMARC1; p=quarantine; rua=mailto:other@vendor.example,mailto:dmarc@reports.example.net;"
    assert recs["acme.example._report._dmarc.reports.example.net"].status == "ok"
    assert recs["_smtp._tls.acme.example"].status == "ok"
    new = {r.name: r for r in dns_guide.customer_records(s, "new.example", fake_lookup, wildcard_ok=False)}
    assert new["_dmarc.new.example"].status == "missing"
    assert new["_dmarc.new.example"].value == "v=DMARC1; p=none; rua=mailto:dmarc@reports.example.net;"
    assert new["_smtp._tls.new.example"].value == "v=TLSRPTv1; rua=mailto:tlsrpt@reports.example.net;"
    assert new["new.example._report._dmarc.reports.example.net"].status == "missing"
    # subdomain of the mail domain's organisation needs no delegation
    same = [r.name for r in dns_guide.customer_records(s, "shop.example.net", fake_lookup)]
    assert not any("_report._dmarc" in n for n in same)


def test_server_records_and_zone():
    s = settings.Settings(mail_domain="reports.example.net", smtp_hostname="mx.reports.example.net", public_ipv4="203.0.113.5")
    recs = dns_guide.server_records(s, fake_lookup)
    mx = recs[0]
    assert mx.rtype == "MX" and mx.status == "ok"
    zone = dns_guide.zone_file("t", recs)
    assert 'mx.reports.example.net.\t3600\tIN\tA\t203.0.113.5' in zone
    assert '*._report._dmarc.reports.example.net.\t3600\tIN\tTXT\t"v=DMARC1;"' in zone


def test_customer_flow(db, client, monkeypatch):
    monkeypatch.setattr(dns_guide.dr, "dns_lookup", fake_lookup)
    monkeypatch.setattr(dns_guide, "customer_guide",
                        lambda s, domains, lookup=fake_lookup, _f=dns_guide.customer_guide: _f(s, domains, fake_lookup))
    r = client.post("/customers", data={"name": "Acme", "contact_name": "Ann", "contact_email": "ann@acme.example",
                                        "domains": "acme.example, new.example\nbad domain!"}, follow_redirects=False)
    assert r.status_code == 303 and "/dns" in r.headers["location"]
    cust = db.scalar(select(Customer).where(Customer.name == "Acme"))
    db.refresh(cust)
    assert sorted(d.name for d in cust.domains) == ["acme.example", "new.example"]
    page = client.get(f"/customers/{cust.id}/dns").text
    assert "mailto:other@vendor.example,mailto:dmarc@reports.example.net" in page
    assert "Delegated reporting" in page
    zone = client.get(f"/customers/{cust.id}/dns.zone").text
    assert "_dmarc.new.example." in zone
    client.post(f"/customers/{cust.id}/domains", data={"domains": "third.example"})
    client.post(f"/customers/{cust.id}/domains/new.example/remove")
    db.expire_all()
    assert sorted(d.name for d in db.get(Customer, cust.id).domains) == ["acme.example", "third.example"]
    client.post(f"/customers/{cust.id}/edit", data={"name": "Acme Ltd", "contact_name": "", "contact_email": "", "notes": "vip"})
    db.expire_all()
    assert db.get(Customer, cust.id).name == "Acme Ltd"
    assert "Acme Ltd" in client.get("/customers").text
    assert client.get(f"/customers/{cust.id}").status_code == 200
    cid = cust.id
    client.post(f"/customers/{cid}/delete")
    db.expunge_all()
    assert db.get(Customer, cid) is None
    assert db.scalar(select(Domain).where(Domain.name == "acme.example")).customer_id is None


def test_mail_dns_page(db, client, monkeypatch):
    monkeypatch.setattr(dns_guide.dr, "dns_lookup", fake_lookup)
    page = client.get("/mail-dns").text
    assert "*._report._dmarc.reports.example.net" in page
    assert "Download zone file" in page


# ------------------------------------------------------------------ certificates & SMTP over TLS

def test_acme_challenge_served(db, client):
    d = certs.ACME_WEBROOT / ".well-known" / "acme-challenge"
    d.mkdir(parents=True, exist_ok=True)
    (d / "tok123").write_text("tok123.keyauth")
    assert client.get("/.well-known/acme-challenge/tok123").text == "tok123.keyauth"
    assert client.get("/.well-known/acme-challenge/..%2Fx").status_code == 404


def test_smtp_starttls_and_implicit_tls(db):
    import socket

    from app import smtp_server

    configure(db, tls_mode="self-signed", smtp_hostname="mx.reports.example.net")
    certs.generate_self_signed("mx.reports.example.net")
    smtp_server.STATE = smtp_server.State()
    assert smtp_server.STATE.tls is not None

    def free_port():
        with socket.socket() as sk:
            sk.bind(("127.0.0.1", 0))
            return sk.getsockname()[1]

    p1, p2 = free_port(), free_port()
    plain = smtp_server.DmarcController(smtp_server.DmarcHandler(), hostname="127.0.0.1", port=p1)
    tls = smtp_server.DmarcController(smtp_server.DmarcHandler(), hostname="127.0.0.1", port=p2,
                                      ssl_context=smtp_server.STATE.tls, implicit_tls=True)
    plain.start()
    tls.start()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    msg = b"From: a@b.example\r\nTo: dmarc@reports.example.net\r\nSubject: hi\r\n\r\nno report\r\n"
    try:
        with smtplib.SMTP("127.0.0.1", p1) as s:
            s.ehlo()
            assert s.has_extn("starttls")
            s.starttls(context=ctx)
            s.ehlo()
            assert s.sock.version() in ("TLSv1.2", "TLSv1.3")
            code, _ = s.docmd("MAIL FROM:<a@b.example>")
            assert code == 250
            assert s.docmd("RCPT TO:<postmaster@reports.example.net>")[0] == 550
            s.rset()
            s.sendmail("a@b.example", ["dmarc@reports.example.net"], msg)
        with smtplib.SMTP_SSL("127.0.0.1", p2, context=ctx) as s:
            s.sendmail("a@b.example", ["tlsrpt@reports.example.net"], msg)
    finally:
        plain.stop()
        tls.stop()
    boxes = sorted(m.mailbox or "" for m in db.scalars(select(IncomingMessage)))
    assert boxes == ["dmarc", "tlsrpt"]


def test_self_signed_follows_hostname(db):
    certs.generate_self_signed("localhost")
    certs.ensure_certificate("mx.example.net", "letsencrypt")
    assert certs.cert_info().subject == "mx.example.net"
    certs.ensure_certificate("other.example.net", "off")
    assert certs.cert_info().subject == "mx.example.net"
