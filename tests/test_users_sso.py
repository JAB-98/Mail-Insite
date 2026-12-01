"""Users and roles, per-customer scoping, SAML SSO, IT Glue import and Cloudflare DNS."""
import base64
import datetime as dt
import json
import uuid
from urllib.parse import unquote

import httpx
import pytest
from conftest import PASSWORD, add_user, login
from sqlalchemy import select, text

from app import settings
from app.models import Customer, Domain, User

# ------------------------------------------------------------------ roles and scoping


@pytest.fixture()
def two_customers(db):
    a = Customer(name="Acme")
    b = Customer(name="Beta")
    db.add_all([a, b])
    db.flush()
    db.add_all([Domain(name="acme.example", customer_id=a.id), Domain(name="beta.example", customer_id=b.id)])
    db.commit()
    return a, b


def test_viewer_is_read_only(db, client, two_customers):
    add_user(db, "vera", "viewer")
    login(client, "vera")
    assert client.get("/customers").status_code == 200
    assert "Add a customer" not in client.get("/customers").text
    assert client.post("/customers", data={"name": "X"}).status_code == 403
    assert client.get("/settings").status_code == 403
    assert client.get("/users").status_code == 403
    assert client.get("/account").status_code == 200
    assert ">Users<" not in client.get("/").text


def test_editor_can_add_customers_not_settings(db, client):
    add_user(db, "eddie", "editor")
    login(client, "eddie")
    r = client.post("/customers", data={"name": "Gamma", "domains": "gamma.example"}, follow_redirects=False)
    assert r.status_code == 303
    assert client.get("/settings").status_code == 403
    assert client.post("/settings/api-token").status_code == 403


def test_scoped_user_sees_only_assigned_customers(db, client, two_customers):
    a, b = two_customers
    add_user(db, "sam", "editor", customers=[a])
    login(client, "sam")
    page = client.get("/customers").text
    assert "Acme" in page and "Beta" not in page
    assert client.get(f"/customers/{b.id}").status_code == 404
    assert client.get("/domains/beta.example").status_code == 404
    assert client.get("/domains/acme.example").status_code == 200
    assert "beta.example" not in client.get("/api/domains").text
    assert "Beta" not in client.get("/api/customers").text
    # Scoped users can't create customers or use the ingest log
    assert client.post("/customers", data={"name": "Z"}).status_code == 403
    assert client.get("/ingest").status_code == 403
    # ...or pull another customer's domain into theirs
    client.post(f"/customers/{a.id}/domains", data={"domains": "beta.example"})
    db.expire_all()
    assert db.scalar(select(Domain).where(Domain.name == "beta.example")).customer_id == b.id


def test_user_admin_and_last_admin_guard(db, client, two_customers):
    a, _ = two_customers
    r = client.post("/users", data={"username": "newbie", "password": "long-enough-pw", "role": "viewer",
                                     "customer_ids": str(a.id)}, follow_redirects=False)
    assert r.status_code == 303
    u = db.scalar(select(User).where(User.username == "newbie"))
    assert u.role == "viewer" and not u.all_customers and [c.name for c in u.customers] == ["Acme"]
    assert client.post("/users", data={"username": "newbie", "password": "long-enough-pw"}).status_code == 400
    admin = db.scalar(select(User).where(User.username == "admin"))
    # Demoting the only admin is refused
    r = client.post(f"/users/{admin.id}", data={"role": "viewer", "active": "on", "all_customers": "on"})
    assert r.status_code == 400 and "At least one active admin" in r.text
    r = client.post(f"/users/{admin.id}/delete", follow_redirects=False)
    assert "delete yourself" in unquote(r.headers["location"])
    # The new user can sign in
    login(client, "newbie", "long-enough-pw")
    assert client.get("/").status_code == 200


def test_disabled_user_cannot_sign_in(db, client):
    add_user(db, "gone", "viewer", active=False)
    client.cookies.clear()
    r = client.post("/login", data={"username": "gone", "password": PASSWORD}, follow_redirects=False)
    assert r.status_code == 401


def test_legacy_admin_migrates(db):
    from fastapi.testclient import TestClient

    from app import auth
    from app.web import app

    settings.save(db, setup_complete=True, admin_user="boss", admin_password_hash=auth.hash_password(PASSWORD),
                  mail_domain="reports.example.net")
    with TestClient(app) as c:
        login(c, "boss")
    u = db.scalar(select(User).where(User.username == "boss"))
    assert u.role == "admin"
    assert settings.load(db, use_cache=False).admin_password_hash == ""


def test_local_login_can_be_turned_off_only_with_sso(db, client):
    r = client.post("/settings/access", data={"public_url": "https://dmarc.test"})
    assert r.status_code == 400 and "Turn on SAML" in r.text


# ------------------------------------------------------------------ SAML


def _idp_keypair():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-idp")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
            .sign(key, hashes.SHA256()))
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption()).decode()
    return key_pem, cert.public_bytes(serialization.Encoding.PEM).decode()


IDP = "https://idp.test/metadata"
SP = "https://dmarc.test"


def _response(key, cert, in_response_to, email, groups, sign=True, audience=f"{SP}/saml/metadata"):
    from onelogin.saml2.utils import OneLogin_Saml2_Utils

    now = dt.datetime.now(dt.timezone.utc)
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    t, later = now.strftime(fmt), (now + dt.timedelta(minutes=5)).strftime(fmt)
    aid = "_" + uuid.uuid4().hex
    group_values = "".join(f"<saml:AttributeValue>{g}</saml:AttributeValue>" for g in groups)
    assertion = f"""<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{aid}" Version="2.0" IssueInstant="{t}">
<saml:Issuer>{IDP}</saml:Issuer>
<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{email}</saml:NameID>
<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="{later}" Recipient="{SP}/saml/acs" InResponseTo="{in_response_to}"/></saml:SubjectConfirmation></saml:Subject>
<saml:Conditions NotBefore="{t}" NotOnOrAfter="{later}"><saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions>
<saml:AuthnStatement AuthnInstant="{t}" SessionIndex="{aid}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>
<saml:AttributeStatement>
<saml:Attribute Name="email"><saml:AttributeValue>{email}</saml:AttributeValue></saml:Attribute>
<saml:Attribute Name="displayName"><saml:AttributeValue>Pat Example</saml:AttributeValue></saml:Attribute>
<saml:Attribute Name="groups">{group_values}</saml:Attribute>
</saml:AttributeStatement></saml:Assertion>"""
    if sign:
        assertion = OneLogin_Saml2_Utils.add_sign(
            assertion, key, cert, sign_algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            digest_algorithm="http://www.w3.org/2001/04/xmlenc#sha256").decode()
        assertion = assertion.replace('<?xml version="1.0"?>', "").strip()
    resp = f"""<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_{uuid.uuid4().hex}" Version="2.0" IssueInstant="{t}" Destination="{SP}/saml/acs" InResponseTo="{in_response_to}">
<saml:Issuer>{IDP}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{assertion}</samlp:Response>"""
    return base64.b64encode(resp.encode()).decode()


@pytest.fixture()
def saml_client(db, client):
    key, cert = _idp_keypair()
    settings.save(db, public_url=SP, saml_enabled=True, saml_idp_entity_id=IDP, saml_idp_sso_url="https://idp.test/sso",
                  saml_idp_cert=cert, saml_group_admin="DMARC Admins", saml_group_viewer="DMARC Viewers")
    client.cookies.clear()
    return client, key, cert


def _start(c):
    from app.saml import REQ_COOKIE, _signer

    r = c.get("/saml/login?next=/customers", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("https://idp.test/sso?SAMLRequest=")
    from app import db as dbmod

    with dbmod.SessionLocal() as db:
        secret = settings.load(db, use_cache=False)
    return _signer(secret).loads(c.cookies.get(REQ_COOKIE))


def test_saml_login_creates_user_with_group_role(db, saml_client):
    c, key, cert = saml_client
    assert "Sign in with SSO" in c.get("/login").text
    rid = _start(c)
    r = c.post("/saml/acs", data={"SAMLResponse": _response(key, cert, rid, "Pat@Example.com", ["DMARC Admins"]),
                                  "RelayState": "/customers"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/customers", r.headers.get("location")
    u = db.scalar(select(User).where(User.username == "pat@example.com"))
    assert u.source == "saml" and u.role == "admin" and u.display_name == "Pat Example"
    assert c.get("/settings").status_code == 200


def test_saml_role_follows_groups_and_no_group_is_refused(db, saml_client):
    c, key, cert = saml_client
    rid = _start(c)
    c.post("/saml/acs", data={"SAMLResponse": _response(key, cert, rid, "v@example.com", ["DMARC Viewers"])})
    assert db.scalar(select(User).where(User.username == "v@example.com")).role == "viewer"
    assert c.get("/settings").status_code == 403
    c.cookies.clear()
    rid = _start(c)
    r = c.post("/saml/acs", data={"SAMLResponse": _response(key, cert, rid, "x@example.com", ["Other"])},
               follow_redirects=False)
    assert "no access" in unquote(r.headers["location"])
    assert db.scalar(select(User).where(User.username == "x@example.com")) is None


def test_saml_rejects_unsigned_forged_and_replayed(db, saml_client):
    c, key, cert = saml_client
    rid = _start(c)
    r = c.post("/saml/acs", data={"SAMLResponse": _response(key, cert, rid, "a@example.com", ["DMARC Admins"], sign=False)},
               follow_redirects=False)
    assert "failed" in unquote(r.headers["location"])
    other_key, other_cert = _idp_keypair()
    rid = _start(c)
    r = c.post("/saml/acs", data={"SAMLResponse": _response(other_key, other_cert, rid, "a@example.com", ["DMARC Admins"])},
               follow_redirects=False)
    assert "failed" in unquote(r.headers["location"])
    rid = _start(c)
    r = c.post("/saml/acs", data={"SAMLResponse": _response(key, cert, "_wrong-request", "a@example.com", ["DMARC Admins"])},
               follow_redirects=False)
    assert "failed" in unquote(r.headers["location"])
    rid = _start(c)
    r = c.post("/saml/acs", data={"SAMLResponse": _response(key, cert, rid, "a@example.com", ["DMARC Admins"],
                                                            audience="https://elsewhere/")}, follow_redirects=False)
    assert "failed" in unquote(r.headers["location"])
    c.cookies.clear()  # no request cookie: unsolicited responses are refused
    r = c.post("/saml/acs", data={"SAMLResponse": _response(key, cert, rid, "a@example.com", ["DMARC Admins"])},
               follow_redirects=False)
    assert "expired" in unquote(r.headers["location"])
    assert db.scalar(select(User).where(User.username == "a@example.com")) is None


def test_saml_metadata_and_settings_form(db, client):
    settings.save(db, public_url=SP)
    meta = client.get("/saml/metadata")
    assert meta.status_code == 200 and f"{SP}/saml/acs" in meta.text
    _, cert = _idp_keypair()
    body = cert.split("-----")[2].replace("\n", "")
    xml = f"""<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{IDP}">
<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{body}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.test/sso"/>
</md:IDPSSODescriptor></md:EntityDescriptor>"""
    r = client.post("/settings/saml", data={"saml_enabled": "on", "saml_idp_metadata_xml": xml,
                                            "saml_group_admin": "Admins"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    s = settings.load(db, use_cache=False)
    assert s.saml_enabled and s.saml_idp_entity_id == IDP and s.saml_idp_sso_url == "https://idp.test/sso"
    assert s.saml_idp_cert
    # Now local sign-in can be turned off
    r = client.post("/settings/access", data={"public_url": SP}, follow_redirects=False)
    assert r.status_code == 303
    assert settings.load(db, use_cache=False).local_login_enabled is False
    client.cookies.clear()
    assert 'name="password"' not in client.get("/login").text


# ------------------------------------------------------------------ IT Glue


def _itglue_transport(calls):
    orgs = {"data": [
        {"id": "11", "type": "organizations", "attributes": {"name": "Acme Ltd", "organization-type-name": "Customer"}},
        {"id": "22", "type": "organizations", "attributes": {"name": "Beta Co", "organization-status-name": "Active"}},
    ], "meta": {"total-pages": 1}}
    domains = {
        "11": ["acme.example", "acme.co.nz", "not a domain"],
        "22": ["beta.example"],
    }

    def handler(req: httpx.Request):
        calls.append(req)
        assert req.headers["x-api-key"] == "itg-key"
        if req.url.path == "/organizations":
            return httpx.Response(200, json=orgs)
        oid = req.url.path.split("/")[2]
        return httpx.Response(200, json={"data": [{"id": str(i), "type": "domains", "attributes": {"name": n}}
                                                  for i, n in enumerate(domains[oid])], "meta": {"total-pages": 1}})
    return httpx.MockTransport(handler)


def test_itglue_import(db, client, monkeypatch):
    from app import integrations

    calls = []
    monkeypatch.setattr(integrations, "ITGLUE_TRANSPORT", _itglue_transport(calls))
    assert "Add an IT Glue API key" in client.get("/integrations/itglue").text
    settings.save(db, itglue_api_key="itg-key", itglue_region="eu")
    page = client.get("/integrations/itglue").text
    assert "Acme Ltd" in page and "Beta Co" in page
    assert str(calls[-1].url).startswith("https://api.eu.itglue.com/organizations")
    db.add(Customer(name="Beta Co"))
    db.commit()
    prev = client.post("/integrations/itglue/preview", data={"org_ids": ["11", "22"]}).text
    assert "acme.co.nz" in prev and "not a domain" not in prev and "Links to the existing customer" in prev
    r = client.post("/integrations/itglue/import", data={
        "org_ids": ["11", "22"], "name_11": "Acme Ltd", "name_22": "Beta Co",
        "domains_11": ["acme.example", "acme.co.nz"], "domains_22": ["beta.example"]}, follow_redirects=False)
    assert r.status_code == 303 and "1 new customers" in unquote(r.headers["location"])
    db.expire_all()
    acme = db.scalar(select(Customer).where(Customer.name == "Acme Ltd"))
    beta = db.scalar(select(Customer).where(Customer.name == "Beta Co"))
    assert acme.itglue_org_id == "11" and sorted(d.name for d in acme.domains) == ["acme.co.nz", "acme.example"]
    assert beta.itglue_org_id == "22" and [d.name for d in beta.domains] == ["beta.example"]
    assert len(list(db.scalars(select(Customer)))) == 2
    # Re-sync picks up nothing new and keeps everything
    r = client.post(f"/integrations/itglue/sync/{acme.id}", follow_redirects=False)
    assert "0 new domains" in unquote(r.headers["location"])


def test_itglue_bad_key(db, client, monkeypatch):
    from app import integrations

    monkeypatch.setattr(integrations, "ITGLUE_TRANSPORT", httpx.MockTransport(lambda r: httpx.Response(401, json={})))
    settings.save(db, itglue_api_key="bad")
    assert "refused the API key" in client.get("/integrations/itglue").text


# ------------------------------------------------------------------ Cloudflare


class FakeCloudflare:
    def __init__(self, zones, records=None):
        self.zones = zones  # name -> id
        self.records = records or []
        self.writes = []

    def __call__(self, req: httpx.Request):
        assert req.headers["authorization"].startswith("Bearer ")
        p = req.url.path.replace("/client/v4", "")
        if p == "/zones":
            name = req.url.params["name"]
            res = [{"id": self.zones[name], "name": name}] if name in self.zones else []
            return httpx.Response(200, json={"success": True, "result": res})
        if p.endswith("/dns_records") and req.method == "GET":
            res = [r for r in self.records if r["name"] == req.url.params["name"] and r["type"] == req.url.params["type"]]
            return httpx.Response(200, json={"success": True, "result": res})
        body = json.loads(req.content)
        self.writes.append((req.method, p, body))
        return httpx.Response(200, json={"success": True, "result": {"id": "new"}})


def _lookup(zone):
    def lookup(name, rtype):
        return zone.get((name, rtype))
    return lookup


def test_cloudflare_customer_publish(db, client, monkeypatch, two_customers):
    from app import integrations

    a, _ = two_customers
    zone = {
        ("acme.example", "NS"): ["ada.ns.cloudflare.com", "bob.ns.cloudflare.com"],
        ("_dmarc.acme.example", "TXT"): ["v=DMARC1; p=quarantine; rua=mailto:other@vendor.example"],
    }
    monkeypatch.setattr(integrations, "LOOKUP", _lookup(zone))
    cf = FakeCloudflare({"acme.example": "z-acme", "reports.example.net": "z-ours"}, records=[
        {"id": "r1", "name": "_dmarc.acme.example", "type": "TXT",
         "content": '"v=DMARC1; p=quarantine; rua=mailto:other@vendor.example"'},
    ])
    monkeypatch.setattr(integrations, "CLOUDFLARE_TRANSPORT", httpx.MockTransport(cf))
    # No token yet: no Cloudflare button
    assert "Publish with Cloudflare" not in client.get(f"/customers/{a.id}/dns").text
    settings.save(db, cloudflare_api_token="cf-token")
    page = client.get(f"/customers/{a.id}/dns").text
    assert "Publish with Cloudflare" in page and "Cloudflare DNS" in page
    plan = client.get(f"/integrations/cloudflare/customers/{a.id}?domain=acme.example").text
    assert "Replaces: v=DMARC1; p=quarantine; rua=mailto:other@vendor.example" in plan
    assert "acme.example._report._dmarc.reports.example.net" in plan
    assert not cf.writes  # previewing changes nothing
    picks = ["TXT|_dmarc.acme.example", "TXT|_smtp._tls.acme.example", "TXT|acme.example._report._dmarc.reports.example.net"]
    r = client.post(f"/integrations/cloudflare/customers/{a.id}?domain=acme.example", data={"pick": picks})
    assert r.status_code == 200 and "3 records published" in r.text, r.text
    writes = {(m, p): b for m, p, b in cf.writes}
    upd = writes[("PATCH", "/zones/z-acme/dns_records/r1")]
    assert upd["content"] == '"v=DMARC1; p=quarantine; rua=mailto:other@vendor.example,mailto:dmarc@reports.example.net;"'
    created = [b for (m, p), b in writes.items() if m == "POST"]
    assert {b["name"] for b in created} == {"_smtp._tls.acme.example", "acme.example._report._dmarc.reports.example.net"}
    assert ("POST", "/zones/z-ours/dns_records") in writes  # delegation record goes in our zone


def test_cloudflare_zone_token_for_delegated_reporting(db, client, monkeypatch, two_customers):
    """Records in our own zone use the zone token; customer records use the customer default."""
    from app import integrations

    a, _ = two_customers
    monkeypatch.setattr(integrations, "LOOKUP", _lookup({("acme.example", "NS"): ["x.ns.cloudflare.com"]}))
    cf = FakeCloudflare({"acme.example": "z-acme", "reports.example.net": "z-ours"})
    seen = []

    def handler(req):
        if req.method == "POST":
            seen.append((json.loads(req.content)["name"], req.headers["authorization"]))
        return cf(req)

    monkeypatch.setattr(integrations, "CLOUDFLARE_TRANSPORT", httpx.MockTransport(handler))
    r = client.post("/settings/integrations", data={"cloudflare_api_token": "customer-default",
                                                     "cloudflare_zone_token": "our-zone"}, follow_redirects=False)
    assert r.status_code == 303
    s = settings.load(db, use_cache=False)
    assert s.cloudflare_zone_token == "our-zone" and settings.zone_token(s) == "our-zone"
    raw = db.execute(text("SELECT value FROM settings WHERE key = 'cloudflare_zone_token'")).scalar()
    assert "our-zone" not in str(raw)  # encrypted at rest
    page = client.get("/settings?tab=integrations").text
    assert "Your zone token (reports.example.net)" in page and "Customer default token" in page and "our-zone" not in page
    client.post(f"/integrations/cloudflare/customers/{a.id}?domain=acme.example",
                data={"pick": ["TXT|_dmarc.acme.example", "TXT|acme.example._report._dmarc.reports.example.net"]})
    assert dict(seen) == {"_dmarc.acme.example": "Bearer customer-default",
                          "acme.example._report._dmarc.reports.example.net": "Bearer our-zone"}
    # without a zone token the default is used for both
    client.post("/settings/integrations", data={"clear_cloudflare_zone": "on"})
    assert settings.zone_token(settings.load(db, use_cache=False)) == "customer-default"


def test_cloudflare_only_picked_records_and_viewer_blocked(db, client, monkeypatch, two_customers):
    from app import integrations

    a, _ = two_customers
    monkeypatch.setattr(integrations, "LOOKUP", _lookup({("acme.example", "NS"): ["x.ns.cloudflare.com"]}))
    cf = FakeCloudflare({"acme.example": "z1", "reports.example.net": "z2"})
    monkeypatch.setattr(integrations, "CLOUDFLARE_TRANSPORT", httpx.MockTransport(cf))
    settings.save(db, cloudflare_api_token="cf-token")
    client.post(f"/integrations/cloudflare/customers/{a.id}", data={"pick": ["TXT|_dmarc.acme.example"]})
    assert [b["name"] for _, _, b in cf.writes] == ["_dmarc.acme.example"]
    add_user(db, "vera", "viewer")
    login(client, "vera")
    assert client.get(f"/integrations/cloudflare/customers/{a.id}").status_code == 403
    assert "Publish with Cloudflare" not in client.get(f"/customers/{a.id}/dns").text


def test_cloudflare_mail_server_records(db, client, monkeypatch):
    from app import integrations

    settings.save(db, public_ipv4="203.0.113.10", smtp_hostname="mx.reports.example.net", cloudflare_api_token="cf-token")
    monkeypatch.setattr(integrations, "LOOKUP", _lookup({("reports.example.net", "NS"): ["a.ns.cloudflare.com"]}))
    cf = FakeCloudflare({"reports.example.net": "z"}, records=[
        {"id": "a1", "name": "mx.reports.example.net", "type": "A", "content": "198.51.100.1", "proxied": True}])
    monkeypatch.setattr(integrations, "CLOUDFLARE_TRANSPORT", httpx.MockTransport(cf))
    assert "Publish with Cloudflare" in client.get("/mail-dns").text
    plan = client.get("/mail-dns/cloudflare").text
    assert "Also turns off the Cloudflare proxy" in plan
    client.post("/mail-dns/cloudflare", data={"pick": ["A|mx.reports.example.net", "MX|reports.example.net"]})
    writes = {(m, p): b for m, p, b in cf.writes}
    assert writes[("PATCH", "/zones/z/dns_records/a1")] == {
        "type": "A", "name": "mx.reports.example.net", "ttl": 1, "comment": "Added by DMARC Monitor",
        "content": "203.0.113.10", "proxied": False}
    mx = writes[("POST", "/zones/z/dns_records")]
    assert mx["type"] == "MX" and mx["content"] == "mx.reports.example.net" and mx["priority"] == 10


def test_uses_cloudflare_detection():
    from app.cloudflare import uses_cloudflare

    lk = _lookup({("example.com", "NS"): ["ns1.other.net"], ("cf.example", "NS"): ["kim.ns.cloudflare.com"]})
    assert uses_cloudflare("sub.cf.example", lk) is True
    assert uses_cloudflare("example.com", lk) is False


def test_letsencrypt_dns_cloudflare_command(db, monkeypatch, tmp_path):
    from app import certs

    seen = {}

    class Proc:
        returncode, stdout, stderr = 0, "ok", ""

    def fake_run(cmd, **kw):
        seen["cmd"] = cmd
        return Proc()

    monkeypatch.setattr(certs, "LE_DIR", tmp_path)
    monkeypatch.setattr(certs, "CF_CREDENTIALS", tmp_path / "cloudflare.ini")
    monkeypatch.setattr(certs.shutil, "which", lambda n: "/usr/bin/certbot")
    monkeypatch.setattr(certs.subprocess, "run", fake_run)
    ok, _ = certs.issue_letsencrypt("mx.example.net", "a@example.net", challenge="dns-cloudflare", cloudflare_token="tok")
    assert ok and "dns-cloudflare" in seen["cmd"] and "--webroot" not in seen["cmd"]
    cred = tmp_path / "cloudflare.ini"
    assert cred.read_text() == "dns_cloudflare_api_token = tok\n" and oct(cred.stat().st_mode & 0o777) == "0o600"
    ok, msg = certs.issue_letsencrypt("mx.example.net", "a@example.net", challenge="dns-cloudflare")
    assert not ok and "Cloudflare API token" in msg
