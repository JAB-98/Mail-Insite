"""CIPP integration: settings, tenant linking and adding aliases, against a mocked CIPP API."""
import json

import httpx
import pytest
from conftest import add_user, configure, login
from sqlalchemy import select

from app import cipp, routes_cipp
from app import settings as app_settings
from app.models import Customer, Domain

TENANT_ID = "11111111-2222-3333-4444-555555555555"
CLIENT_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
CIPP_URL = "https://cipp-test.azurewebsites.net"


class FakeCIPP:
    def __init__(self):
        self.calls: list[tuple[str, str, dict]] = []
        self.token_calls = 0
        self.fail_token = False
        self.mailboxes = [
            {"Id": "mbx-1", "displayName": "Info", "UPN": "info@acme.example", "primarySmtpAddress": "info@acme.example",
             "recipientTypeDetails": "SharedMailbox", "EmailAddresses": ["SMTP:info@acme.example", "smtp:hello@acme.example"]},
            {"Id": "mbx-2", "displayName": "Bob", "UPN": "bob@acme.example", "primarySmtpAddress": "bob@acme.example",
             "recipientTypeDetails": "UserMailbox", "EmailAddresses": ["SMTP:bob@acme.example"]},
        ]
        self.groups = [
            {"id": "grp-1", "displayName": "IT Team", "mail": "it@acme.example", "groupType": "Distribution List"},
            {"id": "grp-2", "displayName": "All Staff", "mail": "staff@acme.example", "groupType": "Microsoft 365"},
            {"id": "grp-3", "displayName": "Laptops", "mail": None, "groupType": "Security"},
        ]

    def transport(self):
        def handler(req: httpx.Request):
            if req.url.host == "login.microsoftonline.com":
                self.token_calls += 1
                form = dict(x.split("=", 1) for x in req.content.decode().split("&"))
                assert req.url.path == f"/{TENANT_ID}/oauth2/v2.0/token"
                assert form["grant_type"] == "client_credentials" and form["client_id"] == CLIENT_ID
                assert form["scope"] == f"api%3A%2F%2F{CLIENT_ID}%2F.default"
                if self.fail_token:
                    return httpx.Response(401, json={"error": "invalid_client", "error_codes": [7000215]})
                return httpx.Response(200, json={"access_token": "tok-123", "expires_in": 3599})
            assert req.url.host == "cipp-test.azurewebsites.net"
            assert req.headers["authorization"] == "Bearer tok-123"
            name = req.url.path.removeprefix("/api/")
            body = json.loads(req.content) if req.content else {}
            self.calls.append((req.method, name, body or dict(req.url.params)))
            if name == "ListTenants":
                return httpx.Response(200, json=[
                    {"customerId": "t-acme", "displayName": "Acme Ltd", "defaultDomainName": "acme.example",
                     "initialDomainName": "acme.onmicrosoft.com"},
                    {"customerId": "t-beta", "displayName": "Beta", "defaultDomainName": "beta.example"}])
            if name == "ListMailboxes":
                assert req.url.params["tenantFilter"] == "acme.example"
                return httpx.Response(200, json=self.mailboxes)
            if name == "ListGroups":
                return httpx.Response(200, json=self.groups)
            if name == "EditUserAliases":
                return httpx.Response(200, json={"Results": ["Success. Added new aliases to user."]})
            if name == "EditGroup":
                return httpx.Response(200, json={"Results": [f"Added alias {a} to IT Team group" for a in body["AddedAliases"]]})
            return httpx.Response(404)
        return httpx.MockTransport(handler)


@pytest.fixture()
def fake(monkeypatch):
    f = FakeCIPP()
    cipp._tokens.clear()
    monkeypatch.setattr(routes_cipp, "TRANSPORT", f.transport())
    return f


def setup(db, **extra):
    configure(db, cipp_url=CIPP_URL, cipp_tenant_id=TENANT_ID, cipp_client_id=CLIENT_ID,
              cipp_client_secret="s3cret", **extra)
    acme = Customer(name="Acme")
    db.add(acme)
    db.flush()
    db.add_all([Domain(name="acme.example", customer_id=acme.id), Domain(name="acme.co.nz", customer_id=acme.id)])
    db.commit()
    return acme


def test_helpers():
    assert cipp.clean_url("https://cipp-x.azurewebsites.net/api/") == "https://cipp-x.azurewebsites.net"
    assert cipp.clean_url("http://cipp-x.azurewebsites.net") == ""
    assert cipp.smtp_aliases(["SMTP:a@x.example", "smtp:B@x.example", "SIP:a@x.example"]) == ["b@x.example"]
    good, bad = routes_cipp.parse_aliases("Postmaster@ACME.example, smtp:dmarc@acme.co.nz\nx@other.example bad",
                                          {"acme.example", "acme.co.nz"})
    assert good == ["postmaster@acme.example", "dmarc@acme.co.nz"]
    assert len(bad) == 2 and "other.example is not one of" in bad[0]


def test_settings_save_encrypts_secret_and_validates(client, db):
    r = client.post("/settings/integrations", data={"cipp_url": CIPP_URL + "/api", "cipp_tenant_id": TENANT_ID.upper(),
                                                    "cipp_client_id": CLIENT_ID, "cipp_client_secret": "s3cret"},
                    follow_redirects=False)
    assert r.status_code == 303
    s = app_settings.load(db, use_cache=False)
    assert s.cipp_url == CIPP_URL and s.cipp_tenant_id == TENANT_ID and s.cipp_client_secret == "s3cret"
    from app.models import Setting

    assert "s3cret" not in (db.get(Setting, "cipp_client_secret").value or "")
    r = client.post("/settings/integrations", data={"cipp_url": "http://nope", "cipp_tenant_id": "abc"})
    assert "must look like https://" in r.text and "must be a GUID" in r.text
    assert "Test CIPP connection" in client.get("/settings?tab=integrations").text


def test_connection_test(client, db, fake):
    setup(db)
    r = client.post("/integrations/cipp/test", follow_redirects=False)
    assert "2 tenants visible" in r.headers["location"].replace("%20", " ")
    fake.fail_token = True
    cipp._tokens.clear()
    r = client.post("/integrations/cipp/test", follow_redirects=False)
    assert "refused the CIPP app credentials" in r.headers["location"].replace("%20", " ")


def test_link_tenant_and_add_alias_to_shared_mailbox(client, db, fake):
    acme = setup(db)
    page = client.get(f"/integrations/cipp/customers/{acme.id}").text
    assert "Suggested from this customer's domains" in page and 'value="acme.example" selected' in page
    r = client.post(f"/integrations/cipp/customers/{acme.id}/link", data={"tenant": "acme.example"}, follow_redirects=False)
    assert r.status_code == 303
    db.refresh(acme)
    assert acme.cipp_tenant == "acme.example" and acme.cipp_tenant_name == "Acme Ltd"
    page = client.get(f"/integrations/cipp/customers/{acme.id}").text
    # shared mailboxes and mail-enabled groups only; no user mailbox, no security group
    assert "Info · info@acme.example" in page and "IT Team · it@acme.example" in page and "All Staff" in page
    assert "bob@acme.example" not in page and "Laptops" not in page and "hello@acme.example" in page
    r = client.post(f"/integrations/cipp/customers/{acme.id}/aliases",
                    data={"target": "mailbox:mbx-1", "aliases": "postmaster@acme.example, dmarc@acme.co.nz"})
    assert "Added postmaster@acme.example, dmarc@acme.co.nz to Info." in r.text
    edit = [c for c in fake.calls if c[1] == "EditUserAliases"][-1]
    assert edit[2] == {"tenantFilter": "acme.example", "id": "mbx-1", "AddedAliases": "postmaster@acme.example,dmarc@acme.co.nz"}
    assert fake.token_calls == 1  # token reused


def test_add_alias_to_group_and_refusals(client, db, fake):
    acme = setup(db)
    acme.cipp_tenant, acme.cipp_tenant_name = "acme.example", "Acme Ltd"
    db.commit()
    url = f"/integrations/cipp/customers/{acme.id}/aliases"
    r = client.post(url, data={"target": "group:grp-1", "aliases": "abuse@acme.example"})
    assert "Added abuse@acme.example to IT Team." in r.text
    edit = [c for c in fake.calls if c[1] == "EditGroup"][-1][2]
    assert edit == {"tenantFilter": "acme.example", "groupId": "grp-1", "groupType": "Distribution List",
                    "groupName": "IT Team", "AddedAliases": ["abuse@acme.example"]}
    n = len(fake.calls)
    # another customer's domain, an address used elsewhere, a target not in the tenant, an existing alias
    assert "not one of this customer" in client.post(url, data={"target": "group:grp-1", "aliases": "x@beta.example"}).text
    assert "already on Info" in client.post(url, data={"target": "group:grp-1", "aliases": "hello@acme.example"}).text
    assert "Pick a shared mailbox or group" in client.post(url, data={"target": "mailbox:mbx-2", "aliases": "p@acme.example"}).text
    assert "Info already has hello@acme.example" in client.post(url, data={"target": "mailbox:mbx-1", "aliases": "hello@acme.example"}).text
    assert not [c for c in fake.calls[n:] if c[0] == "POST"]


def test_cipp_error_is_shown(client, db, fake, monkeypatch):
    acme = setup(db)
    acme.cipp_tenant = "acme.example"
    db.commit()
    def broken(req):
        if req.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "tok-123", "expires_in": 3599})
        return httpx.Response(500, json={"Results": "Tenant not in GDAP"})
    monkeypatch.setattr(routes_cipp, "TRANSPORT", httpx.MockTransport(broken))
    page = client.get(f"/integrations/cipp/customers/{acme.id}").text
    assert "CIPP returned HTTP 500: Tenant not in GDAP" in page


def test_access_scoped_users(client, db, fake):
    acme = setup(db)
    other = Customer(name="Other")
    db.add(other)
    db.commit()
    add_user(db, "ed", role="editor", customers=[acme])
    add_user(db, "viewer", role="viewer")
    login(client, "viewer")
    assert client.get(f"/integrations/cipp/customers/{acme.id}", follow_redirects=False).status_code in (303, 403)
    login(client, "ed")
    assert client.get(f"/integrations/cipp/customers/{other.id}").status_code == 404
    page = client.get(f"/integrations/cipp/customers/{acme.id}").text
    assert "Ask someone with access to every customer" in page
    assert not [c for c in fake.calls if c[1] == "ListTenants"]
    r = client.post(f"/integrations/cipp/customers/{acme.id}/link", data={"tenant": "beta.example"}, follow_redirects=False)
    assert r.status_code in (303, 403)
    assert db.scalar(select(Customer.cipp_tenant).where(Customer.id == acme.id)) is None
