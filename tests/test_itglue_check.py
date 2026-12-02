"""IT Glue check: new and missing domains for linked customers, ignore lists and actions."""
from datetime import datetime, timezone

import httpx
from conftest import configure
from sqlalchemy import select

from app import alerts, integrations, itglue_check, jobs
from app import settings as app_settings
from app.models import Alert, Customer, Domain

ITG = {"11": ["acme.example", "acme.co.nz", "acme.onmicrosoft.com", "shop.acme.example", "beta-owned.example"]}


def transport():
    def handler(req: httpx.Request):
        oid = req.url.path.split("/")[2]
        return httpx.Response(200, json={"data": [{"id": str(i), "type": "domains", "attributes": {"name": n}}
                                                  for i, n in enumerate(ITG.get(oid, []))], "meta": {"total-pages": 1}})
    return httpx.MockTransport(handler)


def setup(db):
    configure(db, itglue_api_key="itg-key", itglue_ignore="*.onmicrosoft.com")
    acme = Customer(name="Acme", itglue_org_id="11", itglue_ignore="shop.acme.example")
    beta = Customer(name="Beta")
    db.add_all([acme, beta])
    db.flush()
    db.add_all([Domain(name="acme.example", customer_id=acme.id), Domain(name="old-acme.example", customer_id=acme.id),
                Domain(name="beta-owned.example", customer_id=beta.id)])
    db.commit()
    return acme, beta


def test_patterns_and_ignore():
    pats = itglue_check.patterns("*.onmicrosoft.com, Foo.Example.\n# comment\n\n")
    assert pats == ["*.onmicrosoft.com", "foo.example"]
    assert itglue_check.ignored("x.onmicrosoft.com", pats) and not itglue_check.ignored("onmicrosoft.com", pats)


def test_check_finds_new_and_missing_and_raises_alert(db):
    acme, _ = setup(db)
    s = app_settings.load(db, use_cache=False)
    res = itglue_check.run(db, s, transport=transport())
    row = res["customers"][0]
    assert [n["domain"] for n in row["new"]] == ["acme.co.nz", "beta-owned.example"]
    assert row["new"][1]["owner"] == "Beta" and row["missing"] == ["old-acme.example"] and row["ignored"] == 2
    alerts.run(db, app_settings.load(db, use_cache=False), datetime.now(timezone.utc))
    a = db.scalar(select(Alert).where(Alert.kind == "itglue"))
    assert a.customer_id == acme.id and "2 new in IT Glue and 1 no longer in IT Glue" in a.title
    # turning the rule off ("!itglue") closes it quietly
    configure(db, alert_rules="pass,!itglue")
    alerts.run(db, app_settings.load(db, use_cache=False), datetime.now(timezone.utc))
    db.refresh(a)
    assert a.resolved_by == "off"


def test_actions_and_page(client, db, monkeypatch):
    monkeypatch.setattr(integrations, "ITGLUE_TRANSPORT", transport())
    acme, beta = setup(db)
    assert "Press Check now" in client.get("/integrations/itglue/check").text
    r = client.post("/integrations/itglue/check/run", follow_redirects=False)
    assert r.status_code == 303 and "1%20with%20changes" in r.headers["location"]
    page = client.get("/integrations/itglue/check").text
    assert "acme.co.nz" in page and "Currently with Beta" in page and "old-acme.example" in page

    client.post(f"/integrations/itglue/check/{acme.id}", data={"action": "add", "domains": ["acme.co.nz"]})
    client.post(f"/integrations/itglue/check/{acme.id}", data={"action": "ignore", "domains": ["beta-owned.example"]})
    client.post(f"/integrations/itglue/check/{acme.id}", data={"action": "remove", "domains": ["old-acme.example"]})
    db.expire_all()
    assert db.scalar(select(Domain).where(Domain.name == "acme.co.nz")).customer_id == acme.id
    assert db.scalar(select(Domain).where(Domain.name == "old-acme.example")).customer_id is None
    assert db.scalar(select(Domain).where(Domain.name == "beta-owned.example")).customer_id == beta.id
    assert db.get(Customer, acme.id).itglue_ignore == "shop.acme.example\nbeta-owned.example"
    assert "Every linked customer matches IT Glue" in client.get("/integrations/itglue/check").text
    # a fresh check agrees
    res = itglue_check.load(app_settings.load(db, use_cache=False))
    assert itglue_check.open_items(res) == []
    client.post("/integrations/itglue/check/run")
    assert itglue_check.open_items(itglue_check.load(app_settings.load(db, use_cache=False))) == []


def test_scheduled_check(db, monkeypatch):
    setup(db)
    monkeypatch.setattr(itglue_check, "TRANSPORT", transport())
    s = app_settings.load(db, use_cache=False)
    jobs.run_itglue(db, s)
    s = app_settings.load(db, use_cache=False)
    assert s.jobs_last_itglue and itglue_check.open_items(itglue_check.load(s))


def test_settings_save_ignore_and_interval(client, db):
    configure(db, itglue_api_key="itg-key")
    client.post("/settings/integrations", data={"itglue_region": "au", "itglue_ignore": "*.onmicrosoft.com\nX.example",
                                                "itglue_check_hours": "12"})
    s = app_settings.load(db, use_cache=False)
    assert s.itglue_ignore == "*.onmicrosoft.com\nx.example" and s.itglue_check_hours == 12
