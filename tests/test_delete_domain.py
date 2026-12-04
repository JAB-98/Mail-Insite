"""Deleting a domain with all of its data."""
from datetime import datetime, timedelta, timezone

from conftest import configure
from sqlalchemy import func, select

from app.models import Alert, DnsChange, DnsSnapshot, Domain, IncomingMessage, Record, Report, TlsPolicy, TlsReport

NOW = datetime(2026, 11, 20, tzinfo=timezone.utc)


def seed(db):
    a, b = Domain(name="gone.example"), Domain(name="keep.example")
    m1, m2 = IncomingMessage(status="ok", subject="a"), IncomingMessage(status="ok", subject="tls")
    db.add_all([a, b, m1, m2])
    db.flush()
    r = Report(domain_id=a.id, incoming_message_id=m1.id, org_name="g", report_id="1", date_begin=NOW,
               date_end=NOW + timedelta(days=1), policy_domain=a.name)
    r.records.append(Record(source_ip="192.0.2.1", count=5, dmarc_pass=True))
    t = TlsReport(org_name="g", report_id="t1", incoming_message_id=m2.id, date_begin=NOW, date_end=NOW)
    t.policies.append(TlsPolicy(domain_id=a.id, policy_type="sts"))
    t.policies.append(TlsPolicy(domain_id=b.id, policy_type="sts"))
    db.add_all([r, t, DnsSnapshot(domain_id=a.id, records={}, problems=[]),
                DnsChange(domain_id=a.id, detected_at=NOW, name=a.name, rtype="MX", old=[], new=["x"]),
                Alert(key="pass:gone.example", kind="pass", severity="warning", title="x", domain_id=a.id,
                      first_seen=NOW, last_seen=NOW)])
    db.commit()


def test_delete_domain_and_data(client, db):
    configure(db)
    seed(db)
    r = client.post("/domains/gone.example/delete", data={"confirm": "wrong"}, follow_redirects=False)
    assert "type%20the%20domain%20name" in r.headers["location"]
    assert db.scalar(select(Domain).where(Domain.name == "gone.example")) is not None
    assert "Delete domain and data" in client.get("/domains/gone.example").text
    r = client.post("/domains/gone.example/delete", data={"confirm": "Gone.Example"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/?msg=Deleted")
    db.expire_all()
    assert db.scalar(select(Domain).where(Domain.name == "gone.example")) is None
    for model in (Report, Record, DnsSnapshot, DnsChange, Alert):
        assert db.scalar(select(func.count()).select_from(model)) == 0, model
    # the shared TLS report and its email stay for the other domain; the DMARC email goes
    assert [p.domain_id for p in db.scalars(select(TlsPolicy))] == [db.scalar(select(Domain.id))]
    assert db.scalar(select(func.count()).select_from(TlsReport)) == 1
    assert [m.subject for m in db.scalars(select(IncomingMessage))] == ["tls"]
    assert "Deleted gone.example" in client.get("/?msg=Deleted%20gone.example").text


def test_delete_customer_keep_or_delete_domains(client, db):
    from app.models import Customer

    configure(db)
    seed(db)
    c1, c2 = Customer(name="Keep Co"), Customer(name="Gone Co")
    db.add_all([c1, c2])
    db.flush()
    db.scalar(select(Domain).where(Domain.name == "keep.example")).customer_id = c1.id
    db.scalar(select(Domain).where(Domain.name == "gone.example")).customer_id = c2.id
    db.commit()
    c1, c2 = type("C", (), {"id": c1.id}), type("C", (), {"id": c2.id})
    page = client.get("/customers").text
    assert "Delete" in page and f'action="/customers/{c1.id}/delete"' in page
    # keep domains (default)
    r = client.post(f"/customers/{c1.id}/delete", follow_redirects=False)
    assert r.status_code == 303 and "kept" in r.headers["location"]
    db.expire_all()
    assert db.get(Customer, c1.id) is None and db.scalar(select(Domain).where(Domain.name == "keep.example")).customer_id is None
    # delete with domains: needs the name typed
    assert "Also delete its domains" in client.get(f"/customers/{c2.id}").text
    r = client.post(f"/customers/{c2.id}/delete", data={"with_domains": "on", "confirm": "nope"}, follow_redirects=False)
    assert "type%20the%20customer" in r.headers["location"]
    r = client.post(f"/customers/{c2.id}/delete", data={"with_domains": "on", "confirm": "gone co"}, follow_redirects=False)
    assert "Deleted%20Gone%20Co%20with%201%20domain" in r.headers["location"]
    db.expire_all()
    assert db.get(Customer, c2.id) is None and db.scalar(select(Domain).where(Domain.name == "gone.example")) is None
    assert db.scalar(select(func.count(Report.id))) == 0


def test_unassigned_list_assign_and_bulk_delete(client, db):
    from app.models import Customer

    configure(db)
    seed(db)
    db.add(Customer(name="Acme"))
    db.commit()
    page = client.get("/customers").text
    section = page.split('id="unassigned"')[1]
    assert "Customer…" in section and ">Acme</option>" in section and "Delete ticked domains" in section
    cid = db.scalar(select(Customer.id))
    client.post("/domains/keep.example/customer", data={"customer_id": str(cid)})
    db.expire_all()
    assert db.scalar(select(Domain).where(Domain.name == "keep.example")).customer_id == cid
    r = client.post("/domains/delete-selected", data={"names": ["gone.example", "missing.example"]}, follow_redirects=False)
    assert "Deleted%201%20domain" in r.headers["location"]
    db.expire_all()
    assert db.scalar(select(func.count(Domain.id))) == 1
