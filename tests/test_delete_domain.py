"""Deleting a domain with all of its data."""
from datetime import datetime, timedelta, timezone

from conftest import configure
from sqlalchemy import func, select

from app.models import (Alert, DnsChange, DnsSnapshot, Domain, IncomingMessage, Record, Report, TlsPolicy,
                        TlsReport)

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
