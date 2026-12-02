"""Reports section: client report per customer, global report and CSV."""
from datetime import datetime, timedelta, timezone

from conftest import configure

from app import summary
from app.models import Customer, DnsSnapshot, Domain, Record, Report


def seed(db):
    now = datetime.now(timezone.utc)
    acme, beta = Customer(name="Acme"), Customer(name="Beta")
    db.add_all([acme, beta])
    db.flush()
    good, open_, bad = (Domain(name="good.example", customer_id=acme.id), Domain(name="open.example", customer_id=acme.id),
                        Domain(name="bad.example", customer_id=beta.id))
    db.add_all([good, open_, bad])
    db.flush()
    for d, p, ok, fail in [(good, "reject", 100, 0), (open_, "none", 99, 1), (bad, "none", 10, 90)]:
        r = Report(domain_id=d.id, org_name="google.com", report_id=f"r-{d.name}", date_begin=now - timedelta(days=2),
                   date_end=now - timedelta(days=1), policy_domain=d.name, p=p)
        r.records.append(Record(source_ip="192.0.2.1", count=ok, dmarc_pass=True, spf_aligned=True, dkim_aligned=True))
        if fail:
            r.records.append(Record(source_ip="198.51.100.9", count=fail, dmarc_pass=False))
        db.add(r)
    db.add(DnsSnapshot(domain_id=bad.id, records={}, problems=[]))
    db.commit()
    return acme, beta


def test_grades_and_health(db):
    configure(db)
    acme, beta = seed(db)
    from app import settings as app_settings

    s = app_settings.load(db, use_cache=False)
    a = summary.build(db, s, [d.id for d in acme.domains], None)
    assert [h.status for h in a.domains] == ["monitoring", "protected"] and a.enforcing == 1
    assert a.score == round(0.6 * 99.5 + 0.4 * 50) and a.grade == "B"
    assert any("open.example from monitoring" in x for x in a.actions)
    b = summary.build(db, s, [d.id for d in beta.domains], None)
    assert b.domains[0].status == "at_risk" and b.grade == "F"
    assert any("Set up SPF and DKIM" in x for x in b.actions)
    assert summary.grade(None) == "–" and summary.grade(95) == "A"


def test_pages_and_csv(client, db):
    configure(db)
    acme, _ = seed(db)
    idx = client.get("/summary").text
    assert "Global report" in idx and "Acme" in idx and "Beta" in idx
    page = client.get(f"/summary/customer/{acme.id}?range=30d").text
    assert "Email security report" in page and "Monitoring only" in page and "Recommended next steps" in page
    assert "Last 30 days" in page and "What these terms mean" in page
    g = client.get("/summary/global?range=7d").text
    assert "By customer" in g and "Beta" in g
    csv = client.get("/summary/global.csv").text.splitlines()
    assert csv[0].startswith("customer,grade,score") and any(line.startswith("Beta,F,") for line in csv)
    assert client.get("/summary/customer/9999").status_code == 404
