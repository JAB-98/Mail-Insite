"""Domains list: search and sorting."""
from datetime import datetime, timedelta, timezone

from app.models import Customer, Domain, Record, Report


def _data(db):
    acme = Customer(name="Acme Ltd")
    a = Domain(name="acme.example", customer=acme)
    b = Domain(name="beta.example")
    z = Domain(name="zulu.example", customer=acme)
    db.add_all([acme, a, b, z])
    db.commit()
    begin = datetime.now(timezone.utc) - timedelta(days=2)
    for dom, n, ok, p in [(a, 100, 90, "reject"), (b, 50, 10, "none"), (z, 10, 10, "quarantine")]:
        rep = Report(domain_id=dom.id, org_name="google.com", report_id=f"r-{dom.name}", date_begin=begin,
                     date_end=begin + timedelta(days=1), policy_domain=dom.name, p=p)
        db.add(rep)
        db.flush()
        db.add(Record(report_pk=rep.id, source_ip="192.0.2.1", count=ok, dmarc_pass=True, dkim_aligned=True, header_from=dom.name))
        if n - ok:
            db.add(Record(report_pk=rep.id, source_ip="192.0.2.9", count=n - ok, dmarc_pass=False, header_from=dom.name))
    db.commit()


def order(html):
    names = ["acme.example", "beta.example", "zulu.example"]
    found = [n for n in names if f'href="/domains/{n}?' in html]
    return sorted(found, key=lambda n: html.index(f'href="/domains/{n}?'))


def test_default_order_and_sorting(client, db):
    _data(db)
    assert order(client.get("/").text) == ["acme.example", "beta.example", "zulu.example"]  # most mail first
    assert order(client.get("/?sort=domain").text) == ["acme.example", "beta.example", "zulu.example"]
    assert order(client.get("/?sort=domain&dir=desc").text) == ["zulu.example", "beta.example", "acme.example"]
    assert order(client.get("/?sort=pass").text) == ["beta.example", "acme.example", "zulu.example"]  # worst first
    assert order(client.get("/?sort=fail").text) == ["beta.example", "acme.example", "zulu.example"]
    assert order(client.get("/?sort=policy").text) == ["acme.example", "zulu.example", "beta.example"]
    page = client.get("/?sort=messages&dir=asc").text
    assert order(page) == ["zulu.example", "beta.example", "acme.example"]
    assert 'aria-sort="ascending"' in page and "sort=messages&dir=desc" in page
    assert order(client.get("/?sort=bogus").text) == ["acme.example", "beta.example", "zulu.example"]


def test_search_by_domain_or_customer(client, db):
    _data(db)
    assert order(client.get("/?q=BETA").text) == ["beta.example"]
    assert order(client.get("/?q=acme ltd").text) == ["acme.example", "zulu.example"]  # customer name
    page = client.get("/?q=nothing-here").text
    assert order(page) == [] and "No domains match" in page
    grouped = client.get("/?group=customer&q=zulu&sort=domain").text
    assert order(grouped) == ["zulu.example"] and 'value="zulu"' in grouped
