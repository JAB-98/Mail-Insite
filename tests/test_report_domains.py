"""Other report domains: a customer's reports can go to a domain other than the main mail domain."""
from conftest import configure
from sqlalchemy import select
from test_alerts import zone_lookup

from app import dns_guide
from app import settings as app_settings
from app.models import Customer, Domain


def _s(**kw):
    return app_settings.Settings(mail_domain="reports.example.net", report_domains="dmarc.brand.example\nReports.Example.net", **kw)


def test_accepted_domains_and_mailbox():
    s = _s()
    assert s.other_report_domains == ["dmarc.brand.example"]  # the main domain is not repeated
    assert s.accepted_domains == ["reports.example.net", "dmarc.brand.example"]
    assert s.mailbox_for("dmarc@dmarc.brand.example") == "dmarc"
    assert s.mailbox_for("<TLSRPT@dmarc.brand.example>") == "tlsrpt"
    assert s.mailbox_for("dmarc@reports.example.net") == "dmarc"
    assert s.mailbox_for("dmarc@elsewhere.example") is None


def test_customer_report_domain_in_dns_guide():
    s = _s()
    c = Customer(name="Brand", dmarc_on=True, tlsrpt_on=True, report_domain="dmarc.brand.example")
    d = Domain(name="shop.example", customer=c)
    plain = Domain(name="plain.example", customer=Customer(name="Plain", dmarc_on=True, tlsrpt_on=True))
    zone = zone_lookup({("wildcard-probe.invalid-domain._report._dmarc.dmarc.brand.example", "TXT"): ["v=DMARC1;"]})
    wildcard, guide = dns_guide.customer_guide(s, [d], zone)
    recs = {r.name: r for r in guide["shop.example"]}
    assert recs["_dmarc.shop.example"].value == "v=DMARC1; p=none; rua=mailto:dmarc@dmarc.brand.example;"
    assert recs["_smtp._tls.shop.example"].value == "v=TLSRPTv1; rua=mailto:tlsrpt@dmarc.brand.example;"
    auth = recs["shop.example._report._dmarc.dmarc.brand.example"]
    assert auth.zone == "dmarc.brand.example" and not auth.required  # wildcard in that zone covers it
    assert wildcard
    # a customer without a pick still uses the main mail domain (whose wildcard is missing here)
    wildcard, guide = dns_guide.customer_guide(s, [plain], zone)
    assert "rua=mailto:dmarc@reports.example.net" in guide["plain.example"][0].value and not wildcard
    # a pick that is no longer in Settings falls back to the main mail domain
    s2 = app_settings.Settings(mail_domain="reports.example.net")
    assert app_settings.for_domain(s2, d).dmarc_address == "dmarc@reports.example.net"
    assert app_settings.for_domain(s, d).mx_host == "reports.example.net"  # MX host does not move


def test_server_records_cover_other_domains():
    s = _s(smtp_hostname="mx.reports.example.net")
    recs = dns_guide.server_records(s, zone_lookup({}), check=False)
    other = [r for r in recs if r.zone == "dmarc.brand.example"]
    assert ("dmarc.brand.example", "MX", "10 mx.reports.example.net.") in [(r.name, r.rtype, r.value) for r in other]
    assert "*._report._dmarc.dmarc.brand.example" in [r.name for r in other]


def test_settings_and_customer_form(db, client):
    configure(db)
    r = client.post("/settings/mail", data={"mail_domain": "reports.example.net", "dmarc_mailbox": "dmarc",
                                            "tlsrpt_mailbox": "tlsrpt", "dmarc_enabled": "on", "tlsrpt_enabled": "on",
                                            "report_domains": "DMARC.Brand.example, reports.example.net\nbad domain!"},
                    follow_redirects=False)
    assert "not a valid report domain" in r.text
    client.post("/settings/mail", data={"mail_domain": "reports.example.net", "dmarc_mailbox": "dmarc",
                                        "tlsrpt_mailbox": "tlsrpt", "dmarc_enabled": "on", "tlsrpt_enabled": "on",
                                        "report_domains": "DMARC.Brand.example, reports.example.net"})
    s = app_settings.load(db, use_cache=False)
    assert s.other_report_domains == ["dmarc.brand.example"]
    assert "dmarc.brand.example" in client.get("/mail-dns").text

    c = Customer(name="Brand")
    db.add_all([c, Domain(name="shop.example", customer=c)])
    db.commit()
    page = client.get(f"/customers/{c.id}").text
    assert 'name="report_domain"' in page and "dmarc.brand.example" in page
    base = {"name": "Brand", "dmarc_on": "on", "tlsrpt_on": "on"}
    r = client.post(f"/customers/{c.id}/edit", data={**base, "report_domain": "evil.example"}, follow_redirects=False)
    assert "Not+saved" in r.headers["location"] or "Not%20saved" in r.headers["location"]
    client.post(f"/customers/{c.id}/edit", data={**base, "report_domain": "dmarc.brand.example"})
    db.expire_all()
    assert db.scalar(select(Customer).where(Customer.name == "Brand")).report_domain == "dmarc.brand.example"
    dns = client.get(f"/customers/{c.id}/dns").text
    assert "dmarc@dmarc.brand.example" in dns and "instead of reports.example.net" in dns
    # back to the main mail domain
    client.post(f"/customers/{c.id}/edit", data={**base, "report_domain": ""})
    db.expire_all()
    assert db.scalar(select(Customer).where(Customer.name == "Brand")).report_domain is None
