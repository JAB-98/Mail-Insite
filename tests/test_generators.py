"""SPF, DKIM, BIMI and MTA-STS generators."""
from datetime import datetime, timedelta, timezone

from conftest import configure

from app.models import DnsSnapshot, Domain, Record, Report, SourceInfo
from app.routes_tools import build_spf


def test_build_spf():
    rec, n = build_spf(True, False, ["203.0.113.10", "2001:db8::/48"], ["include:spf.protection.outlook.com", "x.example"], "~all")
    assert rec == "v=spf1 mx ip4:203.0.113.10 ip6:2001:db8::/48 include:spf.protection.outlook.com include:x.example ~all"
    assert n == 3


def test_spf_prefill_from_record_and_reports(client, db):
    configure(db)
    d = Domain(name="acme.example")
    db.add(d)
    db.flush()
    db.add(DnsSnapshot(domain_id=d.id, records={"acme.example SPF": ["v=spf1 ip4:198.51.100.7 include:_spf.google.com include:other.example ~all"],
                                                "acme.example MX": ["10 mx1.acme.example", "20 mx2.acme.example"],
                                                "_dmarc.acme.example TXT": ["v=DMARC1; p=none"]}, problems=[]))
    now = datetime.now(timezone.utc)
    r = Report(domain_id=d.id, org_name="g", report_id="1", date_begin=now - timedelta(days=2), date_end=now - timedelta(days=1),
               policy_domain=d.name)
    r.records.append(Record(source_ip="203.0.113.5", count=50, dmarc_pass=False))
    db.add_all([r, SourceInfo(ip="203.0.113.5", ptr="o1.ptr.sendgrid.net", service="sendgrid")])
    db.commit()
    page = client.get("/tools/spf/generate?domain=acme.example").text
    assert "Added from this domain&#39;s reports: SendGrid" in page or "Added from this domain's reports: SendGrid" in page
    assert "v=spf1 ip4:198.51.100.7 include:_spf.google.com include:sendgrid.net include:other.example ~all" in page
    built = client.get("/tools/spf/generate?domain=acme.example&built=1&mx=on&svc=m365&all=-all").text
    assert "v=spf1 mx include:spf.protection.outlook.com -all" in built
    sts = client.get("/tools/mta-sts/generate?domain=acme.example&mode=enforce").text
    assert "mx: mx1.acme.example" in sts and "mode: enforce" in sts and "_mta-sts.acme.example" in sts
    bimi = client.get("/tools/bimi/generate?domain=acme.example&logo=https://acme.example/l.svg").text
    assert "v=BIMI1; l=https://acme.example/l.svg;" in bimi and "BIMI is ignored until DMARC" in bimi


def test_dkim_generator(client, db):
    configure(db)
    m = client.get("/tools/dkim/generate?provider=m365&domain=acme.co.nz&tenant=acme.onmicrosoft.com").text
    assert "selector1-acme-co-nz._domainkey.acme.onmicrosoft.com" in m and "selector2._domainkey.acme.co.nz" in m
    c = client.get("/tools/dkim/generate?provider=custom&domain=acme.co.nz&selector=s1"
                   "&key=-----BEGIN PUBLIC KEY-----%0AMIIBabc%0A-----END PUBLIC KEY-----").text
    assert "s1._domainkey.acme.co.nz" in c and "v=DKIM1; k=rsa; p=MIIBabc" in c
    tabs = client.get("/tools/generate").text
    assert 'href="/tools/spf/generate"' in tabs and 'href="/tools/mta-sts/generate"' in tabs
