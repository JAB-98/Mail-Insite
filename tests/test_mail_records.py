"""SPF, DKIM, BIMI and MTA-STS checkers, and sender identification."""
import base64

import httpx

from app import dmarc_record as dr
from app import mail_records as mr
from app import senders


def zone_lookup(zone):
    def lookup(name, rtype):
        v = zone.get((name.rstrip("."), rtype))
        if isinstance(v, Exception):
            raise v
        return v
    return lookup


def levels(res):
    return [f.level for f in res.findings]


SPF_ZONE = {
    ("example.com", "TXT"): ["v=spf1 include:_spf.google.com include:spf.protection.outlook.com ip4:192.0.2.0/24 mx -all"],
    ("_spf.google.com", "TXT"): ["v=spf1 include:_netblocks.google.com ~all"],
    ("_netblocks.google.com", "TXT"): ["v=spf1 ip4:35.190.247.0/24 ip6:2001:4860:4000::/36 ~all"],
    ("spf.protection.outlook.com", "TXT"): ["v=spf1 ip4:40.92.0.0/15 ~all"],
    ("example.com", "MX"): ["10 mx.example.com"],
    ("mx.example.com", "A"): ["192.0.2.25"],
}


def test_spf_lookups_tree_and_flatten():
    res = mr.check_spf("example.com", zone_lookup(SPF_ZONE))
    assert res.lookups == 4 and res.void_lookups == 0 and res.all_qualifier == "-"
    assert res.status == "ok"
    assert "192.0.2.25" in res.flattened and "2001:4860:4000::/36" in res.flattened
    assert [c.domain for c in res.tree.children] == ["_spf.google.com", "spf.protection.outlook.com"]
    flat = res.flat_records()
    assert flat[0].startswith("v=spf1 ip4:") and flat[-1].endswith("-all")


def test_spf_too_many_lookups_plus_all_and_duplicates():
    zone = {("big.example", "TXT"): ["v=spf1 " + " ".join(f"include:s{i}.example" for i in range(12)) + " +all"]}
    for i in range(12):
        zone[(f"s{i}.example", "TXT")] = ["v=spf1 ip4:198.51.100.%d ~all" % i] if i < 9 else None
    res = mr.check_spf("big.example", zone_lookup(zone))
    assert res.lookups == 12 and res.void_lookups == 3
    msgs = " ".join(f.message for f in res.findings)
    assert "12 DNS lookups" in msgs and "+all" in msgs and "return nothing" in msgs
    assert res.status == "error"
    dup = mr.check_spf("d.example", zone_lookup({("d.example", "TXT"): ["v=spf1 -all", "v=spf1 ~all"]}))
    assert any("More than one" in f.message for f in dup.findings)
    missing = mr.check_spf("none.example", zone_lookup({}))
    assert missing.status == "missing"


def test_spf_include_loop():
    zone = {("a.example", "TXT"): ["v=spf1 include:b.example -all"], ("b.example", "TXT"): ["v=spf1 include:a.example -all"]}
    res = mr.check_spf("a.example", zone_lookup(zone))
    assert any("loop" in f.message.lower() for f in res.findings)


def _rsa_p(bits):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    k = rsa.generate_private_key(public_exponent=65537, key_size=bits).public_key()
    return base64.b64encode(k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()


def test_dkim_probe_and_key_strength():
    zone = {
        ("selector1._domainkey.example.com", "TXT"): [f"v=DKIM1; k=rsa; p={_rsa_p(2048)}"],
        ("old._domainkey.example.com", "TXT"): [f"v=DKIM1; k=rsa; t=y; p={_rsa_p(1024)}"],
        ("gone._domainkey.example.com", "TXT"): ["v=DKIM1; p="],
    }
    res = mr.check_dkim("example.com", lookup=zone_lookup(zone), seen=["old"])
    found = {k.selector: k for k in res.keys}
    assert set(found) == {"selector1", "old"}
    assert found["selector1"].bits == 2048 and found["selector1"].status == "ok"
    assert found["old"].bits == 1024 and found["old"].status == "warning"
    gone = mr.check_dkim("example.com", ["gone"], zone_lookup(zone))
    assert "revoked" in gone.keys[0].findings[0].message
    none = mr.check_dkim("example.com", ["nope"], zone_lookup(zone))
    assert none.status == "missing"


SVG = b'<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps"><title>x</title></svg>'


def test_bimi(monkeypatch):
    monkeypatch.setattr(mr, "HTTP_TRANSPORT", httpx.MockTransport(lambda r: httpx.Response(200, content=SVG)))
    zone = {
        ("_dmarc.brand.example", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@brand.example"],
        ("default._bimi.brand.example", "TXT"): ["v=BIMI1; l=https://brand.example/logo.svg; a=https://brand.example/vmc.pem"],
    }
    res = mr.check_bimi("brand.example", lookup=zone_lookup(zone))
    assert res.status == "ok" and res.svg_ok
    zone[("_dmarc.brand.example", "TXT")] = ["v=DMARC1; p=none"]
    res = mr.check_bimi("brand.example", lookup=zone_lookup(zone))
    assert res.status == "error" and "p=none" in res.findings[0].message
    assert mr.build_bimi("https://x/l.svg", "https://x/v.pem") == "v=BIMI1; l=https://x/l.svg; a=https://x/v.pem;"


POLICY = "version: STSv1\r\nmode: enforce\r\nmx: mx1.example.com\r\nmx: *.mail.example.com\r\nmax_age: 604800\r\n"


def test_mtasts(monkeypatch):
    monkeypatch.setattr(mr, "HTTP_TRANSPORT", httpx.MockTransport(
        lambda r: httpx.Response(200, text=POLICY, headers={"content-type": "text/plain"})))
    zone = {
        ("_mta-sts.example.com", "TXT"): ["v=STSv1; id=20261201;"],
        ("_smtp._tls.example.com", "TXT"): ["v=TLSRPTv1; rua=mailto:t@example.com"],
        ("example.com", "MX"): ["10 mx1.example.com", "20 a.mail.example.com"],
    }
    res = mr.check_mtasts("example.com", lookup=zone_lookup(zone))
    assert res.status == "ok", res.findings
    zone[("example.com", "MX")].append("30 backup.other.net")
    res = mr.check_mtasts("example.com", lookup=zone_lookup(zone))
    assert any("backup.other.net" in f.message for f in res.findings)
    assert mr.mx_matches("a.mail.example.com", ["*.mail.example.com"])
    assert not mr.mx_matches("x.a.mail.example.com", ["*.mail.example.com"])


def test_checker_pages(client, monkeypatch):
    from app import integrations

    monkeypatch.setattr(integrations, "LOOKUP", zone_lookup(SPF_ZONE))
    page = client.get("/tools/spf/check?domain=example.com").text
    assert "4 / 10" in page and "_spf.google.com" in page
    assert client.get("/api/check-spf/example.com").json()["lookups"] == 4
    assert "No DKIM key" in client.get("/tools/dkim/check?domain=example.com").text
    assert "Build a BIMI record" in client.get("/tools/bimi/check?logo=https://x.example/l.svg&domain=example.com").text
    assert client.get("/tools/mta-sts/check?domain=example.com").status_code == 200


# ------------------------------------------------------------------ senders

def test_identify_services():
    assert senders.identify("mail-sor-f41.google.com", None) == "google"
    assert senders.identify("mail-me3aus01on2101.outbound.protection.outlook.com", None) == "m365"
    assert senders.identify(None, 8075) == "m365"
    assert senders.identify(None, None, ["contoso.onmicrosoft.com"]) == "m365"
    assert senders.identify("o1.ptr1234.sendgrid.net", None) == "sendgrid"
    assert senders.identify("host.example.net", 64500) is None


def test_lookup_ip_uses_ptr_and_cymru():
    zone = {
        ("4.2.0.192.in-addr.arpa", "PTR"): ["a8-1.smtp-out.amazonses.com."],
        ("4.2.0.192.origin.asn.cymru.com", "TXT"): ["16509 | 192.0.2.0/24 | US | arin | 2010-01-01"],
        ("AS16509.asn.cymru.com", "TXT"): ["16509 | US | arin | 2000-05-04 | AMAZON-02 - Amazon.com, Inc., US"],
    }
    info = senders.lookup_ip("192.0.2.4", zone_lookup(zone))
    assert info.ptr == "a8-1.smtp-out.amazonses.com" and info.asn == 16509 and info.country == "US"
    assert info.service == "ses" and info.label == "Amazon SES"
    unknown = senders.lookup_ip("198.51.100.9", zone_lookup({}))
    assert unknown.service is None and unknown.label == "198.51.100.9"


def test_advice_for_failing_services():
    from app.stats import SourceRow, Totals

    rows = [SourceRow("192.0.2.1", Totals(messages=100, passed=0, dkim=0, spf=0), 1),
            SourceRow("192.0.2.2", Totals(messages=50, passed=50, dkim=50, spf=50), 1),
            SourceRow("203.0.113.5", Totals(messages=10, passed=0, dkim=0, spf=0), 1)]
    infos = {"192.0.2.1": senders.Info("192.0.2.1", service="m365"),
             "192.0.2.2": senders.Info("192.0.2.2", service="m365"),
             "203.0.113.5": senders.Info("203.0.113.5")}
    groups = senders.group_services(rows, infos)
    m365 = groups[0]
    assert m365.label == "Microsoft 365" and m365.messages == 150 and len(m365.ips) == 2
    assert any("Microsoft Defender" in h for h in m365.hints) and any("spf.protection.outlook.com" in h for h in m365.hints)
    assert "spoofing" in groups[1].hints[0]


def test_describe_caches(db):
    calls = []

    def lookup(name, rtype):
        calls.append(name)
        raise dr.DnsError("x")

    senders.describe(db, ["192.0.2.7"], lookup)
    n = len(calls)
    senders.describe(db, ["192.0.2.7"], lookup)
    assert len(calls) == n  # second call served from cache
