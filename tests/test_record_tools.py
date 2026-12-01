import pytest

from app import dmarc_record as dr

ZONE = {
    "_dmarc.good.example": ["v=DMARC1; p=reject; rua=mailto:dmarc@reports.example.net"],
    "good.example": ["v=spf1 include:_spf.google.com -all", "google-site-verification=x"],
    "good.example._report._dmarc.reports.example.net": ["v=DMARC1;"],
    "_dmarc.noauth.example": ["v=DMARC1; p=none; rua=mailto:x@elsewhere.example"],
    "_dmarc.parent.example": ["v=DMARC1; p=quarantine; sp=reject; rua=mailto:d@parent.example"],
    "_dmarc.two.example": ["v=DMARC1; p=none", "v=DMARC1; p=reject"],
}


def fake(name):
    return ZONE.get(name)


def levels(res):
    return [f.level for f in res.all_findings]


def test_good_domain():
    r = dr.check_domain("Good.Example", fake)
    assert r.status == "ok", r.all_findings
    assert r.external == [("reports.example.net", True)]
    assert r.spf == ["v=spf1 include:_spf.google.com -all"]


def test_external_not_authorised():
    r = dr.check_domain("noauth.example", fake)
    assert r.status == "error"
    assert any("elsewhere.example has not authorised" in f.message for f in r.all_findings)


def test_inherited_from_parent():
    r = dr.check_domain("mail.parent.example", fake)
    assert r.inherited and r.found_at == "parent.example"
    assert any("inherited" in f.message for f in r.all_findings)


def test_missing_and_multiple():
    assert dr.check_domain("nothing.example", fake).status == "missing"
    assert dr.check_domain("two.example", fake).status == "error"


def test_invalid_input():
    assert dr.check_domain("not a domain", fake).error


def test_dns_failure():
    def boom(name):
        raise dr.DnsError("timeout")
    assert dr.check_domain("good.example", boom).status == "error"


@pytest.mark.parametrize("raw,bad", [
    ("p=reject; v=DMARC1", "must start"),
    ("v=DMARC1; p=block", "not valid"),
    ("v=DMARC1; p=reject; pct=150", "0 to 100"),
    ("v=DMARC1; p=reject; rua=dmarc@x.com", "mailto"),
    ("v=DMARC1; p=reject; p=none", "more than once"),
    ("v=dmarc1; p=reject", "case sensitive"),
])
def test_parse_errors(raw, bad):
    r = dr.parse_record(raw)
    assert not r.valid
    assert any(bad in f.message for f in r.findings if f.level == "error")


def test_build_roundtrip():
    rec = dr.build_record({"p": "quarantine", "rua": "a@x.com, mailto:b@y.com", "adkim": "r", "pct": "100", "sp": "reject"})
    assert rec == "v=DMARC1; p=quarantine; sp=reject; rua=mailto:a@x.com,mailto:b@y.com;"
    assert dr.parse_record(rec).valid


def test_pages(monkeypatch):
    from fastapi.testclient import TestClient

    from app import web

    monkeypatch.setattr(web, "check_domain", lambda d: dr.check_domain(d, fake))
    with TestClient(web.app) as c:
        r = c.get("/tools/check?domain=good.example")
        assert r.status_code == 200 and "Valid record" in r.text and "Edit in generator" in r.text
        assert "p=reject" in c.get("/tools/generate?domain=good.example&p=reject").text
        assert c.get("/tools/check").status_code == 200
        assert c.get("/tools/generate").status_code == 200
