import pytest

from app import tlsrpt_record as tr

ZONE = {
    "_smtp._tls.good.example": ["v=TLSRPTv1; rua=mailto:tls@good.example,https://r.good.example/tls"],
    "_mta-sts.good.example": ["v=STSv1; id=2026120101"],
    "_smtp._tls.two.example": ["v=TLSRPTv1; rua=mailto:a@two.example", "v=TLSRPTv1; rua=mailto:b@two.example"],
    "_smtp._tls.http.example": ["v=TLSRPTv1; rua=http://insecure.example/x"],
}


def fake(name):
    return ZONE.get(name)


def test_good():
    r = tr.check_domain("good.example", fake)
    assert r.status == "ok", r.all_findings
    assert r.parsed.uris == ["mailto:tls@good.example", "https://r.good.example/tls"]


def test_missing_multiple_http():
    assert tr.check_domain("none.example", fake).status == "missing"
    assert tr.check_domain("two.example", fake).status == "error"
    r = tr.check_domain("_smtp._tls.http.example", fake)
    assert r.domain == "http.example" and any("https://" in f.message for f in r.all_findings if f.level == "error")


@pytest.mark.parametrize("raw,bad", [
    ("rua=mailto:a@b.com; v=TLSRPTv1", "must start"),
    ("v=TLSRPTv1", "required rua"),
    ("v=tlsrptv1; rua=mailto:a@b.com", "case sensitive"),
    ("v=TLSRPTv1; rua=a@b.com", "not a valid"),
])
def test_parse_errors(raw, bad):
    r = tr.parse_record(raw)
    assert any(bad in f.message for f in r.findings if f.level == "error")


def test_build():
    rec = tr.build_record("tls@x.com, https://r.x.com/t")
    assert rec == "v=TLSRPTv1; rua=mailto:tls@x.com,https://r.x.com/t;"
    assert tr.parse_record(rec).valid


def test_pages(monkeypatch):
    from fastapi.testclient import TestClient

    from app import web

    monkeypatch.setattr(web.tlsrpt_record, "txt_lookup", fake)
    monkeypatch.setattr(web.tlsrpt_record, "check_domain",
                        lambda d, lookup=fake, _f=tr.check_domain: _f(d, lookup))
    with TestClient(web.app) as c:
        r = c.get("/tools/tlsrpt/check?domain=good.example")
        assert r.status_code == 200 and "Valid record" in r.text and "MTA-STS" in r.text
        g = c.get("/tools/tlsrpt/generate?domain=good.example&rua=a@b.com")
        assert "v=TLSRPTv1; rua=mailto:a@b.com;" in g.text
        assert c.get("/api/check-tlsrpt/good.example").json()["status"] == "ok"
        assert 'class="tabs"' in c.get("/tools/check").text
        assert "theme-toggle" in c.get("/").text
