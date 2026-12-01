import gzip
import io
import random
import sys
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import send_sample_reports as sample  # noqa: E402

from app import db as dbmod  # noqa: E402
from app import ingest, parser, stats  # noqa: E402
from app.models import Domain, Record, Report  # noqa: E402

NS_XML = b"""<?xml version="1.0"?>
<feedback xmlns="urn:ietf:params:xml:ns:dmarc-2.0">
  <version>1.0</version>
  <report_metadata><org_name>Example Org</org_name><report_id>abc-1</report_id>
    <date_range><begin>1764460800</begin><end>1764547199</end></date_range></report_metadata>
  <policy_published><domain>Customer.Example</domain><p>quarantine</p><np>reject</np></policy_published>
  <record><row><source_ip>2001:db8::1</source_ip><count>7</count>
    <policy_evaluated><disposition>quarantine</disposition><dkim>fail</dkim><spf>fail</spf>
      <reason><type>local_policy</type><comment>test</comment></reason></policy_evaluated></row>
    <identifiers><header_from>customer.example</header_from></identifiers>
    <auth_results><spf><domain>customer.example</domain><result>fail</result></spf></auth_results></record>
  <record><row><source_ip>192.0.2.1</source_ip><count>3</count>
    <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated></row>
    <identifiers><header_from>customer.example</header_from></identifiers>
    <auth_results><dkim><domain>customer.example</domain><result>pass</result></dkim></auth_results></record>
</feedback>"""


@pytest.fixture()
def db(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    monkeypatch.setattr(dbmod, "engine", engine)
    monkeypatch.setattr(dbmod, "SessionLocal", sessionmaker(bind=engine, expire_on_commit=False))
    dbmod.init_db()
    with dbmod.SessionLocal() as s:
        yield s


def sample_email(kind="zip", domain="example.com", day_offset=1):
    rng = random.Random(day_offset)
    begin = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=day_offset)
    end = begin + timedelta(days=1)
    xml = sample.build_xml(domain, "google.com", "x@google.com", f"r-{kind}-{day_offset}", begin, end, rng)
    return sample.make_message(domain, "google.com", "x@google.com", kind, xml, f"r-{kind}-{day_offset}", begin, end, "d@x").as_bytes(), xml


def test_parse_namespaced_v2():
    rep = parser.parse_report_xml(NS_XML)
    assert rep.policy_domain == "customer.example"
    assert rep.message_count == 10
    a, b = rep.records
    assert not a.dmarc_pass and a.disposition == "quarantine" and a.reasons[0]["type"] == "local_policy"
    assert b.dmarc_pass and b.dkim_aligned and not b.spf_aligned


@pytest.mark.parametrize("kind", ["zip", "gz", "xml"])
def test_ingest_email_formats(db, kind):
    raw, xml = sample_email(kind)
    inc = ingest.ingest_email(db, raw, "x@google.com", ["d@x"])
    assert inc.status == "ok", inc.error
    assert inc.reports_new == 1
    rep = db.scalar(select(Report))
    expected = parser.parse_report_xml(xml.encode()).message_count
    assert rep.message_count == expected
    assert sum(r.count for r in rep.records) == expected


def test_duplicate_is_ignored(db):
    raw, _ = sample_email("gz")
    ingest.ingest_email(db, raw)
    again = ingest.ingest_email(db, raw)
    assert again.status == "duplicate"
    assert len(db.scalars(select(Report)).all()) == 1


def test_non_report_email(db):
    raw = b"From: a@b\r\nTo: c@d\r\nSubject: hi\r\n\r\nhello\r\n"
    assert ingest.ingest_email(db, raw).status == "no_report"


def test_garbage_attachment_recorded_as_error(db):
    from email.message import EmailMessage

    m = EmailMessage()
    m["Subject"] = "bad"
    m.set_content("x")
    m.add_attachment(b"PK\x03\x04garbage", maintype="application", subtype="zip", filename="r.zip")
    inc = ingest.ingest_email(db, m.as_bytes())
    assert inc.status == "error" and inc.error


def test_upload_raw_files(db):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("a.xml", NS_XML)
    assert ingest.ingest_upload(db, buf.getvalue(), "a.zip").reports_new == 1
    assert ingest.ingest_upload(db, gzip.compress(NS_XML), "a.xml.gz").status == "duplicate"


def test_stats(db):
    for off in (1, 2, 3):
        raw, _ = sample_email("zip", "example.com", off)
        ingest.ingest_email(db, raw)
    ingest.ingest_upload(db, NS_XML, "x.xml")
    since = stats.range_start("30d")
    t = stats.totals(db, None)
    total = sum(r.count for r in db.scalars(select(Record)))
    assert t.messages == total
    assert 0 < t.passed < t.messages
    assert stats.totals(db, since).messages == total - 10  # NS_XML report is from 2025
    rows = stats.domain_table(db, None)
    assert {r.domain.name for r in rows} == {"example.com", "customer.example"}
    ex = next(r for r in rows if r.domain.name == "example.com")
    series = stats.daily_series(db, since, [ex.domain.id])
    assert len(series) == 30
    assert sum(p.total for p in series) == ex.totals.messages
    src = stats.source_table(db, since, [ex.domain.id])
    assert src and src[0].totals.messages >= src[-1].totals.messages


def test_web_pages(db):
    from fastapi.testclient import TestClient

    from app.web import app

    raw, _ = sample_email("zip")
    ingest.ingest_email(db, raw, "x@google.com", ["d@x"])
    with TestClient(app) as c:
        assert c.get("/").status_code == 200
        r = c.get("/domains/example.com?range=7d")
        assert r.status_code == 200 and "Sending sources" in r.text
        rid = db.scalar(select(Report.id))
        assert c.get(f"/reports/{rid}").status_code == 200
        assert c.get("/ingest").status_code == 200
        c.post("/customers", data={"name": "Acme"})
        c.post("/domains/example.com/customer", data={"customer_id": "1"})
        assert db.scalar(select(Domain).where(Domain.name == "example.com")).customer_id == 1
        assert "Acme" in c.get("/?group=customer").text
        assert c.get("/customers/1").status_code == 200
        api = c.get("/api/domains").json()
        assert api["domains"][0]["customer"] == "Acme"
        assert c.get("/api/customers").json()["customers"][0]["customer"] == "Acme"
        assert c.get("/api/domains/example.com").json()["totals"]["messages"] > 0
        up = c.post("/ingest/upload", files=[("files", ("x.xml", NS_XML, "text/xml"))], follow_redirects=False)
        assert up.status_code == 303
        assert c.get("/healthz").json() == {"ok": True}
