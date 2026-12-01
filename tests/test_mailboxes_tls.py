import gzip
import json
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import create_engine, select
from sqlalchemy.pool import StaticPool

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import send_sample_reports as sample  # noqa: E402

from app import db as dbmod  # noqa: E402
from app import ingest, stats  # noqa: E402
from app.models import IncomingMessage, TlsFailure, TlsReport  # noqa: E402


def tls_email(domain="example.com", seed=3, days_ago=1):
    begin = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=days_ago)
    rng = random.Random(seed)
    rep = sample.build_tls_json(domain, "Google Inc.", "tls@google.com", f"rid-{seed}-{days_ago}", begin, begin + timedelta(days=1), rng)
    rep["policies"][0]["failure-details"] = [{"result-type": "certificate-expired", "sending-mta-ip": "1.2.3.4",
                                              "receiving-mx-hostname": "mx2.example.com", "failed-session-count": 5}]
    rep["policies"][0]["summary"]["total-failure-session-count"] = 5
    return sample.make_tls_message(domain, "Google Inc.", "tls@google.com", rep, begin, "tlsrpt@x").as_bytes(), rep


def test_mailbox_routing():
    from app.settings import Settings

    st = Settings(mail_domain="reports.example.com")
    assert st.mailbox_for("<dmarc@reports.example.com>") == "dmarc"
    assert st.mailbox_for("TLSRPT@reports.example.com") == "tlsrpt"
    assert st.mailbox_for("dmarc@other.example") is None
    assert st.mailbox_for("postmaster@reports.example.com") is None
    st.tlsrpt_enabled = False
    assert st.mailbox_for("tlsrpt@reports.example.com") is None
    open_st = Settings()
    assert open_st.mailbox_for("dmarc@anything.example") == "dmarc"
    assert open_st.mailbox_for("tlsrpt+x@anything.example") == "tlsrpt"
    assert open_st.mailbox_for("bob@anything.example") is None


def test_ingest_tls_report(db):
    raw, rep = tls_email()
    inc = ingest.ingest_email(db, raw, mailbox="tlsrpt")
    assert inc.status == "ok", inc.error
    assert inc.mailbox == "tlsrpt"
    tr = db.scalar(select(TlsReport))
    assert tr.org_name == "Google Inc." and tr.policies[0].success_count == rep["policies"][0]["summary"]["total-successful-session-count"]
    assert db.scalar(select(TlsFailure)).result_type == "certificate-expired"
    assert ingest.ingest_email(db, raw).status == "duplicate"


def test_tls_upload_json(db):
    _, rep = tls_email(seed=9)
    assert ingest.ingest_upload(db, json.dumps(rep).encode(), "r.json").reports_new == 1
    _, rep2 = tls_email(seed=10)
    inc = ingest.ingest_upload(db, gzip.compress(json.dumps(rep2).encode()), "r.json.gz")
    assert inc.reports_new == 1 and inc.mailbox == "tlsrpt"


def test_tls_stats_and_pages(db, client):
    for d in (1, 2, 3):
        ingest.ingest_email(db, tls_email(days_ago=d)[0])
    since = stats.range_start("30d")
    t = stats.tls_totals(db, since)
    assert t.failure == 15 and t.reports == 3 and t.success > 0
    assert len(stats.tls_daily(db, since)) == 30
    f = stats.tls_failures(db, since)
    assert f[0].result_type == "certificate-expired" and f[0].sessions == 15

    c = client
    if True:
        r = c.get("/domains/example.com")
        assert r.status_code == 200 and "certificate-expired" in r.text and "MTA-STS" in r.text
        assert "TLS success" in c.get("/").text
        assert "TLS-RPT" in c.get("/ingest").text
        api = c.get("/api/domains/example.com").json()
        assert api["tls"]["totals"]["failure"] == 15


def test_migration_adds_mailbox_column(monkeypatch):
    from sqlalchemy import inspect, text

    engine = create_engine("sqlite://", poolclass=StaticPool)
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE incoming_messages (id INTEGER PRIMARY KEY, received_at DATETIME)"))
    monkeypatch.setattr(dbmod, "engine", engine)
    dbmod.init_db()
    assert "mailbox" in {c["name"] for c in inspect(engine).get_columns("incoming_messages")}
    assert IncomingMessage.__tablename__ == "incoming_messages"
