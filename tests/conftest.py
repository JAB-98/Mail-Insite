import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("DATA_DIR", str(Path(__file__).resolve().parent / ".data"))

from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from app import db as dbmod  # noqa: E402

PASSWORD = "correct horse battery"


@pytest.fixture(autouse=True)
def offline_dns(monkeypatch):
    """Tests never touch real DNS; individual tests install their own fake zones."""
    from app import dmarc_record as dr

    def offline(name, rtype="TXT"):
        raise dr.DnsError(f"DNS lookup for {name} failed: offline in tests")

    monkeypatch.setattr(dr, "dns_lookup", offline)
    monkeypatch.setattr(dr, "txt_lookup", offline)
    # ...and never GitHub (update checks)
    import httpx

    from app import updates

    monkeypatch.setattr(updates, "HTTP_TRANSPORT", httpx.MockTransport(lambda req: httpx.Response(503)))
    # ...and no background threads from the app's startup: they would share the single in-memory
    # SQLite connection with the test's requests and make tests flaky
    from app import jobs, routes_admin, tunnel

    monkeypatch.setattr(jobs, "start", lambda *a, **k: None)
    monkeypatch.setattr(tunnel, "start_supervisor", lambda *a, **k: None)
    monkeypatch.setattr(routes_admin, "start_cert_maintenance", lambda *a, **k: None)


@pytest.fixture()
def db(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    monkeypatch.setattr(dbmod, "engine", engine)
    monkeypatch.setattr(dbmod, "SessionLocal", sessionmaker(bind=engine, expire_on_commit=False))
    from app import settings

    settings.invalidate()
    dbmod.init_db()
    with dbmod.SessionLocal() as s:
        yield s
    settings.invalidate()


def configure(db, **extra):
    """Complete setup directly in the DB (mail domain reports.example.net, both features on)."""
    from sqlalchemy import select

    from app import auth, settings
    from app.models import User

    values = dict(setup_complete=True, mail_domain="reports.example.net", api_token="test-token", tls_mode="off")
    values.update(extra)
    settings.save(db, **values)
    if db.scalar(select(User).where(User.username == "admin")) is None:
        db.add(User(username="admin", password_hash=auth.hash_password(PASSWORD), role="admin"))
        db.commit()


def add_user(db, username, role="viewer", customers=None, password=PASSWORD, **kw):
    from app import auth
    from app.models import User

    u = User(username=username, password_hash=auth.hash_password(password), role=role,
             all_customers=customers is None, **kw)
    u.customers = list(customers or [])
    db.add(u)
    db.commit()
    return u


def login(c, username, password=PASSWORD):
    c.cookies.clear()
    r = c.post("/login", data={"username": username, "password": password}, follow_redirects=False)
    assert r.status_code == 303, r.text
    return c


@pytest.fixture()
def client(db):
    """Logged-in TestClient on a configured instance."""
    from fastapi.testclient import TestClient

    from app.web import app

    configure(db)
    with TestClient(app) as c:
        r = c.post("/login", data={"username": "admin", "password": PASSWORD}, follow_redirects=False)
        assert r.status_code == 303, r.text
        yield c
