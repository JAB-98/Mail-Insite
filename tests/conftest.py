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
    from app import auth, settings

    values = dict(setup_complete=True, admin_user="admin", admin_password_hash=auth.hash_password(PASSWORD),
                  mail_domain="reports.example.net", api_token="test-token", tls_mode="off")
    values.update(extra)
    settings.save(db, **values)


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
