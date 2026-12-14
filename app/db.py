from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from . import config


class Base(DeclarativeBase):
    pass


_kw: dict = {"pool_pre_ping": True}
if config.DATABASE_URL.startswith("sqlite"):
    _kw["connect_args"] = {"check_same_thread": False}
    if ":memory:" in config.DATABASE_URL:  # one shared in-memory DB (tests)
        from sqlalchemy.pool import StaticPool

        _kw["poolclass"] = StaticPool
elif config.DATABASE_URL.startswith("postgresql"):
    # A database created without a UTF-8 locale (SQL_ASCII) would otherwise hand back bytes.
    _kw["connect_args"] = {"client_encoding": "utf8"}
engine = create_engine(config.DATABASE_URL, **_kw)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)


def init_db(retries: int = 30) -> None:
    """Create tables, waiting for the database to come up (docker-compose start order)."""
    import time

    from . import models  # noqa: F401  (register models)

    last = None
    for _ in range(retries):
        try:
            Base.metadata.create_all(engine)
            _add_missing_columns()
            return
        except Exception as exc:  # pragma: no cover - only hit while the DB boots
            last = exc
            time.sleep(2)
    raise RuntimeError(f"Database not reachable: {last}")


# Columns added after the first release. create_all() does not alter existing
# tables, so add them here (idempotent).
_NEW_COLUMNS = [
    ("incoming_messages", "mailbox", "VARCHAR(20)"),
    ("customers", "contact_name", "VARCHAR(200)"),
    ("customers", "contact_email", "VARCHAR(300)"),
    ("customers", "itglue_org_id", "VARCHAR(50)"),
    ("customers", "cloudflare_api_token", "TEXT"),
    ("customers", "autotask_company_id", "VARCHAR(30)"),
    ("customers", "dmarc_on", "BOOLEAN NOT NULL DEFAULT TRUE"),
    ("records", "relayed", "BOOLEAN NOT NULL DEFAULT FALSE"),
    ("customers", "relay_sources", "TEXT"),
    ("customers", "tlsrpt_on", "BOOLEAN NOT NULL DEFAULT TRUE"),
    ("domains", "dmarc_on", "BOOLEAN"),
    ("domains", "tlsrpt_on", "BOOLEAN"),
    ("users", "session_version", "INTEGER NOT NULL DEFAULT 0"),
    ("customers", "alerts_off", "VARCHAR(100)"),
    ("domains", "alert_overrides", "VARCHAR(100)"),
    ("customers", "itglue_ignore", "TEXT"),
    ("customers", "cipp_tenant", "VARCHAR(255)"),
    ("customers", "cipp_tenant_name", "VARCHAR(255)"),
]


def _add_missing_columns() -> None:
    from sqlalchemy import inspect, text

    insp = inspect(engine)
    with engine.begin() as conn:
        for table, col, ddl in _NEW_COLUMNS:
            if col not in {c["name"] for c in insp.get_columns(table)}:
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}"))
