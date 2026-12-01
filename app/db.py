from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from . import config


class Base(DeclarativeBase):
    pass


_connect_args = {"check_same_thread": False} if config.DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(config.DATABASE_URL, pool_pre_ping=True, connect_args=_connect_args)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)


def init_db(retries: int = 30) -> None:
    """Create tables, waiting for the database to come up (docker-compose start order)."""
    import time

    from . import models  # noqa: F401  (register models)

    last = None
    for _ in range(retries):
        try:
            Base.metadata.create_all(engine)
            return
        except Exception as exc:  # pragma: no cover - only hit while the DB boots
            last = exc
            time.sleep(2)
    raise RuntimeError(f"Database not reachable: {last}")
