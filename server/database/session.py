"""Database engine and session factory (URL comes from ``DATABASE_URL``)."""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

DEFAULT_DATABASE_URL = "sqlite:///./linuxguard.db"


def get_database_url() -> str:
    """Resolve the database URL: environment variable, else a local SQLite file."""
    return os.environ.get("DATABASE_URL") or DEFAULT_DATABASE_URL


def create_session_factory(url: str | None = None) -> tuple[Engine, sessionmaker[Session]]:
    """Build an engine and a bound session factory for the given (or env) URL."""
    resolved = url or get_database_url()
    kwargs: dict[str, object] = {"future": True}
    if resolved.startswith("sqlite"):
        # FastAPI serves requests from multiple threads.
        kwargs["connect_args"] = {"check_same_thread": False}
    engine = create_engine(resolved, **kwargs)
    factory = sessionmaker(bind=engine, expire_on_commit=False, future=True)
    return engine, factory


@contextmanager
def session_scope(factory: sessionmaker[Session]) -> Iterator[Session]:
    """Provide a transactional scope around a series of operations."""
    session = factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
