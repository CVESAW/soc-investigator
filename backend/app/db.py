"""SQLite database session management."""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from .config import settings


class Base(DeclarativeBase):
    pass


def _make_engine(url: str):
    engine = create_engine(
        url,
        connect_args={"check_same_thread": False} if url.startswith("sqlite") else {},
    )
    if url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragma(dbapi_connection, _):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.close()
    return engine


Path(settings.database_url.replace("sqlite:///", "")).parent.mkdir(
    parents=True, exist_ok=True)
engine = _make_engine(settings.database_url)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def init_db() -> None:
    from . import models  # noqa: F401  (register tables)
    Base.metadata.create_all(engine)
    _ensure_columns()


def _ensure_columns() -> None:
    """Minimal additive migration for SQLite: add columns introduced after a
    database was first created (create_all does not ALTER existing tables)."""
    if not settings.database_url.startswith("sqlite"):
        return
    wanted = {
        "investigations": [("connection_id", "VARCHAR(32)")],
        "query_results": [("verdict", "VARCHAR(20)")],
    }
    with engine.begin() as conn:
        for table, columns in wanted.items():
            existing = {row[1] for row in
                        conn.exec_driver_sql(f"PRAGMA table_info({table})")}
            for name, decl in columns:
                if name not in existing:
                    conn.exec_driver_sql(
                        f"ALTER TABLE {table} ADD COLUMN {name} {decl}")


def get_db():
    db: Session = SessionLocal()
    try:
        yield db
    finally:
        db.close()
