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
    # Every mapped column missing from an existing table is added, nullable,
    # with the column's scalar Python default (if any) as the SQL default so
    # existing rows read back a sensible value.
    with engine.begin() as conn:
        for table in Base.metadata.sorted_tables:
            existing = {row[1] for row in
                        conn.exec_driver_sql(f"PRAGMA table_info({table.name})")}
            if not existing:
                continue          # created by create_all just now
            for column in table.columns:
                if column.name in existing:
                    continue
                decl = column.type.compile(dialect=engine.dialect)
                default = ""
                arg = getattr(column.default, "arg", None)
                if isinstance(arg, bool):
                    default = f" DEFAULT {int(arg)}"
                elif isinstance(arg, (int, float)):
                    default = f" DEFAULT {arg}"
                elif isinstance(arg, str):
                    default = " DEFAULT '" + arg.replace("'", "''") + "'"
                elif isinstance(arg, (list, dict)) or (
                        callable(arg) and getattr(arg, "__name__", "") in ("list",)):
                    default = " DEFAULT '[]'"
                conn.exec_driver_sql(
                    f"ALTER TABLE {table.name} ADD COLUMN {column.name} "
                    f"{decl}{default}")


def get_db():
    db: Session = SessionLocal()
    try:
        yield db
    finally:
        db.close()
