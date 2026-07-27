"""System / health / capabilities."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import Connection
from ..services import connections
from ..services.ai import get_provider
from ..services.templates import TEMPLATES

router = APIRouter(prefix="/api/system", tags=["system"])


@router.get("/health")
def health(db: Session = Depends(get_db)):
    provider = get_provider()
    default = connections.default_connection(db)
    sources = []
    for conn in db.query(Connection).filter(Connection.enabled.is_(True)).all():
        sources.append({
            "id": conn.id, "name": conn.name, "platform": conn.platform,
            "is_default": conn.is_default,
            "ok": conn.last_test_ok,          # last recorded test, not a live probe
            "detail": conn.last_test_detail,
        })
    # Back-compat: the topbar reads data_source; report the default connection.
    ds = {"id": default.id if default else None,
          "index": (default.config or {}).get("index_pattern")
                    or (default.config or {}).get("index") if default else None,
          "platform": default.platform if default else None,
          "ok": default.last_test_ok if default else False,
          "detail": default.last_test_detail if default else "No connector configured."}
    return {
        "status": "ok",
        "ai_provider": provider.name,
        "ai": provider.describe(),
        "data_source": ds,
        "data_sources": sources,
    }


@router.get("/capabilities")
def capabilities(db: Session = Depends(get_db)):
    """What the engine can do -- the intent catalog and configured data sources."""
    return {
        "ai_provider": get_provider().name,
        "data_sources": [c.platform for c in
                         db.query(Connection).filter(Connection.enabled.is_(True)).all()],
        "intents": [
            {"key": t.key, "title": t.title, "objective": t.objective}
            for t in TEMPLATES
        ],
    }
