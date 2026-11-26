"""FastAPI application entrypoint."""

from __future__ import annotations

import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .config import settings
from .db import SessionLocal, init_db
from .routers import (casework, investigations, queries,
                      settings as settings_router, system)

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(name)s %(message)s")

app = FastAPI(
    title="SOC Tool backend",
    version="0.1.0",
    description="AI-assisted security investigation workspace. Backend service "
                "that mediates all access to the SIEM (Elastic) and the AI "
                "provider. The React frontend never touches Elasticsearch.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in settings.cors_origins.split(",") if o.strip()],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(system.router)
app.include_router(settings_router.router)
app.include_router(investigations.router)
app.include_router(queries.router)
app.include_router(casework.router)


@app.on_event("startup")
def _startup():
    init_db()
    from .services import adapters  # noqa: F401  (registers platform classes)
    from .services import appconfig, connections
    db = SessionLocal()
    try:
        appconfig.apply_overrides(db)   # DB setting overrides onto live settings
        connections.seed_from_env(db)   # first-run default Elastic connection
        # incident questions for investigations created before they existed
        from .models import Investigation
        from .services import casework
        for (inv_id,) in db.query(Investigation.id):
            casework.seed_questions(db, inv_id)
        db.commit()
    finally:
        db.close()


@app.get("/api")
def api_root():
    return {"name": "SOC Tool backend", "version": "0.1.0",
            "docs": "/docs"}
