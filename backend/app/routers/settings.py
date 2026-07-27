"""
Settings API: data connectors (CRUD + test), the connector catalog, and the
editable application settings (AI / execution / defaults).

Secrets are write-only: create/update accept secret fields, but no response ever
returns a secret value -- only booleans reporting whether each is set.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import Connection
from ..services import appconfig, connections
from ..services.adapters import AdapterError

router = APIRouter(prefix="/api/settings", tags=["settings"])


# ---- connector catalog (drives the add/edit form) ----

@router.get("/connectors/catalog")
def connector_catalog():
    return connections.catalog()


# ---- connections CRUD ----

class CreateConnectionRequest(BaseModel):
    name: str
    platform: str
    config: dict = {}
    secret: dict = {}
    make_default: bool = False


class UpdateConnectionRequest(BaseModel):
    name: str | None = None
    config: dict | None = None
    secret: dict | None = None      # only provided keys change; "" clears
    enabled: bool | None = None


@router.get("/connections")
def list_connections(db: Session = Depends(get_db)):
    rows = db.query(Connection).order_by(Connection.created_at).all()
    return [connections.public_view(c) for c in rows]


@router.post("/connections", status_code=201)
def create_connection(body: CreateConnectionRequest, db: Session = Depends(get_db)):
    try:
        conn = connections.create(
            db, name=body.name, platform=body.platform, config=body.config,
            secret=body.secret, make_default=body.make_default)
    except AdapterError as exc:
        raise HTTPException(400, str(exc))
    return connections.public_view(conn)


@router.patch("/connections/{conn_id}")
def update_connection(conn_id: str, body: UpdateConnectionRequest,
                      db: Session = Depends(get_db)):
    conn = db.get(Connection, conn_id)
    if conn is None:
        raise HTTPException(404, "Connection not found.")
    try:
        connections.update(db, conn, name=body.name, config=body.config,
                           secret_updates=body.secret, enabled=body.enabled)
    except AdapterError as exc:
        raise HTTPException(400, str(exc))
    return connections.public_view(conn)


@router.post("/connections/{conn_id}/default")
def make_default(conn_id: str, db: Session = Depends(get_db)):
    conn = db.get(Connection, conn_id)
    if conn is None:
        raise HTTPException(404, "Connection not found.")
    connections.set_default(db, conn_id)
    return {"ok": True}


@router.delete("/connections/{conn_id}", status_code=204)
def delete_connection(conn_id: str, db: Session = Depends(get_db)):
    conn = db.get(Connection, conn_id)
    if conn is None:
        raise HTTPException(404, "Connection not found.")
    try:
        connections.delete(db, conn)
    except AdapterError as exc:
        raise HTTPException(400, str(exc))


@router.post("/connections/{conn_id}/test")
def test_connection(conn_id: str, db: Session = Depends(get_db)):
    conn = db.get(Connection, conn_id)
    if conn is None:
        raise HTTPException(404, "Connection not found.")
    adapter = connections.adapter_for(conn)
    result = adapter.health()
    connections.record_test(db, conn, bool(result.get("ok")),
                            str(result.get("detail", "")))
    return {"ok": bool(result.get("ok")), "detail": result.get("detail", ""),
            "supported_intent_count": len(adapter.supported_intents)}


# ---- application settings (AI / execution / defaults) ----

class UpdateSettingsRequest(BaseModel):
    values: dict


@router.get("/app")
def get_app_settings():
    return {"values": appconfig.public_view(), "schema": appconfig.EDITABLE}


@router.put("/app")
def put_app_settings(body: UpdateSettingsRequest, db: Session = Depends(get_db)):
    try:
        changed = appconfig.set_many(db, body.values)
    except (ValueError, KeyError) as exc:
        raise HTTPException(400, str(exc))
    return {"changed": changed, "values": appconfig.public_view()}
