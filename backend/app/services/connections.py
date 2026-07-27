"""
Connection management: the config schema catalog, adapter resolution from a
Connection row, CRUD helpers, and first-run seeding from env.

Adapters are built per Connection (non-secret config + decrypted secret) and
cached by (id, updated_at) so an edit rebuilds the instance. Global execution
bounds still come from the live settings singleton.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy.orm import Session

from ..config import settings
from ..models import Connection
from .adapters import build_adapter, platform_class, registered_platforms
from .adapters.base import AdapterError, QueryAdapter
from .secrets import decrypt_secret, encrypt_secret

# ---------------------------------------------------------------------------
# connector catalog -- drives the settings form (field lists per platform)
# `secret` marks a field as write-only (encrypted, never returned).
# ---------------------------------------------------------------------------

_COMMON_TLS = {"key": "verify_tls", "label": "Verify TLS", "type": "bool",
               "default": True}

CONNECTOR_CATALOG: dict[str, dict] = {
    "elastic": {
        "display_name": "Elasticsearch",
        "fields": [
            {"key": "url", "label": "URL", "type": "text",
             "placeholder": "https://localhost:9200"},
            {"key": "index_pattern", "label": "Index pattern", "type": "text",
             "placeholder": "soc-events-*"},
            _COMMON_TLS,
        ],
        "secret_fields": [
            {"key": "api_key", "label": "API key",
             "help": "Preferred. Leave blank to use username/password."},
            {"key": "username", "label": "Username"},
            {"key": "password", "label": "Password"},
        ],
    },
    "wazuh": {
        "display_name": "Wazuh",
        "fields": [
            {"key": "url", "label": "Indexer URL", "type": "text",
             "placeholder": "https://localhost:9200"},
            {"key": "index_pattern", "label": "Index pattern", "type": "text",
             "placeholder": "wazuh-alerts-*"},
            _COMMON_TLS,
        ],
        "secret_fields": [
            {"key": "username", "label": "Username"},
            {"key": "password", "label": "Password"},
        ],
    },
    "splunk": {
        "display_name": "Splunk",
        "fields": [
            {"key": "url", "label": "Management URL", "type": "text",
             "placeholder": "https://localhost:8089"},
            {"key": "index", "label": "Index", "type": "text",
             "placeholder": "main"},
            _COMMON_TLS,
        ],
        "secret_fields": [
            {"key": "token", "label": "Bearer token",
             "help": "Preferred. Leave blank to use username/password."},
            {"key": "username", "label": "Username"},
            {"key": "password", "label": "Password"},
        ],
    },
    "crowdstrike": {
        "display_name": "CrowdStrike Falcon",
        "fields": [
            {"key": "base_url", "label": "API base URL", "type": "text",
             "placeholder": "https://api.crowdstrike.com"},
            {"key": "repository", "label": "LogScale repository", "type": "text",
             "placeholder": "all"},
        ],
        "secret_fields": [
            {"key": "client_id", "label": "OAuth2 client ID"},
            {"key": "client_secret", "label": "OAuth2 client secret"},
        ],
    },
    "sentinelone": {
        "display_name": "SentinelOne",
        "fields": [
            {"key": "url", "label": "Console URL", "type": "text",
             "placeholder": "https://usea1.sentinelone.net"},
            {"key": "site_ids", "label": "Site IDs (comma-separated, optional)",
             "type": "text"},
        ],
        "secret_fields": [
            {"key": "api_token", "label": "API token"},
        ],
    },
}


def catalog() -> list[dict]:
    out = []
    for platform in registered_platforms():
        spec = CONNECTOR_CATALOG.get(platform, {})
        cls = platform_class(platform)
        out.append({
            "platform": platform,
            "display_name": spec.get("display_name", cls.display_name),
            "verified": cls.verified,
            "fields": spec.get("fields", []),
            "secret_fields": [{"key": f["key"], "label": f["label"],
                               "help": f.get("help")}
                              for f in spec.get("secret_fields", [])],
        })
    return out


# ---------------------------------------------------------------------------
# adapter resolution (cached per connection version)
# ---------------------------------------------------------------------------

_cache: dict[str, tuple[datetime, QueryAdapter]] = {}


def adapter_for(conn: Connection) -> QueryAdapter:
    cached = _cache.get(conn.id)
    if cached and cached[0] == conn.updated_at:
        return cached[1]
    secret = decrypt_secret(conn.secret_enc)
    adapter = build_adapter(conn.platform, dict(conn.config or {}), secret)
    _cache[conn.id] = (conn.updated_at, adapter)
    return adapter


def invalidate(conn_id: str) -> None:
    _cache.pop(conn_id, None)


def default_connection(db: Session) -> Connection | None:
    row = db.query(Connection).filter(Connection.is_default.is_(True),
                                      Connection.enabled.is_(True)).first()
    if row:
        return row
    return db.query(Connection).filter(Connection.enabled.is_(True)).first()


def resolve(db: Session, connection_id: str | None) -> Connection:
    conn = db.get(Connection, connection_id) if connection_id else None
    if conn is None:
        conn = default_connection(db)
    if conn is None:
        raise AdapterError("No data connector is configured. Add one in Settings.")
    return conn


def adapter_for_investigation(db: Session, investigation) -> tuple[Connection, QueryAdapter]:
    conn = resolve(db, getattr(investigation, "connection_id", None))
    return conn, adapter_for(conn)


# ---------------------------------------------------------------------------
# CRUD helpers (secrets always encrypted; never returned in the public view)
# ---------------------------------------------------------------------------

def public_view(conn: Connection) -> dict:
    spec = CONNECTOR_CATALOG.get(conn.platform, {})
    secret = decrypt_secret(conn.secret_enc)
    cls = platform_class(conn.platform)
    return {
        "id": conn.id, "name": conn.name, "platform": conn.platform,
        "display_name": spec.get("display_name", conn.platform),
        "verified_platform": cls.verified,
        "config": conn.config or {},
        "secrets_set": {f["key"]: bool(secret.get(f["key"]))
                        for f in spec.get("secret_fields", [])},
        "enabled": conn.enabled, "is_default": conn.is_default,
        "managed_by_env": conn.managed_by_env,
        "supported_intent_count": len(cls(config=conn.config or {}).supported_intents),
        "last_test": {"ok": conn.last_test_ok, "detail": conn.last_test_detail,
                      "at": conn.last_test_at.isoformat() if conn.last_test_at else None},
    }


def create(db: Session, *, name: str, platform: str, config: dict,
           secret: dict, enabled: bool = True, make_default: bool = False) -> Connection:
    if platform not in CONNECTOR_CATALOG:
        raise AdapterError(f"Unknown platform '{platform}'.")
    conn = Connection(
        name=name.strip() or platform, platform=platform,
        config=_clean_config(config),
        secret_enc=encrypt_secret(_nonempty(secret)) if secret else None,
        enabled=enabled)
    db.add(conn)
    db.flush()
    if make_default or db.query(Connection).count() == 1:
        _set_default(db, conn.id)
    db.commit()
    return conn


def update(db: Session, conn: Connection, *, name=None, config=None,
           secret_updates=None, enabled=None) -> Connection:
    if conn.managed_by_env:
        raise AdapterError("This connector is managed by environment variables "
                           "and cannot be edited here.")
    if name is not None:
        conn.name = name.strip() or conn.name
    if config is not None:
        conn.config = _clean_config({**(conn.config or {}), **config})
    if secret_updates:
        current = decrypt_secret(conn.secret_enc)
        for key, value in secret_updates.items():
            if value is None:
                continue                       # unchanged
            if value == "":
                current.pop(key, None)         # cleared
            else:
                current[key] = value
        conn.secret_enc = encrypt_secret(current) if current else None
    if enabled is not None:
        conn.enabled = enabled
    db.commit()
    invalidate(conn.id)
    return conn


def set_default(db: Session, conn_id: str) -> None:
    _set_default(db, conn_id)
    db.commit()


def delete(db: Session, conn: Connection) -> None:
    if conn.managed_by_env:
        raise AdapterError("Environment-managed connectors cannot be deleted here.")
    was_default = conn.is_default
    db.delete(conn)
    db.flush()
    invalidate(conn.id)
    if was_default:
        nxt = db.query(Connection).filter(Connection.enabled.is_(True)).first()
        if nxt:
            nxt.is_default = True
    db.commit()


def record_test(db: Session, conn: Connection, ok: bool, detail: str) -> None:
    conn.last_test_ok = ok
    conn.last_test_detail = detail[:1000]
    conn.last_test_at = datetime.now(timezone.utc)
    db.commit()


def _set_default(db: Session, conn_id: str) -> None:
    for c in db.query(Connection).all():
        c.is_default = (c.id == conn_id)


def _clean_config(config: dict) -> dict:
    return {k: v for k, v in (config or {}).items() if v is not None}


def _nonempty(secret: dict) -> dict:
    return {k: v for k, v in (secret or {}).items() if v}


# ---------------------------------------------------------------------------
# seed the default Elastic connection from env on first run
# ---------------------------------------------------------------------------

def seed_from_env(db: Session) -> None:
    if db.query(Connection).count() > 0:
        return
    config = {"url": settings.elastic_url,
              "index_pattern": settings.elastic_index_pattern,
              "verify_tls": settings.elastic_verify_tls}
    secret: dict = {}
    if settings.elastic_api_key:
        secret["api_key"] = settings.elastic_api_key
    else:
        secret["username"] = settings.elastic_username
        secret["password"] = settings.elastic_password
    conn = Connection(
        name="Elasticsearch (from env)", platform="elastic",
        config=config, secret_enc=encrypt_secret(_nonempty(secret)) if secret else None,
        enabled=True, is_default=True, managed_by_env=True)
    db.add(conn)
    db.commit()
