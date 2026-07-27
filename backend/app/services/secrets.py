"""
Secret-at-rest encryption for connector credentials.

Connector secrets (API keys, passwords, OAuth client secrets) are held only by
the backend and MUST NOT reach the browser. On top of that trust boundary they
are encrypted at rest with a Fernet key held in a file outside the database, so
a leaked database file alone does not expose credentials.

Key resolution order:
  1. SOC_SECRET_KEY env var (a urlsafe base64 Fernet key) -- for deployments
     that inject the key from a secrets manager.
  2. backend/data/secret.key -- generated on first run, chmod 600 where the OS
     supports it. Good enough for a local/single-host analyst tool.

The encrypted payload is opaque text stored in Connection.secret_enc. Plaintext
secrets exist only transiently in memory while a query executes.
"""

from __future__ import annotations

import json
import os
import stat

from cryptography.fernet import Fernet, InvalidToken

from ..config import BACKEND_DIR

_KEY_FILE = BACKEND_DIR / "data" / "secret.key"
_fernet: Fernet | None = None


def _load_key() -> bytes:
    env_key = os.environ.get("SOC_SECRET_KEY", "").strip()
    if env_key:
        return env_key.encode()
    if _KEY_FILE.exists():
        return _KEY_FILE.read_bytes().strip()
    _KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    key = Fernet.generate_key()
    _KEY_FILE.write_bytes(key)
    try:
        os.chmod(_KEY_FILE, stat.S_IRUSR | stat.S_IWUSR)   # 600 (POSIX)
    except OSError:
        pass                                               # best effort on Windows
    return key


def _cipher() -> Fernet:
    global _fernet
    if _fernet is None:
        _fernet = Fernet(_load_key())
    return _fernet


def encrypt_secret(data: dict) -> str:
    """Encrypt a dict of secret fields to opaque text."""
    payload = json.dumps(data, separators=(",", ":")).encode()
    return _cipher().encrypt(payload).decode()


def decrypt_secret(token: str | None) -> dict:
    """Decrypt to the original dict. Returns {} on missing/corrupt input so a
    rotated or lost key degrades to 'no credentials' rather than a crash."""
    if not token:
        return {}
    try:
        return json.loads(_cipher().decrypt(token.encode()).decode())
    except (InvalidToken, ValueError):
        return {}
