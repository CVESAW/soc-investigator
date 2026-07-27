"""Shared test fixtures. Uses a fresh in-memory-ish SQLite DB per test."""

from __future__ import annotations

import json
import os
import tempfile

import pytest

# Force heuristic provider + a throwaway DB before app modules load config.
os.environ.setdefault("AI_PROVIDER", "heuristic")
_tmp = tempfile.mkdtemp(prefix="soc-test-")
os.environ["DATABASE_URL"] = f"sqlite:///{_tmp}/test.db"

from app.db import Base, SessionLocal, engine, init_db  # noqa: E402
from app.services import connections  # noqa: E402
from app.services import engine as eng  # noqa: E402


@pytest.fixture(autouse=True)
def _fresh_db():
    Base.metadata.drop_all(engine)
    init_db()
    # Seed the default Elastic connection so the engine can resolve an adapter.
    s = SessionLocal()
    try:
        connections.seed_from_env(s)
    finally:
        s.close()
    yield
    Base.metadata.drop_all(engine)


@pytest.fixture
def db():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


# ---- sample raw events ----

SUSPICIOUS_LOGIN_ECS = json.dumps({
    "@timestamp": "2020-05-02T02:55:56.721Z",
    "event": {"category": ["authentication"], "action": "logged-in",
              "code": "4624", "outcome": "success",
              "dataset": "windows.security",
              "original": json.dumps({"EventID": "4624", "raw": "yes"})},
    "host": {"name": "reception.dmevals.local", "id": "abc-123"},
    "user": {"name": "tflenderson", "domain": "dmevals"},
    "source": {"ip": "45.77.65.211", "port": 51512},
    "winlog": {"event_id": "4624", "logon": {"type": "RemoteInteractive"}},
    "related": {"user": ["tflenderson"], "ip": ["45.77.65.211"]},
})

POWERSHELL_ECS = json.dumps({
    "@timestamp": "2020-05-02T03:02:04.324Z",
    "event": {"category": ["process"], "type": ["start"],
              "action": "process-created", "code": "1",
              "dataset": "windows.sysmon_operational",
              "original": json.dumps({"EventID": "1"})},
    "host": {"name": "scranton.dmevals.local", "id": "def-456"},
    "user": {"name": "pbeesly", "domain": "dmevals"},
    "process": {
        "name": "powershell.exe",
        "executable": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "command_line": "powershell.exe -NoP -Enc SQBFAFgA",
        "entity_id": "{guid-child}",
        "parent": {"name": "explorer.exe", "entity_id": "{guid-parent}"},
        "hash": {"sha256": "0df38a55d940f498478eb03683c94d4584236e100125b526a67650ba54df4ae4"},
    },
    "related": {"user": ["pbeesly"]},
})

WINDOWS_FLAT_LOGON = json.dumps({
    "Channel": "Security", "EventID": "4625", "Hostname": "NASHUA.dmevals.local",
    "UtcTime": "2020-05-02 02:50:00.000", "EventType": "AUDIT_FAILURE",
    "TargetUserName": "kmalone", "TargetDomainName": "DMEVALS",
    "IpAddress": "45.77.65.211", "LogonType": "3",
    "SubStatus": "0xC000006A",
})
