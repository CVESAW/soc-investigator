"""Tests 1, 2, 10: normalization, raw content preservation, result normalization."""

from __future__ import annotations

import json

import pytest

from app.services.normalizer import (NormalizationError, detect_format,
                                     extract_entities, normalize_es_hit,
                                     normalize_raw)
from tests.conftest import (POWERSHELL_ECS, SUSPICIOUS_LOGIN_ECS,
                            WINDOWS_FLAT_LOGON)


def test_detect_ecs():
    assert detect_format(json.loads(SUSPICIOUS_LOGIN_ECS)) == "ecs"


def test_detect_windows_flat():
    assert detect_format(json.loads(WINDOWS_FLAT_LOGON)) == "windows_flat"


def test_detect_generic():
    assert detect_format({"foo": "bar", "timestamp": "2020-01-01T00:00:00Z"}) \
        == "generic"


def test_normalize_ecs_login():
    event, fmt = normalize_raw(SUSPICIOUS_LOGIN_ECS)
    assert fmt == "ecs"
    assert event.event_type == "authentication"
    assert event.event_action == "logged-in"
    assert event.user == "tflenderson"
    assert event.host == "reception.dmevals.local"
    assert event.source_ip == "45.77.65.211"
    assert event.outcome == "success"
    assert event.activity  # a human summary line was built


def test_normalize_ecs_powershell_parent():
    event, _ = normalize_raw(POWERSHELL_ECS)
    assert event.process == "powershell.exe"
    assert event.parent_process == "explorer.exe"
    assert event.process_entity_id == "{guid-child}"
    assert event.parent_process_entity_id == "{guid-parent}"
    assert event.file_hash.sha256.startswith("0df38a55")


def test_normalize_windows_flat_failed_logon():
    event, fmt = normalize_raw(WINDOWS_FLAT_LOGON)
    assert fmt == "windows_flat"
    assert event.event_type == "authentication"
    assert event.event_action == "logon-failed"
    assert event.outcome == "failure"
    assert event.user == "kmalone"
    assert event.source_ip == "45.77.65.211"


def test_raw_content_preserved_exactly():
    """The complete original event is preserved verbatim (Part 7)."""
    event, _ = normalize_raw(SUSPICIOUS_LOGIN_ECS)
    # raw_content is the exact input string
    assert event.raw_content == SUSPICIOUS_LOGIN_ECS
    # and it parses back to the same object
    assert json.loads(event.raw_content) == json.loads(SUSPICIOUS_LOGIN_ECS)


def test_normalize_es_hit_uses_event_original_as_raw():
    hit = {
        "_index": "soc-events-apt29-day1",
        "_id": "xyz",
        "_source": json.loads(POWERSHELL_ECS),
    }
    event = normalize_es_hit(hit)
    # event.original was the true raw event; it becomes raw_content
    assert json.loads(event.raw_content) == {"EventID": "1"}
    assert event.original_event_reference == "soc-events-apt29-day1/xyz"


def test_invalid_json_raises():
    with pytest.raises(NormalizationError):
        normalize_raw("not json{")


def test_array_input_rejected():
    with pytest.raises(NormalizationError):
        normalize_raw("[1,2,3]")


def test_missing_timestamp_is_inferred_not_crash():
    event, _ = normalize_raw(json.dumps({"user": "bob", "action": "did-thing"}))
    assert event.timestamp_inferred is True
    assert event.user == "bob"


def test_entity_extraction_skips_machine_accounts_and_localhost():
    event, _ = normalize_raw(json.dumps({
        "@timestamp": "2020-01-01T00:00:00Z",
        "event": {"category": ["authentication"]},
        "user": {"name": "SCRANTON$"},
        "source": {"ip": "127.0.0.1"},
        "host": {"name": "scranton.dmevals.local"},
    }))
    kinds = {(e.kind, e.value) for e in extract_entities(event)}
    assert ("user", "scranton$") not in kinds     # machine account skipped
    assert ("ip", "127.0.0.1") not in kinds        # loopback skipped
    assert ("host", "scranton.dmevals.local") in kinds


def test_normalize_kibana_flattened_fields():
    """A Kibana Discover 'flattened fields' copy (dotted keys, array values,
    _index/_id meta) normalizes correctly and uses event.original as raw."""
    original = {
        "@timestamp": "2020-05-01T07:25:07.000Z",
        "event": {"action": "process-created", "category": ["process"]},
        "user": {"name": "rhoward", "domain": "dmevals"},
        "host": {"name": "warehouse.dmevals.local"},
        "process": {"name": "powershell.exe",
                    "command_line": "powershell.exe -Enc SQBF"},
    }
    flat = {
        "@timestamp": ["2020-05-01T07:25:07.000Z"],
        "event.action": ["process-created"],
        "event.category": ["process"],
        "event.dataset": ["windows.sysmon_operational"],
        "event.original": [json.dumps(original)],
        "event.type": ["start"],
        "host.name": ["warehouse.dmevals.local"],
        "process.command_line": ["powershell.exe -NoP -Enc SQBF"],
        "process.command_line.text": ["powershell.exe -NoP -Enc SQBF"],  # dropped
        "process.name": ["powershell.exe"],
        "process.name.text": ["powershell.exe"],                          # dropped
        "process.parent.name": ["explorer.exe"],
        "related.hash": ["a", "b", "c"],
        "user.name": ["rhoward"],
        "user.name.text": ["rhoward"],                                    # dropped
        "_id": "abc123",
        "_index": "soc-events-baseline",
        "_score": None,
    }
    event, fmt = normalize_raw(json.dumps(flat))
    assert fmt == "kibana_fields"
    assert event.user == "rhoward"
    assert event.host == "warehouse.dmevals.local"
    assert event.event_type == "process"
    assert event.event_action == "process-created"
    assert event.process == "powershell.exe"
    assert event.parent_process == "explorer.exe"
    assert event.source_system == "windows.sysmon_operational"
    assert event.original_event_reference == "soc-events-baseline/abc123"
    # raw content is the TRUE original event, not the Kibana projection
    assert json.loads(event.raw_content) == original


def test_normalize_full_es_hit_paste():
    """Pasting a full hit from Kibana's JSON tab ({_index, _id, _source})."""
    hit = {
        "_index": "soc-events-apt29-day1",
        "_id": "deadbeef",
        "_source": {
            "@timestamp": "2020-05-02T02:55:56.721Z",
            "event": {"category": ["authentication"], "action": "logged-in",
                      "outcome": "success"},
            "user": {"name": "tflenderson"},
            "host": {"name": "reception.dmevals.local"},
            "source": {"ip": "45.77.65.211"},
        },
    }
    event, fmt = normalize_raw(json.dumps(hit))
    assert fmt == "es_hit"
    assert event.user == "tflenderson"
    assert event.source_ip == "45.77.65.211"
    assert event.original_event_reference == "soc-events-apt29-day1/deadbeef"


def test_entities_from_powershell():
    event, _ = normalize_raw(POWERSHELL_ECS)
    kinds = {(e.kind, e.value) for e in extract_entities(event)}
    assert ("user", "pbeesly") in kinds
    assert ("host", "scranton.dmevals.local") in kinds
    assert ("process", "powershell.exe") in kinds
    assert any(k == "hash" for k, _ in kinds)
