"""
Platform-agnostic query predicates (Part 12, connector generalization).

An intent's investigative meaning is expressed once here as a small predicate
tree over CANONICAL field names. Each adapter provides a field map (canonical
-> native field) and a compiler (predicate -> native syntax), so a new SIEM is
"one compiler + one field map + one normalizer" rather than N hand-written
intent builders.

The Elastic adapter keeps its own hand-written builders (they are the tested,
live reference). These predicates drive the Wazuh / Splunk / CrowdStrike /
SentinelOne adapters, and are the intended future convergence point for Elastic
too. An adapter whose field map cannot express a predicate's fields simply does
not advertise that intent -- capability negotiation the settings page surfaces.

Canonical field vocabulary (values are literal, not product-specific):
  user, host, source_ip, dest_ip, dest_port,
  process, process_entity_id, parent_entity_id,
  file_name, file_path, file_hash, domain,
  event_category (authentication|process|network|file|registry),
  event_action, event_outcome (success|failure),
  logon_type (remote_interactive), target_process, script_text, command_line
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

# ---- predicate nodes ----


@dataclass(frozen=True)
class Term:
    field: str
    value: object


@dataclass(frozen=True)
class Terms:
    field: str
    values: tuple


@dataclass(frozen=True)
class Exists:
    field: str


@dataclass(frozen=True)
class Wildcard:
    field: str
    pattern: str            # '*foo*' style, case-insensitive match intended


@dataclass(frozen=True)
class Any_:                  # OR (>=1 must match)
    preds: tuple


@dataclass(frozen=True)
class All_:                  # AND
    preds: tuple


@dataclass(frozen=True)
class Not_:                  # NONE of these match
    preds: tuple


@dataclass(frozen=True)
class ExternalIp:           # source/dest address outside RFC1918 + link-local
    field: str


Predicate = object


def fields_used(pred: Predicate) -> set[str]:
    """Every canonical field the predicate references (for capability checks)."""
    if isinstance(pred, (Term, Terms, Exists, Wildcard, ExternalIp)):
        return {pred.field}
    if isinstance(pred, (Any_, All_, Not_)):
        out: set[str] = set()
        for p in pred.preds:
            out |= fields_used(p)
        return out
    return set()


# ---------------------------------------------------------------------------
# intent_key -> function(params) -> Predicate | None
# Mirrors the investigative meaning of each intent, in canonical fields.
# ---------------------------------------------------------------------------

_PS = ("event_category", "process")   # powershell should-branch fields


def _p(params: dict, *keys) -> bool:
    return all(params.get(k) for k in keys)


def _logins_by_user(p):
    if not p.get("user"):
        return None
    return All_((Term("event_category", "authentication"),
                 Term("user", p["user"])))


def _failed_logins_user(p):
    if not p.get("user"):
        return None
    return All_((Term("event_category", "authentication"),
                 Term("user", p["user"]),
                 Term("event_outcome", "failure")))


def _logins_from_ip(p):
    if not p.get("ip"):
        return None
    return All_((Term("event_category", "authentication"),
                 Term("source_ip", p["ip"])))


def _session_activity(p):
    return All_((Term("user", p["user"]),)) if p.get("user") else None


def _similar_failures(p):
    return All_((Term("event_category", "authentication"),
                 Term("event_outcome", "failure"),
                 ExternalIp("source_ip")))


def _accounts_to_host(p):
    if not p.get("host"):
        return None
    return All_((Term("event_category", "authentication"),
                 Term("host", p["host"])))


def _host_window(p):
    return All_((Term("host", p["host"]),)) if p.get("host") else None


def _ps_by_user(p):
    if not p.get("user"):
        return None
    return All_((Term("user", p["user"]),
                 Any_((Term("process", "powershell.exe"),
                       Wildcard("script_text", "*")))))


def _ps_on_host(p):
    if not p.get("host"):
        return None
    return All_((Term("host", p["host"]),
                 Any_((Term("process", "powershell.exe"),
                       Wildcard("script_text", "*")))))


def _children_of_process(p):
    if p.get("entity_id"):
        return All_((Term("event_category", "process"),
                     Term("event_action", "process-created"),
                     Term("parent_entity_id", p["entity_id"])))
    if p.get("process"):
        return All_((Term("event_category", "process"),
                     Term("event_action", "process-created")))
    return None


def _same_executable(p):
    if not p.get("process"):
        return None
    return All_((Term("event_category", "process"),
                 Term("process", p["process"])))


def _same_hash(p):
    return Term("file_hash", str(p["hash"]).lower()) if p.get("hash") else None


def _cmdline_pattern(p):
    if not p.get("pattern"):
        return None
    pat = f"*{str(p['pattern']).lower()}*"
    return Any_((Wildcard("command_line", pat), Wildcard("script_text", pat)))


def _network_by_process(p):
    if p.get("entity_id"):
        return All_((Term("event_category", "network"),
                     Term("process_entity_id", p["entity_id"])))
    if p.get("process"):
        return All_((Term("event_category", "network"),
                     Term("process", p["process"])))
    return None


def _executions_by_user(p):
    if not p.get("user"):
        return None
    return All_((Term("event_category", "process"),
                 Term("event_action", "process-created"),
                 Term("user", p["user"])))


def _events_involving_ip(p):
    if not p.get("ip"):
        return None
    return Any_((Term("source_ip", p["ip"]), Term("dest_ip", p["ip"])))


def _dns_domain(p):
    return Term("domain", p["domain"]) if p.get("domain") else None


def _file_created_by_process(p):
    if p.get("entity_id"):
        return All_((Term("event_category", "file"),
                     Term("process_entity_id", p["entity_id"]),
                     Term("event_action", "file-created")))
    if p.get("process"):
        return All_((Term("event_category", "file"),
                     Term("process", p["process"]),
                     Term("event_action", "file-created")))
    return None


def _file_created_on_host(p):
    if not p.get("host"):
        return None
    return All_((Term("event_category", "file"), Term("host", p["host"]),
                 Term("event_action", "file-created")))


def _file_created_by_user(p):
    if not p.get("user"):
        return None
    return All_((Term("event_category", "file"), Term("user", p["user"]),
                 Term("event_action", "file-created")))


def _remote_terminal(p):
    if not p.get("host"):
        return None
    return All_((Term("host", p["host"]),
                 Any_((Term("logon_type", "remote_interactive"),
                       Term("dest_port", 3389)))))


def _shared_resources_by_user(p):
    if not p.get("user"):
        return None
    return All_((Terms("event_action", ("network-share-accessed",
                                        "network-share-object-checked")),
                 Term("user", p["user"])))


def _remote_admin(p):
    if not p.get("host"):
        return None
    return All_((Term("host", p["host"]),
                 Any_((Terms("event_action", ("network-share-accessed",
                                              "network-share-object-checked")),
                       Terms("dest_port", (135, 445, 5985, 5986))))))


def _ipc_channels(p):
    if not p.get("host"):
        return None
    return All_((Term("host", p["host"]),
                 Terms("event_action", ("pipe-created", "pipe-connected"))))


def _credential_store(p):
    if not p.get("host"):
        return None
    return All_((Term("host", p["host"]),
                 Terms("event_action", ("create-remote-thread", "process-accessed")),
                 Wildcard("target_process", "*lsass.exe")))


def _injection_on_host(p):
    if not p.get("host"):
        return None
    return All_((Term("host", p["host"]),
                 Terms("event_action", ("create-remote-thread", "process-accessed"))))


def _injection_by_process(p):
    base = [Terms("event_action", ("create-remote-thread", "process-accessed"))]
    if p.get("entity_id"):
        return All_(tuple(base + [Term("process_entity_id", p["entity_id"])]))
    if p.get("process"):
        return All_(tuple(base + [Term("process", p["process"])]))
    return None


PREDICATES = {
    "auth.logins_by_user": _logins_by_user,
    "auth.logins_user_in_commandline": _logins_by_user,
    "auth.failed_logins_user": _failed_logins_user,
    "auth.logins_from_source_ip": _logins_from_ip,
    "auth.session_activity": _session_activity,
    "auth.similar_pattern_other_users": _similar_failures,
    "auth.accounts_authenticated_to_host": _accounts_to_host,
    "host.activity_window": _host_window,
    "process.powershell_by_user": _ps_by_user,
    "process.powershell_on_host": _ps_on_host,
    "process.children_of_process": _children_of_process,
    "process.same_executable": _same_executable,
    "process.same_hash": _same_hash,
    "process.same_command_line_pattern": _cmdline_pattern,
    "process.network_by_process": _network_by_process,
    "process.executions_by_user": _executions_by_user,
    "network.events_involving_ip": _events_involving_ip,
    "network.dns_lookups_domain": _dns_domain,
    "file.created_by_process": _file_created_by_process,
    "file.created_on_host": _file_created_on_host,
    "file.created_by_user": _file_created_by_user,
    "access.remote_terminal_sessions": _remote_terminal,
    "access.shared_resources_by_user": _shared_resources_by_user,
    "lateral.remote_admin_activity": _remote_admin,
    "host.ipc_channels": _ipc_channels,
    "credential.store_access_on_host": _credential_store,
    "process.code_injection_on_host": _injection_on_host,
    "process.injection_by_process": _injection_by_process,
}


def predicate_for(intent_key: str, params: dict) -> Predicate | None:
    fn = PREDICATES.get(intent_key)
    if fn is None:
        return None
    return fn(dict(params))


def supported_intents(known_fields: Iterable[str],
                      *, extra: Iterable[str] = ()) -> frozenset[str]:
    """Intents a platform can express: those whose predicate (built with a
    fully-populated probe) references only fields in known_fields."""
    known = set(known_fields)
    probe = {"user": "u", "host": "h", "ip": "1.2.3.4", "hash": "abc",
             "domain": "d", "process": "p.exe", "entity_id": "{g}",
             "parent_entity_id": "{pg}", "pattern": "x"}
    out = set(extra)
    for key, fn in PREDICATES.items():
        pred = fn(probe)
        if pred is None:
            continue
        if fields_used(pred) <= known:
            out.add(key)
    return frozenset(out)
