"""
Query queue discipline: question identity, de-duplication and priority.

Redundancy had one root cause: coverage was tracked per (event, intent), so
twenty events on one host each produced their own "activity on host X" query.
The unit of identity here is the investigative QUESTION -- intent plus
normalized parameters -- checked across the whole investigation before any
query or pivot is created. Time windows are compared by overlap, not equality,
because events seconds apart produce windows that differ but ask the same thing.

Priority orders the ready queue so the analyst (and automation) works the
highest-value open question first, instead of creation order.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from ..models import Entity, InvestigationQuery, InvestigationQuestion

# Parameters that are display helpers, not part of the question.
_IGNORED_PARAMS = {"hash_short"}

# A new window this much covered by an existing query's window is a duplicate.
DUPLICATE_OVERLAP = 0.8
# Unexecuted duplicates are merged by widening the existing window, up to this
# multiple of the larger of the two windows (keeps queries bounded).
MAX_MERGED_WINDOW_FACTOR = 3.0


def fingerprint(intent_key: str, params: dict) -> str:
    norm = []
    for k in sorted(params or {}):
        if k in _IGNORED_PARAMS:
            continue
        v = params[k]
        if v is None or v == "":
            continue
        v = str(v).strip()
        if k not in ("pattern", "query"):
            v = v.lower()
        norm.append(f"{k}={v}")
    raw = intent_key + "|" + "&".join(norm)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:40]


def _aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def overlap_fraction(new_start, new_end, old_start, old_end) -> float:
    """Share of the NEW window already covered by the OLD window."""
    ns, ne, os_, oe = map(_aware, (new_start, new_end, old_start, old_end))
    if None in (ns, ne, os_, oe) or ne <= ns:
        return 0.0
    inter = (min(ne, oe) - max(ns, os_)).total_seconds()
    return max(0.0, inter) / (ne - ns).total_seconds()


def find_duplicate(db: Session, inv_id: str, fp: str, start, end
                   ) -> InvestigationQuery | None:
    """An existing, non-rejected query asking the same question over a window
    that covers (most of) the new one -- or an unexecuted one whose window can
    simply be widened to cover it."""
    candidates = (db.query(InvestigationQuery)
                  .filter(InvestigationQuery.investigation_id == inv_id,
                          InvestigationQuery.fingerprint == fp,
                          InvestigationQuery.status != "rejected")
                  .order_by(InvestigationQuery.created_at).all())
    for q in candidates:
        if overlap_fraction(start, end, q.time_range_start,
                            q.time_range_end) >= DUPLICATE_OVERLAP:
            return q
    for q in candidates:
        if q.executions:
            continue
        if _mergeable(q, start, end):
            return q
    return None


def _mergeable(q: InvestigationQuery, start, end) -> bool:
    s, e = _aware(start), _aware(end)
    qs, qe = _aware(q.time_range_start), _aware(q.time_range_end)
    if None in (s, e, qs, qe):
        return False
    span = max((qe - qs), (e - s)).total_seconds()
    merged = (max(qe, e) - min(qs, s)).total_seconds()
    return merged <= span * MAX_MERGED_WINDOW_FACTOR


def widen_window(q: InvestigationQuery, start, end) -> bool:
    """Widen an unexecuted query's window to cover [start, end]. Returns True
    when the window changed (the caller re-translates the query body)."""
    if q.executions:
        return False
    s, e = _aware(start), _aware(end)
    qs, qe = _aware(q.time_range_start), _aware(q.time_range_end)
    if None in (s, e, qs, qe):
        return False
    ns, ne = min(qs, s), max(qe, e)
    if (ns, ne) == (qs, qe):
        return False
    q.time_range_start, q.time_range_end = ns, ne
    return True


# ---------------------------------------------------------------------------
# which incident question an intent advances
# ---------------------------------------------------------------------------

INTENT_QUESTION = {
    "auth.failed_logins_user": "initial_access",
    "auth.logins_from_source_ip": "initial_access",
    "auth.similar_pattern_other_users": "initial_access",
    "process.parent_tree": "initial_access",
    "auth.logins_by_user": "scope_accounts",
    "auth.logins_user_in_commandline": "scope_accounts",
    "auth.accounts_authenticated_to_host": "scope_accounts",
    "auth.session_activity": "execution",
    "auth.session_by_logon_id": "execution",
    "process.executions_by_user": "execution",
    "process.powershell_by_user": "execution",
    "process.powershell_on_host": "execution",
    "process.children_of_process": "execution",
    "process.same_command_line_pattern": "execution",
    "file.created_by_process": "execution",
    "file.created_on_host": "execution",
    "file.created_by_user": "execution",
    "process.same_executable": "scope_hosts",
    "process.same_hash": "scope_hosts",
    "host.activity_window": "scope_hosts",
    "credential.store_access_on_host": "credential_access",
    "process.code_injection_on_host": "credential_access",
    "process.injection_by_process": "credential_access",
    "access.remote_terminal_sessions": "lateral_movement",
    "lateral.remote_admin_activity": "lateral_movement",
    "access.shared_resources_by_user": "lateral_movement",
    "lateral.hosts_accessed_by_user": "lateral_movement",
    "host.ipc_channels": "c2",
    "process.network_by_process": "c2",
    "network.events_involving_ip": "c2",
    "network.dns_lookups_domain": "c2",
    "persistence.services_on_host": "persistence",
    "persistence.scheduled_tasks_on_host": "persistence",
    "persistence.autorun_registry_on_host": "persistence",
    "persistence.wmi_on_host": "persistence",
    "persistence.accounts_created_on_host": "persistence",
}

# Base value of advancing each question (attack-path questions first).
_QUESTION_WEIGHT = {
    "persistence": 30, "credential_access": 30, "lateral_movement": 30,
    "c2": 28, "initial_access": 26, "execution": 22, "scope_hosts": 18,
    "scope_accounts": 18, "still_active": 18, "containment": 10,
}

# Broad intents return many rows and mostly context; precise ones answer.
_BROAD = {"host.activity_window", "auth.similar_pattern_other_users",
          "file.created_on_host", "auth.accounts_authenticated_to_host",
          "lateral.remote_admin_activity", "custom.query_string"}
_PRECISE_PARAMS = ("entity_id", "hash", "logon_id", "parent_entity_id")


def question_for(intent_key: str) -> str | None:
    return INTENT_QUESTION.get(intent_key)


def prioritize(db: Session, inv_id: str,
               queries: list[InvestigationQuery] | None = None) -> None:
    """Recompute priority (0..100) + reasons for unexecuted queries."""
    if queries is None:
        queries = (db.query(InvestigationQuery)
                   .filter(InvestigationQuery.investigation_id == inv_id,
                           InvestigationQuery.status.in_(("ready", "suggested")))
                   .all())
    if not queries:
        return
    status_by_key = {q.key: q.status for q in db.query(InvestigationQuestion)
                     .filter(InvestigationQuestion.investigation_id == inv_id)}
    scope = {(e.kind, e.value.lower()): e.scope_status
             for e in db.query(Entity).filter(Entity.investigation_id == inv_id)
             if e.scope_status in ("suspected", "compromised", "cleared")}

    for q in queries:
        score, reasons = 0.0, []
        qkey = q.question_key or question_for(q.intent_key)
        q.question_key = qkey
        if qkey:
            score += _QUESTION_WEIGHT.get(qkey, 15)
            st = status_by_key.get(qkey, "unknown")
            if st == "unknown":
                score += 15
                reasons.append(f"answers open question: {qkey.replace('_', ' ')}")
            elif st == "partial":
                score += 6
                reasons.append(f"question partly answered: {qkey.replace('_', ' ')}")
            else:
                score -= 20
                reasons.append(f"question already {st.replace('_', ' ')}")
        else:
            score += 12
        params = q.intent_params or {}
        if q.intent_key in _BROAD:
            score -= 10
            reasons.append("broad search (mostly context)")
        if any(params.get(k) for k in _PRECISE_PARAMS):
            score += 10
            reasons.append("precise pivot (exact process/hash/session key)")
        for ent in (q.entities or []):
            st = scope.get((ent.get("kind"), str(ent.get("value", "")).lower()))
            if st in ("compromised", "suspected"):
                score += 15
                reasons.append(f"{ent.get('kind')} {ent.get('value')} is {st}")
                break
            if st == "cleared":
                score -= 15
                reasons.append(f"{ent.get('kind')} {ent.get('value')} was cleared")
                break
        if q.duplicate_count:
            score += min(12, 3 * q.duplicate_count)
            reasons.append(f"{q.duplicate_count + 1} timeline events point here")
        if q.generation_scope == "manual":
            score += 25
            reasons.append("written by the analyst")
        q.priority = round(max(0.0, min(100.0, score)), 1)
        q.priority_reasons = reasons
