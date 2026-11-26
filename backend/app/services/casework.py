"""
Case management: incident questions, the case brief given to the AI, the
close gate, the scope board and containment hand-off.

The unit of work in an investigation is the incident QUESTION (how did they
get in, what did they run, did they persist, where did they go), not the
query. Queries are evidence-gathering steps towards answering questions; the
case closes when the questions are answered and a disposition is recorded.

Everything here that records a conclusion is analyst-written. The AI only ever
reads the case brief (so it stops re-proposing what was already tried); it
never writes a question status, a scope status or a disposition.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..models import (ContainmentAction, Entity, EventEntity, Evaluation,
                     Investigation, InvestigationQuery, InvestigationQuestion,
                     QueryExecution, QueryResult, SuggestedPivot, TimelineEvent)
from . import queue

BUILTIN_QUESTIONS: list[tuple[str, str]] = [
    ("initial_access", "How did the attacker get in, and what was the first "
                       "malicious event?"),
    ("execution", "What did the attacker run (payloads, scripts, tools)?"),
    ("persistence", "Did the attacker establish persistence (services, "
                    "scheduled tasks, autoruns, WMI, new accounts)?"),
    ("credential_access", "Were credentials accessed or stolen?"),
    ("lateral_movement", "Did the attacker move to other hosts, and how?"),
    ("c2", "Is there command-and-control or exfiltration traffic, and to where?"),
    ("scope_hosts", "Which hosts are affected?"),
    ("scope_accounts", "Which accounts are compromised?"),
    ("still_active", "Is the attacker still active after the last known "
                     "malicious event?"),
    ("containment", "What must be contained, and has it been?"),
]

QUESTION_STATUSES = ("unknown", "partial", "answered", "not_applicable")
DISPOSITIONS = ("undetermined", "true_positive", "false_positive", "benign")
SEVERITIES = ("unknown", "low", "medium", "high", "critical")
CASE_STATUSES = ("open", "contained", "closed")
SCOPE_STATUSES = ("unchecked", "suspected", "compromised", "cleared")
ACTION_KINDS = ("isolate_host", "disable_account", "reset_credentials",
                "block_ip", "block_domain", "block_hash", "remove_persistence",
                "other")
ACTION_STATUSES = ("planned", "in_progress", "done", "not_needed")


# ---------------------------------------------------------------------------
# questions
# ---------------------------------------------------------------------------

def seed_questions(db: Session, inv_id: str) -> None:
    have = {k for (k,) in db.query(InvestigationQuestion.key)
            .filter(InvestigationQuestion.investigation_id == inv_id)}
    for i, (key, text) in enumerate(BUILTIN_QUESTIONS):
        if key not in have:
            db.add(InvestigationQuestion(investigation_id=inv_id, key=key,
                                         text=text, sort=i * 10, builtin=True))
    db.flush()


def questions(db: Session, inv_id: str) -> list[InvestigationQuestion]:
    seed_questions(db, inv_id)        # investigations created before this existed
    return (db.query(InvestigationQuestion)
            .filter(InvestigationQuestion.investigation_id == inv_id)
            .order_by(InvestigationQuestion.sort,
                      InvestigationQuestion.created_at).all())


def query_counts_by_question(db: Session, inv_id: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for q in (db.query(InvestigationQuery)
              .filter(InvestigationQuery.investigation_id == inv_id,
                      InvestigationQuery.status != "rejected")):
        key = q.question_key or queue.question_for(q.intent_key)
        if not key:
            continue
        c = out.setdefault(key, {"total": 0, "executed": 0, "ready": 0})
        c["total"] += 1
        if q.executions:
            c["executed"] += 1
        elif q.status == "ready":
            c["ready"] += 1
    return out


# ---------------------------------------------------------------------------
# case brief (what every AI call sees)
# ---------------------------------------------------------------------------

@dataclass
class CaseContext:
    """Structured case context handed to AI providers. `text` is the brief
    LLMs read; the sets let the rule engine apply the same knowledge."""
    text: str = ""
    run_fingerprints: set[str] = field(default_factory=set)
    dismissed_fingerprints: set[str] = field(default_factory=set)
    cleared_entities: set[tuple[str, str]] = field(default_factory=set)
    incident_start: datetime | None = None
    incident_end: datetime | None = None


_BRIEF_EVENTS = 25
_BRIEF_QUERIES = 30


def case_context(db: Session, inv_id: str) -> CaseContext:
    inv = db.get(Investigation, inv_id)
    if inv is None:
        return CaseContext()
    ctx = CaseContext()
    lines: list[str] = [f"CASE: {inv.title}"]
    if inv.description:
        lines.append(f"Description: {_one(inv.description, 400)}")
    if inv.hypothesis:
        lines.append(f"Analyst hypothesis: {_one(inv.hypothesis, 400)}")
    lines.append(f"Disposition: {inv.disposition} · severity {inv.severity} · "
                 f"status {inv.status}")

    qs = questions(db, inv_id)
    lines.append("Incident questions:")
    for q in qs:
        ans = f" — {_one(q.answer, 160)}" if q.answer else ""
        lines.append(f"  [{q.status}] {q.text}{ans}")

    ents = (db.query(Entity).filter(Entity.investigation_id == inv_id,
                                    Entity.scope_status != "unchecked").all())
    if ents:
        lines.append("Scope board (analyst-set):")
        for status in ("compromised", "suspected", "cleared"):
            vals = [f"{e.kind}:{e.value}" for e in ents if e.scope_status == status]
            if vals:
                lines.append(f"  {status}: " + ", ".join(vals[:20]))
        ctx.cleared_entities = {(e.kind, e.value.lower()) for e in ents
                                if e.scope_status == "cleared"}

    events = (db.query(TimelineEvent)
              .filter(TimelineEvent.investigation_id == inv_id)
              .order_by(TimelineEvent.timestamp).all())
    if events:
        ctx.incident_start = _aware(events[0].timestamp)
        ctx.incident_end = _aware(events[-1].timestamp)
        key = [e for e in events if e.is_key]
        rest = [e for e in events if not e.is_key]
        picked = key + rest[-max(0, _BRIEF_EVENTS - len(key)):]
        picked.sort(key=lambda e: _aware(e.timestamp))
        lines.append(f"Timeline ({len(events)} events; showing {len(picked)}, "
                     f"★ = analyst key event):")
        for e in picked:
            star = "★ " if e.is_key else ""
            note = f"  [analyst: {_one(e.analyst_notes, 120)}]" if e.analyst_notes else ""
            lines.append(f"  {star}{_ts(e.timestamp)} {_one(e.activity or e.event_action or 'event', 140)}{note}")
    if inv.first_malicious_at or inv.last_malicious_at:
        lines.append(f"Malicious window (analyst): {_ts(inv.first_malicious_at)} → "
                     f"{_ts(inv.last_malicious_at)}")
        ctx.incident_start = _aware(inv.first_malicious_at) or ctx.incident_start
        ctx.incident_end = _aware(inv.last_malicious_at) or ctx.incident_end

    ran = (db.query(InvestigationQuery)
           .filter(InvestigationQuery.investigation_id == inv_id,
                   InvestigationQuery.status != "rejected")
           .order_by(InvestigationQuery.created_at.desc()).all())
    executed = [q for q in ran if q.executions]
    for q in ran:
        ctx.run_fingerprints.add(q.fingerprint or queue.fingerprint(
            q.intent_key, q.intent_params or {}))
    if executed:
        lines.append("Queries already run (do NOT propose these again):")
        for q in executed[:_BRIEF_QUERIES]:
            ex = sorted(q.executions, key=lambda x: x.started_at.replace(tzinfo=None))[-1]
            hits = ex.total_hits if ex.total_hits is not None else "?"
            lines.append(f"  - {q.intent_key}({_params(q.intent_params)}) → "
                         f"{hits} hits, {ex.completeness or ex.status}")
    pending = [q for q in ran if not q.executions]
    if pending:
        lines.append(f"Queries already queued, not yet run: {len(pending)} "
                     f"(also do not re-propose)")

    dismissed = (db.query(SuggestedPivot)
                 .join(Evaluation, Evaluation.id == SuggestedPivot.evaluation_id)
                 .join(QueryExecution, QueryExecution.id == Evaluation.execution_id)
                 .join(InvestigationQuery,
                       InvestigationQuery.id == QueryExecution.query_id)
                 .filter(InvestigationQuery.investigation_id == inv_id,
                         SuggestedPivot.status == "dismissed").all())
    if dismissed:
        lines.append("Pivots the analyst dismissed (angles judged not useful):")
        for p in dismissed[:15]:
            lines.append(f"  - {p.intent_key}({_params(p.intent_params)})")
        ctx.dismissed_fingerprints = {queue.fingerprint(p.intent_key,
                                                        p.intent_params or {})
                                      for p in dismissed}

    overrides = (db.query(QueryResult)
                 .join(QueryExecution, QueryExecution.id == QueryResult.execution_id)
                 .join(InvestigationQuery,
                       InvestigationQuery.id == QueryExecution.query_id)
                 .filter(InvestigationQuery.investigation_id == inv_id,
                         QueryResult.verdict == "irrelevant",
                         QueryResult.added_event_id.is_(None)).count())
    if overrides:
        lines.append(f"Result rows judged irrelevant so far: {overrides}")

    ctx.text = "\n".join(lines)[:8000]
    return ctx


def _params(params: dict | None) -> str:
    return ", ".join(f"{k}={v}" for k, v in sorted((params or {}).items())
                     if k != "hash_short" and v not in (None, ""))


def _one(text: str | None, n: int) -> str:
    t = " ".join((text or "").split())
    return t if len(t) <= n else t[:n - 1] + "…"


def _aware(dt):
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _ts(dt) -> str:
    dt = _aware(dt)
    return dt.strftime("%Y-%m-%d %H:%M:%SZ") if dt else "?"


# ---------------------------------------------------------------------------
# disposition + close gate
# ---------------------------------------------------------------------------

def close_check(db: Session, inv: Investigation) -> list[str]:
    """Reasons the case cannot be closed yet (empty list = ok to close)."""
    unmet: list[str] = []
    if inv.disposition == "undetermined":
        unmet.append("record a disposition (true positive, false positive or benign)")
    if not (inv.root_cause or "").strip():
        unmet.append("record the root cause (or why the activity is benign)")
    if inv.disposition == "true_positive":
        if inv.severity == "unknown":
            unmet.append("set the severity")
        if not inv.first_malicious_at:
            unmet.append("record when malicious activity started")
        open_qs = [q for q in questions(db, inv.id) if q.status == "unknown"]
        if open_qs:
            unmet.append(f"{len(open_qs)} incident question(s) still unknown "
                         f"(answer them or mark not applicable)")
        pending = (db.query(ContainmentAction)
                   .filter(ContainmentAction.investigation_id == inv.id,
                           ContainmentAction.status.in_(("planned", "in_progress")))
                   .count())
        if pending:
            unmet.append(f"{pending} containment action(s) not done")
    return unmet


# ---------------------------------------------------------------------------
# scope board
# ---------------------------------------------------------------------------

def scope(db: Session, inv_id: str) -> list[dict]:
    rows = (db.query(Entity,
                     func.count(EventEntity.id),
                     func.min(TimelineEvent.timestamp),
                     func.max(TimelineEvent.timestamp))
            .outerjoin(EventEntity, EventEntity.entity_id == Entity.id)
            .outerjoin(TimelineEvent, TimelineEvent.id == EventEntity.event_id)
            .filter(Entity.investigation_id == inv_id)
            .group_by(Entity.id).all())
    out = [scope_entity(e, n, first, last) for e, n, first, last in rows]
    order = {s: i for i, s in enumerate(("compromised", "suspected",
                                         "unchecked", "cleared"))}
    out.sort(key=lambda d: (order.get(d["scope_status"], 9), d["kind"],
                            -d["event_count"], d["value"]))
    return out


def scope_entity(e: Entity, n: int = 0, first=None, last=None) -> dict:
    return {"id": e.id, "kind": e.kind, "value": e.value,
            "scope_status": e.scope_status or "unchecked",
            "scope_note": e.scope_note or "",
            "event_count": int(n or 0),
            "first_seen": _aware(first).isoformat() if first else None,
            "last_seen": _aware(last).isoformat() if last else None}


# ---------------------------------------------------------------------------
# containment hand-off
# ---------------------------------------------------------------------------

_SUGGEST = {
    "host": [("isolate_host", "isolate the host from the network")],
    "user": [("disable_account", "disable the account"),
             ("reset_credentials", "reset credentials and revoke sessions")],
    "ip": [("block_ip", "block at the perimeter")],
    "domain": [("block_domain", "block / sinkhole the domain")],
    "hash": [("block_hash", "block the file hash in EDR")],
    "registry": [("remove_persistence", "remove the autorun / service entry")],
    "service": [("remove_persistence", "remove the malicious service")],
}


def suggest_actions(db: Session, inv_id: str) -> int:
    """Create planned actions for compromised scope entities (idempotent)."""
    have = {(a.kind, a.target) for a in db.query(ContainmentAction)
            .filter(ContainmentAction.investigation_id == inv_id)}
    added = 0
    for e in (db.query(Entity)
              .filter(Entity.investigation_id == inv_id,
                      Entity.scope_status == "compromised")):
        for kind, note in _SUGGEST.get(e.kind, []):
            if e.kind == "ip" and not is_external_ip(e.value):
                kind, note = "isolate_host", "internal address: isolate the host using it"
            if (kind, e.value) in have:
                continue
            db.add(ContainmentAction(investigation_id=inv_id, kind=kind,
                                     target=e.value, notes=note))
            have.add((kind, e.value))
            added += 1
    db.commit()
    return added


def is_external_ip(ip: str | None) -> bool:
    import ipaddress
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return False
    return addr.is_global
