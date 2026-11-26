"""
Investigation exports: timeline CSV, written report (Markdown), and an IoC
package grouped by ROLE.

Everything is derived from CURATED evidence -- the main timeline -- plus the
analyst's case record (disposition, questions, scope board, containment
actions) and the query history. Raw query results that were never promoted to
the timeline are deliberately excluded.

IoCs are grouped by what the receiving team should do with them, not by type
alone: blocking the victim's own address or a stock Windows binary's hash is
harmful, so internal infrastructure and OS binaries are listed separately as
"context -- do not block" and never mixed into the block lists.
"""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import re
from collections import Counter
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from ..models import (ContainmentAction, Entity, Investigation,
                      InvestigationQuery, ProvenanceLink, TimelineEvent)
from . import casework

_SUSPICIOUS_CMD_TOKENS = ("-enc", "-encodedcommand", "downloadstring",
                          "frombase64", "invoke-expression", "iex ")

# Operating-system locations: binaries here are stock Windows unless the
# analyst has explicitly put them in scope (masquerading is then their call).
_OS_PATH = re.compile(r"^[a-z]:\\windows\\(system32|syswow64|winsxs|"
                      r"servicing|microsoft\.net)\\", re.IGNORECASE)


def _events(db: Session, inv_id: str) -> list[TimelineEvent]:
    return (db.query(TimelineEvent)
            .filter(TimelineEvent.investigation_id == inv_id)
            .order_by(TimelineEvent.timestamp)
            .all())


def _iso(dt: datetime | None) -> str:
    if not dt:
        return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


def ip_role(ip: str | None) -> str | None:
    """'external' for globally routable, 'internal' otherwise, None if not an IP."""
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    return "external" if addr.is_global else "internal"


def _is_os_binary(path: str | None) -> bool:
    return bool(path) and bool(_OS_PATH.match(path.strip('"')))


# ---------------------------------------------------------------------------
# timeline CSV
# ---------------------------------------------------------------------------

_CSV_COLUMNS = [
    "timestamp_utc", "key_event", "event_type", "event_action", "activity",
    "user", "user_domain", "host", "source_ip", "destination_ip",
    "destination_port", "process", "process_command_line", "parent_process",
    "target_process", "logon_type", "logon_id", "registry_path",
    "registry_value", "service_name", "task_name", "file_name", "file_path",
    "file_hash_sha256", "outcome", "source_system", "source_kind",
    "original_event_reference", "raw_sha256", "tags", "analyst_notes",
    "event_id",
]


def timeline_csv(db: Session, inv: Investigation) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(_CSV_COLUMNS)
    for e in _events(db, inv.id):
        writer.writerow([
            _iso(e.timestamp), "yes" if e.is_key else "", e.event_type or "",
            e.event_action or "", e.activity or "", e.user or "",
            e.user_domain or "", e.host or "", e.source_ip or "",
            e.destination_ip or "",
            e.destination_port if e.destination_port is not None else "",
            e.process or "", e.process_command_line or "",
            e.parent_process or "", e.target_process or "", e.logon_type or "",
            e.logon_id or "", e.registry_path or "", e.registry_value or "",
            e.service_name or "", e.task_name or "", e.file_name or "",
            e.file_path or "", e.file_hash_sha256 or "", e.outcome or "",
            e.source_system or "", e.source_kind,
            e.original_event_reference or "", raw_sha256(e),
            ";".join(e.tags or []), e.analyst_notes or "", e.event_id or "",
        ])
    return buf.getvalue()


def raw_sha256(e: TimelineEvent) -> str:
    return hashlib.sha256((e.raw_content or "").encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# IoC package by role
# ---------------------------------------------------------------------------

def _scope(db: Session, inv_id: str) -> dict[tuple[str, str], str]:
    return {(e.kind, e.value.lower()): e.scope_status or "unchecked"
            for e in db.query(Entity).filter(Entity.investigation_id == inv_id)}


def ioc_package(db: Session, inv: Investigation) -> list[tuple[str, str, list[str]]]:
    """(section title, guidance, lines) grouped by what to do with each."""
    events = _events(db, inv.id)
    scope = _scope(db, inv.id)

    def status(kind: str, value: str) -> str:
        return scope.get((kind, value.lower()), "unchecked")

    def tag(kind: str, value: str) -> str:
        st = status(kind, value)
        return f" **[{st}]**" if st in ("compromised", "suspected") else ""

    ext_ips: Counter = Counter()
    int_ips: Counter = Counter()
    domains: Counter = Counter()
    hashes: dict[str, str] = {}         # hash -> path/name it belongs to
    os_hashes: dict[str, str] = {}
    files: Counter = Counter()
    persistence: Counter = Counter()
    cmdlines: Counter = Counter()
    hosts: Counter = Counter()
    users: Counter = Counter()
    ttps: Counter = Counter()

    for e in events:
        for ip in (e.source_ip, e.destination_ip):
            role = ip_role(ip)
            if role == "external":
                ext_ips[ip] += 1
            elif role == "internal":
                int_ips[ip] += 1
        for d in (e.source_domain, e.destination_domain,
                  (e.network or {}).get("dns_question")):
            if d:
                domains[str(d).lower()] += 1
        path = e.process_executable or e.file_path or e.process or e.file_name or ""
        for h in (e.file_hash_sha256, e.file_hash_sha1, e.file_hash_md5):
            if h:
                target = os_hashes if (_is_os_binary(path) and
                                       status("hash", h) == "unchecked") else hashes
                target.setdefault(h.lower(), path)
                break
        if e.file_path and not _is_os_binary(e.file_path) and e.event_type == "file":
            files[e.file_path] += 1
        if e.service_name:
            persistence[f"service: {e.service_name}"
                        + (f" → {e.file_path}" if e.file_path else "")] += 1
        if e.task_name:
            persistence[f"scheduled task: {e.task_name}"] += 1
        if e.registry_path and (e.event_action or "").startswith("registry"):
            from .normalizer import _is_persistence_key
            if _is_persistence_key(e.registry_path):
                val = f" = {e.registry_value}" if e.registry_value else ""
                persistence[f"registry: {e.registry_path}{val}"] += 1
        cmd = (e.process_command_line or "").strip()
        if cmd and any(t in cmd.lower() for t in _SUSPICIOUS_CMD_TOKENS):
            cmdlines[cmd[:200] + ("…" if len(cmd) > 200 else "")] += 1
            ttps["Obfuscated/encoded PowerShell execution (T1059.001/T1027)"] += 1
        if e.host:
            hosts[e.host] += 1
        if e.user and not e.user.endswith("$"):
            users[e.user] += 1
        if e.event_type == "authentication" and ip_role(e.source_ip) == "external":
            ttps["Authentication from external address (T1078/T1133)"] += 1
        if e.target_process == "lsass.exe":
            ttps["Process access to LSASS (credential dumping, T1003.001)"] += 1
        if e.service_name:
            ttps["Service installation (T1543.003)"] += 1
        if (e.event_action or "").startswith("wmi-"):
            ttps["WMI event subscription (T1546.003)"] += 1
        if e.logon_type == "RemoteInteractive":
            ttps["Remote desktop logon (T1021.001)"] += 1
        for t in (e.tags or []):
            ttps[f"analyst tag: {t}"] += 1

    def counted(c: Counter, kind: str | None = None) -> list[str]:
        return [f"`{v}`{tag(kind, v) if kind else ''} — {n} event(s)"
                for v, n in c.most_common()]

    def hosts_lines(c: Counter, wanted: tuple[str, ...]) -> list[str]:
        return [f"`{h}` **[{status('host', h)}]** — {n} event(s)"
                for h, n in c.most_common() if status("host", h) in wanted]

    return [
        ("Block: external infrastructure",
         "Globally routable addresses and domains seen in curated evidence. "
         "Confirm each before blocking; scope-board status shown where set.",
         counted(ext_ips, "ip") + counted(domains, "domain")),
        ("Block / hunt: file hashes",
         "Hashes of non-OS binaries in curated evidence.",
         [f"`{h}`{tag('hash', h)} — {p or '?'}" for h, p in hashes.items()]),
        ("Remove: persistence artefacts",
         "Services, scheduled tasks and autorun entries to remove during "
         "eradication.", counted(persistence)),
        ("Hunt: files and command lines",
         "Dropped files and attacker command lines to sweep for estate-wide.",
         counted(files) + counted(cmdlines)),
        ("Scope: affected hosts",
         "Hosts the analyst marked compromised or suspected.",
         hosts_lines(hosts, ("compromised", "suspected"))),
        ("Scope: affected accounts",
         "Accounts the analyst marked compromised or suspected.",
         [f"`{u}` **[{status('user', u)}]** — {n} event(s)"
          for u, n in users.most_common()
          if status("user", u) in ("compromised", "suspected")]),
        ("Techniques observed", "Behaviours seen in curated evidence.",
         [f"{v} — {n} event(s)" for v, n in ttps.most_common()]),
        ("Context — do NOT block: internal addresses",
         "Private/internal addresses (victims and internal infrastructure). "
         "Blocking these would cut off your own systems.",
         counted(int_ips, "ip")),
        ("Context — do NOT block: operating-system binaries",
         "Hashes of binaries under C:\\Windows system directories. Blocking "
         "these breaks Windows; investigate masquerading separately.",
         [f"`{h}` — {p}" for h, p in os_hashes.items()]),
    ]


def iocs_markdown(db: Session, inv: Investigation) -> str:
    events = _events(db, inv.id)
    out = [f"# Indicators of Compromise — {inv.title}",
           "",
           f"Exported {_iso(datetime.now(timezone.utc))} from {len(events)} "
           f"curated timeline event(s). Disposition: **{inv.disposition}**, "
           f"severity **{inv.severity}**. Grouped by what to do with each "
           f"indicator; the last sections are context that must NOT be blocked.",
           ""]
    for title, guidance, lines in ioc_package(db, inv):
        out += [f"## {title}", "", f"_{guidance}_", ""]
        out += [f"- {line}" for line in lines] if lines else [
            "- _none in curated evidence_"]
        out.append("")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# written report (Markdown)
# ---------------------------------------------------------------------------

def report_markdown(db: Session, inv: Investigation) -> str:
    events = _events(db, inv.id)
    queries = (db.query(InvestigationQuery)
               .filter(InvestigationQuery.investigation_id == inv.id)
               .order_by(InvestigationQuery.created_at).all())
    questions = casework.questions(db, inv.id)
    scope = casework.scope(db, inv.id)
    actions = (db.query(ContainmentAction)
               .filter(ContainmentAction.investigation_id == inv.id)
               .order_by(ContainmentAction.created_at).all())
    automated_executions = {l.to_id for l in db.query(ProvenanceLink).filter(
        ProvenanceLink.investigation_id == inv.id,
        ProvenanceLink.to_type == "execution",
        ProvenanceLink.actor == "automation")}

    out: list[str] = [f"# Incident report — {inv.title}", ""]

    # ---- 1. assessment ----
    out += ["## 1. Assessment", ""]
    out += [
        f"- **Disposition:** {_label(inv.disposition)}",
        f"- **Severity:** {inv.severity} · **Confidence:** {inv.confidence or 'not set'}",
        f"- **Status:** {inv.status}" + (f" (closed {_iso(inv.closed_at)})"
                                          if inv.closed_at else ""),
        f"- **Malicious activity window:** {_iso(inv.first_malicious_at) or 'not set'}"
        f" → {_iso(inv.last_malicious_at) or 'not set'}",
        f"- **Root cause:** {_md(inv.root_cause) or '_not recorded_'}",
    ]
    if inv.hypothesis:
        out.append(f"- **Working hypothesis:** {_md(inv.hypothesis)}")
    if inv.description:
        out.append(f"- **Case description:** {_md(inv.description)}")
    out += [f"- **Report generated:** {_iso(datetime.now(timezone.utc))} · "
            f"{len(events)} curated event(s), {len(queries)} queries", ""]

    # ---- 2. incident questions ----
    out += ["## 2. Incident questions", "",
            "| Question | Status | Answer |", "|---|---|---|"]
    for q in questions:
        out.append(f"| {_md(q.text)} | {q.status.replace('_', ' ')} | "
                   f"{_md(q.answer) or '—'} |")
    out.append("")

    # ---- 3. scope ----
    out += ["## 3. Scope", ""]
    in_scope = [s for s in scope if s["scope_status"] in
                ("compromised", "suspected", "cleared")]
    if not in_scope:
        out += ["_No entities have been assessed on the scope board._", ""]
    else:
        out += ["| Status | Kind | Entity | Events | First seen | Last seen | Note |",
                "|---|---|---|---|---|---|---|"]
        for s in in_scope:
            out.append(f"| {s['scope_status']} | {s['kind']} | `{_md(s['value'])}` | "
                       f"{s['event_count']} | {_iso(_dt(s['first_seen']))} | "
                       f"{_iso(_dt(s['last_seen']))} | {_md(s['scope_note']) or '—'} |")
        unchecked = sum(1 for s in scope if s["scope_status"] == "unchecked")
        if unchecked:
            out.append(f"\n_{unchecked} further entities observed but not assessed._")
        out.append("")

    # ---- 4. narrative ----
    key = [e for e in events if e.is_key]
    out += ["## 4. Attack narrative (key events)", ""]
    if not key:
        out += ["_No key events marked. Mark the events that tell the story "
                "with ★ on the timeline; they become this narrative._", ""]
    for e in key:
        line = f"- **{_iso(e.timestamp)}** — {_md(e.activity or e.event_action or 'event')}"
        if e.analyst_notes:
            line += f"  \n  _Analyst:_ {_md(e.analyst_notes)}"
        out.append(line)
    out.append("")

    # ---- 5. containment ----
    out += ["## 5. Containment and eradication", ""]
    if not actions:
        out += ["_No containment actions recorded._", ""]
    else:
        out += ["| Action | Target | Status | Owner | Notes |", "|---|---|---|---|---|"]
        for a in actions:
            out.append(f"| {_label(a.kind)} | `{_md(a.target)}` | {a.status.replace('_', ' ')} | "
                       f"{_md(a.owner) or '—'} | {_md(a.notes) or '—'} |")
        out.append("")

    # ---- 6. open questions ----
    open_qs = [q for q in questions if q.status in ("unknown", "partial")]
    out += ["## 6. Open questions and gaps", ""]
    out += [f"- [{q.status}] {_md(q.text)}" for q in open_qs] or [
        "- _All incident questions answered or not applicable._"]
    gaps = []
    for q in queries:
        for x in q.executions:
            if x.completeness in ("truncated", "partial", "failed"):
                gaps.append(f"- {_md(q.title)}: search **{x.completeness}** "
                            f"({x.stored_results} of {x.total_hits or 0} hits held)")
    if gaps:
        out += ["", "Searches whose answer is incomplete (absence of evidence "
                    "there is NOT evidence of absence):", ""] + gaps[:30]
    out.append("")

    # ---- 7. investigative steps ----
    out += ["## 7. Investigative steps", ""]
    ran = [q for q in queries if q.executions]
    if not ran:
        out += ["_No queries have been executed._", ""]
    else:
        out += ["| Query | Run by | Hits | Completeness | Evaluation |",
                "|---|---|---|---|---|"]
        for q in ran:
            x = sorted(q.executions, key=lambda r: r.started_at.replace(tzinfo=None))[-1]
            who = "automation" if x.id in automated_executions else "analyst"
            ev = (f"{x.evaluation.relevance}: {_md(x.evaluation.summary)[:160]}"
                  if x.evaluation else "—")
            out.append(f"| {_md(q.title)} | {who} | "
                       f"{x.total_hits if x.total_hits is not None else '?'} | "
                       f"{x.completeness or x.status} | {ev} |")
        out.append("")

    # ---- 8. indicators ----
    out += ["## 8. Indicators (by role)", ""]
    for title, _guidance, lines in ioc_package(db, inv):
        out += [f"**{title}**", ""]
        out += [f"- {line}" for line in lines[:25]] or ["- _none_"]
        if len(lines) > 25:
            out.append(f"- _…and {len(lines) - 25} more (see the IoC export)_")
        out.append("")

    # ---- 9. full timeline + chain of custody ----
    out += ["## Appendix A — Curated timeline", ""]
    if not events:
        out += ["_The timeline is empty._", ""]
    else:
        out += ["| Time (UTC) | ★ | Activity | User | Host |", "|---|---|---|---|---|"]
        for e in events:
            out.append(f"| {_iso(e.timestamp)} | {'★' if e.is_key else ''} | "
                       f"{_md(e.activity or e.event_action or 'event')} | "
                       f"{e.user or '—'} | {(e.host or '—').split('.')[0]} |")
        out.append("")
    out += ["## Appendix B — Evidence chain of custody", "",
            "Each curated event's source reference and the SHA-256 of its "
            "preserved raw content (never modified after capture).", "",
            "| Time (UTC) | Source | Reference | Raw SHA-256 |", "|---|---|---|---|"]
    for e in events:
        src = e.source_kind + (f" (query {e.originating_query_id[:8]})"
                               if e.originating_query_id else "")
        out.append(f"| {_iso(e.timestamp)} | {src} | "
                   f"`{_md(e.original_event_reference or '—')}` | `{raw_sha256(e)}` |")
    out.append("")
    return "\n".join(out)


def _label(value: str | None) -> str:
    return (value or "").replace("_", " ")


def _dt(value: str | None):
    return datetime.fromisoformat(value) if value else None


def _md(text: str | None) -> str:
    """Minimal escaping for Markdown table/list cells."""
    return (text or "").replace("|", "\\|").replace("\n", " ").strip()
