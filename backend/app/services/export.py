"""
Investigation exports: timeline CSV, written report (Markdown), and an IoC
list grouped by type in Pyramid of Pain order.

Everything is derived from CURATED evidence -- the main timeline -- plus the
query/evaluation history for the report. Raw query results that were never
promoted to the timeline are deliberately excluded: the timeline is the
analyst's vetted picture of the incident.
"""

from __future__ import annotations

import csv
import io
from collections import Counter
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from ..models import (Entity, Investigation, InvestigationQuery, TimelineEvent)

_PRIVATE_PREFIXES = ("10.", "172.16.", "172.17.", "172.18.", "172.19.",
                     "172.2", "172.30.", "172.31.", "192.168.", "127.",
                     "169.254.", "fe80", "::1")

_SUSPICIOUS_CMD_TOKENS = ("-enc", "-encodedcommand", "downloadstring",
                          "frombase64", "invoke-expression", "iex")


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


def _is_external(ip: str | None) -> bool:
    return bool(ip) and not ip.startswith(_PRIVATE_PREFIXES)


# ---------------------------------------------------------------------------
# timeline CSV
# ---------------------------------------------------------------------------

_CSV_COLUMNS = [
    "timestamp_utc", "event_type", "event_action", "activity", "user",
    "user_domain", "host", "source_ip", "destination_ip", "destination_port",
    "process", "process_command_line", "parent_process", "file_name",
    "file_path", "file_hash_sha256", "outcome", "source_system", "source_kind",
    "tags", "analyst_notes", "event_id",
]


def timeline_csv(db: Session, inv: Investigation) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(_CSV_COLUMNS)
    for e in _events(db, inv.id):
        writer.writerow([
            _iso(e.timestamp), e.event_type or "", e.event_action or "",
            e.activity or "", e.user or "", e.user_domain or "", e.host or "",
            e.source_ip or "", e.destination_ip or "",
            e.destination_port if e.destination_port is not None else "",
            e.process or "", e.process_command_line or "",
            e.parent_process or "", e.file_name or "", e.file_path or "",
            e.file_hash_sha256 or "", e.outcome or "", e.source_system or "",
            e.source_kind, ";".join(e.tags or []), e.analyst_notes or "",
            e.event_id or "",
        ])
    return buf.getvalue()


# ---------------------------------------------------------------------------
# IoC extraction (shared by the IoC export and the report appendix)
# ---------------------------------------------------------------------------

def _collect_iocs(events: list[TimelineEvent]) -> dict[str, Counter]:
    hashes: Counter = Counter()
    ips: Counter = Counter()
    domains: Counter = Counter()
    artifacts: Counter = Counter()     # file paths/names, command lines
    tools: Counter = Counter()         # executables / process names
    ttps: Counter = Counter()          # analyst tags + detected behaviours

    for e in events:
        for h in (e.file_hash_sha256, e.file_hash_sha1, e.file_hash_md5):
            if h:
                hashes[h.lower()] += 1
        for ip in (e.source_ip, e.destination_ip):
            if ip:
                ips[ip] += 1
        for d in (e.source_domain, e.destination_domain,
                  (e.network or {}).get("dns_question")):
            if d:
                domains[str(d).lower()] += 1
        if e.file_path:
            artifacts[e.file_path] += 1
        elif e.file_name:
            artifacts[e.file_name] += 1
        if e.process_command_line:
            cmd = e.process_command_line.strip()
            artifacts[cmd[:160] + ("…" if len(cmd) > 160 else "")] += 1
        if e.process_executable:
            tools[e.process_executable] += 1
        elif e.process:
            tools[e.process] += 1
        for tag in (e.tags or []):
            ttps[f"tag: {tag}"] += 1
        cmd_low = (e.process_command_line or "").lower()
        if any(t in cmd_low for t in _SUSPICIOUS_CMD_TOKENS):
            ttps["Obfuscated/encoded PowerShell execution (T1059.001/T1027)"] += 1
        if e.event_type == "authentication" and _is_external(e.source_ip):
            ttps["Authentication from external address (initial/remote access)"] += 1

    return {"hashes": hashes, "ips": ips, "domains": domains,
            "artifacts": artifacts, "tools": tools, "ttps": ttps}


def _ioc_sections(events: list[TimelineEvent]) -> list[tuple[str, str, list[str]]]:
    """(tier title, pain level, lines) in Pyramid of Pain order, top down."""
    iocs = _collect_iocs(events)

    def lines(counter: Counter, annotate=None) -> list[str]:
        out = []
        for value, n in counter.most_common():
            note = annotate(value) if annotate else ""
            out.append(f"`{value}`{note} — {n} event(s)")
        return out

    ip_note = (lambda ip: " *(external)*" if _is_external(ip) else " *(internal)*")
    return [
        ("TTPs", "tough",
         [f"{v} — {n} event(s)" for v, n in iocs["ttps"].most_common()]),
        ("Tools", "challenging", lines(iocs["tools"])),
        ("Network / host artifacts", "annoying", lines(iocs["artifacts"])),
        ("Domain names", "simple", lines(iocs["domains"])),
        ("IP addresses", "easy", lines(iocs["ips"], ip_note)),
        ("Hash values", "trivial", lines(iocs["hashes"])),
    ]


def iocs_markdown(db: Session, inv: Investigation) -> str:
    events = _events(db, inv.id)
    out = [f"# Indicators of Compromise — {inv.title}",
           "",
           f"Exported {_iso(datetime.now(timezone.utc))} from {len(events)} "
           f"curated timeline event(s). Ordered by the Pyramid of Pain, "
           f"hardest for the adversary to change first.",
           ""]
    for title, pain, lines in _ioc_sections(events):
        out.append(f"## {title}  *(pain to adversary: {pain})*")
        out.append("")
        if lines:
            out.extend(f"- {line}" for line in lines)
        else:
            out.append("- _none observed in curated evidence_")
        out.append("")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# written report (Markdown)
# ---------------------------------------------------------------------------

def report_markdown(db: Session, inv: Investigation) -> str:
    events = _events(db, inv.id)
    queries = (db.query(InvestigationQuery)
               .filter(InvestigationQuery.investigation_id == inv.id)
               .order_by(InvestigationQuery.created_at)
               .all())
    entities = (db.query(Entity)
                .filter(Entity.investigation_id == inv.id)
                .order_by(Entity.kind, Entity.value)
                .all())

    out: list[str] = [f"# Investigation report — {inv.title}", ""]
    if inv.description:
        out += [inv.description, ""]
    out += [
        f"- **Status:** {inv.status}",
        f"- **Opened:** {_iso(inv.created_at)}",
        f"- **Last updated:** {_iso(inv.updated_at)}",
        f"- **Report generated:** {_iso(datetime.now(timezone.utc))}",
        f"- **Curated timeline events:** {len(events)}",
        f"- **Queries:** {len(queries)} "
        f"({sum(1 for q in queries if q.status == 'evaluated')} evaluated, "
        f"{sum(1 for q in queries if q.status == 'rejected')} rejected)",
        "",
    ]

    if events:
        first, last = events[0].timestamp, events[-1].timestamp
        out += [f"Evidence spans **{_iso(first)}** to **{_iso(last)}**.", ""]

    # ---- entities ----
    if entities:
        out += ["## Implicated entities", ""]
        by_kind: dict[str, list[str]] = {}
        for ent in entities:
            by_kind.setdefault(ent.kind, []).append(ent.value)
        for kind in sorted(by_kind):
            out.append(f"- **{kind}:** " + ", ".join(
                f"`{v}`" for v in by_kind[kind]))
        out.append("")

    # ---- timeline narrative ----
    out += ["## Timeline of events", ""]
    if not events:
        out += ["_The timeline is empty._", ""]
    else:
        out += ["| Time (UTC) | Type | Activity | User | Host | Outcome |",
                "|---|---|---|---|---|---|"]
        for e in events:
            out.append("| {} | {} | {} | {} | {} | {} |".format(
                _iso(e.timestamp), e.event_type or "—",
                _md(e.activity or e.event_action or "event"),
                e.user or "—", (e.host or "—").split(".")[0], e.outcome or "—"))
        out.append("")
        noted = [e for e in events if e.analyst_notes]
        if noted:
            out += ["### Analyst notes", ""]
            for e in noted:
                out.append(f"- **{_iso(e.timestamp)} — "
                           f"{_md(e.activity or e.event_action or 'event')}:** "
                           f"{_md(e.analyst_notes)}")
            out.append("")

    # ---- investigative steps ----
    out += ["## Investigative steps (queries)", ""]
    ran = [q for q in queries if q.executions]
    if not ran:
        out += ["_No queries have been executed yet._", ""]
    for q in ran:
        last_exec = sorted(q.executions, key=lambda x: x.started_at)[-1]
        hits = last_exec.total_hits if last_exec.total_hits is not None else "?"
        out.append(f"### {_md(q.title)}")
        out.append("")
        out.append(f"- **Status:** {q.status} · **Hits:** {hits} · "
                   f"**Source:** {q.generated_by} ({q.generation_scope})")
        out.append(f"- **Objective:** {_md(q.objective)}")
        if last_exec.evaluation is not None:
            ev = last_exec.evaluation
            out.append(f"- **Evaluation ({ev.relevance} relevance):** "
                       f"{_md(ev.summary)}")
        out.append("")

    # ---- IoC appendix ----
    out += ["## Appendix — Indicators of Compromise (Pyramid of Pain order)", ""]
    for title, pain, lines in _ioc_sections(events):
        out.append(f"**{title}** *({pain})*")
        out.append("")
        if lines:
            out.extend(f"- {line}" for line in lines[:25])
            if len(lines) > 25:
                out.append(f"- _…and {len(lines) - 25} more (see the IoC export)_")
        else:
            out.append("- _none observed_")
        out.append("")

    return "\n".join(out)


def _md(text: str) -> str:
    """Minimal escaping for Markdown table/list cells."""
    return (text or "").replace("|", "\\|").replace("\n", " ").strip()
