import React from "react";
import type { ExecutionBrief } from "../api/types";

export function Badge({ kind, children }: { kind?: string; children: React.ReactNode }) {
  return <span className={`badge ${kind || ""}`}>{children}</span>;
}

export function EntityChip({ kind, value }: { kind: string; value: string }) {
  return (
    <span className={`chip ${kind}`} title={`${kind}: ${value}`}>
      <span className="k">{kind}</span>
      {truncate(value, 40)}
    </span>
  );
}

export function Spinner() {
  return <span className="spin" />;
}

export function truncate(s: string | null | undefined, n: number): string {
  if (!s) return "";
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
}

export function fmtTime(iso: string | null | undefined): { date: string; time: string } {
  if (!iso) return { date: "—", time: "" };
  const d = new Date(iso);
  if (isNaN(d.getTime())) return { date: iso, time: "" };
  const pad = (n: number) => String(n).padStart(2, "0");
  return {
    date: `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`,
    time: `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}Z`,
  };
}

export function categoryBadge(type: string | null): React.ReactNode {
  if (!type) return <span className="badge low">event</span>;
  const map: Record<string, string> = {
    authentication: "medium", process: "high", network: "good",
    file: "low", registry: "low", session: "medium", iam: "medium",
  };
  return <span className={`badge ${map[type] || "low"}`}>{type}</span>;
}

export function outcomeBadge(outcome: string | null): React.ReactNode {
  if (!outcome) return null;
  return <span className={`badge ${outcome === "failure" ? "bad" : "good"}`}>{outcome}</span>;
}

export function statusBadge(status: string): React.ReactNode {
  const map: Record<string, string> = {
    ready: "", suggested: "", running: "medium", complete: "good",
    evaluation_pending: "medium", evaluated: "good", failed: "bad",
    rejected: "bad",
  };
  const label = status.replace(/_/g, " ");
  return <span className={`badge status ${map[status] ?? ""}`}>{label}</span>;
}

/** The "send this panel to its own browser window" affordance. Kept identical
 *  everywhere so it reads as one gesture rather than three separate buttons. */
export function PopOutButton(
  { onClick, title }: { onClick: () => void; title: string },
) {
  return (
    <button
      className="ghost pop-btn"
      title={title}
      onClick={(e) => { e.stopPropagation(); onClick(); }}
    >
      ⧉
    </button>
  );
}

/** Stand-in shown where a panel used to be while it lives in another window. */
export function DetachedPanel(
  { label, hint, onBringBack }:
  { label: string; hint?: string; onBringBack: () => void },
) {
  return (
    <div className="empty popped-placeholder" style={{ flex: 1 }}>
      <div className="big">⧉</div>
      <div>{label} is open in a separate window.</div>
      <div className="hint" style={{ marginTop: 6 }}>
        {hint ? hint + " " : ""}Close that window to dock it again, or:
      </div>
      <div style={{ marginTop: 12 }}>
        <button onClick={onBringBack}>↩ Bring it back here</button>
      </div>
    </div>
  );
}

/** Hit count + how complete the search was. Truncated / partial / failed read
 *  as warnings; "empty" is a real negative, never confused with a failure. */
export function CompletenessBadge(
  { exec, compact }: { exec: ExecutionBrief; compact?: boolean },
) {
  const hits = (exec.total_hits ?? 0).toLocaleString() + (exec.total_is_exact ? "" : "+");
  const note = exec.completeness_note || undefined;
  switch (exec.completeness) {
    case "empty":
      return <span className="badge low" title={note}>0 hits{compact ? "" : " — complete search"}</span>;
    case "truncated":
      return <span className="badge medium" title={note}>
        ⚠ {hits} hits{compact ? "" : ` — truncated (${exec.stored_results.toLocaleString()} stored)`}
      </span>;
    case "partial":
      return <span className="badge medium" title={note}>⚠ {hits}{compact ? "" : " hits"} — partial</span>;
    case "failed":
      return <span className="badge bad" title={note || exec.error || undefined}>⚠ search failed</span>;
    case "complete":
      return <span className="badge good" title={note}>{hits} hits{compact ? "" : " — complete"}</span>;
    default:
      // Older executions without a completeness verdict.
      return <span className="badge" title={note}>{hits} hits</span>;
  }
}

/** A DataTable needs a height-bounded scroll parent; this sizes one to its rows
 *  (capped) so small tables can sit inline inside scrolling panels. */
export function MiniTable(
  { rows, max = 8, children }: { rows: number; max?: number; children: React.ReactNode },
) {
  const h = 30 + Math.max(1, Math.min(rows, max)) * 28 + 2;
  return <div className="mini-table" style={{ height: h }}>{children}</div>;
}

const DISPOSITION_KIND: Record<string, string> = {
  undetermined: "", true_positive: "bad", false_positive: "good", benign: "good",
};
const SEVERITY_KIND: Record<string, string> = {
  unknown: "", low: "low", medium: "medium", high: "high", critical: "bad",
};
const CASE_STATUS_KIND: Record<string, string> = { open: "", contained: "medium", closed: "good" };

export function dispositionBadge(d: string | undefined): React.ReactNode {
  if (!d) return null;
  return <span className={`badge ${DISPOSITION_KIND[d] ?? ""}`} title="Disposition">{d.replace(/_/g, " ")}</span>;
}
export function severityBadge(s: string | undefined): React.ReactNode {
  if (!s) return null;
  return <span className={`badge ${SEVERITY_KIND[s] ?? ""}`} title="Severity">sev: {s}</span>;
}
export function caseStatusBadge(s: string | undefined): React.ReactNode {
  if (!s) return null;
  return <span className={`badge ${CASE_STATUS_KIND[s] ?? ""}`} title="Case status">{s}</span>;
}

/** One-line toast text for a bulk endpoint's per-item results. */
export function bulkSummary(verb: string, results: { ok: boolean; error?: string }[]): string {
  const ok = results.filter((r) => r.ok).length;
  const failed = results.filter((r) => !r.ok);
  let msg = `${verb} ${ok}/${results.length}.`;
  if (failed.length) msg += ` ${failed.length} failed: ${failed[0].error || "error"}` +
    (failed.length > 1 ? ` (+${failed.length - 1} more)` : "");
  return msg;
}

/** ISO -> "YYYY-MM-DD HH:MM:SSZ" for single-line table cells. */
export function fmtStamp(iso: string | null | undefined): string {
  if (!iso) return "";
  const t = fmtTime(iso);
  return `${t.date} ${t.time}`;
}
