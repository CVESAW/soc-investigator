import React from "react";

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
