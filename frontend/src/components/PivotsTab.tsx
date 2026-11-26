import React, { useCallback, useEffect, useState } from "react";
import { api } from "../api/client";
import type { Pivot } from "../api/types";
import { Column, DataTable, selectColumn, useRowSelection } from "./DataTable";
import { Spinner, bulkSummary } from "./ui";

// Dock tab: the pivot inbox. Every suggested pivot across all evaluations in
// one table, so they can be triaged in bulk instead of card by card.

interface Props {
  investigationId: string;
  /** Changes whenever queries change, which is when new pivots can appear. */
  refreshKey: unknown;
  onQueriesChanged: () => void;
  notify: (msg: string, error?: boolean) => void;
  guard: <T>(fn: () => Promise<T>) => Promise<T | undefined>;
}

export function PivotsTab({ investigationId, refreshKey, onQueriesChanged, notify, guard }: Props) {
  const [pivots, setPivots] = useState<Pivot[] | null>(null);
  const [busy, setBusy] = useState<"accept" | "dismiss" | null>(null);
  const sel = useRowSelection(pivots || [], (p) => p.id);

  const load = useCallback(() => {
    guard(() => api.listPivots(investigationId, "suggested")).then((p) => p && setPivots(p));
  }, [investigationId, guard]);

  useEffect(() => { load(); }, [load, refreshKey]);

  const bulk = async (action: "accept" | "dismiss") => {
    const ids = Array.from(sel.picked);
    if (!ids.length) return;
    setBusy(action);
    const r = await guard(() => api.bulkPivots(ids, action));
    setBusy(null);
    if (!r) return;
    notify(bulkSummary(action === "accept" ? "Accepted (query created)" : "Dismissed", r.results),
      r.results.some((x) => !x.ok));
    sel.clear();
    load();
    onQueriesChanged();
  };

  const columns: Column<Pivot>[] = [
    selectColumn(sel, (p) => p.id),
    { key: "label", label: "Pivot", width: 260, title: (p) => `${p.label}\n\n${p.reason}` },
    { key: "intent_key", label: "Intent", width: 150, mono: true },
    {
      key: "entities", label: "Entities", width: 240, mono: true,
      sortValue: (p) => p.entities.map((e) => e.value).join(","),
      render: (p) => p.entities.map((e) => `${e.kind}:${e.value}`).join("  "),
      title: (p) => p.entities.map((e) => `${e.kind}: ${e.value}`).join("\n") || undefined,
    },
    { key: "source_query_title", label: "Source query", width: 220 },
    { key: "reason", label: "Reason", width: 300 },
  ];

  if (!pivots)
    return <div className="empty hint" style={{ flex: 1 }}><Spinner /> loading pivots…</div>;

  return (
    <div className="results-pane">
      <div className="results-toolbar">
        <span className="count">{pivots.length} suggested pivot{pivots.length === 1 ? "" : "s"}</span>
        {sel.picked.size > 0 && (
          <>
            <span className="badge">{sel.picked.size} selected</span>
            <button className="primary sm" disabled={!!busy} onClick={() => bulk("accept")}
              title="Create a suggested query from each selected pivot (does NOT execute them)">
              {busy === "accept" ? <Spinner /> : "→"} Accept
            </button>
            <button className="sm" disabled={!!busy} onClick={() => bulk("dismiss")}>
              {busy === "dismiss" ? <Spinner /> : "✕"} Dismiss
            </button>
            <button className="ghost sm" onClick={sel.clear}>clear</button>
          </>
        )}
        <div className="spacer" style={{ flex: 1 }} />
        <button className="ghost sm" onClick={load} title="Reload">↻</button>
      </div>
      <DataTable
        columns={columns}
        rows={pivots}
        rowKey={(p) => p.id}
        onRowClick={(p) => sel.toggle(p.id)}
        rowClassName={(p) => (sel.picked.has(p.id) ? "picked" : "")}
        empty="No pivots awaiting a decision. Evaluations suggest new ones as results come in."
      />
    </div>
  );
}
