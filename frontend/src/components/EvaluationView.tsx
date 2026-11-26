import React, { useEffect, useState } from "react";
import { api } from "../api/client";
import type { Evaluation, KeyFinding, Pivot, RecommendedEvidence } from "../api/types";
import { MiniTable, Spinner, fmtStamp } from "./ui";
import { Column, DataTable } from "./DataTable";

interface Props {
  executionId: string;
  evaluation: Evaluation | null;
  onLoaded: (e: Evaluation) => void;
  onOpenResults: () => void;
  guard: <T>(fn: () => Promise<T>) => Promise<T | undefined>;
  notify: (msg: string, error?: boolean) => void;
  onQueriesChanged: () => void;
}

const FINDING_COLUMNS: Column<KeyFinding>[] = [
  { key: "kind", label: "Kind", width: 90 },
  { key: "value", label: "Value", width: 170, mono: true },
  { key: "detail", label: "Detail", width: 240 },
];

export function EvaluationView({ executionId, evaluation: ext, onLoaded, onOpenResults, guard, notify, onQueriesChanged }: Props) {
  const [local, setLocal] = useState<Evaluation | null>(null);
  const evaluation = ext || local;
  const [accepting, setAccepting] = useState<string | null>(null);

  useEffect(() => {
    if (!ext) {
      guard(() => api.getEvaluation(executionId)).then((e) => { if (e) { setLocal(e); onLoaded(e); } });
    }
    // eslint-disable-next-line
  }, [executionId, ext]);

  const setEvaluation = (e: Evaluation) => { setLocal(e); onLoaded(e); };

  if (!evaluation) return null;

  const acceptPivot = async (pivotId: string) => {
    setAccepting(pivotId);
    const q = await guard(() => api.acceptPivot(pivotId));
    setAccepting(null);
    if (q) {
      notify(`New query created from pivot: "${q.title}". Review and execute it when ready.`);
      setEvaluation({
        ...evaluation,
        suggested_pivots: evaluation.suggested_pivots.map((p) =>
          p.id === pivotId ? { ...p, status: "accepted", accepted_query_id: q.id } : p),
      });
      onQueriesChanged();
    }
  };

  const dismissPivot = async (pivotId: string) => {
    await guard(() => api.dismissPivot(pivotId));
    setEvaluation({
      ...evaluation,
      suggested_pivots: evaluation.suggested_pivots.map((p) =>
        p.id === pivotId ? { ...p, status: "dismissed" } : p),
    });
  };

  const rel = evaluation.relevance;
  const c = evaluation.verdict_counts;
  const pivots = evaluation.suggested_pivots;
  const findings = evaluation.key_findings || [];
  const evidence = evaluation.recommended_evidence || [];

  const evidenceColumns: Column<RecommendedEvidence>[] = [
    {
      key: "timestamp", label: "Time (UTC)", width: 140, mono: true,
      sortValue: (r) => r.timestamp || "",
      render: (r) => fmtStamp(r.timestamp),
    },
    { key: "activity", label: "Activity", width: 170 },
    { key: "reason", label: "Why it matters", width: 220 },
    {
      key: "_tl", label: "", width: 30, sortable: false,
      render: (r) => r.added_event_id ? <span className="badge good" title="on timeline">✓</span> : null,
    },
  ];

  const pivotColumns: Column<Pivot>[] = [
    { key: "label", label: "Pivot", width: 180, title: (p) => `${p.label}\n\n${p.reason}` },
    {
      key: "entities", label: "Entities", width: 160, mono: true,
      sortValue: (p) => p.entities.map((e) => e.value).join(","),
      render: (p) => p.entities.map((e) => `${e.kind}:${e.value}`).join("  "),
      title: (p) => p.entities.map((e) => `${e.kind}: ${e.value}`).join("\n"),
    },
    {
      key: "status", label: "", width: 130, sortable: false,
      render: (p) => p.status === "accepted" ? (
        <span className="badge good" title="Query created — review it in the queue">✓ query created</span>
      ) : p.status === "dismissed" ? (
        <span className="badge low">dismissed</span>
      ) : (
        <span className="flex" style={{ gap: 2 }}>
          <button className="primary sm" disabled={accepting === p.id}
            onClick={(e) => { e.stopPropagation(); acceptPivot(p.id); }}
            title="Create a new suggested query from this pivot (does NOT execute it)">
            {accepting === p.id ? <Spinner /> : "→"} query
          </button>
          <button className="ghost sm" onClick={(e) => { e.stopPropagation(); dismissPivot(p.id); }}>
            dismiss
          </button>
        </span>
      ),
    },
  ];

  return (
    <div className="eval" style={{ marginTop: 12, borderTop: "1px solid var(--border)", padding: "12px 0 0" }}>
      <div className="flex wrap" style={{ marginBottom: 6 }}>
        <span className="badge ai">✦ Evaluation</span>
        <span className={`badge ${rel}`}>{rel}</span>
        {c && (
          <span className="hint">
            <b className="v-new">{c.relevant_new} new</b> · <b className="v-rel">{c.relevant} similar</b> · <b className="v-irr">{c.irrelevant} irrelevant</b>
          </span>
        )}
        <span className="muted" style={{ fontSize: 10 }} title={evaluation.evaluated_by}>
          via {evaluation.via || evaluation.evaluated_by}
        </span>
      </div>

      {/* A rule-engine answer must never pass for the LLM's. */}
      {evaluation.fallback_reason && (
        <div className="warn-banner" title={evaluation.fallback_reason}>
          ⚠ Rule-based fallback — LLM call failed: {evaluation.fallback_reason}
        </div>
      )}

      {evaluation.summary && <div className="eval-summary">{evaluation.summary}</div>}
      {evaluation.relevance_explanation && (
        <div className="hint" style={{ marginBottom: 6 }}>
          <b>Why {rel}:</b> {evaluation.relevance_explanation}
        </div>
      )}

      <div style={{ marginBottom: 4 }}>
        <button className="primary sm" onClick={onOpenResults}
          title="Open the results table in the bottom dock to review each row's verdict and add the relevant ones to the timeline">
          ▤ Review rows &amp; add relevant →
        </button>
      </div>

      {findings.length > 0 && (
        <div className="eval-block">
          <div className="h">Key findings <span className="n">{findings.length}</span></div>
          <MiniTable rows={findings.length}>
            <DataTable columns={FINDING_COLUMNS} rows={findings}
              rowKey={(f) => `${f.kind}:${f.value}:${f.detail}`} />
          </MiniTable>
        </div>
      )}

      {evidence.length > 0 && (
        <div className="eval-block">
          <div className="h">
            Recommended evidence <span className="n">{evidence.length}</span>
            <button className="ghost sm" onClick={onOpenResults}
              title="Open the results tab to inspect and promote these rows">▤ open results</button>
          </div>
          <MiniTable rows={evidence.length}>
            <DataTable columns={evidenceColumns} rows={evidence} rowKey={(r) => r.result_id}
              onRowClick={onOpenResults} defaultSort={{ key: "timestamp", dir: "asc" }} />
          </MiniTable>
        </div>
      )}

      {pivots.length > 0 && (
        <div className="eval-block">
          <div className="h">Suggested next pivots <span className="n">{pivots.length}</span></div>
          <MiniTable rows={pivots.length}>
            <DataTable columns={pivotColumns} rows={pivots} rowKey={(p) => p.id}
              rowClassName={(p) => p.status === "dismissed" ? "added" : ""} />
          </MiniTable>
        </div>
      )}
    </div>
  );
}
