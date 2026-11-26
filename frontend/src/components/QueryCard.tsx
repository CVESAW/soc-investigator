import React, { useEffect, useState } from "react";
import { api } from "../api/client";
import type { Evaluation, ExecutionBrief, Query } from "../api/types";
import { CompletenessBadge, EntityChip, Spinner, statusBadge } from "./ui";
import { EvaluationView } from "./EvaluationView";

interface Props {
  query: Query;
  expanded: boolean;
  onToggle: () => void;
  onOpenResults: (executionId: string, queryTitle: string) => void;
  onQueriesChanged: () => void;
  notify: (msg: string, error?: boolean) => void;
  guard: <T>(fn: () => Promise<T>) => Promise<T | undefined>;
}

export function QueryCard(props: Props) {
  const { query, expanded, onToggle, guard, notify, onQueriesChanged, onOpenResults } = props;
  const [showQuery, setShowQuery] = useState(false);
  const [running, setRunning] = useState(false);
  const [evaluating, setEvaluating] = useState(false);
  const [deciding, setDeciding] = useState(false);
  const [evaluation, setEvaluation] = useState<Evaluation | null>(null);

  const latest: ExecutionBrief | undefined = query.executions[query.executions.length - 1];
  const isPivot = query.generation_scope === "pivot";
  const isManual = query.generation_scope === "manual";
  const rejected = query.status === "rejected";

  useEffect(() => {
    if (expanded && latest?.has_evaluation) {
      guard(() => api.getEvaluation(latest.id)).then((e) => e && setEvaluation(e));
    }
  }, [expanded, latest?.id, latest?.has_evaluation, latest?.evaluation_id]);

  const execute = async (e: React.MouseEvent) => {
    e.stopPropagation();
    setRunning(true);
    const r = await guard(() => api.execute(query.id));
    setRunning(false);
    if (r) {
      if (r.error) notify(`Execution failed: ${r.error}`, true);
      else {
        const x = r.execution;
        notify(x.completeness === "empty"
          ? "Query complete — 0 hits (complete search)."
          : x.completeness === "partial" || x.completeness === "truncated" || x.completeness === "failed"
            ? `Query ran — ${x.completeness}: ${x.completeness_note}`
            : `Query complete — ${x.total_hits ?? 0} hits.`,
          x.completeness === "failed" || x.completeness === "partial");
        onOpenResults(r.execution.id, query.title);
      }
      onQueriesChanged();
      if (!expanded) onToggle();
    }
  };

  const evaluate = async (e: React.MouseEvent) => {
    e.stopPropagation();
    if (!latest) return;
    setEvaluating(true);
    const r = await guard(() => api.evaluate(latest.id));
    setEvaluating(false);
    if (r) { notify(`Evaluation complete — relevance: ${r.relevance}.`); onQueriesChanged(); }
  };

  const reject = async (e: React.MouseEvent) => {
    e.stopPropagation();
    setDeciding(true);
    const r = await guard(() => api.rejectQuery(query.id));
    setDeciding(false);
    if (r) { notify(`Query rejected: "${query.title}".`); onQueriesChanged(); }
  };

  const restore = async (e: React.MouseEvent) => {
    e.stopPropagation();
    setDeciding(true);
    const r = await guard(() => api.restoreQuery(query.id));
    setDeciding(false);
    if (r) { notify("Query restored."); onQueriesChanged(); }
  };

  return (
    <div className={`qcard ${isPivot ? "pivot-origin" : ""} ${rejected ? "rejected" : ""}`}>
      <div className="qcard-head" onClick={onToggle}>
        <span className="title">{query.title}</span>
        {isPivot && <span className="badge ai" title="Originated from a suggested pivot">pivot</span>}
        {isManual && <span className="badge" title="Written by the analyst">manual</span>}
        {statusBadge(query.status)}
        <span className="head-actions">
          {rejected ? (
            <button className="ghost sm" disabled={deciding} onClick={restore}
              title="Restore this rejected query">↩</button>
          ) : (
            <>
              <button className="ghost sm run" disabled={running || query.status === "running"}
                onClick={execute}
                title={query.executions.length ? "Re-run this query" : "Run this query"}>
                {running ? <Spinner /> : "▶"}
              </button>
              {query.executions.length === 0 && (
                <button className="ghost sm danger" disabled={deciding} onClick={reject}
                  title="Reject this proposed query">✕</button>
              )}
            </>
          )}
        </span>
        <span className="muted mono">{expanded ? "▾" : "▸"}</span>
      </div>

      {expanded && (
        <div className="qcard-body">
          <div className="qcard-section">
            <div className="label">Objective</div>
            <div className="value">{query.objective}</div>
          </div>
          <div className="qcard-section">
            <div className="label">Why this was generated</div>
            <div className="value">{query.reason}</div>
          </div>
          <div className="qcard-section flex wrap hint" style={{ fontSize: 11 }}>
            <span className="badge" title={(query.priority_reasons || []).join("\n") || undefined}>
              priority {query.priority ?? 0}
            </span>
            {query.question_key && <span className="badge ai" title="Incident question this query helps answer">
              {query.question_key.replace(/_/g, " ")}</span>}
            {query.duplicate_count > 0 && (
              <span title="Equivalent queries generated later were folded into this one">
                +{query.duplicate_count} folded</span>
            )}
            {(query.priority_reasons || []).length > 0 && <span>{query.priority_reasons.join(" · ")}</span>}
          </div>

          {query.entities.length > 0 && (
            <div className="qcard-section">
              <div className="label">Relevant entities</div>
              <div className="entities">
                {query.entities.map((en, i) => <EntityChip key={i} kind={en.kind} value={en.value} />)}
              </div>
            </div>
          )}

          <div className="qcard-section">
            <div className="label flex" style={{ justifyContent: "space-between" }}>
              <span>{isManual ? "Query" : "Query &amp; technical details"}</span>
              <button className="ghost sm" onClick={(e) => { e.stopPropagation(); setShowQuery(!showQuery); }}>
                {showQuery ? "hide" : "show"}
              </button>
            </div>
            {showQuery && (
              <>
                <div className="qcard-meta">
                  <div>
                    <div className="label">Data source</div>
                    <div className="value mono">{query.data_source}</div>
                  </div>
                  <div>
                    <div className="label">Language</div>
                    <div className="value">{query.query_language}</div>
                  </div>
                  <div>
                    <div className="label">Time range</div>
                    <div className="value mono">
                      {short(query.time_range.start)} → {short(query.time_range.end)}
                    </div>
                  </div>
                  <div>
                    <div className="label">Generated by</div>
                    <div className="value">{query.generated_by}</div>
                  </div>
                </div>
                {isManual && query.intent_params.query != null && (
                  <pre className="codeblock" style={{ maxHeight: 80 }}>{String(query.intent_params.query)}</pre>
                )}
                <pre className="codeblock">{JSON.stringify(query.query_body, null, 2)}</pre>
              </>
            )}
          </div>

          <div className="qcard-actions">
            {rejected ? (
              <>
                <span className="badge bad">rejected — will not run</span>
                <button className="sm" disabled={deciding} onClick={restore}>
                  {deciding ? <Spinner /> : "↩"} Restore
                </button>
              </>
            ) : query.executions.length === 0 ? (
              <span className="hint">
                Use <b>▶</b> to run this query or <b>✕</b> to reject it (top-right of this card).
              </span>
            ) : (
              <>
                {latest?.status === "complete" && (
                  <button
                    onClick={(e) => { e.stopPropagation(); onOpenResults(latest.id, query.title); }}
                    title="Open the result set in the bottom panel"
                  >
                    ▤ Open Results
                  </button>
                )}
                {latest?.status === "complete" && (
                  <button
                    className={latest.has_evaluation ? "" : "good"}
                    disabled={evaluating}
                    onClick={evaluate}
                    title="Run AI evaluation over the results — a separate, explicit step"
                  >
                    {evaluating ? <Spinner /> : "✦"} {latest.has_evaluation ? "Re-evaluate" : "Evaluate Results"}
                  </button>
                )}
              </>
            )}
          </div>

          {latest && <ExecutionSummary exec={latest} />}

          {latest?.has_evaluation && latest.evaluation_id && (
            <EvaluationView
              executionId={latest.id}
              evaluation={evaluation}
              onLoaded={setEvaluation}
              onOpenResults={() => onOpenResults(latest.id, query.title)}
              guard={guard}
              notify={notify}
              onQueriesChanged={onQueriesChanged}
            />
          )}
        </div>
      )}
    </div>
  );
}

function ExecutionSummary({ exec }: { exec: ExecutionBrief }) {
  if (exec.status === "running")
    return <div className="qcard-section hint"><Spinner /> running…</div>;
  if (exec.status === "failed" && !exec.completeness)
    return <div className="qcard-section"><span className="badge bad">failed</span>{" "}
      <span className="hint">{exec.error}</span></div>;
  return (
    <div className="qcard-section">
      <div className="flex wrap hint" style={{ fontSize: 11 }}>
        <CompletenessBadge exec={exec} />
        <span>stored {exec.stored_results.toLocaleString()}</span>
        {exec.took_ms != null && <span>{exec.took_ms} ms</span>}
        {exec.window_start && (
          <span className="mono" title="Time span of the stored rows">
            {short(exec.window_start)} → {short(exec.window_end)}
          </span>
        )}
      </div>
      {exec.completeness_note && (
        <div className={`hint ${["truncated", "partial", "failed"].includes(exec.completeness) ? "warn-text" : ""}`}
          style={{ marginTop: 3 }}>
          {exec.completeness_note}{exec.status === "failed" && exec.error ? ` (${exec.error})` : ""}
        </div>
      )}
    </div>
  );
}

function short(iso: string | null): string {
  if (!iso) return "—";
  return iso.replace("T", " ").slice(5, 16);
}
