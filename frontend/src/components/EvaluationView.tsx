import React, { useEffect, useState } from "react";
import { api } from "../api/client";
import type { Evaluation } from "../api/types";
import { EntityChip, Spinner } from "./ui";

interface Props {
  executionId: string;
  evaluation: Evaluation | null;
  onLoaded: (e: Evaluation) => void;
  guard: <T>(fn: () => Promise<T>) => Promise<T | undefined>;
  notify: (msg: string, error?: boolean) => void;
  onQueriesChanged: () => void;
}

export function EvaluationView({ executionId, evaluation: ext, onLoaded, guard, notify, onQueriesChanged }: Props) {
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
        <span className="muted" style={{ fontSize: 10 }}>via {evaluation.evaluated_by}</span>
      </div>

      <div className="hint">
        Open the results tab (bottom) to review each row's verdict and add the
        relevant ones.
      </div>

      {pivots.length > 0 && (
        <div className="eval-block">
          <div className="h">Suggested next pivots</div>
          {evaluation.suggested_pivots.map((p) => (
            <div className={`pivot ${p.status === "accepted" ? "accepted" : ""}`} key={p.id}>
              <div className="label">{p.label}</div>
              <div className="reason">{p.reason}</div>
              <div className="flex wrap" style={{ marginBottom: 8 }}>
                {p.entities.map((e, i) => <EntityChip key={i} kind={e.kind} value={e.value} />)}
              </div>
              <div className="actions">
                {p.status === "accepted" ? (
                  <span className="badge good">✓ query created — review it in the list</span>
                ) : p.status === "dismissed" ? (
                  <span className="badge low">dismissed</span>
                ) : (
                  <>
                    <button
                      className="primary sm"
                      disabled={accepting === p.id}
                      onClick={() => acceptPivot(p.id)}
                      title="Create a new suggested query from this pivot (does NOT execute it)"
                    >
                      {accepting === p.id ? <Spinner /> : "→"} Create query
                    </button>
                    <button className="ghost sm" onClick={() => dismissPivot(p.id)}>dismiss</button>
                  </>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
