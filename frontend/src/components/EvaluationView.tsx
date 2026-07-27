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

  return (
    <div className="eval" style={{ marginTop: 12, borderTop: "1px solid var(--border)", padding: "12px 0 0" }}>
      <div className="flex" style={{ marginBottom: 8 }}>
        <span className="badge ai">✦ AI Evaluation</span>
        <span className={`badge ${rel}`}>{rel} relevance</span>
        <span className="muted" style={{ fontSize: 11 }}>via {evaluation.evaluated_by}</span>
      </div>

      <div className="eval-summary">{evaluation.summary}</div>
      <div className="hint" style={{ marginTop: 4 }}>{evaluation.relevance_explanation}</div>

      {evaluation.key_findings.length > 0 && (
        <div className="eval-block">
          <div className="h">Key findings</div>
          {evaluation.key_findings.map((f, i) => (
            <div className="finding" key={i}>
              {f.kind === "pattern" || f.kind === "relationship"
                ? <span className="badge low">{f.kind}</span>
                : <EntityChip kind={mapKind(f.kind)} value={f.value} />}
              <span className="detail">{f.detail}</span>
            </div>
          ))}
        </div>
      )}

      {evaluation.recommended_evidence.length > 0 && (
        <div className="eval-block">
          <div className="h">
            Recommended evidence
            <span className="hint">— {evaluation.recommended_evidence.length} result(s) worth adding</span>
          </div>
          <div className="hint">
            Marked <span className="badge ai">✦ recommended</span> in the results
            tab (bottom panel). Select and add the ones you agree with.
          </div>
        </div>
      )}

      {evaluation.suggested_pivots.length > 0 && (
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

function mapKind(k: string): string {
  return ["user", "host", "ip", "hash", "process", "domain"].includes(k) ? k : "process";
}
