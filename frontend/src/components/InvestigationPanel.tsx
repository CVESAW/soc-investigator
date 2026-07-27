import React, { useMemo, useState } from "react";
import type { Query, TimelineEvent } from "../api/types";
import { QueryCard } from "./QueryCard";
import { AddQueryModal } from "./Modals";

interface Props {
  investigationId: string;
  queries: Query[];
  events: TimelineEvent[];
  onQueriesChanged: () => void;
  onOpenResults: (executionId: string, queryTitle: string) => void;
  onCreateQuery: (body: {
    title: string; query: string;
    time_range_start: string; time_range_end: string;
  }) => Promise<boolean>;
  onDraftQuery: (title: string) => Promise<string | undefined>;
  notify: (msg: string, error?: boolean) => void;
  guard: <T>(fn: () => Promise<T>) => Promise<T | undefined>;
}

type Group = "all" | "actionable" | "evaluated" | "rejected";

export function InvestigationPanel(props: Props) {
  const { queries, events } = props;
  const [group, setGroup] = useState<Group>("actionable");
  const [expanded, setExpanded] = useState<string | null>(null);
  const [showAdd, setShowAdd] = useState(false);

  const counts = useMemo(() => ({
    all: queries.length,
    actionable: queries.filter((q) =>
      ["ready", "running", "evaluation_pending"].includes(q.status)).length,
    evaluated: queries.filter((q) => q.status === "evaluated").length,
    rejected: queries.filter((q) => q.status === "rejected").length,
  }), [queries]);

  const shown = useMemo(() => {
    const sorted = [...queries].sort((a, b) =>
      b.created_at.localeCompare(a.created_at));
    if (group === "actionable")
      return sorted.filter((q) => ["ready", "running", "evaluation_pending"].includes(q.status));
    if (group === "evaluated")
      return sorted.filter((q) => q.status === "evaluated");
    if (group === "rejected")
      return sorted.filter((q) => q.status === "rejected");
    return sorted;
  }, [queries, group]);

  // Sensible default window for a hand-written query: the span of the
  // current timeline padded by an hour on each side.
  const defaultRange = useMemo(() => {
    const stamps = events.map((e) => e.timestamp).filter(Boolean).sort();
    const hour = 3600_000;
    if (!stamps.length) {
      const now = Date.now();
      return { start: new Date(now - 24 * hour), end: new Date(now) };
    }
    return {
      start: new Date(new Date(stamps[0]).getTime() - hour),
      end: new Date(new Date(stamps[stamps.length - 1]).getTime() + hour),
    };
  }, [events]);

  return (
    <div className="pane">
      <div className="pane-head">
        <h2>Investigation</h2>
        <div className="spacer" />
        <button className="sm" onClick={() => setShowAdd(true)}
          title="Write your own plaintext query (Lucene query string syntax)">
          ＋ Custom query
        </button>
      </div>
      <div className="tabs">
        {(["actionable", "evaluated", "rejected", "all"] as Group[]).map((g) => (
          <div
            key={g}
            className={`tab ${group === g ? "active" : ""}`}
            onClick={() => setGroup(g)}
          >
            {g === "actionable" ? "To run / evaluate"
              : g === "evaluated" ? "Evaluated"
              : g === "rejected" ? "Rejected" : "All"}
            <span className="n">{counts[g]}</span>
          </div>
        ))}
      </div>
      <div className="pane-body">
        {shown.length === 0 ? (
          <div className="empty">
            {queries.length === 0 ? (
              <>
                <div className="big">🔍</div>
                <div>No queries yet.</div>
                <div className="hint" style={{ marginTop: 6 }}>
                  Use <b>Generate — New Events</b> on the timeline to have the
                  investigation engine propose queries, or write your own with
                  <b> ＋ Custom query</b>. You approve or reject each one, then
                  run it yourself.
                </div>
              </>
            ) : <div className="hint">No queries in this group.</div>}
          </div>
        ) : (
          shown.map((q) => (
            <QueryCard
              key={q.id}
              query={q}
              expanded={expanded === q.id}
              onToggle={() => setExpanded(expanded === q.id ? null : q.id)}
              onOpenResults={props.onOpenResults}
              onQueriesChanged={props.onQueriesChanged}
              notify={props.notify}
              guard={props.guard}
            />
          ))
        )}
      </div>

      {showAdd && (
        <AddQueryModal
          defaultStart={defaultRange.start}
          defaultEnd={defaultRange.end}
          onDraft={props.onDraftQuery}
          onClose={() => setShowAdd(false)}
          onCreate={async (body) => {
            const ok = await props.onCreateQuery(body);
            if (ok) setShowAdd(false);
          }}
        />
      )}
    </div>
  );
}
