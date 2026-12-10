import React, { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../api/client";
import type { BulkResult, ExecutionBrief, Investigation, Query, TimelineEvent } from "../api/types";
import { QueryCard } from "./QueryCard";
import { AddQueryModal } from "./Modals";
import { Column, DataTable, selectColumn, useRowSelection } from "./DataTable";
import {
  CompletenessBadge, Spinner, bulkSummary, caseStatusBadge, dispositionBadge,
  severityBadge, statusBadge,
} from "./ui";

interface Props {
  investigationId: string;
  /** Header badges / counts; omitted until the investigation has loaded. */
  investigation?: Investigation;
  queries: Query[];
  events: TimelineEvent[];
  onQueriesChanged: () => void | Promise<void>;
  onOpenResults: (executionId: string, queryTitle: string) => void;
  /** Jump to a bottom-dock tab ("pivots" | "case"). */
  onOpenDockTab?: (tab: string) => void;
  onCreateQuery: (body: {
    title: string; query: string;
    time_range_start: string; time_range_end: string;
  }) => Promise<boolean>;
  onDraftQuery: (title: string) => Promise<string | undefined>;
  notify: (msg: string, error?: boolean) => void;
  guard: <T>(fn: () => Promise<T>) => Promise<T | undefined>;
}

type Group = "all" | "actionable" | "evaluated" | "rejected";
type BulkAction = "execute" | "reject" | "restore";

const latestOf = (q: Query): ExecutionBrief | undefined => q.executions[q.executions.length - 1];

type ReviewItem = BulkResult["results"][number];

function reviewSummary(results: ReviewItem[], total: number, stopped: boolean): string {
  const sum = (k: "reviewed" | "relevant_new") => results.reduce((n, r) => n + (r[k] ?? 0), 0);
  const bits = [
    `${results.filter((r) => r.ran).length} run`,
    `${results.filter((r) => r.evaluated).length} evaluated`,
  ];
  if (sum("reviewed")) bits.push(`${sum("reviewed").toLocaleString()} hits AI-reviewed`);
  bits.push(`${sum("relevant_new").toLocaleString()} new relevant`);
  return (stopped ? `Stopped after ${results.length} of ${total}. ` : "") +
    `${bulkSummary("Reviewed", results)} ${bits.join(" · ")}.`;
}

// The query queue: a priority-sorted table (Timeline Explorer style) with
// multi-select bulk actions. Selecting a row opens its full card underneath.
export function InvestigationPanel(props: Props) {
  const { queries, events, investigation: inv, guard, notify } = props;
  const [group, setGroup] = useState<Group>("actionable");
  const [expanded, setExpanded] = useState<string | null>(null);
  const [showAdd, setShowAdd] = useState(false);
  const [bulkBusy, setBulkBusy] = useState<BulkAction | null>(null);
  const [everyLine, setEveryLine] = useState(true);
  const [review, setReview] = useState<{
    id: string; title: string; done: number; total: number; stopping: boolean;
  } | null>(null);
  const stopReview = useRef(false);
  useEffect(() => () => { stopReview.current = true; }, []);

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

  const sel = useRowSelection(shown, (q) => q.id);
  const expandedQuery = expanded ? queries.find((q) => q.id === expanded) : undefined;

  const bulk = async (action: BulkAction) => {
    const ids = Array.from(sel.picked);
    if (!ids.length) return;
    setBulkBusy(action);
    const r = await guard(() => api.bulkQueries(ids, action));
    setBulkBusy(null);
    if (!r) return;
    const verb = action === "execute" ? "Ran" : action === "reject" ? "Rejected" : "Restored";
    notify(bulkSummary(verb, r.results), r.results.some((x) => !x.ok));
    sel.clear();
    props.onQueriesChanged();
  };

  // Run + AI review, one query per request (highest priority first) so the
  // table updates as each finishes and the analyst can stop between queries.
  const bulkReview = async () => {
    const todo = queries.filter((q) => sel.picked.has(q.id))
      .sort((a, b) => (b.priority ?? 0) - (a.priority ?? 0));
    if (!todo.length) return;
    stopReview.current = false;
    const results: ReviewItem[] = [];
    for (const [i, q] of todo.entries()) {
      if (stopReview.current) break;
      setReview((r) => ({ id: q.id, title: q.title, done: i, total: todo.length,
                          stopping: r?.stopping ?? false }));
      try {
        const r = await api.bulkQueries([q.id], "review", { everyLine });
        results.push(...r.results);
      } catch (e) {
        results.push({ id: q.id, ok: false, error: e instanceof Error ? e.message : String(e) });
      }
      await props.onQueriesChanged();
    }
    setReview(null);
    sel.clear();
    notify(reviewSummary(results, todo.length, results.length < todo.length),
      results.some((x) => !x.ok));
  };

  const stop = () => {
    stopReview.current = true;
    setReview((r) => r && { ...r, stopping: true });
  };

  const columns: Column<Query>[] = [
    selectColumn(sel, (q) => q.id),
    {
      key: "priority", label: "Pri", width: 46, mono: true,
      sortValue: (q) => q.priority ?? 0,
      title: (q) => (q.priority_reasons || []).join("\n") || undefined,
    },
    {
      key: "title", label: "Title", width: 230,
      title: (q) => [q.title, ...(q.priority_reasons || []).map((r) => "• " + r)].join("\n"),
      render: (q) => (
        <>
          {q.generation_scope === "pivot" && <span className="badge ai" style={{ marginRight: 4 }}>pivot</span>}
          {q.generation_scope === "manual" && <span className="badge" style={{ marginRight: 4 }}>manual</span>}
          {q.title}
        </>
      ),
    },
    {
      key: "status", label: "Status", width: 100,
      render: (q) => q.id === review?.id
        ? <span className="flex" style={{ gap: 4 }}><Spinner /> AI review…</span>
        : statusBadge(q.status),
    },
    {
      key: "hits", label: "Hits", width: 120,
      sortValue: (q) => latestOf(q)?.total_hits ?? -1,
      title: (q) => latestOf(q)?.completeness_note || undefined,
      render: (q) => {
        const x = latestOf(q);
        if (!x) return <span className="muted">—</span>;
        if (x.status === "running") return <Spinner />;
        return <CompletenessBadge exec={x} compact />;
      },
    },
    { key: "intent_key", label: "Intent", width: 140, mono: true },
    {
      key: "question_key", label: "Question", width: 120,
      render: (q) => q.question_key ? q.question_key.replace(/_/g, " ") : "",
    },
    {
      key: "duplicate_count", label: "Folded", width: 70,
      sortValue: (q) => q.duplicate_count ?? 0,
      title: (q) => q.duplicate_count ? `${q.duplicate_count} equivalent generation(s) folded into this query` : undefined,
      render: (q) => q.duplicate_count ? `+${q.duplicate_count} folded` : "",
    },
    { key: "generated_by", label: "By", width: 100 },
  ];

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

  const c = inv?.counts;
  const openTab = props.onOpenDockTab;

  return (
    <div className="pane">
      <div className="pane-head">
        <h2>Investigation</h2>
        {inv && (
          <span className="flex" style={{ gap: 4 }}>
            {caseStatusBadge(inv.status)}
            {dispositionBadge(inv.disposition)}
            {inv.severity && inv.severity !== "unknown" && severityBadge(inv.severity)}
          </span>
        )}
        <div className="spacer" />
        {c && (
          <span className="hint flex" style={{ gap: 8 }}>
            <span title="Queries ready to run">{c.ready_queries ?? 0} ready</span>
            <span className={openTab ? "link" : ""} title="Suggested pivots awaiting a decision"
              onClick={openTab ? () => openTab("pivots") : undefined}>
              {c.pending_pivots ?? 0} pivots
            </span>
            <span className={openTab ? "link" : ""} title="Incident questions not yet answered"
              onClick={openTab ? () => openTab("case") : undefined}>
              {c.open_questions ?? 0} open questions
            </span>
          </span>
        )}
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

      {(sel.picked.size > 0 || review) && (
        <div className="bulk-bar">
          {sel.picked.size > 0 && <span className="badge">{sel.picked.size} selected</span>}
          <button className="sm primary" disabled={!!bulkBusy || !!review || !sel.picked.size}
            onClick={bulkReview}
            title={"For each ticked query, highest priority first: run it if it has no results yet " +
              "(results already held are not re-run), have the AI evaluate the results, then, " +
              "with 'every hit' ticked, have the AI judge every stored hit."}>
            {review ? <Spinner /> : "✦"} Run + AI review
          </button>
          <label className="hint flex" style={{ gap: 4, cursor: "pointer" }}
            title={"Also have the AI judge every stored hit, not just the sample the evaluation " +
              "reads. Slower: one model call per batch of hits."}>
            <input type="checkbox" checked={everyLine} disabled={!!review}
              onChange={(e) => setEveryLine(e.target.checked)} />
            every hit
          </label>
          <button className="sm good" disabled={!!bulkBusy || !!review} onClick={() => bulk("execute")}
            title="Run the selected queries one after another">
            {bulkBusy === "execute" ? <Spinner /> : "▶"} Run
          </button>
          <button className="sm" disabled={!!bulkBusy || !!review} onClick={() => bulk("reject")}>
            {bulkBusy === "reject" ? <Spinner /> : "✕"} Reject
          </button>
          <button className="sm" disabled={!!bulkBusy || !!review} onClick={() => bulk("restore")}>
            {bulkBusy === "restore" ? <Spinner /> : "↩"} Restore
          </button>
          <button className="ghost sm" disabled={!!bulkBusy || !!review} onClick={sel.clear}>clear</button>
          {bulkBusy === "execute" && <span className="hint">running sequentially…</span>}
          {review && (
            <>
              <span className="hint bulk-progress" title={review.title}>
                {review.stopping ? "finishing" : "AI-reviewing"} {review.done + 1}/{review.total}: {review.title}
              </span>
              {!review.stopping && (
                <button className="ghost sm" onClick={stop}
                  title="Stop after the query being reviewed now">stop</button>
              )}
            </>
          )}
        </div>
      )}

      <div className="queue-split">
        {queries.length === 0 ? (
          <div className="empty">
            <div className="big">🔍</div>
            <div>No queries yet.</div>
            <div className="hint" style={{ marginTop: 6 }}>
              Use <b>⚡ Investigate</b> on the timeline to have the
              investigation engine propose queries, or write your own with
              <b> ＋ Custom query</b>. You approve or reject each one, then
              run it yourself.
            </div>
          </div>
        ) : (
          <DataTable
            columns={columns}
            rows={shown}
            rowKey={(q) => q.id}
            selectedKey={expanded}
            onRowClick={(q) => setExpanded(expanded === q.id ? null : q.id)}
            rowClassName={(q) => `${sel.picked.has(q.id) ? "picked" : ""} ${q.status === "rejected" ? "added" : ""}`}
            defaultSort={{ key: "priority", dir: "desc" }}
            empty="No queries in this group."
          />
        )}
        {expandedQuery && (
          <div className="queue-detail">
            <QueryCard
              key={expandedQuery.id}
              query={expandedQuery}
              expanded
              onToggle={() => setExpanded(null)}
              onOpenResults={props.onOpenResults}
              onQueriesChanged={props.onQueriesChanged}
              notify={notify}
              guard={guard}
            />
          </div>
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
