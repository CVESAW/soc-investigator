import React, { useEffect, useMemo, useState } from "react";
import { api } from "../api/client";
import type { Evaluation, QueryResult, ResultsPage } from "../api/types";
import { Spinner, categoryBadge, fmtTime, outcomeBadge } from "./ui";
import { Column, DataTable } from "./DataTable";

// Dock tab content: Timeline-Explorer-style table over one execution's results,
// with checkbox selection -> add to timeline, and a Wireshark-style detail
// panel for the clicked row.

interface Props {
  executionId: string;
  investigationId: string;
  onTimelineChanged: () => void;
  notify: (msg: string, error?: boolean) => void;
  guard: <T>(fn: () => Promise<T>) => Promise<T | undefined>;
}

const PAGE = 200;

export function ResultsTable(props: Props) {
  const { executionId, investigationId, guard, notify, onTimelineChanged } = props;
  const [page, setPage] = useState(1);
  const [data, setData] = useState<ResultsPage | null>(null);
  const [filter, setFilter] = useState("");
  const [loading, setLoading] = useState(false);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [adding, setAdding] = useState(false);
  const [evaluation, setEvaluation] = useState<Evaluation | null>(null);
  const [detail, setDetail] = useState<QueryResult | null>(null);

  const load = async (p: number, f: string) => {
    setLoading(true);
    const params: Record<string, string> = { page: String(p), page_size: String(PAGE) };
    if (f) params.q = f;
    const r = await guard(() => api.getResults(executionId, params));
    setLoading(false);
    if (r) setData(r);
  };

  useEffect(() => {
    load(1, "");
    setPage(1);
    setFilter("");
    setPicked(new Set());
    setDetail(null);
    // The evaluation (when one exists) marks recommended-evidence rows.
    api.getEvaluation(executionId).then(setEvaluation).catch(() => setEvaluation(null));
    // eslint-disable-next-line
  }, [executionId]);

  const recommended = useMemo(() => {
    const m = new Map<string, string>();
    for (const r of evaluation?.recommended_evidence || []) m.set(r.result_id, r.reason);
    return m;
  }, [evaluation]);

  const doFilter = (f: string) => { setFilter(f); setPage(1); load(1, f); };
  const goPage = (p: number) => { setPage(p); load(p, filter); };

  const toggle = (id: string) => {
    setPicked((prev) => {
      const n = new Set(prev);
      n.has(id) ? n.delete(id) : n.add(id);
      return n;
    });
  };

  const addSelected = async () => {
    if (picked.size === 0) return;
    setAdding(true);
    const r = await guard(() => api.addResultsToTimeline(investigationId, Array.from(picked)));
    setAdding(false);
    if (r) {
      notify(`Added ${r.count} event(s) to the timeline.`);
      setPicked(new Set());
      onTimelineChanged();
      load(page, filter);
    }
  };

  const results = data?.results || [];

  const columns: Column<QueryResult>[] = useMemo(() => [
    {
      key: "_pick", label: "", width: 30, sortable: false,
      render: (r) => (
        <input
          type="checkbox"
          checked={picked.has(r.id)}
          disabled={!!r.added_event_id}
          title={r.added_event_id ? "already on timeline" : "select"}
          onClick={(e) => e.stopPropagation()}
          onChange={() => toggle(r.id)}
        />
      ),
    },
    {
      key: "timestamp", label: "Time (UTC)", width: 150, mono: true,
      sortValue: (r) => r.timestamp || String(r.summary.timestamp || ""),
      render: (r) => {
        const t = fmtTime(r.timestamp || (r.summary.timestamp as string));
        return <>{t.date} {t.time}</>;
      },
    },
    {
      key: "event_type", label: "Type", width: 110,
      sortValue: (r) => String(r.summary.event_type || ""),
      render: (r) => categoryBadge((r.summary.event_type as string) || null),
    },
    {
      key: "activity", label: "Activity", width: 260,
      sortValue: (r) => String(r.summary.activity || r.summary.event_action || ""),
      render: (r) => <>{r.summary.activity || r.summary.event_action || "event"}</>,
      title: (r) => String(r.summary.activity || r.summary.event_action || ""),
    },
    sumCol("user", "User", 110),
    {
      key: "host", label: "Host", width: 120, mono: true,
      sortValue: (r) => String(r.summary.host || ""),
      render: (r) => <>{r.summary.host ? String(r.summary.host).split(".")[0] : ""}</>,
      title: (r) => r.summary.host ? String(r.summary.host) : undefined,
    },
    sumCol("source_ip", "Src IP", 110),
    sumCol("destination_ip", "Dst IP", 110),
    sumCol("process", "Process", 130),
    sumCol("process_command_line", "Command Line", 260),
    {
      key: "outcome", label: "Outcome", width: 85,
      sortValue: (r) => String(r.summary.outcome || ""),
      render: (r) => outcomeBadge((r.summary.outcome as string) || null),
    },
    {
      key: "_status", label: "Status", width: 150, sortable: false,
      render: (r) => (
        <>
          {recommended.has(r.id) &&
            <span className="badge ai" title={recommended.get(r.id)}>✦ recommended</span>}
          {r.added_event_id &&
            <span className="badge good" style={{ marginLeft: 4 }}>on timeline</span>}
        </>
      ),
    },
  ], [picked, recommended]);

  if (!data && loading)
    return <div className="empty hint" style={{ flex: 1 }}><Spinner /> loading results…</div>;
  if (!data) return null;

  const totalPages = Math.max(1, Math.ceil(data.filtered_total / PAGE));

  return (
    <div className="dock-split">
      <div className="results-pane">
        <div className="results-toolbar">
          <span className="count">
            {data.filtered_total.toLocaleString()} stored
            {data.backend_total_hits != null && data.backend_total_hits > data.stored_total &&
              ` · ${data.backend_total_hits.toLocaleString()}${data.backend_total_is_exact ? "" : "+"} total in SIEM`}
            {data.partial && " · partial"}
          </span>
          {picked.size > 0 && (
            <>
              <span className="badge">{picked.size} selected</span>
              <button className="ghost sm" onClick={() => setPicked(new Set())}>clear</button>
              <button className="primary sm" disabled={adding} onClick={addSelected}>
                {adding ? <Spinner /> : "＋"} Add selected to timeline
              </button>
            </>
          )}
          <div className="spacer" style={{ flex: 1 }} />
          {totalPages > 1 && (
            <span className="flex" style={{ gap: 4 }}>
              <button className="sm" disabled={page <= 1} onClick={() => goPage(page - 1)}>‹</button>
              <span className="count">page {page}/{totalPages}</span>
              <button className="sm" disabled={page >= totalPages} onClick={() => goPage(page + 1)}>›</button>
            </span>
          )}
          <input style={{ width: 200 }} placeholder="filter results…" value={filter}
            onChange={(e) => doFilter(e.target.value)} />
        </div>
        <DataTable
          columns={columns}
          rows={results}
          rowKey={(r) => r.id}
          selectedKey={detail?.id || null}
          onRowClick={(r) => setDetail(detail?.id === r.id ? null : r)}
          rowClassName={(r) =>
            `${r.added_event_id ? "added" : ""} ${picked.has(r.id) ? "picked" : ""} ${recommended.has(r.id) ? "recommended" : ""}`}
          defaultSort={{ key: "timestamp", dir: "asc" }}
          empty={`No results${filter ? " match the filter" : ""}.`}
        />
      </div>
      {detail && <ResultDetail result={detail} onClose={() => setDetail(null)} />}
    </div>
  );
}

function sumCol(key: string, label: string, width: number): Column<QueryResult> {
  return {
    key, label, width, mono: true,
    sortValue: (r) => String(r.summary[key] ?? ""),
    render: (r) => <>{r.summary[key] != null ? String(r.summary[key]) : ""}</>,
    title: (r) => r.summary[key] != null ? String(r.summary[key]) : undefined,
  };
}

// Right-hand detail panel for one clicked result (all fields + verbatim raw).
function ResultDetail({ result, onClose }: { result: QueryResult; onClose: () => void }) {
  const [raw, setRaw] = useState<string | null>(null);

  useEffect(() => {
    setRaw(null);
    api.getResult(result.id)
      .then((r) => setRaw(r.raw_content || "(no raw content)"))
      .catch(() => setRaw("(failed to load raw content)"));
  }, [result.id]);

  return (
    <div className="result-detail">
      <div className="flex" style={{ marginBottom: 8 }}>
        <b style={{ fontSize: 12, flex: 1 }}>Result fields</b>
        {result.source_ref && <span className="hint mono" title={result.source_ref}>src</span>}
        <button className="ghost sm" onClick={onClose}>✕</button>
      </div>
      <div className="kvlist">
        {Object.entries(result.summary).map(([k, v]) => (
          <div className="kvp" key={k}>
            <div className="k">{k}</div>
            <div className="v">{String(v)}</div>
          </div>
        ))}
      </div>
      <div className="section-title" style={{ marginTop: 12 }}>Raw content (verbatim)</div>
      {raw === null
        ? <div className="hint"><Spinner /> loading…</div>
        : <pre className="codeblock" style={{ maxHeight: "none" }}>{pretty(raw)}</pre>}
    </div>
  );
}

function pretty(raw: string): string {
  try { return JSON.stringify(JSON.parse(raw), null, 2); }
  catch { return raw; }
}
