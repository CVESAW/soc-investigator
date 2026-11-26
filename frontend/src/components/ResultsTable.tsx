import React, { useEffect, useMemo, useState } from "react";
import { api } from "../api/client";
import type {
  Evaluation, ExecutionBrief, Facets, QueryResult, ResultsPage, Verdict,
} from "../api/types";
import { CompletenessBadge, Spinner, categoryBadge, fmtTime, outcomeBadge } from "./ui";
import { Column, DataTable } from "./DataTable";

// Dock tab content: Timeline-Explorer-style table over one execution's results.
// After evaluation each row carries a verdict (Relevant / Relevant, new finding
// / Irrelevant) that the analyst can change inline; "Add all relevant" promotes
// every relevant row to the timeline.

interface Props {
  executionId: string;
  investigationId: string;
  onTimelineChanged: () => void;
  notify: (msg: string, error?: boolean) => void;
  guard: <T>(fn: () => Promise<T>) => Promise<T | undefined>;
}

const PAGE = 200;

const VERDICT_LABEL: Record<Verdict, string> = {
  relevant: "Relevant Similar Finding",
  relevant_new: "Relevant New Finding",
  irrelevant: "Irrelevant",
};
const VERDICT_CLASS: Record<Verdict, string> = {
  relevant: "v-rel", relevant_new: "v-new", irrelevant: "v-irr",
};

export function ResultsTable(props: Props) {
  const { executionId, investigationId, guard, notify, onTimelineChanged } = props;
  const [page, setPage] = useState(1);
  const [data, setData] = useState<ResultsPage | null>(null);
  const [filter, setFilter] = useState("");
  const [loading, setLoading] = useState(false);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [adding, setAdding] = useState(false);
  const [addingRelevant, setAddingRelevant] = useState(false);
  const [reviewing, setReviewing] = useState(false);
  const [evaluation, setEvaluation] = useState<Evaluation | null>(null);
  const [detail, setDetail] = useState<QueryResult | null>(null);
  const [exec, setExec] = useState<ExecutionBrief | null>(null);
  const [facets, setFacets] = useState<Facets | null>(null);
  const [showFacets, setShowFacets] = useState(true);
  // Optimistic verdict overrides until the next reload reflects the server.
  const [overrides, setOverrides] = useState<Map<string, Verdict | null>>(new Map());

  const load = async (p: number, f: string) => {
    setLoading(true);
    const params: Record<string, string> = { page: String(p), page_size: String(PAGE) };
    if (f) params.q = f;
    const r = await guard(() => api.getResults(executionId, params));
    setLoading(false);
    if (r) { setData(r); setOverrides(new Map()); }
  };

  useEffect(() => {
    load(1, "");
    setPage(1);
    setFilter("");
    setPicked(new Set());
    setDetail(null);
    api.getEvaluation(executionId).then(setEvaluation).catch(() => setEvaluation(null));
    setExec(null);
    setFacets(null);
    api.getExecution(executionId).then(setExec).catch(() => {});
    api.getFacets(executionId).then(setFacets).catch(() => {});
    // eslint-disable-next-line
  }, [executionId]);

  const results = data?.results || [];
  const verdictOf = (r: QueryResult): Verdict | null =>
    overrides.has(r.id) ? overrides.get(r.id)! : r.verdict;
  const evaluated = !!evaluation || results.some((r) => r.verdict != null);

  const doFilter = (f: string) => { setFilter(f); setPage(1); load(1, f); };
  const goPage = (p: number) => { setPage(p); load(p, filter); };

  const toggle = (id: string) => setPicked((prev) => {
    const n = new Set(prev);
    n.has(id) ? n.delete(id) : n.add(id);
    return n;
  });

  const setVerdict = async (r: QueryResult, v: Verdict | null) => {
    setOverrides((prev) => new Map(prev).set(r.id, v));
    const ok = await guard(() => api.setResultVerdict(r.id, v));
    if (!ok) {
      setOverrides((prev) => { const n = new Map(prev); n.delete(r.id); return n; });
      notify("Could not save the verdict.", true);
    }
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

  const aiReview = async () => {
    setReviewing(true);
    const r = await guard(() => api.aiReviewAll(executionId));
    setReviewing(false);
    if (r) {
      notify(`AI reviewed ${r.reviewed} row(s) via ${r.provider}: ` +
        `${r.relevant_new} new · ${r.relevant} similar · ${r.irrelevant} irrelevant.`);
      // reload evaluation (for the tally) and the rows (for verdicts)
      api.getEvaluation(executionId).then(setEvaluation).catch(() => {});
      load(page, filter);
    }
  };

  const addAllRelevant = async () => {
    setAddingRelevant(true);
    const r = await guard(() => api.addRelevantToTimeline(executionId));
    setAddingRelevant(false);
    if (r) {
      notify(r.added
        ? `Added ${r.added} relevant event(s) to the timeline.`
        : "No new relevant events to add.");
      onTimelineChanged();
      load(page, filter);
    }
  };

  const columns: Column<QueryResult>[] = useMemo(() => [
    {
      key: "_pick", label: "", width: 28, sortable: false,
      render: (r) => (
        <input type="checkbox" checked={picked.has(r.id)} disabled={!!r.added_event_id}
          title={r.added_event_id ? "already on timeline" : "select"}
          onClick={(e) => e.stopPropagation()} onChange={() => toggle(r.id)} />
      ),
    },
    {
      key: "_verdict", label: "Evaluation", width: 172, sortable: true,
      sortValue: (r) => verdictOf(r) || "zzz",
      render: (r) => {
        const v = verdictOf(r);
        return (
          <select
            className={`verdict-select ${v ? VERDICT_CLASS[v] : ""}`}
            value={v || ""}
            title={r.added_event_id ? "already on timeline" : "set evaluation"}
            onClick={(e) => e.stopPropagation()}
            onChange={(e) => setVerdict(r, (e.target.value || null) as Verdict | null)}
          >
            <option value="">— unrated</option>
            <option value="relevant_new">{VERDICT_LABEL.relevant_new}</option>
            <option value="relevant">{VERDICT_LABEL.relevant}</option>
            <option value="irrelevant">{VERDICT_LABEL.irrelevant}</option>
          </select>
        );
      },
    },
    {
      key: "_tl", label: "", width: 30, sortable: false,
      title: (r) => r.added_event_id ? "on timeline" : undefined,
      render: (r) => r.added_event_id ? <span className="badge good" title="on timeline">✓</span> : null,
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
      key: "event_type", label: "Type", width: 105,
      sortValue: (r) => String(r.summary.event_type || ""),
      render: (r) => categoryBadge((r.summary.event_type as string) || null),
    },
    {
      key: "activity", label: "Activity", width: 250,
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
  ], [picked, overrides]);

  if (!data && loading)
    return <div className="empty hint" style={{ flex: 1 }}><Spinner /> loading results…</div>;
  if (!data) return null;

  const totalPages = Math.max(1, Math.ceil(data.filtered_total / PAGE));
  const counts = evaluation?.verdict_counts;
  // Partial / failed searches must never read as "no results".
  const incomplete = exec?.completeness === "partial" || exec?.completeness === "failed";
  const emptyText = filter
    ? "No results match the filter."
    : incomplete
      ? `⚠ No stored rows — the search was ${exec!.completeness}, so this is NOT a negative. ${exec!.completeness_note}`
      : exec?.completeness === "empty"
        ? "0 hits — complete search. This is a real negative."
        : "No results.";

  return (
    <div className="dock-split">
      {facets && showFacets && (
        <FacetsPane facets={facets} exec={exec} active={filter}
          onPick={(v) => doFilter(filter === v ? "" : v)} />
      )}
      <div className="results-pane">
        <div className="results-toolbar">
          {exec && <span title={exec.completeness_note}><CompletenessBadge exec={exec} /></span>}
          <span className="count">
            {data.filtered_total.toLocaleString()} stored
            {data.backend_total_hits != null && data.backend_total_hits > data.stored_total &&
              ` · ${data.backend_total_hits.toLocaleString()}${data.backend_total_is_exact ? "" : "+"} in SIEM`}
            {data.partial && " · partial"}
          </span>
          {counts && (
            <span className="verdict-tally hint">
              <span className="v-new">{counts.relevant_new} new</span> ·
              <span className="v-rel"> {counts.relevant} similar</span> ·
              <span className="v-irr"> {counts.irrelevant} irrelevant</span>
            </span>
          )}
          {facets && (
            <button className={`sm ${showFacets ? "" : "ghost"}`} onClick={() => setShowFacets(!showFacets)}
              title="Show / hide value counts per field">
              Σ Facets
            </button>
          )}
          {results.length > 0 && (
            <button className="sm" disabled={reviewing} onClick={aiReview}
              title="Have the AI review EVERY result row for relevance — batched, so it covers the whole result set beyond the summary evaluation's row sample.">
              {reviewing ? <Spinner /> : "✦"} AI-review every line
            </button>
          )}
          {evaluated && (
            <button className="good sm" disabled={addingRelevant} onClick={addAllRelevant}
              title="Promote every row marked a relevant finding (new or similar) that is not already on the timeline">
              {addingRelevant ? <Spinner /> : "✓"} Add all relevant to timeline
            </button>
          )}
          {picked.size > 0 && (
            <>
              <span className="badge">{picked.size} selected</span>
              <button className="ghost sm" onClick={() => setPicked(new Set())}>clear</button>
              <button className="primary sm" disabled={adding} onClick={addSelected}>
                {adding ? <Spinner /> : "＋"} Add selected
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
          <input style={{ width: 190 }} placeholder="filter results…" value={filter}
            onChange={(e) => doFilter(e.target.value)} />
        </div>
        <DataTable
          columns={columns}
          rows={results}
          rowKey={(r) => r.id}
          selectedKey={detail?.id || null}
          onRowClick={(r) => setDetail(detail?.id === r.id ? null : r)}
          rowClassName={(r) => {
            const v = verdictOf(r);
            return `${r.added_event_id ? "added" : ""} ${picked.has(r.id) ? "picked" : ""} ${v ? "verdict-" + v : ""}`;
          }}
          defaultSort={{ key: "timestamp", dir: "asc" }}
          empty={emptyText}
        />
      </div>
      {detail && <ResultDetail result={detail} verdict={verdictOf(detail)} onClose={() => setDetail(null)} />}
    </div>
  );
}

// Left-hand "stack counting" strip: top values per field and the values seen
// only once. Clicking a value filters the results table to it.
interface FacetRow { field: string; value: string; count: number }

function FacetsPane({ facets, exec, active, onPick }: {
  facets: Facets; exec: ExecutionBrief | null; active: string; onPick: (value: string) => void;
}) {
  const [mode, setMode] = useState<"top" | "rare">("top");
  const [field, setField] = useState("");
  const src = mode === "top" ? facets.fields : facets.rare;
  const fields = Object.keys(facets.fields).filter((f) => (facets.fields[f] || []).length > 0);
  const rows: FacetRow[] = useMemo(() => Object.entries(src)
    .filter(([f]) => !field || f === field)
    .flatMap(([f, vals]) => (vals || []).map((v) => ({ field: f, value: v.value, count: v.count }))),
  [src, field]);
  const activeRow = active ? rows.find((r) => r.value === active) : undefined;
  const rareTotal = Object.values(facets.rare).reduce((n, v) => n + (v || []).length, 0);

  const columns: Column<FacetRow>[] = [
    { key: "field", label: "Field", width: 90, mono: true },
    { key: "value", label: "Value", width: 150, mono: true },
    { key: "count", label: "#", width: 52, sortValue: (r) => r.count, render: (r) => r.count.toLocaleString() },
  ];

  const scope = facets.source === "backend"
    ? `Counted by the SIEM over all ${exec?.total_hits != null ? exec.total_hits.toLocaleString() + " " : ""}hits`
    : "Counted over stored rows only — not every hit";

  return (
    <div className="facets-pane">
      <div className="facets-head">
        <div className="seg">
          <span className={mode === "top" ? "on" : ""} onClick={() => setMode("top")}>Top</span>
          <span className={mode === "rare" ? "on" : ""} onClick={() => setMode("rare")}
            title="Values seen exactly once in the stored rows — often the interesting ones">
            Rare ({rareTotal})
          </span>
        </div>
        <select value={field} onChange={(e) => setField(e.target.value)} style={{ flex: 1 }}>
          <option value="">all fields</option>
          {fields.map((f) => <option key={f} value={f}>{f}</option>)}
        </select>
      </div>
      <div className={`facets-scope hint ${facets.source === "backend" ? "" : "warn-text"}`} title={scope}>
        {facets.source === "backend" ? "Σ all hits (SIEM)" : "Σ stored rows only"}
      </div>
      <DataTable
        columns={columns}
        rows={rows}
        rowKey={(r) => `${r.field}|${r.value}`}
        selectedKey={activeRow ? `${activeRow.field}|${activeRow.value}` : null}
        onRowClick={(r) => onPick(r.value)}
        defaultSort={mode === "top" ? { key: "count", dir: "desc" } : undefined}
        empty={mode === "rare" ? "No values seen only once." : "No facet values."}
        rowHeight={24}
      />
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
function ResultDetail({ result, verdict, onClose }: {
  result: QueryResult; verdict: Verdict | null; onClose: () => void;
}) {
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
        {verdict && <span className={`badge ${VERDICT_CLASS[verdict]}`}>{VERDICT_LABEL[verdict]}</span>}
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
