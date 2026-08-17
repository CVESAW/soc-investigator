import React, { useMemo, useState } from "react";
import type { TimelineEvent } from "../api/types";
import { categoryBadge, fmtTime, outcomeBadge } from "./ui";
import { Column, DataTable } from "./DataTable";

interface Props {
  events: TimelineEvent[];
  selectedId: string | null;
  onSelect: (id: string) => void;
  onGenerate: (scope: "new" | "all") => void;
  onAutoRun: () => void;
  busy: boolean;
  uncovered: number;
}

const COLUMNS: Column<TimelineEvent>[] = [
  {
    key: "timestamp", label: "Time (UTC)", width: 150, mono: true,
    sortValue: (e) => e.timestamp || "",
    render: (e) => {
      const t = fmtTime(e.timestamp);
      return <>{t.date} {t.time}{e.timestamp_inferred ? " *" : ""}</>;
    },
    title: (e) => e.timestamp_inferred ? "timestamp inferred" : e.timestamp,
  },
  {
    key: "event_type", label: "Type", width: 110,
    sortValue: (e) => e.event_type || "",
    render: (e) => categoryBadge(e.event_type),
  },
  {
    key: "source_kind", label: "Source", width: 80,
    render: (e) => (
      <span className={`src-tag ${e.source_kind}`}>
        {e.source_kind === "query_result" ? "query" : "pasted"}
      </span>
    ),
  },
  { key: "activity", label: "Activity", width: 260 },
  { key: "user", label: "User", width: 110, mono: true },
  {
    key: "host", label: "Host", width: 120, mono: true,
    render: (e) => e.host ? e.host.split(".")[0] : "",
    title: (e) => e.host || undefined,
  },
  { key: "source_ip", label: "Src IP", width: 110, mono: true },
  { key: "destination_ip", label: "Dst IP", width: 110, mono: true },
  { key: "process", label: "Process", width: 130, mono: true },
  { key: "process_command_line", label: "Command Line", width: 260, mono: true },
  {
    key: "outcome", label: "Outcome", width: 90,
    sortValue: (e) => e.outcome || "",
    render: (e) => outcomeBadge(e.outcome),
  },
  {
    key: "tags", label: "Tags / Notes", width: 160,
    sortValue: (e) => (e.tags || []).join(","),
    render: (e) => (
      <>
        {e.tags?.map((tag) => <span key={tag} className="badge" style={{ marginRight: 4 }}>{tag}</span>)}
        {e.analyst_notes && <span title={e.analyst_notes}>📝</span>}
      </>
    ),
  },
];

export function Timeline({ events, selectedId, onSelect, onGenerate, onAutoRun, busy, uncovered }: Props) {
  const [filter, setFilter] = useState("");
  const [typeFilter, setTypeFilter] = useState("");

  const types = useMemo(
    () => Array.from(new Set(events.map((e) => e.event_type).filter(Boolean))).sort() as string[],
    [events]);

  const filtered = useMemo(() => {
    const needle = filter.toLowerCase();
    return events.filter((e) => {
      if (typeFilter && e.event_type !== typeFilter) return false;
      if (!needle) return true;
      return ((e.activity || "") + (e.user || "") + (e.host || "") +
        (e.process_command_line || "") + (e.source_ip || "") +
        (e.analyst_notes || "")).toLowerCase().includes(needle);
    });
  }, [events, filter, typeFilter]);

  return (
    <div className="pane">
      <div className="pane-head">
        <h2>Main Timeline</h2>
        <span className="hint">{filtered.length}/{events.length}</span>
        <div className="spacer" />
        <button
          className="primary"
          disabled={busy || events.length === 0}
          onClick={() => onGenerate("new")}
          title="Generate queries only for investigative angles not yet covered"
        >
          {busy ? <span className="spin" /> : "＋"} Generate — New Events
          {uncovered > 0 && <span style={{ marginLeft: 6, opacity: .8 }}>({uncovered})</span>}
        </button>
        <button
          disabled={busy || events.length === 0}
          onClick={() => onGenerate("all")}
          title="Broader reassessment of the ENTIRE timeline, including relationships and prior results"
        >
          Generate — All Events
        </button>
        <button
          className="good"
          disabled={busy || events.length === 0}
          onClick={onAutoRun}
          title="Auto-investigate now: generate, run, and evaluate queries in one pass (enumerate pivots if enabled in Settings). Bounded by the caps in Settings › Automation."
        >
          {busy ? <span className="spin" /> : "⚡"} Auto-investigate
        </button>
      </div>

      <div className="tl-controls">
        <input
          placeholder="Filter timeline (user, host, IP, command line, notes)…"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        />
        <select style={{ width: 150 }} value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)}>
          <option value="">All types</option>
          {types.map((t) => <option key={t} value={t}>{t}</option>)}
        </select>
      </div>

      <div className="pane-body" style={{ overflow: "hidden", display: "flex" }}>
        {events.length === 0 ? (
          <div className="empty" style={{ flex: 1 }}>
            <div className="big">🕓</div>
            <div>The timeline is empty.</div>
            <div className="hint" style={{ marginTop: 6 }}>
              Paste a raw security event JSON to begin. It becomes curated
              evidence — query results never land here automatically.
            </div>
          </div>
        ) : (
          <DataTable
            columns={COLUMNS}
            rows={filtered}
            rowKey={(e) => e.id}
            selectedKey={selectedId}
            onRowClick={(e) => onSelect(e.id)}
            defaultSort={{ key: "timestamp", dir: "asc" }}
            empty="No events match the filter."
          />
        )}
      </div>
    </div>
  );
}
