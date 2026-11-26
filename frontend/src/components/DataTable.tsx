import React, { useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";

// Timeline-Explorer-style grid: real column headers, click-to-sort,
// fixed-height single-line rows (no overlap), sticky header, horizontal
// scroll when the columns are wider than the pane.

export interface Column<T> {
  key: string;
  label: string;
  header?: React.ReactNode;                   // replaces the label in the header cell
  width: number;                              // px
  render?: (row: T) => React.ReactNode;       // default: String(row[key])
  sortValue?: (row: T) => string | number;    // default: row[key]
  title?: (row: T) => string | undefined;     // hover tooltip
  mono?: boolean;
  sortable?: boolean;                         // default true
}

interface Props<T> {
  columns: Column<T>[];
  rows: T[];
  rowKey: (row: T) => string;
  onRowClick?: (row: T) => void;
  selectedKey?: string | null;
  rowClassName?: (row: T) => string;
  defaultSort?: { key: string; dir: "asc" | "desc" };
  empty?: React.ReactNode;
  rowHeight?: number;
}

export function DataTable<T>({
  columns, rows, rowKey, onRowClick, selectedKey, rowClassName,
  defaultSort, empty, rowHeight = 28,
}: Props<T>) {
  const [sort, setSort] = useState(defaultSort || null);
  const scrollRef = useRef<HTMLDivElement>(null);

  const sorted = useMemo(() => {
    if (!sort) return rows;
    const col = columns.find((c) => c.key === sort.key);
    if (!col) return rows;
    const val = col.sortValue || ((r: T) => {
      const v = (r as Record<string, unknown>)[col.key];
      return v == null ? "" : (typeof v === "number" ? v : String(v));
    });
    const dir = sort.dir === "asc" ? 1 : -1;
    return [...rows].sort((a, b) => {
      const va = val(a), vb = val(b);
      if (va < vb) return -dir;
      if (va > vb) return dir;
      return 0;
    });
  }, [rows, sort, columns]);

  const virtualizer = useVirtualizer({
    count: sorted.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => rowHeight,
    overscan: 20,
  });

  const template = columns
    .map((c, i) => (i === columns.length - 1 ? `minmax(${c.width}px, 1fr)` : `${c.width}px`))
    .join(" ");
  const totalWidth = columns.reduce((s, c) => s + c.width, 0);

  const clickSort = (c: Column<T>) => {
    if (c.sortable === false) return;
    setSort((prev) =>
      prev?.key === c.key
        ? { key: c.key, dir: prev.dir === "asc" ? "desc" : "asc" }
        : { key: c.key, dir: "asc" });
  };

  return (
    <div className="dtable" ref={scrollRef}>
      <div className="dtable-inner" style={{ minWidth: totalWidth }}>
        <div className="dtable-head" style={{ gridTemplateColumns: template }}>
          {columns.map((c) => (
            <div
              key={c.key}
              className={`dtable-th ${c.sortable === false ? "" : "sortable"}`}
              onClick={() => clickSort(c)}
              title={c.sortable === false ? undefined : `Sort by ${c.label}`}
            >
              {c.header ?? <span className="th-label">{c.label}</span>}
              {sort?.key === c.key && (
                <span className="th-sort">{sort.dir === "asc" ? "▲" : "▼"}</span>
              )}
            </div>
          ))}
        </div>

        {sorted.length === 0 ? (
          <div className="empty hint">{empty || "No rows."}</div>
        ) : (
          <div style={{ height: virtualizer.getTotalSize(), position: "relative" }}>
            {virtualizer.getVirtualItems().map((v) => {
              const row = sorted[v.index];
              const key = rowKey(row);
              return (
                <div
                  key={key}
                  className={[
                    "dtable-row",
                    key === selectedKey ? "selected" : "",
                    onRowClick ? "clickable" : "",
                    rowClassName ? rowClassName(row) : "",
                  ].join(" ")}
                  style={{
                    gridTemplateColumns: template,
                    height: rowHeight,
                    transform: `translateY(${v.start}px)`,
                  }}
                  onClick={onRowClick ? () => onRowClick(row) : undefined}
                >
                  {columns.map((c) => {
                    const raw = (row as Record<string, unknown>)[c.key];
                    const text = raw == null ? "" : String(raw);
                    return (
                      <div
                        key={c.key}
                        className={`dtable-td ${c.mono ? "mono" : ""}`}
                        title={c.title ? c.title(row) : (c.render ? undefined : text || undefined)}
                      >
                        {c.render ? c.render(row) : text}
                      </div>
                    );
                  })}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}

// ---- multi-select (checkbox column + bulk toolbars) ----

/** Picked-row bookkeeping for bulk actions. Picks that vanish from `rows`
 *  (filtered away, deleted) are dropped so a bulk action never touches them. */
export interface RowSelection {
  picked: Set<string>;
  toggle: (key: string) => void;
  toggleAll: () => void;
  all: boolean;
  clear: () => void;
}

export function useRowSelection<T>(rows: T[], rowKey: (row: T) => string): RowSelection {
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const keys = useMemo(() => new Set(rows.map(rowKey)), [rows]);   // eslint-disable-line
  const live = useMemo(
    () => new Set(Array.from(picked).filter((k) => keys.has(k))), [picked, keys]);
  const toggle = (k: string) => setPicked((prev) => {
    const n = new Set(prev);
    n.has(k) ? n.delete(k) : n.add(k);
    return n;
  });
  const all = keys.size > 0 && live.size === keys.size;
  const toggleAll = () => setPicked(all ? new Set() : new Set(keys));
  return { picked: live, toggle, toggleAll, all, clear: () => setPicked(new Set()) };
}

export function selectColumn<T>(
  sel: RowSelection, rowKey: (row: T) => string,
): Column<T> {
  return {
    key: "_pick", label: "", width: 28, sortable: false,
    header: (
      <input type="checkbox" checked={sel.all} title="select all"
        onChange={sel.toggleAll} onClick={(e) => e.stopPropagation()} />
    ),
    render: (r) => (
      <input type="checkbox" checked={sel.picked.has(rowKey(r))}
        onClick={(e) => e.stopPropagation()} onChange={() => sel.toggle(rowKey(r))} />
    ),
  };
}
