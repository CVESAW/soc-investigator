import React, { useCallback, useEffect, useMemo, useState } from "react";
import { api, ApiError } from "../api/client";
import type {
  ActionKind, ActionStatus, CaseAction, CaseStatus, Confidence, Disposition, Investigation,
  InvestigationPatch, Question, QuestionStatus, ScopeEntity, ScopeStatus, Severity,
} from "../api/types";
import { Column, DataTable } from "./DataTable";
import { Spinner, fmtStamp } from "./ui";

// Dock tab: the case record -- verdict, the incident questions the case must
// answer, the scope board of affected entities, and containment actions.
// Each section is a dense table, not a form of cards.

interface Props {
  investigation: Investigation;
  /** Changes whenever the investigation is reloaded (new events, queries...). */
  refreshKey: unknown;
  onInvestigationChanged: () => void;
  notify: (msg: string, error?: boolean) => void;
  guard: <T>(fn: () => Promise<T>) => Promise<T | undefined>;
}

type Section = "verdict" | "questions" | "scope" | "containment";

export function CaseView(props: Props) {
  const [section, setSection] = useState<Section>("verdict");
  const c = props.investigation.counts;
  return (
    <div className="results-pane">
      <div className="tabs">
        {(["verdict", "questions", "scope", "containment"] as Section[]).map((s) => (
          <div key={s} className={`tab ${section === s ? "active" : ""}`} onClick={() => setSection(s)}>
            {s[0].toUpperCase() + s.slice(1)}
            {s === "questions" && c.open_questions != null && <span className="n">{c.open_questions} open</span>}
          </div>
        ))}
      </div>
      {section === "verdict" && <VerdictSection {...props} />}
      {section === "questions" && <QuestionsSection {...props} />}
      {section === "scope" && <ScopeSection {...props} />}
      {section === "containment" && <ContainmentSection {...props} />}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Verdict

const DISPOSITIONS: Disposition[] = ["undetermined", "true_positive", "false_positive", "benign"];
const SEVERITIES: Severity[] = ["unknown", "low", "medium", "high", "critical"];
const CONFIDENCES: Confidence[] = ["low", "medium", "high"];
const STATUSES: CaseStatus[] = ["open", "contained", "closed"];

interface VerdictForm {
  disposition: Disposition; severity: Severity; confidence: Confidence | "";
  status: CaseStatus; hypothesis: string; root_cause: string;
  first_malicious_at: string; last_malicious_at: string;
}

// <input type="datetime-local"> is zone-less; everything here is UTC.
const toInput = (iso: string | null) => {
  if (!iso) return "";
  const d = new Date(iso);
  return isNaN(d.getTime()) ? "" : d.toISOString().slice(0, 16);
};
const fromInput = (v: string) => (v ? `${v}:00Z` : null);

function formOf(inv: Investigation): VerdictForm {
  return {
    disposition: inv.disposition || "undetermined",
    severity: inv.severity || "unknown",
    confidence: inv.confidence || "",
    status: inv.status || "open",
    hypothesis: inv.hypothesis || "",
    root_cause: inv.root_cause || "",
    first_malicious_at: toInput(inv.first_malicious_at),
    last_malicious_at: toInput(inv.last_malicious_at),
  };
}

function VerdictSection({ investigation: inv, onInvestigationChanged, notify, guard }: Props) {
  const [form, setForm] = useState<VerdictForm>(() => formOf(inv));
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);
  const [unmet, setUnmet] = useState<string[] | null>(null);
  const [brief, setBrief] = useState<string | null>(null);

  // Pick up server-side changes, but never clobber unsaved edits.
  useEffect(() => {
    if (!dirty) setForm(formOf(inv));
    // eslint-disable-next-line
  }, [inv.id, inv.updated_at]);
  useEffect(() => { setDirty(false); setUnmet(null); setBrief(null); }, [inv.id]);

  const set = <K extends keyof VerdictForm>(k: K, v: VerdictForm[K]) => {
    setForm((f) => ({ ...f, [k]: v }));
    setDirty(true);
  };

  const save = async (extra: InvestigationPatch = {}) => {
    const patch: InvestigationPatch = {
      disposition: form.disposition,
      severity: form.severity,
      confidence: form.confidence || null,
      status: form.status,
      hypothesis: form.hypothesis,
      root_cause: form.root_cause,
      first_malicious_at: fromInput(form.first_malicious_at),
      last_malicious_at: fromInput(form.last_malicious_at),
      ...extra,
    };
    setSaving(true);
    try {
      const r = await api.updateInvestigation(inv.id, patch);
      setForm(formOf(r));
      setDirty(false);
      setUnmet(null);
      notify(r.status === "closed" && inv.status !== "closed" ? "Case closed." : "Case saved.");
      onInvestigationChanged();
    } catch (e) {
      // Closing is gated: the 409 detail lists what is still missing.
      if (e instanceof ApiError && e.status === 409) {
        setUnmet(e.message.replace(/^Cannot close:\s*/i, "").split(";").map((s) => s.trim()).filter(Boolean));
      } else {
        notify(e instanceof ApiError ? `${e.status}: ${e.message}` : String(e), true);
      }
    } finally {
      setSaving(false);
    }
  };

  const closeCase = async () => {
    const chk = await guard(() => api.closeCheck(inv.id));
    if (!chk) return;
    if (chk.ok) save({ status: "closed" });
    else setUnmet(chk.unmet);
  };

  const loadBrief = () => {
    guard(() => api.getBrief(inv.id)).then((b) => b && setBrief(b.text));
  };

  return (
    <div className="case-body">
      <div className="case-form">
        <div className="case-grid">
          <Field label="Disposition">
            <select value={form.disposition} onChange={(e) => set("disposition", e.target.value as Disposition)}>
              {DISPOSITIONS.map((d) => <option key={d} value={d}>{d.replace(/_/g, " ")}</option>)}
            </select>
          </Field>
          <Field label="Severity">
            <select value={form.severity} onChange={(e) => set("severity", e.target.value as Severity)}>
              {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </Field>
          <Field label="Confidence">
            <select value={form.confidence} onChange={(e) => set("confidence", e.target.value as Confidence | "")}>
              <option value="">—</option>
              {CONFIDENCES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </Field>
          <Field label="Status">
            <select value={form.status} onChange={(e) => set("status", e.target.value as CaseStatus)}>
              {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </Field>
          <Field label="First malicious (UTC)">
            <input type="datetime-local" value={form.first_malicious_at}
              onChange={(e) => set("first_malicious_at", e.target.value)} />
          </Field>
          <Field label="Last malicious (UTC)">
            <input type="datetime-local" value={form.last_malicious_at}
              onChange={(e) => set("last_malicious_at", e.target.value)} />
          </Field>
        </div>
        <div className="case-text">
          <Field label="Working hypothesis">
            <textarea rows={3} value={form.hypothesis} placeholder="What you currently believe happened…"
              onChange={(e) => set("hypothesis", e.target.value)} />
          </Field>
          <Field label="Root cause">
            <textarea rows={3} value={form.root_cause} placeholder="How the attacker got in / why this fired…"
              onChange={(e) => set("root_cause", e.target.value)} />
          </Field>
        </div>
      </div>

      <div className="flex wrap" style={{ marginTop: 8 }}>
        <button className="primary sm" disabled={saving || !dirty} onClick={() => save()}>
          {saving ? <Spinner /> : "💾"} Save
        </button>
        {inv.status !== "closed" && (
          <button className="sm" disabled={saving} onClick={closeCase}
            title="Check the closure criteria, then close the case">
            ✓ Close case
          </button>
        )}
        {dirty && <span className="hint">unsaved changes</span>}
        {inv.closed_at && <span className="hint">closed {fmtStamp(inv.closed_at)}</span>}
      </div>

      {unmet && (
        <div className="warn-banner" style={{ marginTop: 8 }}>
          <div><b>⚠ Not ready to close:</b></div>
          <ul style={{ margin: "4px 0 6px", paddingLeft: 18 }}>
            {unmet.map((u, i) => <li key={i}>{u}</li>)}
          </ul>
          <span className="flex">
            <button className="sm danger-ghost" disabled={saving}
              onClick={() => save({ status: "closed", force: true })}>
              Close anyway
            </button>
            <button className="ghost sm" onClick={() => setUnmet(null)}>cancel</button>
          </span>
        </div>
      )}

      <details className="ai-brief" onToggle={(e) => {
        if ((e.target as HTMLDetailsElement).open && brief === null) loadBrief();
      }}>
        <summary>✦ What the AI sees <span className="hint">— the case brief sent with every AI call</span></summary>
        {brief === null
          ? <div className="hint"><Spinner /> loading…</div>
          : (
            <>
              <button className="ghost sm" onClick={loadBrief} style={{ marginTop: 4 }}>↻ refresh</button>
              <pre className="codeblock" style={{ whiteSpace: "pre-wrap", maxHeight: 320 }}>{brief || "(empty)"}</pre>
            </>
          )}
      </details>
    </div>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="field">
      <label>{label}</label>
      {children}
    </div>
  );
}

/** Single-line inline editor for a table cell: commits on blur / Enter. */
function CellText({ value, onSave, placeholder }: {
  value: string; onSave: (v: string) => void; placeholder?: string;
}) {
  return (
    <input
      key={value}
      className="cell-input"
      defaultValue={value}
      placeholder={placeholder}
      title={value || undefined}
      onClick={(e) => e.stopPropagation()}
      onKeyDown={(e) => {
        if (e.key === "Enter") (e.target as HTMLInputElement).blur();
        if (e.key === "Escape") { (e.target as HTMLInputElement).value = value; (e.target as HTMLInputElement).blur(); }
      }}
      onBlur={(e) => { if (e.target.value !== value) onSave(e.target.value); }}
    />
  );
}

function CellSelect<T extends string>({ value, options, onChange, className }: {
  value: T; options: readonly T[]; onChange: (v: T) => void; className?: string;
}) {
  return (
    <select className={`cell-input ${className || ""}`} value={value}
      onClick={(e) => e.stopPropagation()} onChange={(e) => onChange(e.target.value as T)}>
      {options.map((o) => <option key={o} value={o}>{o.replace(/_/g, " ")}</option>)}
    </select>
  );
}

// Keep a list in sync with one updated row.
const replaceIn = <T extends { id: string }>(list: T[], row: T) =>
  list.map((x) => (x.id === row.id ? row : x));

// ---------------------------------------------------------------------------
// Questions

const Q_STATUSES: QuestionStatus[] = ["unknown", "partial", "answered", "not_applicable"];
const Q_CLASS: Record<QuestionStatus, string> = {
  unknown: "", partial: "s-warn", answered: "s-good", not_applicable: "s-muted",
};

function QuestionsSection({ investigation: inv, refreshKey, onInvestigationChanged, notify, guard }: Props) {
  const [rows, setRows] = useState<Question[] | null>(null);
  const [text, setText] = useState("");

  const load = useCallback(() => {
    guard(() => api.listQuestions(inv.id)).then((r) => r && setRows(r));
  }, [inv.id, guard]);
  useEffect(() => { load(); }, [load, refreshKey]);

  const update = async (q: Question, patch: Parameters<typeof api.updateQuestion>[1]) => {
    const r = await guard(() => api.updateQuestion(q.id, patch));
    if (r) {
      setRows((prev) => prev && replaceIn(prev, r));
      if (patch.status) onInvestigationChanged();
    }
  };
  const add = async () => {
    if (!text.trim()) return;
    const r = await guard(() => api.addQuestion(inv.id, text.trim()));
    if (r) { setText(""); setRows((prev) => [...(prev || []), r]); onInvestigationChanged(); }
  };
  const remove = async (q: Question) => {
    if (!confirm(`Delete the question "${q.text}"?`)) return;
    const ok = await guard(() => api.deleteQuestion(q.id).then(() => true));
    if (ok) { setRows((prev) => prev && prev.filter((x) => x.id !== q.id)); notify("Question deleted."); onInvestigationChanged(); }
  };

  const columns: Column<Question>[] = [
    { key: "sort", label: "#", width: 36, mono: true, render: (q) => String(q.sort) },
    { key: "text", label: "Question", width: 300 },
    {
      key: "status", label: "Status", width: 130,
      render: (q) => <CellSelect value={q.status} options={Q_STATUSES} className={Q_CLASS[q.status]}
        onChange={(v) => update(q, { status: v })} />,
    },
    {
      key: "answer", label: "Answer", width: 320, sortable: true,
      render: (q) => <CellText value={q.answer} placeholder="answer…" onSave={(v) => update(q, { answer: v })} />,
    },
    {
      key: "evidence", label: "Evidence", width: 70,
      sortValue: (q) => q.evidence_event_ids.length,
      render: (q) => q.evidence_event_ids.length ? String(q.evidence_event_ids.length) : "",
      title: (q) => q.evidence_event_ids.length ? `${q.evidence_event_ids.length} timeline event(s) cited` : undefined,
    },
    {
      key: "queries", label: "Queries", width: 80, mono: true,
      sortValue: (q) => q.query_counts.total ? q.query_counts.executed / q.query_counts.total : -1,
      render: (q) => q.query_counts.total ? `${q.query_counts.executed}/${q.query_counts.total}` : "",
      title: (q) => `${q.query_counts.executed} executed of ${q.query_counts.total} · ${q.query_counts.ready} ready to run`,
    },
    {
      key: "_del", label: "", width: 34, sortable: false,
      render: (q) => q.builtin ? null : (
        <button className="ghost sm" title="Delete this custom question"
          onClick={(e) => { e.stopPropagation(); remove(q); }}>✕</button>
      ),
    },
  ];

  return (
    <>
      <div className="results-toolbar">
        <input style={{ flex: 1, maxWidth: 480 }} placeholder="Add a custom question this case must answer…"
          value={text} onChange={(e) => setText(e.target.value)}
          onKeyDown={(e) => { if (e.key === "Enter") add(); }} />
        <button className="sm" disabled={!text.trim()} onClick={add}>＋ Add question</button>
        <div className="spacer" style={{ flex: 1 }} />
        {rows && <span className="count">
          {rows.filter((q) => q.status === "answered" || q.status === "not_applicable").length}/{rows.length} resolved
        </span>}
      </div>
      {rows === null
        ? <div className="empty hint"><Spinner /> loading…</div>
        : <DataTable columns={columns} rows={rows} rowKey={(q) => q.id}
            defaultSort={{ key: "sort", dir: "asc" }} empty="No questions." />}
    </>
  );
}

// ---------------------------------------------------------------------------
// Scope

const SCOPE_STATUSES: ScopeStatus[] = ["unchecked", "suspected", "compromised", "cleared"];
const SCOPE_CLASS: Record<ScopeStatus, string> = {
  unchecked: "", suspected: "s-warn", compromised: "s-bad", cleared: "s-good",
};

function ScopeSection({ investigation: inv, refreshKey, guard }: Props) {
  const [rows, setRows] = useState<ScopeEntity[] | null>(null);
  const [kind, setKind] = useState("");
  const [status, setStatus] = useState("");

  useEffect(() => {
    guard(() => api.getScope(inv.id)).then((r) => r && setRows(r));
  }, [inv.id, guard, refreshKey]);

  const kinds = useMemo(
    () => Array.from(new Set((rows || []).map((r) => r.kind))).sort(), [rows]);
  const shown = useMemo(() => (rows || []).filter((r) =>
    (!kind || r.kind === kind) && (!status || r.scope_status === status)), [rows, kind, status]);

  const update = async (r: ScopeEntity, patch: { scope_status?: ScopeStatus; scope_note?: string }) => {
    const u = await guard(() => api.updateEntity(r.id, patch));
    if (u) setRows((prev) => prev && replaceIn(prev, u));
  };

  const columns: Column<ScopeEntity>[] = [
    { key: "kind", label: "Kind", width: 80 },
    { key: "value", label: "Value", width: 260, mono: true },
    {
      key: "scope_status", label: "Scope", width: 130,
      render: (r) => <CellSelect value={r.scope_status} options={SCOPE_STATUSES}
        className={SCOPE_CLASS[r.scope_status]} onChange={(v) => update(r, { scope_status: v })} />,
    },
    { key: "event_count", label: "Events", width: 64, mono: true, sortValue: (r) => r.event_count },
    { key: "first_seen", label: "First seen (UTC)", width: 150, mono: true, render: (r) => fmtStamp(r.first_seen) },
    { key: "last_seen", label: "Last seen (UTC)", width: 150, mono: true, render: (r) => fmtStamp(r.last_seen) },
    {
      key: "scope_note", label: "Note", width: 260,
      render: (r) => <CellText value={r.scope_note} placeholder="note…" onSave={(v) => update(r, { scope_note: v })} />,
    },
  ];

  const tally = (s: ScopeStatus) => (rows || []).filter((r) => r.scope_status === s).length;

  return (
    <>
      <div className="results-toolbar">
        <select style={{ width: 140 }} value={kind} onChange={(e) => setKind(e.target.value)}>
          <option value="">All kinds</option>
          {kinds.map((k) => <option key={k} value={k}>{k}</option>)}
        </select>
        <select style={{ width: 140 }} value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="">Any scope</option>
          {SCOPE_STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <span className="count">{shown.length}/{rows?.length ?? 0}</span>
        <div className="spacer" style={{ flex: 1 }} />
        {rows && (
          <span className="hint">
            <span className="s-bad">{tally("compromised")} compromised</span> ·{" "}
            <span className="s-warn">{tally("suspected")} suspected</span> ·{" "}
            <span className="s-good">{tally("cleared")} cleared</span> · {tally("unchecked")} unchecked
          </span>
        )}
      </div>
      {rows === null
        ? <div className="empty hint"><Spinner /> loading…</div>
        : <DataTable columns={columns} rows={shown} rowKey={(r) => r.id}
            defaultSort={{ key: "event_count", dir: "desc" }}
            empty="No entities yet — they are extracted from timeline events." />}
    </>
  );
}

// ---------------------------------------------------------------------------
// Containment

const ACTION_KINDS: ActionKind[] = [
  "isolate_host", "disable_account", "reset_credentials", "block_ip",
  "block_domain", "block_hash", "remove_persistence", "other",
];
const ACTION_STATUSES: ActionStatus[] = ["planned", "in_progress", "done", "not_needed"];
const ACTION_CLASS: Record<ActionStatus, string> = {
  planned: "", in_progress: "s-warn", done: "s-good", not_needed: "s-muted",
};

function ContainmentSection({ investigation: inv, refreshKey, notify, guard }: Props) {
  const [rows, setRows] = useState<CaseAction[] | null>(null);
  const [draft, setDraft] = useState<{ kind: ActionKind; target: string; owner: string; notes: string }>(
    { kind: "isolate_host", target: "", owner: "", notes: "" });
  const [suggesting, setSuggesting] = useState(false);

  useEffect(() => {
    guard(() => api.listActions(inv.id)).then((r) => r && setRows(r));
  }, [inv.id, guard, refreshKey]);

  const update = async (a: CaseAction, patch: Parameters<typeof api.updateAction>[1]) => {
    const u = await guard(() => api.updateAction(a.id, patch));
    if (u) setRows((prev) => prev && replaceIn(prev, u));
  };
  const add = async () => {
    if (!draft.target.trim()) return;
    const r = await guard(() => api.createAction(inv.id, { ...draft, target: draft.target.trim() }));
    if (r) {
      setRows((prev) => [...(prev || []), r]);
      setDraft((d) => ({ ...d, target: "", notes: "" }));
    }
  };
  const remove = async (a: CaseAction) => {
    const ok = await guard(() => api.deleteAction(a.id).then(() => true));
    if (ok) setRows((prev) => prev && prev.filter((x) => x.id !== a.id));
  };
  const suggest = async () => {
    setSuggesting(true);
    const before = rows?.length ?? 0;
    const r = await guard(() => api.suggestActions(inv.id));
    setSuggesting(false);
    if (r) {
      setRows(r);
      const added = r.length - before;
      notify(added > 0
        ? `Planned ${added} action(s) from compromised scope entities.`
        : "No new actions — mark entities compromised on the Scope board first.");
    }
  };

  const columns: Column<CaseAction>[] = [
    { key: "kind", label: "Action", width: 150, render: (a) => a.kind.replace(/_/g, " ") },
    { key: "target", label: "Target", width: 240, mono: true },
    {
      key: "status", label: "Status", width: 130,
      render: (a) => <CellSelect value={a.status} options={ACTION_STATUSES}
        className={ACTION_CLASS[a.status]} onChange={(v) => update(a, { status: v })} />,
    },
    {
      key: "owner", label: "Owner", width: 130,
      render: (a) => <CellText value={a.owner} placeholder="owner…" onSave={(v) => update(a, { owner: v })} />,
    },
    {
      key: "notes", label: "Notes", width: 300,
      render: (a) => <CellText value={a.notes} placeholder="notes…" onSave={(v) => update(a, { notes: v })} />,
    },
    { key: "updated_at", label: "Updated (UTC)", width: 150, mono: true, render: (a) => fmtStamp(a.updated_at) },
    {
      key: "_del", label: "", width: 34, sortable: false,
      render: (a) => (
        <button className="ghost sm" title="Delete this action"
          onClick={(e) => { e.stopPropagation(); remove(a); }}>✕</button>
      ),
    },
  ];

  return (
    <>
      <div className="results-toolbar">
        <select style={{ width: 160 }} value={draft.kind}
          onChange={(e) => setDraft({ ...draft, kind: e.target.value as ActionKind })}>
          {ACTION_KINDS.map((k) => <option key={k} value={k}>{k.replace(/_/g, " ")}</option>)}
        </select>
        <input style={{ width: 200 }} placeholder="target (host, account, IP…)" value={draft.target}
          onChange={(e) => setDraft({ ...draft, target: e.target.value })}
          onKeyDown={(e) => { if (e.key === "Enter") add(); }} />
        <input style={{ width: 120 }} placeholder="owner" value={draft.owner}
          onChange={(e) => setDraft({ ...draft, owner: e.target.value })} />
        <input style={{ width: 200 }} placeholder="notes" value={draft.notes}
          onChange={(e) => setDraft({ ...draft, notes: e.target.value })}
          onKeyDown={(e) => { if (e.key === "Enter") add(); }} />
        <button className="sm" disabled={!draft.target.trim()} onClick={add}>＋ Add</button>
        <div className="spacer" style={{ flex: 1 }} />
        <button className="sm" disabled={suggesting} onClick={suggest}
          title="Plan actions for every entity marked compromised on the Scope board">
          {suggesting ? <Spinner /> : "✦"} Suggest from scope
        </button>
      </div>
      {rows === null
        ? <div className="empty hint"><Spinner /> loading…</div>
        : <DataTable columns={columns} rows={rows} rowKey={(a) => a.id}
            empty="No containment actions yet. Add one, or suggest them from the scope board." />}
    </>
  );
}
