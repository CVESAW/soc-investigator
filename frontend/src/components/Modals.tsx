import React, { useState } from "react";
import type { Connection } from "../api/types";

const SAMPLE_LOGIN = JSON.stringify({
  "@timestamp": "2020-05-02T02:55:56.721Z",
  event: { category: ["authentication"], action: "logged-in", code: "4624",
           outcome: "success", dataset: "windows.security" },
  host: { name: "reception.dmevals.local" },
  user: { name: "tflenderson", domain: "dmevals" },
  source: { ip: "45.77.65.211", port: 51512 },
  winlog: { event_id: "4624", logon: { type: "RemoteInteractive" } },
}, null, 2);

const SAMPLE_PS = JSON.stringify({
  "@timestamp": "2020-05-02T03:02:04.324Z",
  event: { category: ["process"], type: ["start"], action: "process-created",
           code: "1", dataset: "windows.sysmon_operational" },
  host: { name: "scranton.dmevals.local" },
  user: { name: "pbeesly", domain: "dmevals" },
  process: {
    name: "powershell.exe",
    executable: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    command_line: "powershell.exe -NoP -NonI -W Hidden -Enc SQBFAFgA",
    entity_id: "{process-guid}",
    parent: { name: "explorer.exe", entity_id: "{parent-guid}" },
  },
}, null, 2);

export function NewInvestigationModal({ connections, onClose, onCreate }: {
  connections: Connection[];
  onClose: () => void;
  onCreate: (title: string, desc: string, connectionId: string | null) => void;
}) {
  const [title, setTitle] = useState("");
  const [desc, setDesc] = useState("");
  const [connId, setConnId] = useState("");   // "" -> default connector
  const enabled = connections.filter((c) => c.enabled);
  const submit = () => title.trim() && onCreate(title, desc, connId || null);
  return (
    <div className="modal-bg" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <h2>New investigation</h2>
        <div className="field">
          <label>Title</label>
          <input autoFocus value={title} onChange={(e) => setTitle(e.target.value)}
            placeholder="e.g. Suspicious RDP login — tflenderson"
            onKeyDown={(e) => e.key === "Enter" && submit()} />
        </div>
        <div className="field">
          <label>Description (optional)</label>
          <textarea value={desc} onChange={(e) => setDesc(e.target.value)}
            style={{ fontFamily: "var(--sans)" }} />
        </div>
        {enabled.length > 1 && (
          <div className="field">
            <label>Data connector</label>
            <select value={connId} onChange={(e) => setConnId(e.target.value)}>
              <option value="">Default connector</option>
              {enabled.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name} ({c.display_name}){c.is_default ? " · default" : ""}
                </option>
              ))}
            </select>
            <div className="hint" style={{ marginTop: 4 }}>
              Every query in this investigation runs against this data source.
            </div>
          </div>
        )}
        <div className="row">
          <button className="ghost" onClick={onClose}>Cancel</button>
          <button className="primary" disabled={!title.trim()} onClick={submit}>
            Create
          </button>
        </div>
      </div>
    </div>
  );
}

// datetime-local input value (UTC) from a Date
function toLocalInput(d: Date): string {
  return d.toISOString().slice(0, 16);
}

export function AddQueryModal({ defaultStart, defaultEnd, onClose, onCreate, onDraft }: {
  defaultStart: Date;
  defaultEnd: Date;
  onClose: () => void;
  onCreate: (body: {
    title: string; query: string;
    time_range_start: string; time_range_end: string;
  }) => void;
  onDraft: (title: string) => Promise<string | undefined>;
}) {
  const [title, setTitle] = useState("");
  const [query, setQuery] = useState("");
  const [drafting, setDrafting] = useState(false);
  const [start, setStart] = useState(toLocalInput(defaultStart));
  const [end, setEnd] = useState(toLocalInput(defaultEnd));

  const draft = async () => {
    if (!title.trim()) return;
    setDrafting(true);
    const q = await onDraft(title.trim());
    setDrafting(false);
    if (q) setQuery(q);
  };

  const valid = query.trim().length > 0 && start && end;
  const submit = () => valid && onCreate({
    title: title.trim(),
    query: query.trim(),
    time_range_start: `${start}:00Z`,
    time_range_end: `${end}:00Z`,
  });

  return (
    <div className="modal-bg" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <h2>Add custom query</h2>
        <div className="hint" style={{ marginBottom: 8 }}>
          Written in Lucene query string syntax and run against the SIEM with
          the same guardrails as generated queries (mandatory time bound,
          capped result count). It is created as a proposal — you still run it
          explicitly.
        </div>
        <div className="field">
          <label>Title (optional)</label>
          <input autoFocus value={title} onChange={(e) => setTitle(e.target.value)}
            placeholder="e.g. RDP logons from external IPs" />
        </div>
        <div className="field">
          <label className="flex" style={{ justifyContent: "space-between" }}>
            <span>Query (Lucene query string)</span>
            <button className="ghost sm" disabled={!title.trim() || drafting} onClick={draft}
              title="Draft the query automatically from the title — review and edit before adding">
              {drafting ? "drafting…" : "✦ Generate from title"}
            </button>
          </label>
          <textarea value={query} onChange={(e) => setQuery(e.target.value)}
            placeholder='e.g. event.category:authentication AND source.ip:45.77.65.211&#10;e.g. process.name:powershell.exe AND NOT user.name:svc-*'
            style={{ minHeight: 90 }} />
        </div>
        <div className="flex" style={{ gap: 10 }}>
          <div className="field" style={{ flex: 1 }}>
            <label>From (UTC)</label>
            <input type="datetime-local" value={start} onChange={(e) => setStart(e.target.value)} />
          </div>
          <div className="field" style={{ flex: 1 }}>
            <label>To (UTC)</label>
            <input type="datetime-local" value={end} onChange={(e) => setEnd(e.target.value)} />
          </div>
        </div>
        <div className="row">
          <button className="ghost" onClick={onClose}>Cancel</button>
          <button className="primary" disabled={!valid} onClick={submit}>
            Add query
          </button>
        </div>
      </div>
    </div>
  );
}

export function PasteEventModal({ onClose, onPaste }: {
  onClose: () => void;
  onPaste: (raw: string) => void;
}) {
  const [raw, setRaw] = useState("");
  return (
    <div className="modal-bg" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <h2>Paste raw security event</h2>
        <div className="hint" style={{ marginBottom: 8 }}>
          Paste a single event as JSON (ECS, raw Windows event log, or generic).
          It is normalized into the canonical timeline schema; the complete
          original is preserved as Raw Content.
        </div>
        <textarea
          autoFocus
          value={raw}
          onChange={(e) => setRaw(e.target.value)}
          placeholder='{ "@timestamp": "...", "event": { ... }, "user": { ... } }'
          style={{ minHeight: 260 }}
        />
        <div className="flex" style={{ marginTop: 8, gap: 6 }}>
          <span className="hint">Samples:</span>
          <button className="ghost sm" onClick={() => setRaw(SAMPLE_LOGIN)}>suspicious login</button>
          <button className="ghost sm" onClick={() => setRaw(SAMPLE_PS)}>PowerShell exec</button>
        </div>
        <div className="row">
          <button className="ghost" onClick={onClose}>Cancel</button>
          <button className="primary" disabled={!raw.trim()} onClick={() => onPaste(raw)}>
            Normalize & add to timeline
          </button>
        </div>
      </div>
    </div>
  );
}
