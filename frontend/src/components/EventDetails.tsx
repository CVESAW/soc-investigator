import React, { useEffect, useState } from "react";
import { api } from "../api/client";
import type { Query, TimelineEvent } from "../api/types";
import { Badge, categoryBadge, fmtTime, outcomeBadge } from "./ui";

// Dock tab content: every field of the selected timeline event, laid out for
// a wide bottom panel (Wireshark-style detail view).

interface Props {
  investigationId: string;
  event: TimelineEvent | null;
  queries: Query[];
  onNoteSaved: () => void;
  guard: <T>(fn: () => Promise<T>) => Promise<T | undefined>;
  notify: (msg: string, error?: boolean) => void;
}

export function EventDetails({ investigationId, event, queries, onNoteSaved, guard, notify }: Props) {
  const [full, setFull] = useState<TimelineEvent | null>(null);
  const [note, setNote] = useState("");
  const [tags, setTags] = useState("");
  const [tab, setTab] = useState<"fields" | "raw" | "provenance">("fields");
  const [savingNote, setSavingNote] = useState(false);

  useEffect(() => {
    setFull(null);
    if (event) {
      guard(() => api.getEvent(investigationId, event.id)).then((e) => {
        if (e) { setFull(e); setNote(e.analyst_notes || ""); setTags((e.tags || []).join(", ")); }
      });
    }
    // eslint-disable-next-line
  }, [event?.id, investigationId]);

  if (!event) {
    return (
      <div className="empty" style={{ flex: 1, alignSelf: "center" }}>
        <div className="big">📄</div>
        <div>Select a timeline event to inspect it here.</div>
      </div>
    );
  }

  const e = full || event;
  const t = fmtTime(e.timestamp);

  const saveNote = async () => {
    setSavingNote(true);
    const r = await guard(() => api.setNote(investigationId, e.id, note));
    setSavingNote(false);
    if (r) { notify("Note saved."); onNoteSaved(); }
  };
  const toggleKey = async () => {
    const r = await guard(() => api.setKeyEvent(investigationId, e.id, !e.is_key));
    if (r) { setFull({ ...e, ...r }); onNoteSaved(); }
  };
  const saveTags = async () => {
    const list = tags.split(",").map((x) => x.trim()).filter(Boolean);
    const r = await guard(() => api.setTags(investigationId, e.id, list));
    if (r) { notify("Tags saved."); onNoteSaved(); }
  };

  const originQuery = e.originating_query_id
    ? queries.find((q) => q.id === e.originating_query_id) : null;

  return (
    <div className="ed-dock">
      <div className="ed-dock-head">
        <b>{e.activity || e.event_action || "event"}</b>
        {categoryBadge(e.event_type)}
        {outcomeBadge(e.outcome)}
        <Badge kind={e.source_kind === "query_result" ? "ai" : undefined}>
          {e.source_kind === "query_result" ? "from query result" : "pasted evidence"}
        </Badge>
        {e.source_system && <span className="chip">{e.source_system}</span>}
        <button className={`sm ${e.is_key ? "primary" : ""}`} onClick={toggleKey}
          title={e.is_key ? "Key event — part of the case backbone. Click to unmark." : "Mark as a key event"}>
          {e.is_key ? "★ Key event" : "☆ Mark key"}
        </button>
        <div className="spacer" />
        <div className="tabs" style={{ border: "none", padding: 0 }}>
          {(["fields", "raw", "provenance"] as const).map((x) => (
            <div key={x} className={`tab ${tab === x ? "active" : ""}`} onClick={() => setTab(x)}>
              {x === "raw" ? "Raw Content" : x}
            </div>
          ))}
        </div>
      </div>

      <div className="ed-dock-body">
        {tab === "fields" && (
          <div className="ed-cols">
            <div>
              <div className="kvlist wide">
                <Kv k="Timestamp" v={`${t.date} ${t.time}${e.timestamp_inferred ? "  (inferred)" : ""}`} />
                {e.event_id && <Kv k="Event ID" v={e.event_id} />}
                {e.event_action && <Kv k="Action" v={e.event_action} />}
                {e.user && <Kv k="User" v={e.user_domain ? `${e.user_domain}\\${e.user}` : e.user} />}
                {e.host && <Kv k="Host" v={e.host} />}
                {e.source_ip && <Kv k="Source IP" v={e.source_ip} />}
                {e.destination_ip && <Kv k="Dest IP" v={e.destination_ip + (e.destination_port ? ":" + e.destination_port : "")} />}
                {e.process && <Kv k="Process" v={e.process} />}
                {e.parent_process && <Kv k="Parent" v={e.parent_process} />}
                {e.process_command_line && <Kv k="Command line" v={e.process_command_line} />}
                {e.process_executable && <Kv k="Executable" v={e.process_executable} />}
                {e.file_name && <Kv k="File" v={e.file_name} />}
                {e.file_path && <Kv k="File path" v={e.file_path} />}
                {e.file_hash_sha256 && <Kv k="SHA-256" v={e.file_hash_sha256} />}
                {e.network?.dns_question != null &&
                  <Kv k="DNS query" v={String(e.network.dns_question)} />}
                {e.logon_type && <Kv k="Logon type" v={e.logon_type} />}
                {e.logon_id && <Kv k="Logon ID" v={e.logon_id} />}
                {e.target_process && <Kv k="Target process" v={e.target_process} />}
                {e.granted_access && <Kv k="Granted access" v={e.granted_access} />}
                {e.registry_path && <Kv k="Registry path" v={e.registry_path} />}
                {e.registry_value && <Kv k="Registry value" v={e.registry_value} />}
                {e.service_name && <Kv k="Service" v={e.service_name} />}
                {e.task_name && <Kv k="Scheduled task" v={e.task_name} />}
                {e.pipe_name && <Kv k="Named pipe" v={e.pipe_name} />}
              </div>
              {e.script_block_text && (
                <>
                  <div className="section-title">Script block</div>
                  <pre className="codeblock" style={{ maxHeight: 260 }}>{e.script_block_text}</pre>
                </>
              )}
              {/* AI layer -- clearly marked as inferred */}
              {e.ai_context && (
                <>
                  <div className="section-title"><Badge kind="ai">✦ AI context</Badge> <span className="hint">AI-inferred</span></div>
                  <div className="hint">{e.ai_context}</div>
                </>
              )}
            </div>

            {/* Analyst layer -- kept distinct from AI */}
            <div className="ed-side">
              <div className="section-title" style={{ marginTop: 0, borderTop: "none", paddingTop: 0 }}>
                📝 Analyst notes <span className="hint">(never overwritten by AI)</span>
              </div>
              <textarea value={note} onChange={(ev) => setNote(ev.target.value)}
                placeholder="Your analysis of this event…" />
              <button className="sm" style={{ marginTop: 6 }} disabled={savingNote} onClick={saveNote}>
                {savingNote ? "saving…" : "Save note"}
              </button>

              <div className="section-title">Tags</div>
              <input value={tags} onChange={(ev) => setTags(ev.target.value)}
                placeholder="comma,separated,tags" onBlur={saveTags} />
            </div>
          </div>
        )}

        {tab === "raw" && (
          <div style={{ padding: 12 }}>
            <div className="hint" style={{ marginBottom: 8 }}>
              Complete original event — ground truth, preserved verbatim and never modified.
              {e.original_event_reference && <> Source: <span className="mono">{e.original_event_reference}</span></>}
            </div>
            <pre className="codeblock" style={{ maxHeight: "none" }}>{prettyRaw(e.raw_content)}</pre>
          </div>
        )}

        {tab === "provenance" && (
          <div style={{ padding: 12 }}>
            <div className="section-title" style={{ marginTop: 0, borderTop: "none", paddingTop: 0 }}>
              Where this event came from
            </div>
            {e.source_kind === "pasted" ? (
              <div className="hint">Pasted directly by the analyst as initial evidence.</div>
            ) : originQuery ? (
              <>
                <div className="prov-line">selected from query result</div>
                <div className="prov-line">↑ query: <b>{originQuery.title}</b></div>
                <div className="prov-line">↑ objective: {originQuery.objective}</div>
                <div className="prov-line">↑ generated because: {originQuery.reason}</div>
                {originQuery.source_pivot_id &&
                  <div className="prov-line">↑ originated from a suggested pivot</div>}
              </>
            ) : (
              <div className="hint">Promoted from a query result.</div>
            )}
            {e.provenance && e.provenance.length > 0 && (
              <>
                <div className="section-title">Provenance edges</div>
                {e.provenance.map((l, i) => (
                  <div className="prov-line" key={i}>
                    {l.from_type} → <b>{l.relation}</b> → {l.to_type}
                  </div>
                ))}
              </>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

function Kv({ k, v }: { k: string; v: string }) {
  return (
    <div className="kvp">
      <div className="k">{k}</div>
      <div className="v">{v}</div>
    </div>
  );
}

function prettyRaw(raw: string | undefined): string {
  if (!raw) return "(raw content not loaded)";
  try { return JSON.stringify(JSON.parse(raw), null, 2); }
  catch { return raw; }
}
