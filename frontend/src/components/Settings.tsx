import React, { useEffect, useMemo, useState } from "react";
import { api } from "../api/client";
import type {
  AppSettings, Connection, ConnectorCatalogEntry,
} from "../api/types";
import { Badge, Spinner } from "./ui";

interface Props {
  onClose: () => void;
  onConnectionsChanged: () => void;   // let App refresh health/topbar
  notify: (msg: string, error?: boolean) => void;
  guard: <T>(fn: () => Promise<T>) => Promise<T | undefined>;
}

type Section = "connectors" | "ai" | "automation" | "execution" | "defaults" | "about";

const SECTIONS: { key: Section; label: string; icon: string }[] = [
  { key: "connectors", label: "Data Connectors", icon: "🔌" },
  { key: "ai", label: "Analysis Engine", icon: "✦" },
  { key: "automation", label: "Automation", icon: "⚡" },
  { key: "execution", label: "Query Execution & Safety", icon: "⚙" },
  { key: "defaults", label: "Investigation Defaults", icon: "🎯" },
  { key: "about", label: "About / Diagnostics", icon: "ⓘ" },
];

export function Settings({ onClose, onConnectionsChanged, notify, guard }: Props) {
  const [section, setSection] = useState<Section>("connectors");

  return (
    <div className="settings-bg" onClick={onClose}>
      <div className="settings" onClick={(e) => e.stopPropagation()}>
        <div className="settings-nav">
          <div className="settings-title">Settings</div>
          {SECTIONS.map((s) => (
            <div
              key={s.key}
              className={`settings-navitem ${section === s.key ? "active" : ""}`}
              onClick={() => setSection(s.key)}
            >
              <span className="i">{s.icon}</span> {s.label}
            </div>
          ))}
          <div className="spacer" style={{ flex: 1 }} />
          <button className="ghost" onClick={onClose}>Close</button>
        </div>
        <div className="settings-body">
          {section === "connectors" && (
            <ConnectorsSection
              notify={notify} guard={guard}
              onChanged={onConnectionsChanged} />
          )}
          {(section === "ai" || section === "automation" || section === "execution" || section === "defaults") && (
            <AppSettingsSection group={section} notify={notify} guard={guard} />
          )}
          {section === "about" && <AboutSection guard={guard} />}
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Data Connectors
// ---------------------------------------------------------------------------

function ConnectorsSection({ notify, guard, onChanged }: {
  notify: Props["notify"]; guard: Props["guard"]; onChanged: () => void;
}) {
  const [catalog, setCatalog] = useState<ConnectorCatalogEntry[]>([]);
  const [conns, setConns] = useState<Connection[]>([]);
  const [loading, setLoading] = useState(true);
  const [editing, setEditing] = useState<Connection | "new" | null>(null);
  const [testing, setTesting] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    const [cat, list] = await Promise.all([
      guard(() => api.connectorCatalog()), guard(() => api.listConnections()),
    ]);
    if (cat) setCatalog(cat);
    if (list) setConns(list);
    setLoading(false);
  };
  useEffect(() => { load(); /* eslint-disable-next-line */ }, []);

  const afterMutate = async () => { setEditing(null); await load(); onChanged(); };

  const test = async (c: Connection) => {
    setTesting(c.id);
    const r = await guard(() => api.testConnection(c.id));
    setTesting(null);
    if (r) {
      notify(r.ok ? `${c.name}: ${r.detail}` : `${c.name}: ${r.detail}`, !r.ok);
      await load();
    }
  };

  const setDefault = async (c: Connection) => {
    const r = await guard(() => api.setDefaultConnection(c.id));
    if (r) { await load(); onChanged(); }
  };

  const del = async (c: Connection) => {
    if (!confirm(`Delete connector "${c.name}"?`)) return;
    const r = await guard(() => api.deleteConnection(c.id));
    if (r !== undefined) { notify("Connector deleted."); await afterMutate(); }
  };

  if (loading) return <div className="hint"><Spinner /> loading connectors…</div>;

  if (editing) {
    return (
      <ConnectionForm
        catalog={catalog}
        existing={editing === "new" ? null : editing}
        onCancel={() => setEditing(null)}
        onSaved={afterMutate}
        notify={notify}
        guard={guard}
      />
    );
  }

  return (
    <div>
      <div className="settings-head">
        <div>
          <h2>Data Connectors</h2>
          <div className="hint">
            The SIEM/EDR instances this workspace queries. Credentials stay on the
            backend, encrypted at rest — they never reach the browser.
          </div>
        </div>
        <button className="primary" onClick={() => setEditing("new")}>+ Add connector</button>
      </div>

      {conns.length === 0 && <div className="empty hint">No connectors configured.</div>}

      {conns.map((c) => (
        <div key={c.id} className="conn-card">
          <div className="conn-main">
            <div className="conn-title">
              <span className={`status-dot ${c.last_test?.ok === true ? "ok" : c.last_test?.ok === false ? "bad" : "unknown"}`} />
              <b>{c.name}</b>
              <Badge>{c.display_name}</Badge>
              {c.is_default && <Badge kind="good">default</Badge>}
              {!c.enabled && <Badge kind="bad">disabled</Badge>}
              {!c.verified_platform && (
                <Badge kind="medium" >provisional</Badge>
              )}
              {c.managed_by_env && <span className="hint">managed by env</span>}
            </div>
            <div className="conn-sub hint">
              {String(c.config.url || c.config.base_url || "")}
              {c.config.index_pattern ? ` · ${c.config.index_pattern}` : ""}
              {c.config.index ? ` · ${c.config.index}` : ""}
              {" · "}{c.supported_intent_count} of 30 intents supported
              {c.last_test?.detail ? ` · last test: ${c.last_test.detail}` : " · not tested"}
            </div>
          </div>
          <div className="conn-actions">
            <button className="sm" disabled={testing === c.id} onClick={() => test(c)}>
              {testing === c.id ? <Spinner /> : "Test"}
            </button>
            {!c.is_default && c.enabled &&
              <button className="sm" onClick={() => setDefault(c)}>Make default</button>}
            {!c.managed_by_env && (
              <>
                <button className="sm" onClick={() => setEditing(c)}>Edit</button>
                <button className="sm danger-ghost" onClick={() => del(c)}>Delete</button>
              </>
            )}
          </div>
        </div>
      ))}

      {!catalog.every((p) => p.verified) && (
        <div className="hint" style={{ marginTop: 14 }}>
          <b>Provisional</b> connectors (Wazuh, Splunk, CrowdStrike, SentinelOne)
          have working configuration, connection tests, and query translation,
          but their execution paths and field mappings have not yet been verified
          against a live instance. Only Elasticsearch is execution-verified.
        </div>
      )}
    </div>
  );
}

function ConnectionForm({ catalog, existing, onCancel, onSaved, notify, guard }: {
  catalog: ConnectorCatalogEntry[];
  existing: Connection | null;
  onCancel: () => void;
  onSaved: () => void;
  notify: Props["notify"];
  guard: Props["guard"];
}) {
  const [platform, setPlatform] = useState(existing?.platform || catalog[0]?.platform || "elastic");
  const spec = useMemo(() => catalog.find((c) => c.platform === platform), [catalog, platform]);
  const [name, setName] = useState(existing?.name || "");
  const [config, setConfig] = useState<Record<string, unknown>>(existing?.config || {});
  const [secret, setSecret] = useState<Record<string, string>>({});
  const [saving, setSaving] = useState(false);

  const setC = (k: string, v: unknown) => setConfig((p) => ({ ...p, [k]: v }));
  const setS = (k: string, v: string) => setSecret((p) => ({ ...p, [k]: v }));

  const save = async () => {
    setSaving(true);
    if (existing) {
      const r = await guard(() => api.updateConnection(existing.id, {
        name, config, secret: Object.keys(secret).length ? secret : undefined,
      }));
      setSaving(false);
      if (r) { notify("Connector updated."); onSaved(); }
    } else {
      const r = await guard(() => api.createConnection({
        name: name || spec?.display_name || platform, platform, config, secret,
      }));
      setSaving(false);
      if (r) { notify("Connector added."); onSaved(); }
    }
  };

  return (
    <div>
      <div className="settings-head">
        <h2>{existing ? `Edit ${existing.name}` : "Add connector"}</h2>
      </div>

      {!existing && (
        <div className="field">
          <label>Platform</label>
          <select value={platform} onChange={(e) => { setPlatform(e.target.value); setConfig({}); setSecret({}); }}>
            {catalog.map((c) => (
              <option key={c.platform} value={c.platform}>
                {c.display_name}{c.verified ? "" : " (provisional)"}
              </option>
            ))}
          </select>
          {spec && !spec.verified && (
            <div className="hint" style={{ marginTop: 4 }}>
              Provisional: configurable and testable, but not yet verified against a live instance.
            </div>
          )}
        </div>
      )}

      <div className="field">
        <label>Name</label>
        <input value={name} onChange={(e) => setName(e.target.value)}
          placeholder={spec?.display_name} />
      </div>

      {spec?.fields.map((f) => (
        <div className="field" key={f.key}>
          <label>{f.label}</label>
          {f.type === "bool" ? (
            <label className="switch">
              <input type="checkbox"
                checked={config[f.key] === undefined ? (f.default as boolean ?? true) : Boolean(config[f.key])}
                onChange={(e) => setC(f.key, e.target.checked)} />
              <span className="hint">{f.label}</span>
            </label>
          ) : (
            <input value={String(config[f.key] ?? "")} placeholder={f.placeholder}
              onChange={(e) => setC(f.key, e.target.value)} />
          )}
        </div>
      ))}

      {spec && spec.secret_fields.length > 0 && (
        <div className="section-title" style={{ marginTop: 12 }}>
          Credentials <span className="hint">(write-only — stored encrypted, never shown again)</span>
        </div>
      )}
      {spec?.secret_fields.map((f) => (
        <div className="field" key={f.key}>
          <label>
            {f.label}
            {existing?.secrets_set?.[f.key] && <span className="hint"> — currently set; leave blank to keep</span>}
          </label>
          <input type="password" autoComplete="new-password"
            value={secret[f.key] ?? ""}
            placeholder={existing?.secrets_set?.[f.key] ? "•••••••• set" : ""}
            onChange={(e) => setS(f.key, e.target.value)} />
          {f.help && <div className="hint">{f.help}</div>}
        </div>
      ))}

      <div className="row" style={{ marginTop: 16 }}>
        <button className="ghost" onClick={onCancel}>Cancel</button>
        <button className="primary" disabled={saving} onClick={save}>
          {saving ? <Spinner /> : existing ? "Save changes" : "Add connector"}
        </button>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Generic app-settings section (AI / execution / defaults)
// ---------------------------------------------------------------------------

const GROUP_META: Record<string, { title: string; hint: string }> = {
  ai: { title: "Analysis Engine", hint: "Which engine analyses query results and drafts queries. 'heuristic' is deterministic and sends nothing off-box. 'ollama' targets any local OpenAI-compatible server (Ollama, LM Studio, vLLM, llama.cpp) — set its base URL/model below; pointed at localhost, no data leaves the machine. 'anthropic'/'openai' send normalized fields only." },
  automation: { title: "Automation", hint: "Optional hands-off workflow. All off by default — the tool's default is manual review, where you approve/reject and run each query. Enable these to have the pipeline generate, run, evaluate, and enumerate on its own, bounded by the caps below." },
  execution: { title: "Query Execution & Safety", hint: "Global guardrails applied to every query against every connector." },
  defaults: { title: "Investigation Defaults", hint: "Defaults applied to new investigations and pivots." },
};

// Friendlier labels than the raw setting keys, where it helps.
const FIELD_LABELS: Record<string, string> = {
  ollama_base_url: "Local model base URL (OpenAI-compatible /v1)",
  ollama_model: "Local model name",
  ollama_api_key: "Local model API key (optional)",
  auto_generate: "Auto-generate queries for new events",
  auto_execute: "Auto-run (execute) generated queries",
  auto_evaluate: "Auto-evaluate results",
  auto_enumerate_pivots: "Auto-enumerate — accept suggested pivots to widen the investigation",
  auto_max_queries: "Max queries auto-run per pass",
  auto_max_pivot_depth: "Max pivot generations to follow",
  auto_run_on_new_event: "Run automatically whenever an event is added",
};

function AppSettingsSection({ group, notify, guard }: {
  group: string; notify: Props["notify"]; guard: Props["guard"];
}) {
  const [data, setData] = useState<AppSettings | null>(null);
  const [draft, setDraft] = useState<Record<string, unknown>>({});
  const [saving, setSaving] = useState(false);

  const load = async () => {
    const r = await guard(() => api.getAppSettings());
    if (r) { setData(r); setDraft({}); }
  };
  useEffect(() => { load(); /* eslint-disable-next-line */ }, [group]);

  if (!data) return <div className="hint"><Spinner /> loading…</div>;

  const keys = Object.keys(data.schema).filter((k) => data.schema[k].group === group);
  const meta = GROUP_META[group];

  const val = (k: string) => (k in draft ? draft[k] : data.values[k]);
  const set = (k: string, v: unknown) => setDraft((p) => ({ ...p, [k]: v }));

  const save = async () => {
    if (Object.keys(draft).length === 0) return;
    setSaving(true);
    const r = await guard(() => api.putAppSettings(draft));
    setSaving(false);
    if (r) { notify("Settings saved."); await load(); }
  };

  return (
    <div>
      <div className="settings-head">
        <div><h2>{meta.title}</h2><div className="hint">{meta.hint}</div></div>
        <button className="primary" disabled={saving || Object.keys(draft).length === 0} onClick={save}>
          {saving ? <Spinner /> : "Save"}
        </button>
      </div>

      {keys.map((k) => {
        const s = data.schema[k];
        const label = FIELD_LABELS[k] || k.replace(/_/g, " ");
        if (s.type === "secret") {
          const isSet = Boolean(data.values[k + "_set"]);
          return (
            <div className="field" key={k}>
              <label>{label}{isSet && <span className="hint"> — set; leave blank to keep</span>}</label>
              <input type="password" autoComplete="new-password"
                placeholder={isSet ? "•••••••• set" : "not set"}
                value={(draft[k] as string) ?? ""}
                onChange={(e) => set(k, e.target.value)} />
            </div>
          );
        }
        if (s.type === "bool") {
          return (
            <div className="field" key={k}>
              <label className="switch">
                <input type="checkbox" checked={Boolean(val(k))}
                  onChange={(e) => set(k, e.target.checked)} />
                <span>{label}</span>
              </label>
            </div>
          );
        }
        if (s.type === "enum") {
          return (
            <div className="field" key={k}>
              <label>{label}</label>
              <select value={String(val(k))} onChange={(e) => set(k, e.target.value)}>
                {s.choices!.map((c) => <option key={c} value={c}>{c || "(none)"}</option>)}
              </select>
            </div>
          );
        }
        return (
          <div className="field" key={k}>
            <label>{label}{s.type === "int" && (s.min !== undefined) && <span className="hint"> ({s.min}–{s.max})</span>}</label>
            <input type={s.type === "int" ? "number" : "text"}
              value={String(val(k) ?? "")}
              min={s.min} max={s.max}
              onChange={(e) => set(k, s.type === "int" ? Number(e.target.value) : e.target.value)} />
          </div>
        );
      })}
    </div>
  );
}

// ---------------------------------------------------------------------------
// About / Diagnostics
// ---------------------------------------------------------------------------

function AboutSection({ guard }: { guard: Props["guard"] }) {
  const [health, setHealth] = useState<import("../api/types").Health | null>(null);
  useEffect(() => {
    guard(() => api.health()).then((h) => h && setHealth(h));
    /* eslint-disable-next-line */
  }, []);
  return (
    <div>
      <div className="settings-head"><h2>About / Diagnostics</h2></div>
      <div className="kvlist wide">
        <div className="kvp"><div className="k">Analysis engine</div>
          <div className="v">{health?.ai?.provider} {health?.ai?.model ? `· ${health.ai.model}` : ""} {health?.ai && !health.ai.live ? "(offline)" : ""}</div></div>
      </div>
      <div className="section-title">Connector health (last recorded test)</div>
      {(health?.data_sources || []).map((s) => (
        <div key={s.id} className="conn-sub">
          <span className={`status-dot ${s.ok === true ? "ok" : s.ok === false ? "bad" : "unknown"}`} />
          <b>{s.name}</b> <span className="hint">{s.platform}{s.is_default ? " · default" : ""} — {s.detail || "not tested"}</span>
        </div>
      ))}
    </div>
  );
}
