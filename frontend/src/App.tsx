import React, { useCallback, useEffect, useRef, useState } from "react";
import { Panel, PanelGroup, PanelResizeHandle } from "react-resizable-panels";
import { api, ApiError } from "./api/client";
import type { Health, Investigation, Query, TimelineEvent } from "./api/types";
import type { Connection } from "./api/types";
import { Badge, DetachedPanel } from "./components/ui";
import { Timeline } from "./components/Timeline";
import { InvestigationPanel } from "./components/InvestigationPanel";
import { DockPanel, ResultsTabSpec } from "./components/DockPanel";
import { NewInvestigationModal, PasteEventModal } from "./components/Modals";
import { Settings } from "./components/Settings";
import { useInvestigationActions } from "./hooks/useInvestigationActions";
import { useNotifier } from "./hooks/useNotifier";
import { usePopouts } from "./hooks/usePopouts";
import { useSync } from "./hooks/useSync";
import { routeKey } from "./popout/route";
import { publish } from "./popout/sync";

const POPUP_BLOCKED =
  "Your browser blocked the pop-up. Allow pop-ups for this site to detach panels.";

export default function App() {
  const { notify, guard, toastNode } = useNotifier();
  const [health, setHealth] = useState<Health | null>(null);
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [current, setCurrent] = useState<Investigation | null>(null);
  const [events, setEvents] = useState<TimelineEvent[]>([]);
  const [queries, setQueries] = useState<Query[]>([]);
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);
  const [showNew, setShowNew] = useState(false);
  const [showPaste, setShowPaste] = useState(false);
  const [showExport, setShowExport] = useState(false);
  const [showInvMenu, setShowInvMenu] = useState(false);
  const [showSettings, setShowSettings] = useState(false);
  const [connections, setConnections] = useState<Connection[]>([]);
  const [autoOnEvent, setAutoOnEvent] = useState(false);

  // Read inside callbacks that outlive the render they were created in.
  const currentIdRef = useRef<string | null>(null);

  // Results tables torn off into their own window, so that closing one docks
  // its tab again instead of quietly losing it. Keyed by pop-out key.
  const detached = useRef(new Map<string, ResultsTabSpec & { investigationId: string }>());
  const popouts = usePopouts(useCallback((key: string) => {
    const spec = detached.current.get(key);
    if (!spec) return;                 // timeline / event dock themselves
    detached.current.delete(key);
    if (spec.investigationId !== currentIdRef.current) return;
    setResultTabs((prev) => prev.some((t) => t.executionId === spec.executionId)
      ? prev
      : [...prev, { executionId: spec.executionId, title: spec.title }]);
    setActiveDockTab(`results:${spec.executionId}`);
  }, []));

  const loadAutomationFlag = useCallback(() => {
    api.getAppSettings()
      .then((s) => setAutoOnEvent(Boolean(s.values.auto_run_on_new_event)))
      .catch(() => {});
  }, []);

  const refreshHealthAndConnections = useCallback(() => {
    api.health().then(setHealth).catch(() => {});
    api.listConnections().then(setConnections).catch(() => {});
    loadAutomationFlag();
  }, [loadAutomationFlag]);

  // ---- bottom dock (Wireshark-style detail tabs) ----
  const [resultTabs, setResultTabs] = useState<ResultsTabSpec[]>([]);
  const [activeDockTab, setActiveDockTab] = useState("event");

  const openResults = useCallback((executionId: string, queryTitle: string) => {
    // Already torn off into its own window — raise that window instead of
    // opening a second copy of the same table here.
    const key = routeKey({
      kind: "results", investigationId: current?.id ?? "", executionId, title: queryTitle,
    });
    if (popouts.focus(key)) return;
    setResultTabs((prev) => prev.some((t) => t.executionId === executionId)
      ? prev
      : [...prev, { executionId, title: queryTitle }]);
    setActiveDockTab(`results:${executionId}`);
  }, [popouts, current]);

  const closeResults = useCallback((executionId: string) => {
    setResultTabs((prev) => prev.filter((t) => t.executionId !== executionId));
    setActiveDockTab((prev) => prev === `results:${executionId}` ? "event" : prev);
  }, []);

  const selectEvent = useCallback((id: string) => {
    setSelectedEventId(id);
    setActiveDockTab("event");
    if (current) publish({ kind: "event-selected", investigationId: current.id, eventId: id });
  }, [current]);

  // ---- initial load ----
  useEffect(() => {
    api.health().then(setHealth).catch(() =>
      notify("Backend unreachable. Is the FastAPI server running on :8000?", true));
    api.listConnections().then(setConnections).catch(() => {});
    loadAutomationFlag();
    guard(() => api.listInvestigations()).then((list) => {
      if (list) {
        setInvestigations(list);
        if (list.length && !current) selectInvestigation(list[0].id);
      }
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const refreshTimeline = useCallback(async (invId: string) => {
    const [tl, qs, inv] = await Promise.all([
      api.getTimeline(invId), api.listQueries(invId), api.getInvestigation(invId),
    ]);
    setEvents(tl);
    setQueries(qs);
    setCurrent(inv);
  }, []);

  const selectInvestigation = useCallback(async (invId: string) => {
    setSelectedEventId(null);
    setResultTabs([]);
    setActiveDockTab("event");
    await guard(() => refreshTimeline(invId));
  }, [guard, refreshTimeline]);

  const refreshQueries = useCallback(async () => {
    if (!current) return;
    const qs = await guard(() => api.listQueries(current.id));
    if (qs) setQueries(qs);
    const inv = await guard(() => api.getInvestigation(current.id));
    if (inv) setCurrent(inv);
  }, [current, guard]);

  // ---- cross-window fan-out ----
  // Anything that mutates shared state refreshes locally *and* tells the other
  // windows, so a promotion made in a popped-out results table lands in this
  // timeline immediately.
  const timelineChanged = useCallback(async () => {
    if (!current) return;
    await guard(() => refreshTimeline(current.id));
    publish({ kind: "timeline-changed", investigationId: current.id });
  }, [current, guard, refreshTimeline]);

  const queriesChanged = useCallback(async () => {
    await refreshQueries();
    if (current) publish({ kind: "queries-changed", investigationId: current.id });
  }, [current, refreshQueries]);

  useSync((msg) => {
    if (!current) return;
    if ("investigationId" in msg && msg.investigationId !== current.id) return;
    if (msg.kind === "timeline-changed") guard(() => refreshTimeline(current.id));
    else if (msg.kind === "queries-changed") refreshQueries();
    else if (msg.kind === "event-selected") setSelectedEventId(msg.eventId);
  });

  // ---- tear-off ----
  const timelineKey = current ? routeKey({ kind: "timeline", investigationId: current.id }) : null;
  const eventKey = current
    ? routeKey({ kind: "event", investigationId: current.id, eventId: "" }) : null;
  const timelinePoppedOut = !!timelineKey && popouts.isOpen(timelineKey);
  const eventPoppedOut = !!eventKey && popouts.isOpen(eventKey);

  const popOutTimeline = useCallback(() => {
    if (!current) return;
    if (!popouts.open({ kind: "timeline", investigationId: current.id })) notify(POPUP_BLOCKED, true);
  }, [current, popouts, notify]);

  const popOutEvent = useCallback(() => {
    if (!current) return;
    const ok = popouts.open({
      kind: "event", investigationId: current.id, eventId: selectedEventId || "",
    });
    if (!ok) notify(POPUP_BLOCKED, true);
  }, [current, selectedEventId, popouts, notify]);

  const popOutResults = useCallback((executionId: string, title: string) => {
    if (!current) return;
    const ok = popouts.open({
      kind: "results", investigationId: current.id, executionId, title,
    });
    if (!ok) { notify(POPUP_BLOCKED, true); return; }
    detached.current.set(
      routeKey({ kind: "results", investigationId: current.id, executionId, title }),
      { executionId, title, investigationId: current.id },
    );
    closeResults(executionId);   // the tab moves to the new window, it isn't copied
  }, [current, popouts, closeResults, notify]);

  // ---- actions ----
  const { busy, generate, autoRun } = useInvestigationActions({
    investigationId: current?.id ?? null,
    notify,
    guard,
    onTimelineChanged: timelineChanged,
    onQueriesChanged: queriesChanged,
  });

  const onCreateInvestigation = async (title: string, desc: string, connectionId: string | null) => {
    const inv = await guard(() => api.createInvestigation(title, desc, connectionId));
    if (inv) {
      setInvestigations((p) => [inv, ...p]);
      setShowNew(false);
      await selectInvestigation(inv.id);
      notify("Investigation created.");
    }
  };

  const onPaste = async (raw: string) => {
    if (!current) return;
    const ev = await guard(() => api.pasteEvent(current.id, raw));
    if (ev) {
      setShowPaste(false);
      await refreshTimeline(current.id);
      publish({ kind: "timeline-changed", investigationId: current.id });
      selectEvent(ev.id);
      notify(`Event normalized and added: ${ev.activity || ev.event_type || "event"}`);
      if (autoOnEvent) {
        notify("Automation enabled — investigating the new event…");
        await autoRun("configured");
      }
    }
  };

  const onGenerate = generate;

  const toggleKeyEvent = useCallback(async (ev: TimelineEvent) => {
    if (!current) return;
    const r = await guard(() => api.setKeyEvent(current.id, ev.id, !ev.is_key));
    if (r) await timelineChanged();
  }, [current, guard, timelineChanged]);

  const onDraftQuery = async (title: string): Promise<string | undefined> => {
    if (!current) return undefined;
    const r = await guard(() => api.draftQuery(current.id, title));
    return r?.query;
  };

  const download = (kind: "timeline.csv" | "report.md" | "iocs.md") => {
    if (!current) return;
    const a = document.createElement("a");
    a.href = `/api/investigations/${current.id}/export/${kind}`;
    a.download = "";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setShowExport(false);
  };

  const onCreateQuery = async (body: {
    title: string; query: string;
    time_range_start: string; time_range_end: string;
  }): Promise<boolean> => {
    if (!current) return false;
    const q = await guard(() => api.createQuery(current.id, body));
    if (q) {
      await queriesChanged();
      notify(`Custom query added: "${q.title}". Run it when ready.`);
      return true;
    }
    return false;
  };

  const onDeleteInvestigation = async () => {
    if (!current) return;
    if (!confirm(`Delete investigation "${current.title}" and all its events, queries and results? This cannot be undone.`))
      return;
    const deletedId = current.id;
    try {
      await api.deleteInvestigation(deletedId);
    } catch (e) {
      const msg = e instanceof ApiError ? `${e.status}: ${e.message}` : String(e);
      notify(msg, true);
      return;
    }
    // Any window still showing this investigation has nothing left to show.
    publish({ kind: "investigation-deleted", investigationId: deletedId });
    const remaining = investigations.filter((i) => i.id !== deletedId);
    setInvestigations(remaining);
    setSelectedEventId(null);
    setResultTabs([]);
    setActiveDockTab("event");
    if (remaining.length) {
      await selectInvestigation(remaining[0].id);
    } else {
      setCurrent(null);
      setEvents([]);
      setQueries([]);
    }
    notify("Investigation deleted.");
  };

  currentIdRef.current = current?.id ?? null;

  const selectedEvent = events.find((e) => e.id === selectedEventId) || null;

  return (
    <div className="app">
      <div className="topbar">
        <div className="brand">SOC<span className="dot">·</span>Investigator</div>
        <select
          value={current?.id || ""}
          onChange={(e) => selectInvestigation(e.target.value)}
        >
          {investigations.length === 0 && <option value="">No investigations</option>}
          {investigations.map((i) => (
            <option key={i.id} value={i.id}>{i.title}</option>
          ))}
        </select>
        <div className="menu-wrap">
          <button
            className="ghost"
            disabled={!current}
            title="Investigation actions"
            onClick={() => setShowInvMenu(!showInvMenu)}
          >
            ⋯
          </button>
          {showInvMenu && current && (
            <>
              <div className="menu-overlay" onClick={() => setShowInvMenu(false)} />
              <div className="menu">
                <button
                  className="danger-ghost"
                  onClick={() => { setShowInvMenu(false); onDeleteInvestigation(); }}
                >
                  🗑 Delete investigation
                  <span className="menu-sub">
                    Removes this investigation and all its events, queries and results.
                  </span>
                </button>
              </div>
            </>
          )}
        </div>
        <button onClick={() => setShowNew(true)}>+ New</button>
        <button className="primary" disabled={!current} onClick={() => setShowPaste(true)}>
          Paste Event
        </button>
        <div className="menu-wrap">
          <button disabled={!current} onClick={() => setShowExport(!showExport)}>
            Export ▾
          </button>
          {showExport && current && (
            <>
              <div className="menu-overlay" onClick={() => setShowExport(false)} />
              <div className="menu">
                <button onClick={() => download("timeline.csv")}
                  title="Curated main timeline as CSV (opens in Excel / Timeline Explorer)">
                  ⬇ Timeline (CSV)
                </button>
                <button onClick={() => download("report.md")}
                  title="Written investigation report: narrative timeline, queries, findings, IoCs">
                  ⬇ Written report (Markdown)
                </button>
                <button onClick={() => download("iocs.md")}
                  title="Indicators of Compromise grouped by type, Pyramid of Pain order">
                  ⬇ IoC list (Markdown)
                </button>
              </div>
            </>
          )}
        </div>
        <div className="spacer" />
        {current && (
          <span className="hint">
            {current.counts.events || 0} events · {current.counts.queries || 0} queries
          </span>
        )}
        <button className="ghost" title="Settings" onClick={() => setShowSettings(true)}>⚙</button>
        {health && (
          <span className="flex hint">
            <span title={health.data_source.detail || "not tested"}>
              <Badge kind={health.data_source.ok === true ? "good" : health.data_source.ok === false ? "bad" : undefined}>
                {health.data_source.platform || "no source"}
                {health.data_sources && health.data_sources.length > 1 ? ` +${health.data_sources.length - 1}` : ""}
              </Badge>
            </span>
            <span
              title={
                health.ai?.model
                  ? `${health.ai.provider} · ${health.ai.model}` +
                    (health.ai.live ? "" : " · NOT connected — falling back to the heuristic engine")
                  : "Deterministic rule-based engine — no LLM, no data leaves this machine"
              }
            >
              <Badge kind="ai">
                AI: {health.ai?.model || health.ai_provider}
                {health.ai && !health.ai.live ? " (offline)" : ""}
              </Badge>
            </span>
          </span>
        )}
      </div>

      <div className="panes">
        {!current ? (
          <div className="empty" style={{ marginTop: 80 }}>
            <div className="big">🛡️</div>
            <div>Create an investigation to begin.</div>
            <div style={{ marginTop: 12 }}>
              <button className="primary" onClick={() => setShowNew(true)}>
                + New investigation
              </button>
            </div>
          </div>
        ) : (
          <PanelGroup direction="vertical" autoSaveId="soc-vertical">
            <Panel defaultSize={62} minSize={30}>
              <PanelGroup direction="horizontal" autoSaveId="soc-panes">
                <Panel defaultSize={58} minSize={30}>
                  {timelinePoppedOut ? (
                    <div className="pane">
                      <DetachedPanel
                        label="The main timeline"
                        onBringBack={() => timelineKey && popouts.bringBack(timelineKey)}
                      />
                    </div>
                  ) : (
                    <Timeline
                      events={events}
                      selectedId={selectedEventId}
                      onSelect={selectEvent}
                      onGenerate={onGenerate}
                      onAutoRun={() => autoRun("full")}
                      busy={busy}
                      uncovered={current.counts.uncovered_intents || 0}
                      onPopOut={popOutTimeline}
                      onToggleKey={toggleKeyEvent}
                    />
                  )}
                </Panel>
                <PanelResizeHandle className="resize-handle" />
                <Panel defaultSize={42} minSize={24}>
                  <InvestigationPanel
                    investigationId={current.id}
                    investigation={current}
                    queries={queries}
                    events={events}
                    onOpenDockTab={setActiveDockTab}
                    onQueriesChanged={queriesChanged}
                    onOpenResults={openResults}
                    onCreateQuery={onCreateQuery}
                    onDraftQuery={onDraftQuery}
                    notify={notify}
                    guard={guard}
                  />
                </Panel>
              </PanelGroup>
            </Panel>
            <PanelResizeHandle className="resize-handle resize-handle-h" />
            <Panel defaultSize={38} minSize={15}>
              <DockPanel
                activeTab={activeDockTab}
                onActivate={setActiveDockTab}
                resultTabs={resultTabs}
                onCloseResults={closeResults}
                onPopOutResults={popOutResults}
                onPopOutEvent={popOutEvent}
                eventPoppedOut={eventPoppedOut}
                onBringBackEvent={() => eventKey && popouts.bringBack(eventKey)}
                investigationId={current.id}
                investigation={current}
                selectedEvent={selectedEvent}
                queries={queries}
                onNoteSaved={timelineChanged}
                onTimelineChanged={timelineChanged}
                onQueriesChanged={queriesChanged}
                notify={notify}
                guard={guard}
              />
            </Panel>
          </PanelGroup>
        )}
      </div>

      {showNew && (
        <NewInvestigationModal
          connections={connections}
          onClose={() => setShowNew(false)}
          onCreate={onCreateInvestigation}
        />
      )}
      {showSettings && (
        <Settings
          onClose={() => { setShowSettings(false); loadAutomationFlag(); }}
          onConnectionsChanged={refreshHealthAndConnections}
          notify={notify}
          guard={guard}
        />
      )}
      {showPaste && (
        <PasteEventModal onClose={() => setShowPaste(false)} onPaste={onPaste} />
      )}
      {toastNode}
    </div>
  );
}
