import React, { useCallback, useEffect, useState } from "react";
import { api } from "../api/client";
import type { Investigation, Query, TimelineEvent } from "../api/types";
import { EventDetails } from "../components/EventDetails";
import { ResultsTable } from "../components/ResultsTable";
import { Timeline } from "../components/Timeline";
import { useInvestigationActions } from "../hooks/useInvestigationActions";
import { useNotifier } from "../hooks/useNotifier";
import { useSync } from "../hooks/useSync";
import { PopoutRoute, routeHash, routeKey } from "./route";
import { publish, subscribe } from "./sync";

// Root of a popped-out window. It renders exactly one panel, full-bleed,
// against the same backend as the main window. Nothing is shared through
// React -- every window fetches for itself, and they keep each other current
// over the sync bus.

export function PopoutRoot({ route }: { route: PopoutRoute }) {
  const { notify, guard, toastNode } = useNotifier();
  const key = routeKey(route);
  const [investigation, setInvestigation] = useState<Investigation | null>(null);
  const [missing, setMissing] = useState(false);

  // Presence: tell the main window this panel is over here, answer its ping
  // after it reloads, and honour "bring it back".
  useEffect(() => {
    publish({ kind: "popout-opened", key });
    const off = subscribe((msg) => {
      if (msg.kind === "ping") publish({ kind: "popout-opened", key });
      else if (msg.kind === "popout-close" && msg.key === key) window.close();
      else if (msg.kind === "investigation-deleted" &&
               msg.investigationId === route.investigationId) window.close();
    });
    const bye = () => publish({ kind: "popout-closed", key });
    window.addEventListener("pagehide", bye);
    return () => { off(); window.removeEventListener("pagehide", bye); };
  }, [key, route.investigationId]);

  useEffect(() => {
    api.getInvestigation(route.investigationId)
      .then((inv) => { setInvestigation(inv); setMissing(false); })
      .catch(() => setMissing(true));
  }, [route.investigationId]);

  const label = routeTitle(route);
  useEffect(() => {
    document.title = investigation
      ? `${label} — ${investigation.title}`
      : `${label} — SOC Investigator`;
  }, [label, investigation]);

  return (
    <div className="popout">
      <div className="popout-head">
        <div className="brand">SOC<span className="dot">·</span>Investigator</div>
        <span className="popout-label">{label}</span>
        {investigation && <span className="hint">{investigation.title}</span>}
        <div className="spacer" />
        <button
          className="ghost"
          title="Close this window and put the panel back in the main window"
          onClick={() => window.close()}
        >
          ↩ Return to main window
        </button>
      </div>

      <div className="popout-body">
        {missing ? (
          <div className="empty" style={{ flex: 1 }}>
            <div className="big">🚫</div>
            <div>This investigation no longer exists.</div>
            <div className="hint" style={{ marginTop: 6 }}>
              It was probably deleted in the main window. This window can be closed.
            </div>
          </div>
        ) : route.kind === "timeline" ? (
          <PopoutTimeline investigationId={route.investigationId} notify={notify} guard={guard} />
        ) : route.kind === "event" ? (
          <PopoutEvent
            investigationId={route.investigationId}
            initialEventId={route.eventId}
            notify={notify}
            guard={guard}
          />
        ) : (
          <ResultsTable
            executionId={route.executionId}
            investigationId={route.investigationId}
            onTimelineChanged={() =>
              publish({ kind: "timeline-changed", investigationId: route.investigationId })}
            notify={notify}
            guard={guard}
          />
        )}
      </div>

      {toastNode}
    </div>
  );
}

function routeTitle(route: PopoutRoute): string {
  switch (route.kind) {
    case "timeline": return "Main Timeline";
    case "event": return "Event Details";
    case "results": return route.title;
  }
}

// ---------------------------------------------------------------------------

interface PanelProps {
  investigationId: string;
  notify: (msg: string, error?: boolean) => void;
  guard: <T>(fn: () => Promise<T>) => Promise<T | undefined>;
}

function PopoutTimeline({ investigationId, notify, guard }: PanelProps) {
  const [events, setEvents] = useState<TimelineEvent[]>([]);
  const [uncovered, setUncovered] = useState(0);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const reload = useCallback(async () => {
    const [tl, inv] = await Promise.all([
      api.getTimeline(investigationId), api.getInvestigation(investigationId),
    ]);
    setEvents(tl);
    setUncovered(inv.counts.uncovered_intents || 0);
  }, [investigationId]);

  useEffect(() => { guard(reload); }, [guard, reload]);

  const timelineChanged = useCallback(async () => {
    await guard(reload);
    publish({ kind: "timeline-changed", investigationId });
  }, [guard, reload, investigationId]);

  const queriesChanged = useCallback(async () => {
    await guard(reload);            // refreshes the uncovered-intent count
    publish({ kind: "queries-changed", investigationId });
  }, [guard, reload, investigationId]);

  const { busy, generate, autoRun } = useInvestigationActions({
    investigationId, notify, guard,
    onTimelineChanged: timelineChanged,
    onQueriesChanged: queriesChanged,
  });

  useSync((msg) => {
    if ("investigationId" in msg && msg.investigationId !== investigationId) return;
    if (msg.kind === "timeline-changed" || msg.kind === "queries-changed") guard(reload);
    else if (msg.kind === "event-selected") setSelectedId(msg.eventId);
  });

  const select = (id: string) => {
    setSelectedId(id);
    publish({ kind: "event-selected", investigationId, eventId: id });
  };

  const toggleKey = useCallback(async (ev: TimelineEvent) => {
    const r = await guard(() => api.setKeyEvent(investigationId, ev.id, !ev.is_key));
    if (r) await timelineChanged();
  }, [guard, investigationId, timelineChanged]);

  return (
    <Timeline
      events={events}
      selectedId={selectedId}
      onSelect={select}
      onGenerate={generate}
      onAutoRun={() => autoRun("full")}
      busy={busy}
      uncovered={uncovered}
      onToggleKey={toggleKey}
    />
  );
}

function PopoutEvent(
  { investigationId, initialEventId, notify, guard }: PanelProps & { initialEventId: string },
) {
  const [eventId, setEventId] = useState<string | null>(initialEventId || null);
  const [event, setEvent] = useState<TimelineEvent | null>(null);
  const [queries, setQueries] = useState<Query[]>([]);

  const loadQueries = useCallback(() => {
    api.listQueries(investigationId).then(setQueries).catch(() => {});
  }, [investigationId]);

  useEffect(() => { loadQueries(); }, [loadQueries]);

  const loadEvent = useCallback(async (id: string | null) => {
    if (!id) { setEvent(null); return; }
    const e = await guard(() => api.getEvent(investigationId, id));
    setEvent(e || null);
  }, [guard, investigationId]);

  useEffect(() => {
    loadEvent(eventId);
    // Keep the address bar pointing at what is actually on screen, so the
    // window stays bookmarkable as the selection moves.
    if (eventId) {
      history.replaceState(null, "", routeHash({ kind: "event", investigationId, eventId }));
    }
  }, [eventId, investigationId, loadEvent]);

  useSync((msg) => {
    if ("investigationId" in msg && msg.investigationId !== investigationId) return;
    if (msg.kind === "event-selected") setEventId(msg.eventId);
    else if (msg.kind === "timeline-changed") loadEvent(eventId);
    else if (msg.kind === "queries-changed") loadQueries();
  });

  return (
    <EventDetails
      investigationId={investigationId}
      event={event}
      queries={queries}
      onNoteSaved={() => {
        loadEvent(eventId);
        publish({ kind: "timeline-changed", investigationId });
      }}
      guard={guard}
      notify={notify}
    />
  );
}
