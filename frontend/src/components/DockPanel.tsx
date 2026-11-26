import React from "react";
import type { Investigation, Query, TimelineEvent } from "../api/types";
import { DetachedPanel } from "./ui";
import { EventDetails } from "./EventDetails";
import { ResultsTable } from "./ResultsTable";
import { PivotsTab } from "./PivotsTab";
import { CaseView } from "./CaseView";

// Wireshark-style bottom dock: a tabbed detail area. "Event Details" is a
// permanent tab that follows the timeline selection; "Pivots" (the pivot
// inbox) and "Case" (verdict, questions, scope, containment) are permanent
// too; each opened execution
// gets its own closable "Results" tab. Any tab can be torn off into its own
// browser window (⧉), which leaves a placeholder here until it comes back.

export interface ResultsTabSpec {
  executionId: string;
  title: string;
}

interface Props {
  activeTab: string;                        // "event" | "pivots" | "case" | "results:<executionId>"
  onActivate: (id: string) => void;
  resultTabs: ResultsTabSpec[];
  onCloseResults: (executionId: string) => void;

  // Tear-off
  onPopOutResults: (executionId: string, title: string) => void;
  onPopOutEvent: () => void;
  eventPoppedOut: boolean;
  onBringBackEvent: () => void;

  investigationId: string;
  investigation: Investigation;
  selectedEvent: TimelineEvent | null;
  queries: Query[];
  onNoteSaved: () => void;
  onTimelineChanged: () => void;
  onQueriesChanged: () => void;
  notify: (msg: string, error?: boolean) => void;
  guard: <T>(fn: () => Promise<T>) => Promise<T | undefined>;
}

export function DockPanel(props: Props) {
  const { activeTab, onActivate, resultTabs, onCloseResults } = props;

  const activeResults = activeTab.startsWith("results:")
    ? resultTabs.find((t) => `results:${t.executionId}` === activeTab)
    : undefined;

  return (
    <div className="dock">
      <div className="dock-tabs">
        <div
          className={`dock-tab ${activeTab === "event" ? "active" : ""} ${props.eventPoppedOut ? "detached" : ""}`}
          onClick={() => onActivate("event")}
        >
          <span className="t">
            Event Details
            {props.eventPoppedOut ? (
              <span className="hint" style={{ marginLeft: 6 }}>— in its own window</span>
            ) : props.selectedEvent && (
              <span className="hint" style={{ marginLeft: 6 }}>
                — {(props.selectedEvent.activity || props.selectedEvent.event_action || "event").slice(0, 40)}
              </span>
            )}
          </span>
          {!props.eventPoppedOut && (
            <span
              className="pop"
              title="Open Event Details in its own window"
              onClick={(e) => { e.stopPropagation(); props.onPopOutEvent(); }}
            >
              ⧉
            </span>
          )}
        </div>
        <div
          className={`dock-tab ${activeTab === "pivots" ? "active" : ""}`}
          onClick={() => onActivate("pivots")}
          title="Suggested pivots awaiting a decision, from every evaluation"
        >
          <span className="t">
            Pivots ({props.investigation.counts.pending_pivots ?? 0})
          </span>
        </div>
        <div
          className={`dock-tab ${activeTab === "case" ? "active" : ""}`}
          onClick={() => onActivate("case")}
          title="Verdict, incident questions, scope board and containment"
        >
          <span className="t">
            Case
            {props.investigation.counts.open_questions ? (
              <span className="hint" style={{ marginLeft: 6 }}>
                — {props.investigation.counts.open_questions} open question{props.investigation.counts.open_questions === 1 ? "" : "s"}
              </span>
            ) : null}
          </span>
        </div>
        {resultTabs.map((t) => {
          const id = `results:${t.executionId}`;
          return (
            <div
              key={id}
              className={`dock-tab ${activeTab === id ? "active" : ""}`}
              onClick={() => onActivate(id)}
              title={t.title}
            >
              <span className="t">▤ {t.title}</span>
              <span
                className="pop"
                title="Open these results in their own window"
                onClick={(e) => { e.stopPropagation(); props.onPopOutResults(t.executionId, t.title); }}
              >
                ⧉
              </span>
              <span
                className="x"
                title="Close tab"
                onClick={(e) => { e.stopPropagation(); onCloseResults(t.executionId); }}
              >
                ✕
              </span>
            </div>
          );
        })}
      </div>

      <div className="dock-body">
        {activeTab === "pivots" ? (
          <PivotsTab
            investigationId={props.investigationId}
            refreshKey={props.queries}
            onQueriesChanged={props.onQueriesChanged}
            notify={props.notify}
            guard={props.guard}
          />
        ) : activeTab === "case" ? (
          <CaseView
            key={props.investigationId}
            investigation={props.investigation}
            refreshKey={props.investigation}
            onInvestigationChanged={props.onQueriesChanged}
            notify={props.notify}
            guard={props.guard}
          />
        ) : activeResults ? (
          <ResultsTable
            key={activeResults.executionId}
            executionId={activeResults.executionId}
            investigationId={props.investigationId}
            onTimelineChanged={props.onTimelineChanged}
            notify={props.notify}
            guard={props.guard}
          />
        ) : props.eventPoppedOut ? (
          <DetachedPanel
            label="Event Details"
            hint="It follows this timeline's selection."
            onBringBack={props.onBringBackEvent}
          />
        ) : (
          <EventDetails
            investigationId={props.investigationId}
            event={props.selectedEvent}
            queries={props.queries}
            onNoteSaved={props.onNoteSaved}
            guard={props.guard}
            notify={props.notify}
          />
        )}
      </div>
    </div>
  );
}
