import React from "react";
import type { Query, TimelineEvent } from "../api/types";
import { EventDetails } from "./EventDetails";
import { ResultsTable } from "./ResultsTable";

// Wireshark-style bottom dock: a tabbed detail area. "Event Details" is a
// permanent tab that follows the timeline selection; each opened execution
// gets its own closable "Results" tab.

export interface ResultsTabSpec {
  executionId: string;
  title: string;
}

interface Props {
  activeTab: string;                        // "event" | "results:<executionId>"
  onActivate: (id: string) => void;
  resultTabs: ResultsTabSpec[];
  onCloseResults: (executionId: string) => void;

  investigationId: string;
  selectedEvent: TimelineEvent | null;
  queries: Query[];
  onNoteSaved: () => void;
  onTimelineChanged: () => void;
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
          className={`dock-tab ${activeTab === "event" ? "active" : ""}`}
          onClick={() => onActivate("event")}
        >
          <span className="t">
            Event Details
            {props.selectedEvent && (
              <span className="hint" style={{ marginLeft: 6 }}>
                — {(props.selectedEvent.activity || props.selectedEvent.event_action || "event").slice(0, 40)}
              </span>
            )}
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
        {activeResults ? (
          <ResultsTable
            key={activeResults.executionId}
            executionId={activeResults.executionId}
            investigationId={props.investigationId}
            onTimelineChanged={props.onTimelineChanged}
            notify={props.notify}
            guard={props.guard}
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
