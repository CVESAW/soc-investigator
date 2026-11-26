import { useCallback, useState } from "react";
import { api } from "../api/client";

// The two long-running investigation actions (generate queries / auto-run the
// whole loop). Lives in a hook because the Timeline pane can be driven either
// from the main window or from its own pop-out, and both need identical
// behaviour and identical wording.

interface Options {
  investigationId: string | null;
  notify: (msg: string, error?: boolean) => void;
  guard: <T>(fn: () => Promise<T>) => Promise<T | undefined>;
  onTimelineChanged: () => void | Promise<void>;
  onQueriesChanged: () => void | Promise<void>;
}

export function useInvestigationActions(opts: Options) {
  const { investigationId, notify, guard, onTimelineChanged, onQueriesChanged } = opts;
  const [busy, setBusy] = useState(false);

  const generate = useCallback(async (scope: "new" | "all") => {
    if (!investigationId) return;
    setBusy(true);
    const r = await guard(() => api.generate(investigationId, scope));
    setBusy(false);
    if (!r) return;
    await onQueriesChanged();
    notify(r.count
      ? `Generated ${r.count} ${scope === "new" ? "new-event" : "reassessment"} quer${r.count === 1 ? "y" : "ies"}. Approve or reject each one.`
      : scope === "new"
        ? "No new angles — every event is already covered. Try 'All Events'."
        : "No queries produced.");
  }, [investigationId, guard, notify, onQueriesChanged]);

  const autoRun = useCallback(async (mode: "full" | "configured") => {
    if (!investigationId) return;
    setBusy(true);
    const r = await guard(() => api.autoRun(investigationId, mode));
    setBusy(false);
    if (!r) return;
    await onTimelineChanged();
    const bits = [`${r.generated} generated`, `${r.executed} run`,
      `${r.evaluated} evaluated`];
    if (r.pivots_accepted) bits.push(`${r.pivots_accepted} pivots`);
    if (r.skipped_duplicates) bits.push(`${r.skipped_duplicates} duplicates skipped`);
    let msg = `Auto-investigate: ${bits.join(" · ")}.`;
    if (r.stopped_reason) msg += ` Stopped: ${r.stopped_reason}.`;
    else if (r.capped) msg += " Query cap reached — run again to continue.";
    if (r.errors.length) msg += ` ${r.errors.length} step(s) errored.`;
    notify(msg, r.errors.length > 0);
  }, [investigationId, guard, notify, onTimelineChanged]);

  return { busy, generate, autoRun };
}
