// Cross-window message bus.
//
// A popped-out window is a fully independent instance of the app: its own
// React tree, its own fetches. Nothing is shared implicitly, so every action
// that mutates server state has to be announced to the other windows or they
// will silently show stale data. One BroadcastChannel carries all of it.

export type SyncMessage =
  // Someone changed the curated timeline (promoted results, saved a note,
  // pasted an event, ran an auto-investigation).
  | { kind: "timeline-changed"; investigationId: string }
  // Queries were generated, approved, rejected, run or evaluated.
  | { kind: "queries-changed"; investigationId: string }
  // The selected timeline event moved; detail views follow it.
  | { kind: "event-selected"; investigationId: string; eventId: string | null }
  // The investigation is gone -- every window showing it should close.
  | { kind: "investigation-deleted"; investigationId: string }
  // Presence: pop-outs announce themselves so the main window knows which
  // panels are elsewhere. "ping" asks every pop-out to re-announce, which is
  // how the main window rediscovers them after its own reload.
  | { kind: "ping" }
  | { kind: "popout-opened"; key: string }
  | { kind: "popout-closed"; key: string }
  // "Bring this panel back": asks the pop-out owning `key` to close itself.
  | { kind: "popout-close"; key: string };

const CHANNEL_NAME = "soc-investigator";

let channel: BroadcastChannel | null = null;

function chan(): BroadcastChannel | null {
  if (typeof BroadcastChannel === "undefined") return null;
  if (!channel) channel = new BroadcastChannel(CHANNEL_NAME);
  return channel;
}

/** Announce to every other window. The sending window never hears its own
 *  message, so handlers can act on messages without guarding against echo. */
export function publish(msg: SyncMessage): void {
  chan()?.postMessage(msg);
}

export function subscribe(fn: (msg: SyncMessage) => void): () => void {
  const c = chan();
  if (!c) return () => {};
  const handler = (e: MessageEvent<SyncMessage>) => fn(e.data);
  c.addEventListener("message", handler);
  return () => c.removeEventListener("message", handler);
}
