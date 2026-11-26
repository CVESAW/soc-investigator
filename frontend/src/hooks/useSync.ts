import { useEffect, useRef } from "react";
import { subscribe, SyncMessage } from "../popout/sync";

// Subscribe to the cross-window bus without re-subscribing on every render:
// the latest handler is held in a ref, so callers can pass an inline closure.
export function useSync(fn: (msg: SyncMessage) => void): void {
  const ref = useRef(fn);
  ref.current = fn;
  useEffect(() => subscribe((msg) => ref.current(msg)), []);
}
