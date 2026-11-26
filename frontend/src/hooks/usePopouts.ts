import { useCallback, useEffect, useRef, useState } from "react";
import { openPopout, PopoutRoute, routeKey } from "../popout/route";
import { publish } from "../popout/sync";
import { useSync } from "./useSync";

// Main-window bookkeeping for panels that live in other windows.
//
// Two independent signals feed this, because neither alone is enough:
//   * window refs from window.open(), polled for `.closed` — instant and
//     reliable for windows this session opened;
//   * popout-opened / popout-closed on the bus — the only way to learn about
//     windows that outlived a reload of the main window.

const PRUNE_MS = 700;

export interface Popouts {
  isOpen: (key: string) => boolean;
  open: (route: PopoutRoute) => boolean;
  bringBack: (key: string) => void;
  focus: (key: string) => boolean;
}

/** @param onClose fired once per pop-out that goes away, however it went:
 *  closed from here, "Return to main window", or the window's own X. */
export function usePopouts(onClose?: (key: string) => void): Popouts {
  // The ref is the source of truth so add/closed can decide synchronously
  // whether anything actually changed; the state is only a render mirror.
  const openKeys = useRef(new Set<string>());
  const [keys, setKeys] = useState<ReadonlySet<string>>(() => new Set());
  const refs = useRef(new Map<string, Window>());
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  const add = useCallback((key: string) => {
    if (openKeys.current.has(key)) return;
    openKeys.current.add(key);
    setKeys(new Set(openKeys.current));
  }, []);

  // Both the poll and the popout-closed message can observe the same close,
  // so this fires onClose exactly once per pop-out.
  const closed = useCallback((key: string) => {
    refs.current.delete(key);
    if (!openKeys.current.delete(key)) return;
    setKeys(new Set(openKeys.current));
    onCloseRef.current?.(key);
  }, []);

  // Ask any pop-out that survived our reload to announce itself.
  useEffect(() => { publish({ kind: "ping" }); }, []);

  useSync((msg) => {
    if (msg.kind === "popout-opened") add(msg.key);
    else if (msg.kind === "popout-closed") closed(msg.key);
  });

  // `closed` is a polled property, not an event — nothing fires when the user
  // hits the X on a pop-out, so sweep for it.
  useEffect(() => {
    const t = setInterval(() => {
      for (const [key, win] of refs.current) {
        if (win.closed) closed(key);
      }
    }, PRUNE_MS);
    return () => clearInterval(t);
  }, [closed]);

  const open = useCallback((route: PopoutRoute) => {
    const key = routeKey(route);
    const win = openPopout(route);
    if (!win) return false;               // blocked by the pop-up blocker
    refs.current.set(key, win);
    add(key);
    return true;
  }, [add]);

  const bringBack = useCallback((key: string) => {
    const win = refs.current.get(key);
    if (win && !win.closed) win.close();
    // No ref (we reloaded since it was opened) — ask it to close itself.
    else publish({ kind: "popout-close", key });
    closed(key);
  }, [closed]);

  const focus = useCallback((key: string) => {
    const win = refs.current.get(key);
    if (win && !win.closed) { win.focus(); return true; }
    return false;
  }, []);

  return {
    isOpen: useCallback((key: string) => keys.has(key), [keys]),
    open,
    bringBack,
    focus,
  };
}
