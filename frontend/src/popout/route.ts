// Hash routes for popped-out panels.
//
//   #/timeline/<investigationId>
//   #/event/<investigationId>[/<eventId>]
//   #/results/<investigationId>/<executionId>?title=<encoded>
//
// A hash route keeps the whole thing dependency-free and, more importantly,
// same-origin: a pop-out reaches the backend through exactly the same
// /api proxy as the main window.

export type PopoutRoute =
  | { kind: "timeline"; investigationId: string }
  // eventId is "" when the panel was detached with nothing selected.
  | { kind: "event"; investigationId: string; eventId: string }
  | { kind: "results"; investigationId: string; executionId: string; title: string };

export function parseHash(hash: string): PopoutRoute | null {
  const raw = hash.replace(/^#\/?/, "");
  if (!raw) return null;
  const [path, search] = raw.split("?", 2);
  const parts = path.split("/").filter(Boolean).map(decodeURIComponent);
  const params = new URLSearchParams(search || "");

  if (parts[0] === "timeline" && parts[1]) {
    return { kind: "timeline", investigationId: parts[1] };
  }
  if (parts[0] === "event" && parts[1]) {
    return { kind: "event", investigationId: parts[1], eventId: parts[2] || "" };
  }
  if (parts[0] === "results" && parts[1] && parts[2]) {
    return {
      kind: "results",
      investigationId: parts[1],
      executionId: parts[2],
      title: params.get("title") || "Results",
    };
  }
  return null;
}

export function routeHash(r: PopoutRoute): string {
  const enc = encodeURIComponent;
  switch (r.kind) {
    case "timeline":
      return `#/timeline/${enc(r.investigationId)}`;
    case "event":
      return `#/event/${enc(r.investigationId)}` +
        (r.eventId ? `/${enc(r.eventId)}` : "");
    case "results":
      return `#/results/${enc(r.investigationId)}/${enc(r.executionId)}` +
        `?title=${enc(r.title)}`;
  }
}

export function routeUrl(r: PopoutRoute): string {
  return `${location.origin}${location.pathname}${routeHash(r)}`;
}

/** Stable identity of a panel, independent of cosmetic bits like the title.
 *  Doubles as the window name, which is what stops a second click from
 *  spawning a duplicate window. */
export function routeKey(r: PopoutRoute): string {
  switch (r.kind) {
    case "timeline": return `timeline:${r.investigationId}`;
    case "event": return `event:${r.investigationId}`;
    case "results": return `results:${r.executionId}`;
  }
}

const SIZES: Record<PopoutRoute["kind"], { w: number; h: number }> = {
  timeline: { w: 1500, h: 850 },
  event: { w: 1150, h: 760 },
  results: { w: 1500, h: 850 },
};

/** Open (or focus, if it already exists) the window for a route.
 *  Returns null when the browser blocked the pop-up. */
export function openPopout(r: PopoutRoute): Window | null {
  const { w, h } = SIZES[r.kind];
  const width = Math.min(w, screen.availWidth - 40);
  const height = Math.min(h, screen.availHeight - 40);
  const left = Math.max(0, Math.round((screen.availWidth - width) / 2));
  const top = Math.max(0, Math.round((screen.availHeight - height) / 2));
  const features =
    `popup=yes,width=${width},height=${height},left=${left},top=${top},` +
    "resizable=yes,scrollbars=yes";
  // The window name is routeKey, so re-opening the same panel reuses the
  // existing window instead of littering the desktop with duplicates.
  const win = window.open(routeUrl(r), routeKey(r), features);
  win?.focus();
  return win;
}
