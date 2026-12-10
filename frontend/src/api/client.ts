import type {
  ActionKind, ActionStatus, AppSettings, AutoRunSummary, BulkResult, CaseAction,
  Connection, ConnectorCatalogEntry, Evaluation, ExecutionBrief, Facets, Health,
  Investigation, InvestigationPatch, Pivot, Query, Question, QuestionStatus,
  ResultsPage, ScopeEntity, ScopeStatus, TimelineEvent,
} from "./types";

// Single choke point for all backend calls. The browser talks ONLY to this
// backend (same-origin /api via the Vite proxy) — never to Elasticsearch.
async function req<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(path, {
    method,
    headers: body !== undefined ? { "Content-Type": "application/json" } : {},
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const j = await res.json();
      detail = j.detail || j.error || detail;
    } catch { /* ignore */ }
    throw new ApiError(res.status, detail);
  }
  if (res.status === 204) return undefined as T;
  return res.json();
}

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

export const api = {
  health: () => req<Health>("GET", "/api/system/health"),

  listInvestigations: () => req<Investigation[]>("GET", "/api/investigations"),
  createInvestigation: (title: string, description = "", connection_id: string | null = null) =>
    req<Investigation>("POST", "/api/investigations", { title, description, connection_id }),
  getInvestigation: (id: string) =>
    req<Investigation>("GET", `/api/investigations/${id}`),
  deleteInvestigation: (id: string) =>
    req<void>("DELETE", `/api/investigations/${id}`),
  // Closing is gated server-side: unmet criteria -> 409 unless force is set.
  updateInvestigation: (id: string, patch: InvestigationPatch) =>
    req<Investigation>("PATCH", `/api/investigations/${id}`, patch),
  closeCheck: (id: string) =>
    req<{ ok: boolean; unmet: string[] }>("GET", `/api/investigations/${id}/close-check`),
  getBrief: (id: string) =>
    req<{ text: string }>("GET", `/api/investigations/${id}/brief`),

  // ---- incident questions ----
  listQuestions: (invId: string) =>
    req<Question[]>("GET", `/api/investigations/${invId}/questions`),
  addQuestion: (invId: string, text: string) =>
    req<Question>("POST", `/api/investigations/${invId}/questions`, { text }),
  updateQuestion: (qid: string, patch: {
    status?: QuestionStatus; answer?: string; evidence_event_ids?: string[];
  }) => req<Question>("PATCH", `/api/questions/${qid}`, patch),
  deleteQuestion: (qid: string) => req<void>("DELETE", `/api/questions/${qid}`),

  // ---- scope board ----
  getScope: (invId: string) =>
    req<ScopeEntity[]>("GET", `/api/investigations/${invId}/scope`),
  updateEntity: (entityId: string, patch: { scope_status?: ScopeStatus; scope_note?: string }) =>
    req<ScopeEntity>("PATCH", `/api/entities/${entityId}`, patch),

  // ---- containment actions ----
  listActions: (invId: string) =>
    req<CaseAction[]>("GET", `/api/investigations/${invId}/actions`),
  createAction: (invId: string, body: {
    kind: ActionKind; target: string; owner?: string; notes?: string; status?: ActionStatus;
  }) => req<CaseAction>("POST", `/api/investigations/${invId}/actions`, body),
  updateAction: (actionId: string, patch: {
    kind?: ActionKind; target?: string; status?: ActionStatus; owner?: string; notes?: string;
  }) => req<CaseAction>("PATCH", `/api/actions/${actionId}`, patch),
  deleteAction: (actionId: string) => req<void>("DELETE", `/api/actions/${actionId}`),
  suggestActions: (invId: string) =>
    req<CaseAction[]>("POST", `/api/investigations/${invId}/actions/suggest`),

  getTimeline: (invId: string, params: Record<string, string> = {}) => {
    const qs = new URLSearchParams(params).toString();
    return req<TimelineEvent[]>(
      "GET", `/api/investigations/${invId}/timeline${qs ? "?" + qs : ""}`);
  },
  pasteEvent: (invId: string, raw: string) =>
    req<TimelineEvent>("POST", `/api/investigations/${invId}/events`, { raw }),
  getEvent: (invId: string, eventId: string) =>
    req<TimelineEvent>("GET", `/api/investigations/${invId}/events/${eventId}`),
  setNote: (invId: string, eventId: string, text: string) =>
    req<TimelineEvent>(
      "PUT", `/api/investigations/${invId}/events/${eventId}/notes`, { text }),
  setTags: (invId: string, eventId: string, tags: string[]) =>
    req<TimelineEvent>(
      "PUT", `/api/investigations/${invId}/events/${eventId}/tags`, { tags }),
  setKeyEvent: (invId: string, eventId: string, isKey: boolean) =>
    req<TimelineEvent>(
      "PUT", `/api/investigations/${invId}/events/${eventId}/key`, { is_key: isKey }),
  addResultsToTimeline: (invId: string, resultIds: string[]) =>
    req<{ added: TimelineEvent[]; count: number }>(
      "POST", `/api/investigations/${invId}/timeline/add-results`,
      { result_ids: resultIds }),
  getProvenance: (invId: string) =>
    req<import("./types").ProvenanceLink[]>(
      "GET", `/api/investigations/${invId}/provenance`),

  generate: (invId: string, scope: "new" | "all") =>
    req<{ scope: string; created: Query[]; count: number }>(
      "POST", `/api/investigations/${invId}/generate`, { scope }),
  autoRun: (invId: string, mode: "full" | "configured" = "full") =>
    req<AutoRunSummary>("POST", `/api/investigations/${invId}/auto-run`, { mode }),
  listQueries: (invId: string) =>
    req<Query[]>("GET", `/api/investigations/${invId}/queries`),
  getQuery: (queryId: string) => req<Query>("GET", `/api/queries/${queryId}`),
  draftQuery: (invId: string, title: string) =>
    req<{ title: string; query: string }>(
      "POST", `/api/investigations/${invId}/queries/draft`, { title }),
  createQuery: (invId: string, body: {
    title: string; query: string;
    time_range_start: string; time_range_end: string;
  }) => req<Query>("POST", `/api/investigations/${invId}/queries`, body),
  rejectQuery: (queryId: string) =>
    req<Query>("POST", `/api/queries/${queryId}/reject`),
  restoreQuery: (queryId: string) =>
    req<Query>("POST", `/api/queries/${queryId}/restore`),
  // execute/review run sequentially and synchronously on the server. review =
  // run if not yet run, AI-evaluate, and (everyLine) AI-review every stored row.
  bulkQueries: (queryIds: string[], action: "execute" | "reject" | "restore" | "review",
                opts: { everyLine?: boolean } = {}) =>
    req<BulkResult>("POST", "/api/queries/bulk", {
      query_ids: queryIds, action,
      ...(opts.everyLine !== undefined ? { every_line: opts.everyLine } : {}),
    }),

  execute: (queryId: string) =>
    req<{ execution: ExecutionBrief; error?: string }>(
      "POST", `/api/queries/${queryId}/execute`),
  getExecution: (executionId: string) =>
    req<ExecutionBrief>("GET", `/api/executions/${executionId}`),
  getFacets: (executionId: string) =>
    req<Facets>("GET", `/api/executions/${executionId}/facets`),
  getResults: (executionId: string, params: Record<string, string> = {}) => {
    const qs = new URLSearchParams(params).toString();
    return req<ResultsPage>(
      "GET", `/api/executions/${executionId}/results${qs ? "?" + qs : ""}`);
  },
  getResult: (resultId: string) =>
    req<import("./types").QueryResult>("GET", `/api/results/${resultId}`),
  setResultVerdict: (resultId: string, verdict: import("./types").Verdict | null) =>
    req<import("./types").QueryResult>(
      "PATCH", `/api/results/${resultId}/verdict`, { verdict }),
  addRelevantToTimeline: (executionId: string) =>
    req<{ added: number }>(
      "POST", `/api/executions/${executionId}/add-relevant`),

  evaluate: (executionId: string) =>
    req<Evaluation>("POST", `/api/executions/${executionId}/evaluate`),
  aiReviewAll: (executionId: string) =>
    req<{ reviewed: number; provider: string; relevant_new: number;
          relevant: number; irrelevant: number }>(
      "POST", `/api/executions/${executionId}/ai-review`),
  getEvaluation: (executionId: string) =>
    req<Evaluation>("GET", `/api/executions/${executionId}/evaluation`),

  acceptPivot: (pivotId: string) =>
    req<Query>("POST", `/api/pivots/${pivotId}/accept`),
  dismissPivot: (pivotId: string) =>
    req<{ ok: boolean }>("POST", `/api/pivots/${pivotId}/dismiss`),
  listPivots: (invId: string, status?: Pivot["status"]) =>
    req<Pivot[]>(
      "GET", `/api/investigations/${invId}/pivots${status ? "?status=" + status : ""}`),
  bulkPivots: (pivotIds: string[], action: "accept" | "dismiss") =>
    req<BulkResult>("POST", "/api/pivots/bulk", { pivot_ids: pivotIds, action }),

  // ---- settings / connectors ----
  connectorCatalog: () =>
    req<ConnectorCatalogEntry[]>("GET", "/api/settings/connectors/catalog"),
  listConnections: () => req<Connection[]>("GET", "/api/settings/connections"),
  createConnection: (body: {
    name: string; platform: string; config: Record<string, unknown>;
    secret: Record<string, string>; make_default?: boolean;
  }) => req<Connection>("POST", "/api/settings/connections", body),
  updateConnection: (id: string, body: {
    name?: string; config?: Record<string, unknown>;
    secret?: Record<string, string | null>; enabled?: boolean;
  }) => req<Connection>("PATCH", `/api/settings/connections/${id}`, body),
  deleteConnection: (id: string) =>
    req<void>("DELETE", `/api/settings/connections/${id}`),
  setDefaultConnection: (id: string) =>
    req<{ ok: boolean }>("POST", `/api/settings/connections/${id}/default`),
  testConnection: (id: string) =>
    req<{ ok: boolean; detail: string; supported_intent_count: number }>(
      "POST", `/api/settings/connections/${id}/test`),

  getAppSettings: () => req<AppSettings>("GET", "/api/settings/app"),
  putAppSettings: (values: Record<string, unknown>) =>
    req<{ changed: string[]; values: Record<string, unknown> }>(
      "PUT", "/api/settings/app", { values }),
};
