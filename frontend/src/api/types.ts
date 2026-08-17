// Types mirroring the backend serializers. Kept deliberately close to the
// canonical schema so the mapping is obvious.

export interface Investigation {
  id: string;
  title: string;
  description: string;
  status: string;
  created_at: string;
  updated_at: string;
  counts: { events?: number; queries?: number; uncovered_intents?: number };
}

export interface TimelineEvent {
  id: string;
  investigation_id: string;
  timestamp: string;
  timestamp_inferred: boolean;
  host: string | null;
  host_id: string | null;
  user: string | null;
  user_domain: string | null;
  activity: string | null;
  event_type: string | null;
  event_action: string | null;
  event_id: string | null;
  outcome: string | null;
  process: string | null;
  process_executable: string | null;
  process_command_line: string | null;
  process_entity_id: string | null;
  parent_process: string | null;
  source_system: string | null;
  source_ip: string | null;
  destination_ip: string | null;
  source_domain: string | null;
  destination_domain: string | null;
  destination_port: number | null;
  file_name: string | null;
  file_path: string | null;
  file_hash_sha256: string | null;
  network: Record<string, unknown> | null;
  extra: Record<string, unknown> | null;
  analyst_notes: string;
  ai_context: string | null;
  confidence: number | null;
  relevance: string | null;
  tags: string[];
  source_kind: "pasted" | "query_result";
  raw_content_format: string;
  original_event_reference: string | null;
  originating_query_id: string | null;
  originating_execution_id: string | null;
  originating_result_id: string | null;
  created_at: string;
  raw_content?: string;
  provenance?: ProvenanceLink[];
  notes?: { id: string; text: string; created_at: string }[];
}

export interface ExecutionBrief {
  id: string;
  query_id: string;
  status: "running" | "complete" | "failed";
  started_at: string;
  finished_at: string | null;
  took_ms: number | null;
  total_hits: number | null;
  total_is_exact: boolean;
  stored_results: number;
  partial: boolean;
  error: string | null;
  has_evaluation: boolean;
  evaluation_id: string | null;
}

export interface Query {
  id: string;
  investigation_id: string;
  title: string;
  objective: string;
  reason: string;
  generation_scope: "new" | "all" | "pivot" | "manual";
  generated_by: string;
  status: string;
  data_source: string;
  query_language: string;
  query_body: Record<string, unknown>;
  intent_key: string;
  intent_params: Record<string, unknown>;
  entities: { kind: string; value: string }[];
  time_range: { start: string | null; end: string | null };
  source_event_ids: string[];
  source_pivot_id: string | null;
  created_at: string;
  executions: ExecutionBrief[];
}

export type Verdict = "relevant" | "relevant_new" | "irrelevant";

export interface QueryResult {
  id: string;
  execution_id: string;
  seq: number;
  source_ref: string | null;
  timestamp: string | null;
  summary: Record<string, any>;
  added_event_id: string | null;
  verdict: Verdict | null;
  raw_content?: string;
}

export interface ResultsPage {
  execution_id: string;
  page: number;
  page_size: number;
  returned: number;
  filtered_total: number;
  stored_total: number;
  backend_total_hits: number | null;
  backend_total_is_exact: boolean;
  partial: boolean;
  results: QueryResult[];
}

export interface KeyFinding { kind: string; value: string; detail: string }
export interface RecommendedEvidence { result_id: string; reason: string }

export interface Pivot {
  id: string;
  evaluation_id: string;
  label: string;
  reason: string;
  intent_key: string;
  intent_params: Record<string, unknown>;
  entities: { kind: string; value: string }[];
  time_range: { start: string | null; end: string | null };
  status: "suggested" | "accepted" | "dismissed";
  accepted_query_id: string | null;
}

export interface Evaluation {
  id: string;
  execution_id: string;
  evaluated_by: string;
  created_at: string;
  summary: string;
  relevance: "high" | "medium" | "low";
  relevance_explanation: string;
  key_findings: KeyFinding[];
  recommended_evidence: RecommendedEvidence[];
  verdict_counts: { relevant: number; relevant_new: number; irrelevant: number; unrated: number };
  suggested_pivots: Pivot[];
}

export interface ProvenanceLink {
  from_type: string;
  from_id: string;
  relation: string;
  to_type: string;
  to_id: string;
  created_at: string | null;
}

export interface Health {
  status: string;
  ai_provider: string;
  ai: { provider: string; model: string | null; live: boolean };
  data_source: { id: string | null; index: string | null; platform: string | null; ok: boolean | null; detail: string | null };
  data_sources: { id: string; name: string; platform: string; is_default: boolean; ok: boolean | null; detail: string | null }[];
}

// ---- settings / connectors ----

export interface ConnectorField {
  key: string; label: string; type?: string; placeholder?: string; default?: unknown; help?: string;
}
export interface ConnectorCatalogEntry {
  platform: string;
  display_name: string;
  verified: boolean;
  fields: ConnectorField[];
  secret_fields: { key: string; label: string; help?: string | null }[];
}

export interface Connection {
  id: string;
  name: string;
  platform: string;
  display_name: string;
  verified_platform: boolean;
  config: Record<string, unknown>;
  secrets_set: Record<string, boolean>;
  enabled: boolean;
  is_default: boolean;
  managed_by_env: boolean;
  supported_intent_count: number;
  last_test: { ok: boolean | null; detail: string | null; at: string | null };
}

export interface AppSettingsSchemaEntry {
  type: "str" | "int" | "bool" | "enum" | "secret";
  group: string;
  env: string;
  choices?: string[];
  min?: number;
  max?: number;
}
export interface AppSettings {
  values: Record<string, unknown>;   // non-secret values + <key>_set booleans for secrets
  schema: Record<string, AppSettingsSchemaEntry>;
}
