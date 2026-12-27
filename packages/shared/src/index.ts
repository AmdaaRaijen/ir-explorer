export interface Incident { id: string; name: string; created_at: string; notes: string | null }
export interface Host { id: string; incident_id: string; hostname: string; timezone: string | null }
export interface Acquisition {
  id: string; host_id: string; kind: string; source_path: string;
  acquired_at: string | null; imported_at: string | null;
}
export type JobStatus = "queued" | "running" | "done" | "failed";
export interface Job {
  id: string; incident_id: string; kind: string; status: JobStatus; progress: number;
  error: string | null; created_at: string; finished_at: string | null; log: string | null;
}
export interface IncidentSummary extends Incident { hosts: number; events: number }
export interface HostSummary extends Host { acquisitions: number; events: number }
export interface AcquisitionSummary extends Acquisition { files: number }
export interface HostHealth { access_events: number; vhosts: number; files_with_content: number; files_listing_only: number }
export interface IncidentDetail extends Incident { hosts: HostSummary[]; acquisitions: AcquisitionSummary[]; health: Record<string, HostHealth> }
export interface AttackerSummary {
  ip: string; attacks: string[]; rules: string[]; attack_events: number; total_events: number;
  first_seen: string | null; last_seen: string | null;
}
export interface AttackersResult { rows: AttackerSummary[]; total: number; total_all: number; page: number; limit: number }

export * from "./decode"; // extensionless: Turbopack does not map .js to .ts
export * from "./acquisition";
export * from "./indexpattern";
export * from "./mermaid";

export type FieldType = "text" | "int" | "bigint" | "timestamp";
export interface EventRow { [field: string]: string | number | null }
export interface SearchResult { rows: EventRow[]; total: number | null; next: string | null }
export interface HistogramResult { interval: string | null; intervalMs: number | null; buckets: { t: string; count: number }[]; missing: number }
export interface TopResult { field: string; total: number; values: { value: string; count: number }[] }
export interface FieldsResult { fields: { name: string; type: FieldType; aliases: string[]; count: number }[] }
export interface IndicesResult { indices: { name: string; count: number }[] }
export interface ContextResult { line_no: number; rows: { id: string; line_no: number; message: string; "event.dataset": string }[] }
export interface SavedQuery {
  id: string;
  incident_id: string | null;
  name: string;
  q: string;
  index: string;
  cols: string | null;
  host: string;
  from: string;
  to: string;
  all: boolean;
  sort: "asc" | "desc";
  created_at: string;
}

export type AiProvider = "openai" | "anthropic" | "gemini";
export type AgentModeKind = "summary" | "ip" | "full" | "chat";
export type AgentRunStatus = "running" | "completed" | "interrupted";

export const AGENT_MAX_BRIEFING_CHARS = 16_000;
export const AGENT_MAX_CONTEXT_RUNS = 5;
export const AGENT_MAX_HANDOFF_CHARS = 8_000;

export interface AgentConfigPublic {
  provider: AiProvider;
  model: string;
  base_url: string;
  configured: boolean;
  key_hint: string | null;
}

export interface AgentStep {
  tool: string;
  args: Record<string, unknown>;
  ok: boolean;
  summary?: string;
}

export interface AgentRunRecord {
  id: string;
  incident_id: string;
  mode: AgentModeKind;
  status: AgentRunStatus;
  error: string;
  resumable: boolean;
  live_status?: string;
  title: string;
  prompt: string;
  markdown: string;
  handoff_summary: string;
  context_run_ids: string[];
  exhausted: boolean;
  saved_query_ids: string[];
  steps: AgentStep[];
  created_at: string;
  updated_at?: string;
}

export interface AgentJobSummary {
  id: string;
  incident_id: string;
  incident_name: string;
  mode: AgentModeKind;
  title: string;
  status: AgentRunStatus;
  status_text: string;
  turn: number;
  max_turns: number;
  steps_count: number;
  error: string;
  exhausted: boolean;
  resumable: boolean;
  created_at: string;
  updated_at: string;
}

export type ParserFraming = "lines" | "jsonl" | "csv" | "multiline";

export interface CustomParser {
  id: string;
  name: string;
  dataset: string;
  enabled: boolean;
  priority: number;
  framing: ParserFraming;
  multiline_start: string;
  file_pattern: string;
  match_pattern: string;
  skip_pattern: string;
  vrl_script: string;
  default_cols: string;
  sample_input: string;
  created_at: string;
  updated_at: string;
}

export interface ParserTestRow {
  line_no: number;
  ok: boolean;
  dropped?: boolean;
  error?: string;
  timestamp: string | null;
  fields: Record<string, string>;
  extra: Record<string, string>;
  message: string;
}

export interface ParserTestResult {
  compileError: string | null;
  matched: boolean | null;
  rows: ParserTestRow[];
  kept: number;
  dropped: number;
  failed: number;
  durationMs: number;
}

export interface ParserGenerateResult {
  name: string;
  dataset: string;
  framing: ParserFraming;
  multiline_start: string;
  file_pattern: string;
  match_pattern: string;
  skip_pattern: string;
  vrl_script: string;
  default_cols: string;
  explanation: string;
  attempts: number;
  test: ParserTestResult;
}
