import { DuckDBInstance } from "@duckdb/node-api";
import { createHash } from "node:crypto";
import { mkdirSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// default: <repo root>/data (this file is apps/api/src/db.ts)
export const dataDir = () =>
  path.resolve(process.env.IR_DATA_DIR ?? path.join(path.dirname(fileURLToPath(import.meta.url)), "../../../data"));

/** deterministic id: first 16 bytes (32 hex) of sha1 over the parts */
export const hid = (...parts: (string | number)[]) =>
  createHash("sha1").update(parts.join("|")).digest("hex").slice(0, 32);

const CATALOG = [
  `CREATE TABLE IF NOT EXISTS incidents(id VARCHAR PRIMARY KEY, name VARCHAR NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), notes VARCHAR)`,
  `CREATE TABLE IF NOT EXISTS hosts(id VARCHAR PRIMARY KEY, incident_id VARCHAR NOT NULL, hostname VARCHAR NOT NULL, timezone VARCHAR)`,
  `CREATE TABLE IF NOT EXISTS acquisitions(id VARCHAR PRIMARY KEY, host_id VARCHAR NOT NULL, kind VARCHAR NOT NULL, source_path VARCHAR NOT NULL, acquired_at TIMESTAMPTZ, imported_at TIMESTAMPTZ)`,
  // "log" is not in the original spec: import messages (e.g. rotation dedupe skips) need somewhere to live
  `CREATE TABLE IF NOT EXISTS jobs(id VARCHAR PRIMARY KEY, incident_id VARCHAR NOT NULL, kind VARCHAR NOT NULL, status VARCHAR NOT NULL, progress INTEGER NOT NULL DEFAULT 0, error VARCHAR, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), finished_at TIMESTAMPTZ, log VARCHAR)`,
  // incident_id NULL = global (shared across all incidents)
  `CREATE TABLE IF NOT EXISTS saved_queries(id VARCHAR PRIMARY KEY, incident_id VARCHAR, name VARCHAR NOT NULL, q VARCHAR NOT NULL DEFAULT '', index_pattern VARCHAR NOT NULL DEFAULT '', cols VARCHAR, host VARCHAR NOT NULL DEFAULT '', time_from VARCHAR NOT NULL DEFAULT '', time_to VARCHAR NOT NULL DEFAULT '', all_time BOOLEAN NOT NULL DEFAULT false, sort VARCHAR NOT NULL DEFAULT 'desc', created_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
  // team-shared AI provider config (single row id='default') and saved agent analysis reports
  `CREATE TABLE IF NOT EXISTS ai_settings(id VARCHAR PRIMARY KEY, provider VARCHAR NOT NULL DEFAULT 'openai', model VARCHAR NOT NULL DEFAULT 'gpt-4o-mini', base_url VARCHAR NOT NULL DEFAULT '', api_key VARCHAR NOT NULL DEFAULT '', updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
  `CREATE TABLE IF NOT EXISTS agent_runs(id VARCHAR PRIMARY KEY, incident_id VARCHAR NOT NULL, mode VARCHAR NOT NULL, status VARCHAR NOT NULL DEFAULT 'completed', error VARCHAR NOT NULL DEFAULT '', checkpoint VARCHAR NOT NULL DEFAULT '', title VARCHAR NOT NULL, prompt VARCHAR NOT NULL, markdown VARCHAR NOT NULL, handoff_summary VARCHAR NOT NULL DEFAULT '', context_run_ids VARCHAR NOT NULL DEFAULT '[]', exhausted BOOLEAN NOT NULL DEFAULT false, saved_query_ids VARCHAR NOT NULL DEFAULT '[]', steps VARCHAR NOT NULL DEFAULT '[]', created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
  `CREATE TABLE IF NOT EXISTS custom_parsers(id VARCHAR PRIMARY KEY, name VARCHAR NOT NULL, dataset VARCHAR NOT NULL, enabled BOOLEAN NOT NULL DEFAULT true, priority INTEGER NOT NULL DEFAULT 100, framing VARCHAR NOT NULL DEFAULT 'lines', multiline_start VARCHAR NOT NULL DEFAULT '', file_pattern VARCHAR NOT NULL DEFAULT '', match_pattern VARCHAR NOT NULL DEFAULT '', skip_pattern VARCHAR NOT NULL DEFAULT '', vrl_script VARCHAR NOT NULL, default_cols VARCHAR NOT NULL DEFAULT '', sample_input VARCHAR NOT NULL DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
];

const INCIDENT = [
  // aliases / server_aliases / access_logs / directory_index hold JSON text (arrays); access_logs are resolved absolute paths before symlink handling
  `CREATE TABLE IF NOT EXISTS vhosts(id VARCHAR, host_id VARCHAR, server_name VARCHAR, server_aliases VARCHAR, document_root VARCHAR, access_logs VARCHAR, error_log VARCHAR, aliases VARCHAR, directory_index VARCHAR, conf_file VARCHAR, conf_line INTEGER, is_default BOOLEAN)`,
  `CREATE TABLE IF NOT EXISTS attackers(ip VARCHAR PRIMARY KEY, attacks VARCHAR, rules VARCHAR, attack_events BIGINT, total_events BIGINT, first_seen TIMESTAMPTZ, last_seen TIMESTAMPTZ)`,
  `CREATE TABLE IF NOT EXISTS files(id VARCHAR, host_id VARCHAR, acquisition_id VARCHAR, path VARCHAR, stored_path VARCHAR, type VARCHAR, size BIGINT, mode VARCHAR, owner VARCHAR, "group" VARCHAR, link_target VARCHAR, mtime TIMESTAMPTZ, sha256 VARCHAR, atime TIMESTAMPTZ, ctime TIMESTAMPTZ)`,
  `CREATE TABLE IF NOT EXISTS events(id VARCHAR, host_id VARCHAR, acquisition_id VARCHAR, file_id VARCHAR, line_no INTEGER,
    "@timestamp" TIMESTAMPTZ, "event.dataset" VARCHAR, message VARCHAR, "source.ip" VARCHAR, "http.request.method" VARCHAR,
    "url.path" VARCHAR, "url.query" VARCHAR, "url.original" VARCHAR, "url.decoded" VARCHAR, "http.version" VARCHAR,
    "http.response.status_code" INTEGER, "http.response.body.bytes" BIGINT, "http.request.referrer" VARCHAR,
    "user_agent.original" VARCHAR, "user.name" VARCHAR,
    "ir.vhost_id" VARCHAR, "ir.code.file_id" VARCHAR, "ir.code.line" INTEGER, "ir.code.symbol" VARCHAR, "ir.code.method" VARCHAR,
    "log.level" VARCHAR, "process.pid" INTEGER, "log.origin.file.name" VARCHAR, "log.origin.file.line" INTEGER,
    "host.hostname" VARCHAR, "process.name" VARCHAR, "process.command_line" VARCHAR, "event.action" VARCHAR, "event.outcome" VARCHAR,
    "package.name" VARCHAR, "package.version" VARCHAR, "package.architecture" VARCHAR,
    "source.port" INTEGER, "destination.ip" VARCHAR, "destination.port" INTEGER, "network.transport" VARCHAR, "network.direction" VARCHAR, "network.bytes" BIGINT, "network.packets" BIGINT, "rule.name" VARCHAR, "cloud.project.id" VARCHAR, "cloud.instance.id" VARCHAR, "cloud.instance.name" VARCHAR, "service.name" VARCHAR, "error.message" VARCHAR, "gcp.audit.resource_name" VARCHAR, "gcp.bigquery.query" VARCHAR, "gcp.bigquery.referenced_tables" VARCHAR, "gcp.bigquery.destination_table" VARCHAR, "gcp.bigquery.output_rows" BIGINT, "gcp.bigquery.processed_bytes" BIGINT,
    "kubernetes.namespace" VARCHAR, "kubernetes.pod.name" VARCHAR, "kubernetes.container.name" VARCHAR, "ir.url.base64" VARCHAR,
    "ir.attack.type" VARCHAR, "ir.attack.rule" VARCHAR, "ir.attacker" VARCHAR,
    "event.kind" VARCHAR, "event.module" VARCHAR, "event.severity" INTEGER, "event.risk_score" INTEGER,
    "rule.id" VARCHAR, "rule.category" VARCHAR, "threat.tactic.name" VARCHAR, "threat.technique.id" VARCHAR, "threat.technique.name" VARCHAR,
    "anti_agentic.actor_class" VARCHAR, "anti_agentic.agentic_confidence" INTEGER, "anti_agentic.offensive_score" INTEGER, "anti_agentic.score_delta" INTEGER,
    "anti_agentic.session_state" VARCHAR, "anti_agentic.deception_profile" VARCHAR, "anti_agentic.mode" VARCHAR,
    "anti_agentic.canary_id" VARCHAR, "anti_agentic.honeytoken" VARCHAR, "anti_agentic.triggers" VARCHAR, "anti_agentic.extra" VARCHAR,
    "source.geo.country_iso_code" VARCHAR, "source.geo.city_name" VARCHAR, "source.as.number" INTEGER,
    "akamai.policy_id" VARCHAR, "akamai.request_id" VARCHAR, "akamai.rule_data" VARCHAR, "akamai.rule_selectors" VARCHAR, "akamai.tls_fingerprint" VARCHAR,
    "kubernetes.resource" VARCHAR, "kubernetes.resource_name" VARCHAR,
    "trace.id" VARCHAR, "device.id" VARCHAR, "extra" VARCHAR)`,
];

const CATALOG_MIGRATIONS: [string, [string, string][]][] = [
  ["agent_runs", [
    ["handoff_summary", "VARCHAR DEFAULT ''"],
    ["context_run_ids", "VARCHAR DEFAULT '[]'"],
    ["exhausted", "BOOLEAN DEFAULT false"],
    ["status", "VARCHAR DEFAULT 'completed'"],
    ["error", "VARCHAR DEFAULT ''"],
    ["checkpoint", "VARCHAR DEFAULT ''"],
    ["updated_at", "TIMESTAMPTZ"],
  ]],
];

// columns added after initial schema; only ALTER when missing so cold opens do not emit 39 DDL write transactions
const INCIDENT_MIGRATIONS: [string, [string, string][]][] = [
  ["files", [["atime", "TIMESTAMPTZ"], ["ctime", "TIMESTAMPTZ"]]],
  ["events", [
    ["log.level", "VARCHAR"], ["process.pid", "INTEGER"], ["log.origin.file.name", "VARCHAR"], ["log.origin.file.line", "INTEGER"],
    ["host.hostname", "VARCHAR"], ["process.name", "VARCHAR"], ["process.command_line", "VARCHAR"], ["event.action", "VARCHAR"], ["event.outcome", "VARCHAR"],
    ["package.name", "VARCHAR"], ["package.version", "VARCHAR"], ["package.architecture", "VARCHAR"],
    ["source.port", "INTEGER"], ["destination.ip", "VARCHAR"], ["destination.port", "INTEGER"], ["network.transport", "VARCHAR"], ["network.direction", "VARCHAR"], ["network.bytes", "BIGINT"], ["network.packets", "BIGINT"], ["rule.name", "VARCHAR"], ["cloud.project.id", "VARCHAR"], ["cloud.instance.id", "VARCHAR"], ["cloud.instance.name", "VARCHAR"], ["service.name", "VARCHAR"], ["error.message", "VARCHAR"], ["gcp.audit.resource_name", "VARCHAR"], ["gcp.bigquery.query", "VARCHAR"], ["gcp.bigquery.referenced_tables", "VARCHAR"], ["gcp.bigquery.destination_table", "VARCHAR"], ["gcp.bigquery.output_rows", "BIGINT"], ["gcp.bigquery.processed_bytes", "BIGINT"],
    ["kubernetes.namespace", "VARCHAR"], ["kubernetes.pod.name", "VARCHAR"], ["kubernetes.container.name", "VARCHAR"], ["ir.url.base64", "VARCHAR"],
    ["ir.attack.type", "VARCHAR"], ["ir.attack.rule", "VARCHAR"], ["ir.attacker", "VARCHAR"],
    ["event.kind", "VARCHAR"], ["event.module", "VARCHAR"], ["event.severity", "INTEGER"], ["event.risk_score", "INTEGER"],
    ["rule.id", "VARCHAR"], ["rule.category", "VARCHAR"], ["threat.tactic.name", "VARCHAR"], ["threat.technique.id", "VARCHAR"], ["threat.technique.name", "VARCHAR"],
    ["anti_agentic.actor_class", "VARCHAR"], ["anti_agentic.agentic_confidence", "INTEGER"], ["anti_agentic.offensive_score", "INTEGER"], ["anti_agentic.score_delta", "INTEGER"],
    ["anti_agentic.session_state", "VARCHAR"], ["anti_agentic.deception_profile", "VARCHAR"], ["anti_agentic.mode", "VARCHAR"],
    ["anti_agentic.canary_id", "VARCHAR"], ["anti_agentic.honeytoken", "VARCHAR"], ["anti_agentic.triggers", "VARCHAR"], ["anti_agentic.extra", "VARCHAR"],
    ["source.geo.country_iso_code", "VARCHAR"], ["source.geo.city_name", "VARCHAR"], ["source.as.number", "INTEGER"],
    ["akamai.policy_id", "VARCHAR"], ["akamai.request_id", "VARCHAR"], ["akamai.rule_data", "VARCHAR"], ["akamai.rule_selectors", "VARCHAR"], ["akamai.tls_fingerprint", "VARCHAR"],
    ["kubernetes.resource", "VARCHAR"], ["kubernetes.resource_name", "VARCHAR"],
    ["trace.id", "VARCHAR"], ["device.id", "VARCHAR"], ["extra", "VARCHAR"],
  ]],
];

const open = new Map<string, Promise<DuckDBInstance>>();
const WAL_COMPACT_BYTES = 16 * 1024 * 1024;

function walSize(file: string) {
  try { return statSync(file + ".wal").size; } catch { return 0; }
}

function openDb(file: string, ddl: string[], migrations?: [string, [string, string][]][]) {
  let p = open.get(file);
  if (!p) {
    mkdirSync(path.dirname(file), { recursive: true });
    const bigWal = walSize(file) > WAL_COMPACT_BYTES;
    p = (async () => {
      const inst = await DuckDBInstance.create(file);
      const c = await inst.connect();
      try {
        for (const s of ddl) await c.run(s);
        if (migrations) {
          for (const [table, cols] of migrations) {
            const have = new Set((await c.runAndReadAll(`SELECT name FROM pragma_table_info('${table}')`)).getRowObjectsJson().map((r) => String(r.name)));
            for (const [col, type] of cols) {
              if (!have.has(col)) await c.run(`ALTER TABLE ${table} ADD COLUMN "${col}" ${type}`);
            }
          }
        }
        // compact any large leftover WAL once on open so scans hit compressed columnar row groups
        if (bigWal) await c.run("CHECKPOINT");
      } finally {
        c.closeSync();
      }
      return inst;
    })();
    open.set(file, p);
  }
  return p;
}

export const catalogDb = () => openDb(path.join(dataDir(), "catalog.duckdb"), CATALOG, CATALOG_MIGRATIONS);
export const incidentDb = (id: string) => openDb(path.join(dataDir(), "incidents", id, "incident.duckdb"), INCIDENT, INCIDENT_MIGRATIONS);

export async function checkpoint(inst: DuckDBInstance) {
  const c = await inst.connect();
  try {
    await c.run("CHECKPOINT");
  } finally {
    c.closeSync();
  }
}

// per-incident in-memory cache for expensive read-only summaries (cleared on import/resolve/detect and closeDbs)
const cache = new Map<string, Map<string, Promise<unknown>>>();
export function incidentCache<T>(id: string, key: string, compute: () => Promise<T>): Promise<T> {
  let m = cache.get(id);
  if (!m) cache.set(id, m = new Map());
  let p = m.get(key) as Promise<T> | undefined;
  if (!p) {
    p = compute().catch((e) => { m!.delete(key); throw e; });
    m.set(key, p);
  }
  return p;
}
export function clearIncidentCache(id?: string) {
  if (id === undefined) cache.clear(); else cache.delete(id);
}

export async function closeDbs() {
  clearIncidentCache();
  for (const p of open.values()) (await p).closeSync();
  open.clear();
}

export class QueryAborted extends Error {
  constructor() { super("query aborted"); }
}

/** one-shot query on a fresh connection; rows as JSON-safe objects (BIGINT -> string) */
export async function rows<T = Record<string, any>>(inst: DuckDBInstance, sql: string, params?: any[], signal?: AbortSignal): Promise<T[]> {
  if (signal?.aborted) throw new QueryAborted();
  const c = await inst.connect();
  const onAbort = () => { try { c.interrupt(); } catch { /* connection already closing */ } };
  signal?.addEventListener("abort", onAbort, { once: true });
  try {
    return (await c.runAndReadAll(sql, params)).getRowObjectsJson() as T[];
  } catch (e) {
    if (signal?.aborted) throw new QueryAborted();
    throw e;
  } finally {
    signal?.removeEventListener("abort", onAbort);
    c.closeSync();
  }
}
