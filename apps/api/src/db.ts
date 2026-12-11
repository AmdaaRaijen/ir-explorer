import { DuckDBInstance } from "@duckdb/node-api";
import { createHash } from "node:crypto";
import { mkdirSync } from "node:fs";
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
];

const INCIDENT = [
  // aliases / server_aliases / access_logs / directory_index hold JSON text (arrays); access_logs are resolved absolute paths before symlink handling
  `CREATE TABLE IF NOT EXISTS vhosts(id VARCHAR, host_id VARCHAR, server_name VARCHAR, server_aliases VARCHAR, document_root VARCHAR, access_logs VARCHAR, error_log VARCHAR, aliases VARCHAR, directory_index VARCHAR, conf_file VARCHAR, conf_line INTEGER, is_default BOOLEAN)`,
  `CREATE TABLE IF NOT EXISTS attackers(ip VARCHAR PRIMARY KEY, attacks VARCHAR, rules VARCHAR, attack_events BIGINT, total_events BIGINT, first_seen TIMESTAMPTZ, last_seen TIMESTAMPTZ)`,
  `CREATE TABLE IF NOT EXISTS files(id VARCHAR, host_id VARCHAR, acquisition_id VARCHAR, path VARCHAR, stored_path VARCHAR, type VARCHAR, size BIGINT, mode VARCHAR, owner VARCHAR, "group" VARCHAR, link_target VARCHAR, mtime TIMESTAMPTZ, sha256 VARCHAR, atime TIMESTAMPTZ, ctime TIMESTAMPTZ)`,
  // incident DBs created before atime/ctime existed
  `ALTER TABLE files ADD COLUMN IF NOT EXISTS atime TIMESTAMPTZ`,
  `ALTER TABLE files ADD COLUMN IF NOT EXISTS ctime TIMESTAMPTZ`,
  `CREATE TABLE IF NOT EXISTS events(id VARCHAR, host_id VARCHAR, acquisition_id VARCHAR, file_id VARCHAR, line_no INTEGER,
    "@timestamp" TIMESTAMPTZ, "event.dataset" VARCHAR, message VARCHAR, "source.ip" VARCHAR, "http.request.method" VARCHAR,
    "url.path" VARCHAR, "url.query" VARCHAR, "url.original" VARCHAR, "url.decoded" VARCHAR, "http.version" VARCHAR,
    "http.response.status_code" INTEGER, "http.response.body.bytes" BIGINT, "http.request.referrer" VARCHAR,
    "user_agent.original" VARCHAR, "user.name" VARCHAR,
    "ir.vhost_id" VARCHAR, "ir.code.file_id" VARCHAR, "ir.code.line" INTEGER, "ir.code.symbol" VARCHAR, "ir.code.method" VARCHAR,
    "log.level" VARCHAR, "process.pid" INTEGER, "log.origin.file.name" VARCHAR, "log.origin.file.line" INTEGER,
    "host.hostname" VARCHAR, "process.name" VARCHAR, "event.action" VARCHAR, "event.outcome" VARCHAR,
    "package.name" VARCHAR, "package.version" VARCHAR, "package.architecture" VARCHAR,
    "source.port" INTEGER, "destination.ip" VARCHAR, "destination.port" INTEGER, "network.transport" VARCHAR, "network.direction" VARCHAR, "network.bytes" BIGINT, "network.packets" BIGINT, "rule.name" VARCHAR, "cloud.project.id" VARCHAR, "cloud.instance.id" VARCHAR, "cloud.instance.name" VARCHAR, "service.name" VARCHAR, "error.message" VARCHAR, "gcp.audit.resource_name" VARCHAR, "gcp.bigquery.query" VARCHAR, "gcp.bigquery.referenced_tables" VARCHAR, "gcp.bigquery.destination_table" VARCHAR, "gcp.bigquery.output_rows" BIGINT, "gcp.bigquery.processed_bytes" BIGINT,
    "kubernetes.namespace" VARCHAR, "kubernetes.pod.name" VARCHAR, "kubernetes.container.name" VARCHAR, "ir.url.base64" VARCHAR,
    "ir.attack.type" VARCHAR, "ir.attack.rule" VARCHAR, "ir.attacker" VARCHAR)`,
  // incident DBs created before the error / system log parsers; inserts name their columns, so the order does not matter
  ...[`"log.level" VARCHAR`, `"process.pid" INTEGER`, `"log.origin.file.name" VARCHAR`, `"log.origin.file.line" INTEGER`,
    `"host.hostname" VARCHAR`, `"process.name" VARCHAR`, `"event.action" VARCHAR`, `"event.outcome" VARCHAR`,
    `"package.name" VARCHAR`, `"package.version" VARCHAR`, `"package.architecture" VARCHAR`,
    // cloud log exports (gcp.ts)
    `"source.port" INTEGER`, `"destination.ip" VARCHAR`, `"destination.port" INTEGER`, `"network.transport" VARCHAR`, `"network.direction" VARCHAR`, `"network.bytes" BIGINT`, `"network.packets" BIGINT`, `"rule.name" VARCHAR`, `"cloud.project.id" VARCHAR`, `"cloud.instance.id" VARCHAR`, `"cloud.instance.name" VARCHAR`, `"service.name" VARCHAR`, `"error.message" VARCHAR`, `"gcp.audit.resource_name" VARCHAR`, `"gcp.bigquery.query" VARCHAR`, `"gcp.bigquery.referenced_tables" VARCHAR`, `"gcp.bigquery.destination_table" VARCHAR`, `"gcp.bigquery.output_rows" BIGINT`, `"gcp.bigquery.processed_bytes" BIGINT`,
    `"kubernetes.namespace" VARCHAR`, `"kubernetes.pod.name" VARCHAR`, `"kubernetes.container.name" VARCHAR`, `"ir.url.base64" VARCHAR`,
    `"ir.attack.type" VARCHAR`, `"ir.attack.rule" VARCHAR`, `"ir.attacker" VARCHAR`].map((c) => `ALTER TABLE events ADD COLUMN IF NOT EXISTS ${c}`),
];

const open = new Map<string, Promise<DuckDBInstance>>();

function openDb(file: string, ddl: string[]) {
  let p = open.get(file);
  if (!p) {
    mkdirSync(path.dirname(file), { recursive: true });
    p = (async () => {
      const inst = await DuckDBInstance.create(file);
      const c = await inst.connect();
      for (const s of ddl) await c.run(s);
      c.closeSync();
      return inst;
    })();
    open.set(file, p);
  }
  return p;
}

export const catalogDb = () => openDb(path.join(dataDir(), "catalog.duckdb"), CATALOG);
export const incidentDb = (id: string) => openDb(path.join(dataDir(), "incidents", id, "incident.duckdb"), INCIDENT);

export async function closeDbs() {
  for (const p of open.values()) (await p).closeSync();
  open.clear();
}

/** one-shot query on a fresh connection; rows as JSON-safe objects (BIGINT -> string) */
export async function rows<T = Record<string, any>>(inst: DuckDBInstance, sql: string, params?: any[]): Promise<T[]> {
  const c = await inst.connect();
  try {
    return (await c.runAndReadAll(sql, params)).getRowObjectsJson() as T[];
  } finally {
    c.closeSync();
  }
}
