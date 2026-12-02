import type { DuckDBConnection } from "@duckdb/node-api";
import { lines, type LogRef } from "./access.js";

/** RFC 4180 fields of one complete record (quoted fields may hold commas, "" and newlines) */
export function csvFields(rec: string): string[] {
  const out: string[] = [];
  let cur = "", q = false;
  for (let i = 0; i < rec.length; i++) {
    const ch = rec[i];
    if (q) {
      if (ch !== '"') cur += ch;
      else if (rec[i + 1] === '"') { cur += '"'; i++; } else q = false;
    } else if (ch === '"') q = true;
    else if (ch === ",") { out.push(cur); cur = ""; }
    else cur += ch;
  }
  out.push(cur);
  return out;
}

/**
 * The Logs Explorer download puts a ' in front of values (and headers) a spreadsheet could read as a formula or date: strip it.
 * shortcut: a value that really starts with ' and was not guarded loses that quote; upgrade if an export shows such values unguarded.
 */
const unguard = (v: string) => (v.startsWith("'") ? v.slice(1) : v);

/** physical lines grouped into CSV records: [line_no of the record's first line, record text] */
async function* records(file: string): AsyncGenerator<[number, string]> {
  let start = 0, buf: string[] = [], quotes = 0;
  for await (const [no, l] of lines(file)) {
    if (!buf.length) start = no;
    buf.push(l);
    quotes += l.split('"').length - 1;
    if (quotes % 2 === 0) { // an open quoted field holds a newline: the record goes on
      yield [start, buf.join("\n")];
      buf = []; quotes = 0;
    }
  }
  if (buf.length) yield [start, buf.join("\n")]; // unclosed quote at the end (truncated copy)
}

/** a Google Cloud Logging CSV export (Logs Explorer "Download" as CSV): a .csv whose header has insertId, logName and timestamp */
export async function isGcpCsv(file: string): Promise<boolean> {
  if (!/\.csv(?:\.gz)?$/i.test(file)) return false;
  for await (const [, rec] of records(file)) {
    const h = csvFields(rec).map(unguard);
    return ["insertId", "logName", "timestamp"].every((k) => h.includes(k));
  }
  return false;
}

/** logName projects/p/logs/cloudaudit.googleapis.com%2Factivity -> gcp.audit, .../compute.googleapis.com%2Ffirewall -> gcp.firewall */
export const gcpDataset = (logName: string) => {
  const id = decodeURIComponent(logName.replace(/^.*\/logs\//, ""));
  return id.startsWith("cloudaudit.googleapis.com/") ? "gcp.audit" : "gcp." + (id.split("/").pop()!.toLowerCase().replace(/[^a-z0-9_]+/g, "_") || "log");
};

const PROTO: Record<string, string> = { "1": "icmp", "6": "tcp", "17": "udp", "58": "ipv6-icmp" };

/**
 * ECS fields of one record (o = its non-empty columns) by dataset. Every dataset: log.level (severity), cloud.project.id, cloud.instance.id.
 * gcp.audit: event.action (methodName), service.name, gcp.audit.resource_name, user.name (principalEmail), source.ip (callerIp),
 *   user_agent.original, event.outcome (failure on a non-zero status.code or a BigQuery job error), error.message, and for BigQuery jobs
 *   gcp.bigquery.query / referenced_tables / destination_table / output_rows / processed_bytes.
 * gcp.firewall, gcp.vpc_flows: the connection 5-tuple, network.transport (protocol number -> name), event.action (disposition: allowed,
 *   denied, dropped), network.direction and rule.name (firewall rule), network.bytes / packets (flows), cloud.instance.name (the VM the rule
 *   applied to, or the flow's reporting side).
 * gcp.shielded_vm_integrity: event.action early_boot_report / late_boot_report, event.outcome from policyEvaluationPassed.
 * shortcut: protoPayload.serviceData (legacy BigQuery AuditData) comes out of the console export as "[object Object]"; its query is only in
 * the newer metadata.job* columns, which BigQuery logs next to it.
 */
export function gcpFields(o: Record<string, string>, ds: string): Record<string, string | undefined> {
  const p = (k: string) => o[`protoPayload.${k}`];
  const j = (k: string) => o[`jsonPayload.${k}`];
  const base = { "log.level": o.severity, "cloud.project.id": o["resource.labels.project_id"], "cloud.instance.id": o["resource.labels.instance_id"] };
  if (ds === "gcp.audit") {
    const job = (k: string) => p(`metadata.jobChange.job.${k}`) ?? p(`metadata.jobInsertion.job.${k}`);
    const failed = (p("status.code") ?? "0") !== "0" || job("jobStatus.errorResult.code") !== undefined;
    return {
      ...base, "event.action": p("methodName"), "service.name": p("serviceName"), "gcp.audit.resource_name": p("resourceName"),
      "user.name": p("authenticationInfo.principalEmail"), "source.ip": p("requestMetadata.callerIp"),
      "user_agent.original": p("requestMetadata.callerSuppliedUserAgent"), "event.outcome": failed ? "failure" : "success",
      "error.message": p("status.message") ?? job("jobStatus.errorResult.message"),
      "gcp.bigquery.query": job("jobConfig.queryConfig.query") ?? p("request.query"),
      "gcp.bigquery.referenced_tables": job("jobStats.queryStats.referencedTables"),
      "gcp.bigquery.destination_table": job("jobConfig.queryConfig.destinationTable"),
      "gcp.bigquery.output_rows": job("jobStats.queryStats.outputRowCount"), "gcp.bigquery.processed_bytes": job("jobStats.queryStats.totalProcessedBytes"),
    };
  }
  if (ds === "gcp.firewall" || ds === "gcp.vpc_flows") {
    const proto = j("connection.protocol");
    return {
      ...base, "source.ip": j("connection.src_ip"), "source.port": j("connection.src_port"), "destination.ip": j("connection.dest_ip"),
      "destination.port": j("connection.dest_port"), "network.transport": proto && (PROTO[proto] ?? proto), "event.action": j("disposition")?.toLowerCase(),
      "network.direction": j("rule_details.direction")?.toLowerCase(), "rule.name": j("rule_details.reference"),
      "network.bytes": j("bytes_sent"), "network.packets": j("packets_sent"),
      "cloud.instance.name": j("instance.vm_name") ?? j(`${j("reporter") === "DEST" ? "dest" : "src"}_instance.vm_name`),
    };
  }
  if (ds === "gcp.shielded_vm_integrity") {
    const ev = ["earlyBootReportEvent", "lateBootReportEvent"].find((k) => Object.keys(o).some((c) => c.startsWith(`jsonPayload.${k}.`)));
    const passed = ev && j(`${ev}.policyEvaluationPassed`);
    return { ...base, "event.action": ev && ev.replace(/Event$/, "").replace(/[A-Z]/g, (c) => "_" + c.toLowerCase()),
      "event.outcome": passed === "true" ? "success" : passed === "false" ? "failure" : undefined };
  }
  return base;
}

// event columns gcpFields can fill, with the type the staged text is cast to
const COLS: [string, string][] = [
  ["log.level", "VARCHAR"], ["cloud.project.id", "VARCHAR"], ["cloud.instance.id", "VARCHAR"], ["cloud.instance.name", "VARCHAR"],
  ["event.action", "VARCHAR"], ["event.outcome", "VARCHAR"], ["service.name", "VARCHAR"], ["gcp.audit.resource_name", "VARCHAR"],
  ["user.name", "VARCHAR"], ["source.ip", "VARCHAR"], ["user_agent.original", "VARCHAR"], ["error.message", "VARCHAR"],
  ["gcp.bigquery.query", "VARCHAR"], ["gcp.bigquery.referenced_tables", "VARCHAR"], ["gcp.bigquery.destination_table", "VARCHAR"],
  ["gcp.bigquery.output_rows", "BIGINT"], ["gcp.bigquery.processed_bytes", "BIGINT"], ["source.port", "INTEGER"], ["destination.ip", "VARCHAR"],
  ["destination.port", "INTEGER"], ["network.transport", "VARCHAR"], ["network.direction", "VARCHAR"], ["rule.name", "VARCHAR"],
  ["network.bytes", "BIGINT"], ["network.packets", "BIGINT"],
];

/**
 * Google Cloud Logging CSV export into gcp.<log> events, one per CSV record: line_no = the record's first line (the header is line 1 and
 * is not an event), message = the record's non-empty columns as a JSON object, @timestamp from `timestamp` (UTC), ECS fields from gcpFields.
 * A record with another field count than the header is kept as gcp.unparsed with its raw text.
 */
export async function ingestGcpCsv(c: DuckDBConnection, f: LogRef): Promise<number> {
  await c.run(`CREATE OR REPLACE TEMP TABLE stage_gcp(line_no INTEGER, ts VARCHAR, ds VARCHAR, message VARCHAR, ${COLS.map((_, i) => `c${i} VARCHAR`).join(", ")})`);
  const app = await c.createAppender("stage_gcp");
  let head: string[] | null = null, n = 0;
  try {
    for await (const [no, rec] of records(f.storedPath)) {
      const v = csvFields(rec).map(unguard);
      if (!head) { head = v; continue; }
      n++;
      if (no <= (f.skipLines ?? 0)) continue;
      let row: (string | undefined)[];
      if (v.length !== head.length) row = [undefined, "gcp.unparsed", rec];
      else {
        const o: Record<string, string> = {};
        head.forEach((k, i) => { if (v[i] !== "") o[k] = v[i]; });
        const ds = gcpDataset(o.logName ?? "");
        const e = gcpFields(o, ds);
        row = [o.timestamp, ds, JSON.stringify(o), ...COLS.map(([k]) => e[k])];
      }
      app.appendInteger(no);
      for (let i = 0; i < 3 + COLS.length; i++) row[i] === undefined ? app.appendNull() : app.appendVarchar(row[i]!);
      app.endRow();
    }
  } finally {
    app.closeSync();
  }
  await c.run(
    `INSERT INTO events (id, host_id, acquisition_id, file_id, line_no, "@timestamp", "event.dataset", message, ${COLS.map(([k]) => `"${k}"`).join(", ")})
     SELECT left(sha1($1 || '|' || $2 || '|' || line_no), 32), $3, $1, $4, line_no, TRY_CAST(ts AS TIMESTAMPTZ), ds, message,
       ${COLS.map(([, t], i) => `TRY_CAST(c${i} AS ${t})`).join(", ")}
     FROM stage_gcp`,
    [f.acquisitionId, f.path, f.hostId, f.fileId],
  );
  return n;
}
