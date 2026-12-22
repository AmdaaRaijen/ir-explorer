import type { DuckDBConnection } from "@duckdb/node-api";
import { decodeLoggedUrl, urlBase64Parts } from "@ir/shared";
import { lines, type LogRef } from "./access.js";

/** RFC 4180 fields of one complete record (quoted fields may hold commas, "" and newlines) */
export function csvFields(rec: string): string[] {
  const out: string[] = [];
  const len = rec.length;
  let i = 0;
  for (;;) {
    if (i < len && rec[i] === '"') {
      i++;
      let cur = "";
      while (i < len) {
        const q = rec.indexOf('"', i);
        if (q < 0) { cur += rec.slice(i); i = len; break; }
        cur += rec.slice(i, q);
        if (rec[q + 1] === '"') { cur += '"'; i = q + 2; }
        else { i = q + 1; break; }
      }
      out.push(cur);
      const comma = rec.indexOf(",", i);
      if (comma < 0) break;
      i = comma + 1;
    } else {
      const comma = rec.indexOf(",", i);
      if (comma < 0) { out.push(rec.slice(i)); break; }
      out.push(rec.slice(i, comma));
      i = comma + 1;
    }
  }
  return out;
}

/**
 * The Logs Explorer download puts a ' in front of values (and headers) a spreadsheet could read as a formula or date: strip it.
 * shortcut: a value that really starts with ' and was not guarded loses that quote; upgrade if an export shows such values unguarded.
 */
const unguard = (v: string) => (v.startsWith("'") ? v.slice(1) : v);

/** physical lines grouped into CSV records: [line_no of the record's first line, record text] */
export async function* csvRecords(file: string): AsyncGenerator<[number, string]> {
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
  for await (const [, rec] of csvRecords(file)) {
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

// ingress-nginx default log format: remote_addr - remote_user [time] "request" status bytes "referer" "ua" request_length request_time
// [upstream name] [alternative upstream] upstream_addr upstream_response_length upstream_response_time upstream_status req_id
const Q = String.raw`"((?:[^"\\]|\\.)*)"`;
const INGRESS = new RegExp(String.raw`^(\S+) - (\S+) \[([^\]]+)\] ${Q} (\d{3}) (\d+) ${Q} ${Q} \d+ \S+ \[([^\]]*)\] \[[^\]]*\] (.*)$`);
// Cloud SQL for PostgreSQL: 2026-01-01 00:00:00.000 UTC [123]: [1-1] db=d,user=u FATAL:  message
const PG = /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)? \S+ \[(\d+)\]: \[[^\]]*\] (?:db=[^,]*,user=(\S*) )?([A-Z]+):\s+(.*)$/s;

/** dataset of a record: by its log, refined for text payloads in a known format (ingress access lines, the GKE metadata server, Cloud SQL) */
export function gcpRecordDataset(o: Record<string, string>): string {
  if (o["resource.type"] === "k8s_container" && INGRESS.test(o.textPayload ?? "")) return "gcp.ingress.access";
  if (o["resource.labels.container_name"] === "gke-metadata-server") return "gcp.gke_metadata";
  if (o["resource.type"] === "cloudsql_database" && /postgres/.test(o.logName ?? "")) return "gcp.cloudsql.postgres";
  return gcpDataset(o.logName ?? "");
}

const nd = (v: string | undefined) => (v === "-" || v === "" ? undefined : v);
/** url.original / path / query / decoded and the base64 it hides */
const urlFields = (u: string) => ({
  "url.original": u, "url.path": u.split("?")[0], "url.query": u.includes("?") ? u.slice(u.indexOf("?") + 1) : undefined,
  "url.decoded": decodeLoggedUrl(u), "ir.url.base64": urlBase64Parts(u) ?? undefined,
});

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
 * gcp.ingress.access (ingress-nginx line in textPayload): the access log fields (source.ip, user.name, http.*, url.*, user_agent), service.name
 *   = upstream name, destination.ip/port = upstream pod, ir.url.base64 = text hidden as base64 in the URL.
 * gcp.gke_metadata: source.ip/port of the pod calling the metadata server (remote-addr), url.* and status of its request.
 * gcp.cloudsql.postgres: process.pid, user.name, log.level from the line, source.ip (host "..."), rejected / failed logins as
 *   event.action authentication + event.outcome failure, "connection authorized" as success.
 * Container records also get kubernetes.namespace / pod.name / container.name.
 * shortcut: protoPayload.serviceData (legacy BigQuery AuditData) comes out of the console export as "[object Object]"; its query is only in
 * the newer metadata.job* columns, which BigQuery logs next to it.
 */
export function gcpFields(o: Record<string, string>, ds: string): Record<string, string | undefined> {
  const p = (k: string) => o[`protoPayload.${k}`];
  const j = (k: string) => o[`jsonPayload.${k}`];
  const base = {
    "log.level": o.severity, "cloud.project.id": o["resource.labels.project_id"], "cloud.instance.id": o["resource.labels.instance_id"],
    "kubernetes.namespace": o["resource.labels.namespace_name"], "kubernetes.pod.name": o["resource.labels.pod_name"],
    "kubernetes.container.name": o["resource.labels.container_name"],
  };
  const text = o.textPayload ?? j("message") ?? "";
  if (ds === "gcp.ingress.access") {
    const m = INGRESS.exec(text)!;
    const req = /^(\S+) (.*?)(?: (HTTP\/[\d.]+))?$/.exec(m[4]);
    const up = /^(\d{1,3}(?:\.\d{1,3}){3}):(\d+)/.exec(m[10]);
    return {
      ...base, "source.ip": m[1], "user.name": nd(m[2]), "http.request.method": req?.[1], ...(req ? urlFields(req[2]) : {}), "http.version": req?.[3],
      "http.response.status_code": m[5], "http.response.body.bytes": m[6], "http.request.referrer": nd(m[7]), "user_agent.original": nd(m[8]),
      "service.name": nd(m[9]), "destination.ip": up?.[1], "destination.port": up?.[2],
    };
  }
  if (ds === "gcp.gke_metadata") {
    const from = /remote-addr:([0-9a-fA-F.:]+):(\d+)/.exec(text);
    const req = /\] "([^"]*)" HTTP\/(\d{3})/.exec(text);
    return { ...base, "source.ip": from?.[1], "source.port": from?.[2], ...(req ? urlFields(req[1]) : {}), "http.response.status_code": req?.[2] };
  }
  if (ds === "gcp.cloudsql.postgres") {
    const m = PG.exec(text);
    if (!m) return base;
    const failed = /pg_hba\.conf rejects|authentication failed/.test(m[4]), ok = /^connection authorized/.test(m[4]);
    return {
      ...base, "process.pid": m[1], "user.name": m[2] || /user[= ]"?([^",\s]+)/.exec(m[4])?.[1], "log.level": m[3],
      "source.ip": /host[= ]"?([0-9a-fA-F.:]+)/.exec(m[4])?.[1],
      "event.action": failed || ok ? "authentication" : undefined, "event.outcome": failed ? "failure" : ok ? "success" : undefined,
    };
  }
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
  ["kubernetes.namespace", "VARCHAR"], ["kubernetes.pod.name", "VARCHAR"], ["kubernetes.container.name", "VARCHAR"],
  ["http.request.method", "VARCHAR"], ["url.original", "VARCHAR"], ["url.path", "VARCHAR"], ["url.query", "VARCHAR"], ["url.decoded", "VARCHAR"],
  ["ir.url.base64", "VARCHAR"], ["http.version", "VARCHAR"], ["http.response.status_code", "INTEGER"], ["http.response.body.bytes", "BIGINT"],
  ["http.request.referrer", "VARCHAR"], ["process.pid", "INTEGER"],
];

/**
 * Google Cloud Logging CSV export into gcp.<log> events, one per CSV record: line_no = the record's first line (the header is line 1 and
 * is not an event), message = the record's textPayload (the log line as written) when it has one, else its non-empty columns as a JSON
 * object, @timestamp from `timestamp` (UTC), dataset from gcpRecordDataset, ECS fields from gcpFields.
 * A record with another field count than the header is kept as gcp.unparsed with its raw text.
 */
export async function ingestGcpCsv(c: DuckDBConnection, f: LogRef): Promise<number> {
  await c.run(`CREATE OR REPLACE TEMP TABLE stage_gcp(line_no INTEGER, ts VARCHAR, ds VARCHAR, message VARCHAR, ${COLS.map((_, i) => `c${i} VARCHAR`).join(", ")})`);
  const app = await c.createAppender("stage_gcp");
  let head: string[] | null = null, n = 0;
  try {
    for await (const [no, rec] of csvRecords(f.storedPath)) {
      const v = csvFields(rec).map(unguard);
      if (!head) { head = v; continue; }
      n++;
      if (no <= (f.skipLines ?? 0)) continue;
      let row: (string | undefined)[];
      if (v.length !== head.length) row = [undefined, "gcp.unparsed", rec];
      else {
        const o: Record<string, string> = {};
        head.forEach((k, i) => { if (v[i] !== "") o[k] = v[i]; });
        const ds = gcpRecordDataset(o);
        const e = gcpFields(o, ds);
        row = [o.timestamp, ds, o.textPayload ?? JSON.stringify(o), ...COLS.map(([k]) => e[k])];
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
