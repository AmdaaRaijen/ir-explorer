import type { DuckDBConnection } from "@duckdb/node-api";
import { decodeLoggedUrl, urlBase64Parts } from "@ir/shared";
import type { LogRef } from "./access.js";
import { csvFields, csvRecords } from "./gcp.js";

const ISO_DT = /^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2}(?:\.\d+)?)(Z|[+-]\d{2}:?\d{2})?$/i;
// Spring Boot / Sleuth log line:
// 2026-12-21T23:18:00.645+07:00  INFO [service-name,traceId,spanId] 1 --- [thread] logger : ...
const SPRING_LINE =
  /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+([A-Z]+)\s+\[([^,\]]+)(?:,([^,\]]*))?(?:,([^\]]*))?\]\s+(\d+)\s+---\s+\[[^\]]*\]\s+\S+\s*:\s*(.*)$/;

const cleanHead = (h: string[]) => h.map((c, i) => (i === 0 ? c.replace(/^\uFEFF/, "") : c).trim().toLowerCase());

/** Dynatrace / application log CSV export (`timestamp,status,content`) */
export async function isDynatraceCsv(file: string): Promise<boolean> {
  if (!/\.csv(?:\.gz)?$/i.test(file)) return false;
  for await (const [, rec] of csvRecords(file)) {
    const h = cleanHead(csvFields(rec));
    return ["timestamp", "status", "content"].every((k) => h.includes(k));
  }
  return false;
}

const isoTs = (v: string | undefined): string | undefined => {
  const m = v && ISO_DT.exec(v.trim());
  if (!m) return undefined;
  const s = `${m[1]}T${m[2]}${m[3] ?? "Z"}`;
  return Number.isNaN(Date.parse(s)) ? undefined : s;
};

const pos = (v: string | undefined) => {
  const s = v?.trim();
  return s && /^\d+$/.test(s) && Number(s) > 0 ? s : undefined;
};

/** parse Java filter header block `{{key=[val]}{key2=[val2]}}` or Feign `{{key=[[val]]}}` into lowercase key -> value */
export function parseFilterHeaders(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const m of raw.matchAll(/\{([^{}=]+)=\[\[?([^\]]*)\]?\]\}/g)) {
    const k = m[1].trim().toLowerCase();
    const v = m[2].trim();
    if (k && v && !(k in out)) out[k] = v;
  }
  return out;
}

/** parse Akamai EdgeScape key=value pairs (`country_code=ID,city=JAKARTA,asnum=64512,...`) */
function parseEdgeScape(raw: string | undefined): { country?: string; city?: string; asn?: string } {
  if (!raw) return {};
  const out: { country?: string; city?: string; asn?: string } = {};
  for (const part of raw.split(",")) {
    const eq = part.indexOf("=");
    if (eq < 0) continue;
    const k = part.slice(0, eq).trim().toLowerCase();
    const v = part.slice(eq + 1).trim();
    if (!v) continue;
    if (k === "country_code") out.country = v;
    else if (k === "city") out.city = v;
    else if (k === "asnum") out.asn = pos(v);
  }
  return out;
}

/** extract flat ECS + trace.id + device.id fields from one Dynatrace (`timestamp,status,content`) CSV record */
export function dynatraceFields(status: string | undefined, content: string): Record<string, string | undefined> {
  const nl = content.indexOf("\n");
  const firstLine = (nl >= 0 ? content.slice(0, nl) : content).trim();
  const sm = SPRING_LINE.exec(firstLine);

  const rawStatus = status?.trim().toUpperCase();
  const level = rawStatus && rawStatus !== "NONE" ? rawStatus : sm?.[1];
  const service = sm?.[2]?.trim() || undefined;
  const traceId = sm?.[3]?.trim() || undefined;
  const pid = pos(sm?.[5]);
  const springMsg = sm?.[6]?.trim() || undefined;

  const isInbound = content.includes("INBOUND >>");
  const isOutbound = content.includes("INTEGRATION OUTBOUND >>");
  const direction = isInbound ? "inbound" : isOutbound ? "outbound" : undefined;

  let method: string | undefined;
  let urlOrig: string | undefined;
  let urlPath: string | undefined;
  let urlQuery: string | undefined;
  let host: string | undefined;
  let statusCode: string | undefined;
  let hdrs: Record<string, string> = {};

  if (isInbound || isOutbound) {
    const uri = /^URI\s*:\s*\{([^}]*)\}/m.exec(content)?.[1]?.trim();
    const meth = /^Method\s*:\s*\{([^}]*)\}/m.exec(content)?.[1]?.trim();
    const sc = /^Status code\s*:\s*\{(\d+)\}/m.exec(content)?.[1];
    const hm = /^Headers\s*:\s*\{(.+)\}\s*$/m.exec(content);
    if (hm) hdrs = parseFilterHeaders(hm[1]);
    if (meth) method = meth.toUpperCase();
    statusCode = pos(sc);
    if (uri) {
      urlOrig = uri;
      if (/^https?:\/\//i.test(uri)) {
        try {
          const u = new URL(uri);
          host = u.hostname || undefined;
          urlPath = u.pathname || "/";
          urlQuery = u.search ? u.search.slice(1) : undefined;
        } catch {
          const q = uri.indexOf("?");
          urlPath = q >= 0 ? uri.slice(0, q) : uri;
          urlQuery = q >= 0 ? uri.slice(q + 1) || undefined : undefined;
        }
      } else {
        const q = uri.indexOf("?");
        urlPath = q >= 0 ? uri.slice(0, q) : uri;
        urlQuery = q >= 0 ? uri.slice(q + 1) || undefined : undefined;
      }
    }
  }

  const xff = hdrs["x-forwarded-for"]?.split(",")[0]?.trim();
  const srcIp = hdrs["true-client-ip"] || xff || hdrs["x-real-ip"] || undefined;
  const edge = parseEdgeScape(hdrs["x-akamai-edgescape"]);
  const deviceId = hdrs["device-id"] || /\bDevice ID\s*:\s*([^\s,]+)/i.exec(firstLine)?.[1] || undefined;
  const userName = !isInbound && !isOutbound ? /\bEmail\s*:\s*([^\s,]+@[^\s,]+)/i.exec(firstLine)?.[1] : undefined;

  const authFail = /JWT Token is not match|authentication failed|invalid token|invalid password|unauthorized/i.test(firstLine);
  const codeN = statusCode ? Number(statusCode) : 0;
  const action = authFail ? "authentication" : undefined;
  const outcome = authFail ? "failure" : codeN >= 400 ? "failure" : codeN > 0 ? "success" : undefined;
  const errMsg = level === "ERROR" || level === "FATAL" || level === "WARN" ? (springMsg || firstLine).slice(0, 500) : undefined;

  return {
    "log.level": level,
    "service.name": service,
    "process.pid": pid,
    "trace.id": traceId,
    "device.id": deviceId,
    "network.direction": direction,
    "host.hostname": hdrs.host || host,
    "source.ip": srcIp,
    "source.geo.country_iso_code": edge.country,
    "source.geo.city_name": edge.city,
    "source.as.number": edge.asn,
    "http.request.method": method,
    "http.response.status_code": statusCode,
    "http.request.referrer": hdrs.referer || hdrs.referrer || undefined,
    "user_agent.original": hdrs["user-agent"] || undefined,
    "url.original": urlOrig,
    "url.path": urlPath,
    "url.query": urlQuery,
    "url.decoded": urlOrig ? decodeLoggedUrl(urlOrig) : undefined,
    "ir.url.base64": urlOrig ? (urlBase64Parts(urlOrig) ?? undefined) : undefined,
    "user.name": userName,
    "event.action": action,
    "event.outcome": outcome,
    "error.message": errMsg,
  };
}

const COLS: [string, string][] = [
  ["log.level", "VARCHAR"], ["service.name", "VARCHAR"], ["process.pid", "INTEGER"],
  ["trace.id", "VARCHAR"], ["device.id", "VARCHAR"], ["network.direction", "VARCHAR"],
  ["host.hostname", "VARCHAR"], ["source.ip", "VARCHAR"],
  ["source.geo.country_iso_code", "VARCHAR"], ["source.geo.city_name", "VARCHAR"], ["source.as.number", "INTEGER"],
  ["http.request.method", "VARCHAR"], ["http.response.status_code", "INTEGER"],
  ["http.request.referrer", "VARCHAR"], ["user_agent.original", "VARCHAR"],
  ["url.original", "VARCHAR"], ["url.path", "VARCHAR"], ["url.query", "VARCHAR"], ["url.decoded", "VARCHAR"], ["ir.url.base64", "VARCHAR"],
  ["user.name", "VARCHAR"], ["event.action", "VARCHAR"], ["event.outcome", "VARCHAR"], ["error.message", "VARCHAR"],
];

// escape NUL bytes (e.g. binary Java deserialization probes in Request Body) so DuckDB VARCHAR never truncates them
const safeText = (s: string) => (s.includes("\0") ? s.replace(/\0/g, "\\x00") : s);

/**
 * Ingest a Dynatrace / application log CSV (`timestamp,status,content`) into `dynatrace.log` events.
 * Keeps exact 1-based line_no of each record's first physical line; malformed rows become `dynatrace.log.unparsed`.
 */
export async function ingestDynatraceCsv(c: DuckDBConnection, f: LogRef): Promise<number> {
  await c.run(`CREATE OR REPLACE TEMP TABLE stage_dt(line_no INTEGER, ts VARCHAR, ds VARCHAR, message VARCHAR, ${COLS.map((_, i) => `c${i} VARCHAR`).join(", ")})`);
  const app = await c.createAppender("stage_dt");
  let head: string[] | null = null;
  let iTs = -1, iSt = -1, iContent = -1;
  let n = 0;
  try {
    for await (const [no, rec] of csvRecords(f.storedPath)) {
      const v = csvFields(rec);
      if (!head) {
        head = cleanHead(v);
        iTs = head.indexOf("timestamp");
        iSt = head.indexOf("status");
        iContent = head.indexOf("content");
        continue;
      }
      n++;
      if (no <= (f.skipLines ?? 0)) continue;
      let row: (string | undefined)[];
      if (v.length !== head.length) row = [undefined, "dynatrace.log.unparsed", safeText(rec)];
      else {
        const ts = isoTs(v[iTs]);
        const content = safeText(v[iContent] ?? "");
        if (!ts) row = [undefined, "dynatrace.log.unparsed", safeText(rec)];
        else {
          const e = dynatraceFields(v[iSt], content);
          row = [ts, "dynatrace.log", content, ...COLS.map(([k]) => e[k])];
        }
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
     SELECT left(sha1($1 || '|' || $2 || '|' || line_no), 32), $3, $1, $4, line_no, TRY_CAST(ts AS TIMESTAMPTZ),
       CASE WHEN ts IS NOT NULL AND TRY_CAST(ts AS TIMESTAMPTZ) IS NULL THEN ds || '.unparsed' ELSE ds END,
       message, ${COLS.map(([, t], i) => `TRY_CAST(c${i} AS ${t})`).join(", ")}
     FROM stage_dt`,
    [f.acquisitionId, f.path, f.hostId, f.fileId],
  );
  return n;
}
