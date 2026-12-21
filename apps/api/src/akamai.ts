import type { DuckDBConnection } from "@duckdb/node-api";
import { decodeLoggedUrl, urlBase64Parts } from "@ir/shared";
import type { LogRef } from "./access.js";
import { csvFields, csvRecords } from "./gcp.js";

const ISO_DT = /^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2}(?:\.\d+)?)(Z|[+-]\d{2}:?\d{2})?$/i;
const cleanHead = (h: string[]) => h.map((c, i) => (i === 0 ? c.replace(/^\uFEFF/, "") : c).trim());

/** Akamai SIEM CSV export (e.g. `akamai-logs-*.csv`): header has `attackData.clientIP`, `httpMessage.method`, `httpMessage.path`, and a timestamp column */
export async function isAkamaiCsv(file: string): Promise<boolean> {
  if (!/\.csv(?:\.gz)?$/i.test(file)) return false;
  for await (const [, rec] of csvRecords(file)) {
    const h = cleanHead(csvFields(rec));
    return (
      ["attackData.clientIP", "httpMessage.method", "httpMessage.path"].every((k) => h.includes(k)) &&
      ["start_utc", "httpMessage.start", "start_wib"].some((k) => h.includes(k))
    );
  }
  return false;
}

/** resolve event timestamp (UTC ISO): start_utc -> httpMessage.start (epoch s/ms) -> start_wib (+07:00) */
export function akamaiTimestamp(o: Record<string, string>): string | undefined {
  const iso = (v: string | undefined, zone: string) => {
    const m = v && ISO_DT.exec(v.trim());
    if (!m) return undefined;
    const s = `${m[1]}T${m[2]}${m[3] ?? zone}`;
    return Number.isNaN(Date.parse(s)) ? undefined : s;
  };
  const utc = iso(o.start_utc, "Z");
  if (utc) return utc;
  const ep = o["httpMessage.start"]?.trim();
  if (ep && /^\d{10,13}$/.test(ep)) {
    const ms = Number(ep) * (ep.length >= 13 ? 1 : 1000);
    if (Number.isFinite(ms)) return new Date(ms).toISOString();
  }
  return iso(o.start_wib, "+07:00");
}

/** extract a header value from Akamai CSV's `Name: value | Name2: value2` header list */
export function headerVal(headers: string | undefined, name: string): string | undefined {
  if (!headers) return undefined;
  const want = `${name.toLowerCase()}:`;
  for (const part of headers.split(" | ")) {
    if (part.toLowerCase().startsWith(want)) {
      const v = part.slice(want.length).trim();
      return v || undefined;
    }
  }
  return undefined;
}

const num = (v: string | undefined) => (v && /^-?\d+$/.test(v.trim()) ? v.trim() : undefined);
const pos = (v: string | undefined) => {
  const n = num(v);
  return n !== undefined && Number(n) > 0 ? n : undefined;
};

/** extract flat ECS + akamai.* columns from one Akamai SIEM CSV row */
export function akamaiFields(o: Record<string, string>): Record<string, string | undefined> {
  const path = o["httpMessage.path"] || undefined;
  const rawQuery = o["httpMessage.query"] || undefined;
  const query = rawQuery?.startsWith("?") ? rawQuery.slice(1) || undefined : rawQuery;
  const urlOrig = path ? (query ? `${path}?${query}` : path) : undefined;
  const proto = o["httpMessage.protocol"]?.replace(/^HTTP\//i, "") || undefined;
  const reqHdrs = o["httpMessage.requestHeaders"];
  const action = o["attackData.appliedAction"] || undefined;
  const actLow = action?.toLowerCase();

  return {
    "event.kind": "alert",
    "event.module": o.type || "akamai_siem",
    "event.action": action,
    "event.outcome": actLow === "deny" || actLow === "abort" || actLow === "block" ? "failure" : actLow ? "success" : undefined,
    "service.name": "akamai",
    "host.hostname": o["httpMessage.host"] || undefined,
    "source.ip": o["attackData.clientIP"] || undefined,
    "source.geo.country_iso_code": o["geo.country"] || undefined,
    "source.geo.city_name": o["geo.city"] || undefined,
    "source.as.number": pos(o["geo.asn"]),
    "destination.port": pos(o["httpMessage.port"]),
    "http.request.method": o["httpMessage.method"] || undefined,
    "http.version": proto,
    "http.response.status_code": pos(o["httpMessage.status"]),
    "http.response.body.bytes": num(o["httpMessage.bytes"]),
    "http.request.referrer": headerVal(reqHdrs, "referer") ?? headerVal(reqHdrs, "referrer"),
    "user_agent.original": headerVal(reqHdrs, "user-agent"),
    "url.original": urlOrig,
    "url.path": path,
    "url.query": query,
    "url.decoded": urlOrig ? decodeLoggedUrl(urlOrig) : undefined,
    "ir.url.base64": urlOrig ? (urlBase64Parts(urlOrig) ?? undefined) : undefined,
    "rule.id": o["attackData.rules"] || undefined,
    "rule.name": o["attackData.ruleMessages"] || undefined,
    "rule.category": o["attackData.ruleTags"] || undefined,
    "akamai.policy_id": o["attackData.policyId"] || undefined,
    "akamai.request_id": o["httpMessage.requestId"] || undefined,
    "akamai.rule_data": o["attackData.ruleData"] || undefined,
    "akamai.rule_selectors": o["attackData.ruleSelectors"] || undefined,
    "akamai.tls_fingerprint": o["identity.tlsFingerprintV3"] || o["identity.tlsFingerprintV2"] || undefined,
  };
}

const COLS: [string, string][] = [
  ["event.kind", "VARCHAR"], ["event.module", "VARCHAR"], ["event.action", "VARCHAR"], ["event.outcome", "VARCHAR"],
  ["service.name", "VARCHAR"], ["host.hostname", "VARCHAR"], ["source.ip", "VARCHAR"],
  ["source.geo.country_iso_code", "VARCHAR"], ["source.geo.city_name", "VARCHAR"], ["source.as.number", "INTEGER"],
  ["destination.port", "INTEGER"], ["http.request.method", "VARCHAR"], ["http.version", "VARCHAR"],
  ["http.response.status_code", "INTEGER"], ["http.response.body.bytes", "BIGINT"],
  ["http.request.referrer", "VARCHAR"], ["user_agent.original", "VARCHAR"],
  ["url.original", "VARCHAR"], ["url.path", "VARCHAR"], ["url.query", "VARCHAR"], ["url.decoded", "VARCHAR"], ["ir.url.base64", "VARCHAR"],
  ["rule.id", "VARCHAR"], ["rule.name", "VARCHAR"], ["rule.category", "VARCHAR"],
  ["akamai.policy_id", "VARCHAR"], ["akamai.request_id", "VARCHAR"], ["akamai.rule_data", "VARCHAR"],
  ["akamai.rule_selectors", "VARCHAR"], ["akamai.tls_fingerprint", "VARCHAR"],
];

/**
 * Ingest an Akamai SIEM CSV export into `akamai.siem` events, one per CSV record at its first line (header = line 1, not an event).
 * `message` keeps all non-empty columns as JSON (full headers/cookies/ruleData stay searchable and visible in Raw).
 * Rows with wrong column count or invalid timestamp are kept as `akamai.siem.unparsed` with their raw CSV text.
 */
export async function ingestAkamaiCsv(c: DuckDBConnection, f: LogRef): Promise<number> {
  await c.run(`CREATE OR REPLACE TEMP TABLE stage_akamai(line_no INTEGER, ts VARCHAR, ds VARCHAR, message VARCHAR, ${COLS.map((_, i) => `c${i} VARCHAR`).join(", ")})`);
  const app = await c.createAppender("stage_akamai");
  let head: string[] | null = null, n = 0;
  try {
    for await (const [no, rec] of csvRecords(f.storedPath)) {
      const v = csvFields(rec);
      if (!head) { head = cleanHead(v); continue; }
      n++;
      if (no <= (f.skipLines ?? 0)) continue;
      let row: (string | undefined)[];
      if (v.length !== head.length) row = [undefined, "akamai.siem.unparsed", rec];
      else {
        const o: Record<string, string> = {};
        head.forEach((k, i) => { if (v[i] !== "") o[k] = v[i]; });
        const ts = akamaiTimestamp(o);
        if (!ts) row = [undefined, "akamai.siem.unparsed", rec];
        else {
          const e = akamaiFields(o);
          row = [ts, "akamai.siem", JSON.stringify(o), ...COLS.map(([k]) => e[k])];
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
     FROM stage_akamai`,
    [f.acquisitionId, f.path, f.hostId, f.fileId],
  );
  return n;
}
