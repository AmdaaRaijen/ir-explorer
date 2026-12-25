import type { DuckDBConnection } from "@duckdb/node-api";
import { open } from "node:fs/promises";
import path from "node:path";
import { lines, type LogRef } from "./access.js";

export type JavaLogKind = "logback" | "bracket_app";

const TEXT_LOG_EXT = /\.(?:log|txt)(?:\.\d+)?(?:\.gz)?$/i;
// Standard SLF4J / Logback / Log4j2: 2026-12-23 00:00:54.850 [nioEventLoopGroup-3-1] INFO  com.example.App - message
const LOGBACK_LINE =
  /^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2}(?:[.,]\d{3,6})?)(Z|[+-]\d{2}:?\d{2})?\s+\[([^\]]+)\]\s+(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL)\s+(\S+)\s+-\s*(.*)$/;
// Bracketed timestamped app log: [2026-12-23 00:01:19] START action ...
const BRACKET_LINE = /^\[(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2}(?:\.\d+)?)(Z|[+-]\d{2}:?\d{2})?\]\s+(.+)$/;

const BATCH = 100_000;
const MAX_MSG = 16_384;

const normTz = (tz: string) => (tz === "Z" ? "Z" : tz.includes(":") ? tz : `${tz.slice(0, 3)}:${tz.slice(3)}`);

async function readFirstLine(file: string): Promise<string | null> {
  if (file.endsWith(".gz")) {
    for await (const [, l] of lines(file)) if (l.trim()) return l;
    return null;
  }
  const fh = await open(file, "r");
  try {
    const buf = Buffer.alloc(1024);
    const { bytesRead } = await fh.read(buf, 0, 1024, 0);
    const head = buf.subarray(0, bytesRead).toString("utf8");
    for (const l of head.split(/\r?\n/)) if (l.trim()) return l;
    return null;
  } finally {
    await fh.close();
  }
}

/** Sniff SLF4J/Logback/Log4j2 logs or generic `[YYYY-MM-DD HH:MM:SS] ...` app logs from the first non-empty line. */
export async function sniffJavaLog(file: string): Promise<JavaLogKind | null> {
  if (!TEXT_LOG_EXT.test(file)) return null;
  try {
    const first = await readFirstLine(file);
    if (!first) return null;
    if (LOGBACK_LINE.test(first)) return "logback";
    if (BRACKET_LINE.test(first)) return "bracket_app";
  } catch {
    return null;
  }
  return null;
}

const COLS: [string, string][] = [
  ["log.level", "VARCHAR"], ["process.name", "VARCHAR"], ["service.name", "VARCHAR"],
  ["host.hostname", "VARCHAR"], ["source.ip", "VARCHAR"], ["user.name", "VARCHAR"],
  ["http.request.method", "VARCHAR"], ["url.original", "VARCHAR"], ["url.path", "VARCHAR"],
  ["user_agent.original", "VARCHAR"], ["event.action", "VARCHAR"], ["event.outcome", "VARCHAR"],
  ["error.message", "VARCHAR"], ["extra", "VARCHAR"],
];

interface AppEvent {
  lineNo: number;
  ts?: string;
  ds: string;
  message: string;
  level?: string;
  proc?: string;
  service?: string;
  host?: string;
  ip?: string;
  user?: string;
  method?: string;
  urlOrig?: string;
  urlPath?: string;
  ua?: string;
  action?: string;
  outcome?: string;
  errMsg?: string;
  extra?: Record<string, string>;
}

async function createWriter(c: DuckDBConnection, f: LogRef) {
  await c.run(`CREATE OR REPLACE TEMP TABLE stage_java(line_no INTEGER, ts VARCHAR, ds VARCHAR, message VARCHAR, ${COLS.map((_, i) => `c${i} VARCHAR`).join(", ")})`);
  const flushSql = `INSERT INTO events (id, host_id, acquisition_id, file_id, line_no, "@timestamp", "event.dataset", message, ${COLS.map(([k]) => `"${k}"`).join(", ")})
     SELECT left(sha1($1 || '|' || $2 || '|' || line_no), 32), $3, $1, $4, line_no, TRY_CAST(ts AS TIMESTAMPTZ), ds, message,
       ${COLS.map(([, t], i) => `TRY_CAST(c${i} AS ${t})`).join(", ")}
     FROM stage_java`;

  let app = await c.createAppender("stage_java");
  let pending = 0;
  let kept = 0;

  const flush = async (reopen: boolean) => {
    app.closeSync();
    if (pending > 0) {
      await c.run(flushSql, [f.acquisitionId, f.path, f.hostId, f.fileId]);
      await c.run(`DELETE FROM stage_java`);
      pending = 0;
    }
    if (reopen) app = await c.createAppender("stage_java");
  };

  return {
    async push(ev: AppEvent) {
      const extraJson = ev.extra && Object.keys(ev.extra).length ? JSON.stringify(ev.extra) : undefined;
      const vals: (string | undefined)[] = [
        ev.ts, ev.ds, ev.message.length > MAX_MSG ? ev.message.slice(0, MAX_MSG) : ev.message,
        ev.level, ev.proc, ev.service, ev.host, ev.ip, ev.user, ev.method, ev.urlOrig, ev.urlPath, ev.ua, ev.action, ev.outcome, ev.errMsg, extraJson,
      ];
      app.appendInteger(ev.lineNo);
      for (const v of vals) v === undefined ? app.appendNull() : app.appendVarchar(v);
      app.endRow();
      kept++;
      if (++pending >= BATCH) await flush(true);
    },
    async finish() {
      await flush(false);
      return kept;
    },
    abort() {
      try { app.closeSync(); } catch { /* already closed */ }
    },
  };
}

const ciGet = (obj: Record<string, unknown>, ...keys: string[]): string | undefined => {
  for (const want of keys) {
    const wl = want.toLowerCase();
    for (const [k, v] of Object.entries(obj)) {
      if (k.toLowerCase() === wl && v !== null && v !== undefined && String(v).trim() !== "") return String(v).trim();
    }
  }
  return undefined;
};

/** Extract structured HTTP/SQL/Exception/Response metadata from a Java Logback message body. */
export function enrichLogbackBody(body: string, level: string): Partial<AppEvent> {
  const extra: Record<string, string> = {};
  const out: Partial<AppEvent> = { level };

  if (body.startsWith("REQUEST : {")) {
    out.action = "request";
    try {
      const j = JSON.parse(body.slice("REQUEST : ".length)) as Record<string, unknown>;
      const proxyIp = ciGet(j, "IP");
      out.method = ciGet(j, "METHOD");
      out.urlOrig = ciGet(j, "URL");
      out.urlPath = ciGet(j, "PATH") ?? out.urlOrig;
      const hdrRaw = j.HEADERS;
      let realIp: string | undefined;
      if (typeof hdrRaw === "string" && hdrRaw.startsWith("{")) {
        try {
          const h = JSON.parse(hdrRaw) as Record<string, unknown>;
          const xri = ciGet(h, "X-Real-IP");
          const xff = ciGet(h, "X-Forwarded-For");
          realIp = xri ?? xff?.split(",")[0]?.trim();
          out.host = ciGet(h, "Host", "X-Forwarded-Host");
          out.ua = ciGet(h, "user-agent");
          const reqid = ciGet(h, "reqid");
          if (reqid) extra.reqid = reqid;
          if (xff) extra.x_forwarded_for = xff;
        } catch { /* ignore malformed nested headers JSON */ }
      }
      out.ip = realIp || proxyIp;
      if (proxyIp && realIp && proxyIp !== realIp) extra.proxy_ip = proxyIp;
    } catch { /* keep raw message */ }
  } else if (body.startsWith("REQ dec : ")) {
    out.action = "req_dec";
    const payload = body.slice("REQ dec : ".length).split("||")[0].trim();
    if (payload.startsWith("{")) {
      try {
        const j = JSON.parse(payload) as Record<string, unknown>;
        const mid = ciGet(j, "MERCHANT_ID", "USER_ID", "USERNAME");
        if (mid) { out.user = mid; extra.merchant_id = mid; }
        const oid = ciGet(j, "OUTLET_ID");
        if (oid) extra.outlet_id = oid;
        const typ = ciGet(j, "TYPE");
        if (typ) extra.req_type = typ;
        const lvl = ciGet(j, "LEVEL_AKSES");
        if (lvl) extra.level_akses = lvl;
      } catch { /* ignore */ }
    }
  } else if (body.startsWith("SQL :")) {
    out.action = "sql";
  } else {
    const ipResp = /^IP\s*:\s*([^;\s]+)\s*;\s*RESP\s*:\s*(.*)$/s.exec(body);
    if (ipResp) {
      out.action = "response";
      out.ip = ipResp[1];
      const rc = /"responseCode"\s*:\s*"([^"]+)"/.exec(ipResp[2])?.[1];
      const rd = /"responseDescription"\s*:\s*"([^"]{0,200})"/.exec(ipResp[2])?.[1];
      if (rc) {
        extra.response_code = rc;
        out.outcome = rc === "00" ? "success" : "failure";
      }
      if (rd) extra.response_description = rd;
    } else {
      const ipEx = /^IP\s*:\s*([^;\s]+)\s*;\s*Excep\s*:\s*(.*)$/s.exec(body);
      if (ipEx) {
        out.action = "exception";
        out.ip = ipEx[1];
        out.level = "error";
        out.errMsg = ipEx[2].slice(0, 500);
      } else if (/Exception|Error:|Caused by:/i.test(body)) {
        out.action = "exception";
        if (level === "info") out.level = "error";
      }
    }
  }

  if (Object.keys(extra).length) out.extra = extra;
  return out;
}

/** Stream multiline SLF4J/Logback/Log4j2 logs into `java.logback`. */
export async function ingestJavaLogback(c: DuckDBConnection, f: LogRef, offset: string): Promise<number> {
  const w = await createWriter(c, f);
  const tz = normTz(offset);
  let curLine = 0;
  let curTs: string | undefined;
  let curLevel: string | undefined;
  let curThread: string | undefined;
  let curLogger: string | undefined;
  let bodyLines: string[] = [];

  const emit = async () => {
    if (!curLine || !bodyLines.length) return;
    const body = bodyLines.join("\n").trimEnd();
    const enriched = curTs ? enrichLogbackBody(body, curLevel ?? "info") : {};
    await w.push({
      lineNo: curLine,
      ts: curTs,
      ds: curTs ? "java.logback" : "java.logback.unparsed",
      message: body,
      level: curLevel,
      proc: curThread,
      service: curLogger,
      ...enriched,
    });
  };

  try {
    for await (const [no, raw] of lines(f.storedPath)) {
      if (no <= (f.skipLines ?? 0)) continue;
      const m = LOGBACK_LINE.exec(raw);
      if (m) {
        await emit();
        curLine = no;
        const time = m[2].replace(",", ".");
        curTs = `${m[1]}T${time}${m[3] ? normTz(m[3]) : tz}`;
        curThread = m[4];
        curLevel = m[5].toLowerCase() === "warning" ? "warn" : m[5].toLowerCase();
        curLogger = m[6];
        bodyLines = [m[7]];
      } else {
        if (!curLine) curLine = no;
        if (bodyLines.length < 250) bodyLines.push(raw);
      }
    }
    await emit();
    return await w.finish();
  } catch (e) {
    w.abort();
    throw e;
  }
}

/** Stream bracketed `[YYYY-MM-DD HH:MM:SS] ...` app logs into `app.log`. */
export async function ingestBracketAppLog(c: DuckDBConnection, f: LogRef, offset: string): Promise<number> {
  const w = await createWriter(c, f);
  const tz = normTz(offset);
  const base = path.posix.basename(f.path).replace(/(?:[_.-]\d{4}-\d{2}-\d{2})?\.(?:log|txt)(?:\.gz)?$/i, "") || undefined;

  try {
    for await (const [no, raw] of lines(f.storedPath)) {
      if (no <= (f.skipLines ?? 0) || !raw.trim()) continue;
      const m = BRACKET_LINE.exec(raw);
      if (!m) {
        await w.push({ lineNo: no, ds: "app.log.unparsed", message: raw, service: base });
        continue;
      }
      const ts = `${m[1]}T${m[2]}${m[3] ? normTz(m[3]) : tz}`;
      const body = m[4];
      const extra: Record<string, string> = {};

      const headTok = /^([A-Za-z_]+)\b/.exec(body)?.[1]?.toLowerCase();
      const action = headTok || "log";
      let outcome: string | undefined;
      let level: string | undefined;
      let user: string | undefined;

      const rc = /"responseCode"\s*:\s*"([^"]+)"/.exec(body)?.[1];
      const rd = /"responseDescription"\s*:\s*"([^"]{0,200})"/.exec(body)?.[1];
      const mid = /"MERCHANT_ID"\s*:\s*"([^"]+)"|\bMERCHANT_ID=([A-Za-z0-9_-]+)/.exec(body);
      const oid = /"OUTLET_ID"\s*:\s*"([^"]+)"|\bOUTLET_ID[=:]\s*([A-Za-z0-9_-]+)/.exec(body);
      if (mid) { user = mid[1] ?? mid[2]; if (user) extra.merchant_id = user; }
      if (oid) { const v = oid[1] ?? oid[2]; if (v) extra.outlet_id = v; }
      if (rc) {
        extra.response_code = rc;
        outcome = rc === "00" ? "success" : "failure";
      } else if (action === "success") {
        outcome = "success";
      } else if (action === "error" || action === "fail" || action === "failed" || /\bERROR\b|\bFAILED\b/.test(body)) {
        outcome = "failure";
        level = "error";
      }
      if (rd) extra.response_description = rd;

      await w.push({
        lineNo: no,
        ts,
        ds: "app.log",
        message: body,
        level,
        service: base,
        user,
        action,
        outcome,
        extra: Object.keys(extra).length ? extra : undefined,
      });
    }
    return await w.finish();
  } catch (e) {
    w.abort();
    throw e;
  }
}
