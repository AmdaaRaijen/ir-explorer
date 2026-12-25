import type { DuckDBConnection } from "@duckdb/node-api";
import { open, readFile } from "node:fs/promises";
import { lines, type LogRef } from "./access.js";

export type OracleKind = "listener" | "alert" | "audit" | "sql_export";

const MON: Record<string, string> = {
  jan: "01", feb: "02", mar: "03", apr: "04", may: "05", jun: "06",
  jul: "07", aug: "08", sep: "09", oct: "10", nov: "11", dec: "12",
};

const TEXT_LOG_EXT = /\.(?:log|txt)(?:\.\d+)?(?:\.gz)?$/i;
const LSNR_LINE = /^(\d{2})-([A-Za-z]{3})-(\d{4}) (\d{2}:\d{2}:\d{2}) \* (.*)$/;
const ALERT_11G_TS = /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(\d{4})$/;
const ALERT_12C_TS = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))$/;
const AUD_TS = /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(\d{4})(?:\s+([+-]\d{2}:?\d{2}))?$/;
const BATCH = 100_000;
const MAX_MSG = 16_384;

const pad2 = (s: string) => (s.length === 1 ? "0" + s : s);
const normTz = (tz: string) => (tz === "Z" ? "Z" : tz.includes(":") ? tz : `${tz.slice(0, 3)}:${tz.slice(3)}`);

async function readHead(file: string, bytes = 1024): Promise<string> {
  if (file.endsWith(".gz")) {
    const out: string[] = [];
    for await (const [, l] of lines(file)) {
      out.push(l);
      if (out.length >= 6) break;
    }
    return out.join("\n");
  }
  const fh = await open(file, "r");
  try {
    const buf = Buffer.alloc(bytes);
    const { bytesRead } = await fh.read(buf, 0, bytes, 0);
    return buf.subarray(0, bytesRead).toString("utf8");
  } finally {
    await fh.close();
  }
}

/** Detect Oracle TNS listener, RDBMS alert log, adump .aud trail, or concatenated SQL JSON export from its header. */
export async function sniffOracle(file: string): Promise<OracleKind | null> {
  try {
    if (file.toLowerCase().endsWith(".aud")) {
      const head = await readHead(file, 256);
      return head.startsWith("Audit file ") ? "audit" : null;
    }
    if (!TEXT_LOG_EXT.test(file)) return null;
    const head = await readHead(file, 1024);
    const firstLines = head.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    if (!firstLines.length) return null;
    const first = firstLines[0];
    if (LSNR_LINE.test(first)) return "listener";
    if (ALERT_11G_TS.test(first) || (/alert_[^/\\]+\.log(?:\.gz)?$/i.test(file) && ALERT_12C_TS.test(first))) return "alert";
    if (first === "{" && firstLines[1] && /^"select\s+/i.test(firstLines[1]) && firstLines[1].endsWith(": [")) return "sql_export";
  } catch {
    return null;
  }
  return null;
}

const COLS: [string, string][] = [
  ["host.hostname", "VARCHAR"], ["service.name", "VARCHAR"], ["log.level", "VARCHAR"],
  ["process.pid", "INTEGER"], ["process.name", "VARCHAR"], ["user.name", "VARCHAR"],
  ["source.ip", "VARCHAR"], ["source.port", "INTEGER"],
  ["event.action", "VARCHAR"], ["event.outcome", "VARCHAR"], ["rule.id", "VARCHAR"],
  ["extra", "VARCHAR"],
];

interface OracleEvent {
  lineNo: number;
  ts?: string;
  ds: string;
  message: string;
  host?: string;
  service?: string;
  level?: string;
  pid?: string;
  proc?: string;
  user?: string;
  ip?: string;
  port?: string;
  action?: string;
  outcome?: string;
  ruleId?: string;
  extra?: Record<string, string>;
}

async function createOracleWriter(c: DuckDBConnection, f: LogRef) {
  await c.run(`CREATE OR REPLACE TEMP TABLE stage_ora(line_no INTEGER, ts VARCHAR, ds VARCHAR, message VARCHAR, ${COLS.map((_, i) => `c${i} VARCHAR`).join(", ")})`);
  const flushSql = `INSERT INTO events (id, host_id, acquisition_id, file_id, line_no, "@timestamp", "event.dataset", message, ${COLS.map(([k]) => `"${k}"`).join(", ")})
     SELECT left(sha1($1 || '|' || $2 || '|' || line_no), 32), $3, $1, $4, line_no, TRY_CAST(ts AS TIMESTAMPTZ), ds, message,
       ${COLS.map(([, t], i) => `TRY_CAST(c${i} AS ${t})`).join(", ")}
     FROM stage_ora`;

  let app = await c.createAppender("stage_ora");
  let pending = 0;
  let kept = 0;

  const flush = async (reopen: boolean) => {
    app.closeSync();
    if (pending > 0) {
      await c.run(flushSql, [f.acquisitionId, f.path, f.hostId, f.fileId]);
      await c.run(`DELETE FROM stage_ora`);
      pending = 0;
    }
    if (reopen) app = await c.createAppender("stage_ora");
  };

  return {
    async push(ev: OracleEvent) {
      const extraJson = ev.extra && Object.keys(ev.extra).length ? JSON.stringify(ev.extra) : undefined;
      const vals: (string | undefined)[] = [
        ev.ts, ev.ds, ev.message.length > MAX_MSG ? ev.message.slice(0, MAX_MSG) : ev.message,
        ev.host, ev.service, ev.level, ev.pid, ev.proc, ev.user, ev.ip, ev.port, ev.action, ev.outcome, ev.ruleId, extraJson,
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

/** Parse one Oracle TNS Listener log line. */
export function parseListenerLine(raw: string, offset: string): Omit<OracleEvent, "lineNo"> {
  const m = LSNR_LINE.exec(raw);
  if (!m) return { ds: "oracle.listener.unparsed", message: raw };
  const mon = MON[m[2].toLowerCase()];
  if (!mon) return { ds: "oracle.listener.unparsed", message: raw };
  const ts = `${m[3]}-${mon}-${m[1]}T${m[4]}${normTz(offset)}`;
  const rest = m[5];
  const parts = rest.split(" * ").map((s) => s.trim());

  const addr = parts.find((p) => p.startsWith("(ADDRESS=")) ?? "";
  const conn = parts.find((p) => p.startsWith("(CONNECT_DATA=")) ?? "";
  const ip = /\(HOST=([^)]+)\)/.exec(addr)?.[1]?.trim();
  const port = /\(PORT=(\d+)\)/.exec(addr)?.[1];
  const proc = /\(PROGRAM=([^)]+)\)/.exec(conn)?.[1]?.trim() || undefined;
  const user = /\(USER=([^)]+)\)/.exec(conn)?.[1]?.trim() || undefined;
  const clientHost = /\(HOST=([^)]+)\)/.exec(conn)?.[1]?.trim() || undefined;
  const sid = /\((?:SID|SERVICE_NAME)=([^)]+)\)/.exec(conn)?.[1]?.trim();

  const last = parts[parts.length - 1] ?? "";
  const code = /^\d+$/.test(last) ? last : undefined;
  let action: string | undefined;
  let service = sid;
  if (parts.length >= 3 && !parts[parts.length - 3].startsWith("(") && !parts[parts.length - 3].startsWith("<")) {
    action = parts[parts.length - 3].toLowerCase();
    if (!service && parts[parts.length - 2] && !parts[parts.length - 2].startsWith("(")) service = parts[parts.length - 2];
  } else if (parts[0]?.startsWith("<unknown")) {
    action = "unknown_connect";
  } else if (parts[0] && !parts[0].startsWith("(")) {
    action = parts[0].toLowerCase();
    if (!service && parts.length >= 2 && !/^\d+$/.test(parts[1])) service = parts[1];
  }

  const outcome = code === "0" ? "success" : code ? "failure" : undefined;
  const ruleId = code && code !== "0" ? `TNS-${code}` : undefined;
  const extra: Record<string, string> = {};
  if (code) extra.tns_code = code;
  if (clientHost && clientHost !== "__jdbc__") extra.client_host = clientHost;

  return {
    ts, ds: "oracle.listener", message: raw,
    service: service || undefined, proc, user, ip: ip || undefined, port,
    action, outcome, ruleId, extra: Object.keys(extra).length ? extra : undefined,
  };
}

/** Stream Oracle TNS Listener log into `oracle.listener`. */
export async function ingestOracleListener(c: DuckDBConnection, f: LogRef, offset: string): Promise<number> {
  const w = await createOracleWriter(c, f);
  try {
    for await (const [no, raw] of lines(f.storedPath)) {
      if (no <= (f.skipLines ?? 0) || !raw.trim()) continue;
      await w.push({ lineNo: no, ...parseListenerLine(raw, offset) });
    }
    return await w.finish();
  } catch (e) {
    w.abort();
    throw e;
  }
}

function classifyAlert(body: string): { level: string; action: string; ruleId?: string; ip?: string; port?: string } {
  const code = /\b((?:ORA|TNS)-\d+)\b/.exec(body)?.[1];
  const isErr = !!code || /\b(?:Fatal|Errors in file|ORA-)\b/i.test(body);
  const isWarn = !isErr && /\bWARNING\b/i.test(body);
  const level = isErr ? "error" : isWarn ? "warn" : "info";
  const action = code?.startsWith("ORA-") ? "ora_error"
    : code?.startsWith("TNS-") ? "tns_error"
    : /Starting ORACLE instance/i.test(body) ? "startup"
    : /Shutting down instance|Instance shutdown complete/i.test(body) ? "shutdown"
    : /Thread \d+ advanced to log sequence/i.test(body) ? "log_switch"
    : "alert";
  const addr = /Client address:\s*(\(ADDRESS=[^\n]+\))/i.exec(body)?.[1] ?? "";
  const ip = /\(HOST=([^)]+)\)/.exec(addr)?.[1]?.trim();
  const port = /\(PORT=(\d+)\)/.exec(addr)?.[1];
  return { level, action, ruleId: code, ip: ip || undefined, port };
}

/** Stream multiline Oracle RDBMS alert log into `oracle.alert` (1 event per timestamped block). */
export async function ingestOracleAlert(c: DuckDBConnection, f: LogRef, offset: string): Promise<number> {
  const w = await createOracleWriter(c, f);
  const tz = normTz(offset);
  let curLine = 0;
  let curTs: string | undefined;
  let buf: string[] = [];

  const emit = async () => {
    if (!curLine || !buf.length) return;
    const body = buf.join("\n").trim();
    if (!body) return;
    const meta = classifyAlert(body);
    await w.push({
      lineNo: curLine,
      ts: curTs,
      ds: curTs ? "oracle.alert" : "oracle.alert.unparsed",
      message: body,
      ...meta,
    });
  };

  try {
    for await (const [no, raw] of lines(f.storedPath)) {
      if (no <= (f.skipLines ?? 0)) continue;
      const m11 = ALERT_11G_TS.exec(raw);
      const m12 = !m11 ? ALERT_12C_TS.exec(raw) : null;
      if (m11 || m12) {
        await emit();
        curLine = no;
        curTs = m11 ? `${m11[4]}-${MON[m11[1].toLowerCase()]}-${pad2(m11[2])}T${m11[3]}${tz}` : m12![1];
        buf = [raw];
      } else {
        if (!curLine) curLine = no;
        if (buf.length < 200) buf.push(raw);
      }
    }
    await emit();
    return await w.finish();
  } catch (e) {
    w.abort();
    throw e;
  }
}

const stripSingleQuotes = (v: string) => {
  const t = v.trim();
  return t.startsWith("'") && t.endsWith("'") && t.length >= 2 ? t.slice(1, -1) : t;
};

/** Parse an Oracle adump `.aud` file (file header + repeating timestamped audit blocks) into `oracle.audit`. */
export async function ingestOracleAudit(c: DuckDBConnection, f: LogRef, fallbackOffset = "+00:00"): Promise<number> {
  const w = await createOracleWriter(c, f);
  const text = await readFile(f.storedPath, "utf8");
  const allLines = text.split(/\r?\n/);

  let node: string | undefined;
  let instance: string | undefined;
  let pid: string | undefined;
  let proc: string | undefined;

  let curLine = 0;
  let curTs: string | undefined;
  let blockLines: string[] = [];
  let fields = new Map<string, string>();
  let lastKey: string | null = null;

  const emit = async () => {
    if (!curLine || !curTs) return;
    const actionRaw = fields.get("ACTION") ?? fields.get("STATEMENT");
    const dbUser = fields.get("DATABASE USER") ?? fields.get("USERID");
    const clientUser = fields.get("CLIENT USER") ?? fields.get("OS$USERID");
    const status = fields.get("STATUS") ?? fields.get("RETURNCODE");
    const priv = fields.get("PRIVILEGE");
    const term = fields.get("CLIENT TERMINAL") ?? fields.get("TERMINAL");
    const dbid = fields.get("DBID");
    const userHost = fields.get("USERHOST");

    const user = (dbUser && dbUser !== "/" ? dbUser : clientUser || dbUser) || undefined;
    const action = actionRaw ? (actionRaw.length > 256 ? actionRaw.slice(0, 256) : actionRaw) : undefined;
    const outcome = status === "0" ? "success" : status ? "failure" : undefined;
    const extra: Record<string, string> = {};
    if (dbUser) extra.db_user = dbUser;
    if (clientUser) extra.client_user = clientUser;
    if (priv) extra.privilege = priv;
    if (term) extra.client_terminal = term;
    if (status) extra.status_code = status;
    if (dbid) extra.dbid = dbid;
    if (userHost) extra.client_host = userHost;

    await w.push({
      lineNo: curLine,
      ts: curTs,
      ds: "oracle.audit",
      message: blockLines.join("\n").trim(),
      host: node,
      service: instance,
      pid,
      proc,
      user,
      action,
      outcome,
      extra: Object.keys(extra).length ? extra : undefined,
    });
  };

  try {
    for (let i = 0; i < allLines.length; i++) {
      const no = i + 1;
      const line = allLines[i];
      if (!curTs) {
        const nm = /^Node name:\s*(.+)$/.exec(line);
        if (nm) { node = nm[1].trim(); continue; }
        const im = /^Instance name:\s*(.+)$/.exec(line);
        if (im) { instance = im[1].trim(); continue; }
        const pm = /^Unix process pid:\s*(\d+)(?:,\s*image:\s*(.+))?$/.exec(line);
        if (pm) { pid = pm[1]; proc = pm[2]?.trim(); continue; }
      }
      const tm = AUD_TS.exec(line.trim());
      if (tm) {
        await emit();
        const mon = MON[tm[1].toLowerCase()];
        const tz = normTz(tm[5] ?? fallbackOffset);
        curLine = no;
        curTs = `${tm[4]}-${mon}-${pad2(tm[2])}T${tm[3]}${tz}`;
        blockLines = [line];
        fields = new Map();
        lastKey = null;
        continue;
      }
      if (!curTs) continue;
      blockLines.push(line);
      const km = /^([A-Z][A-Z0-9_$ ]+?)\s*:\s*(?:\[\d+\]\s*)?(.*)$/.exec(line);
      if (km) {
        const k = km[1].trim();
        fields.set(k, stripSingleQuotes(km[2]));
        lastKey = k;
      } else if (lastKey && line.trim()) {
        const prev = fields.get(lastKey) ?? "";
        const joined = `${prev}\n${line}`;
        fields.set(lastKey, joined.endsWith("'") ? joined.slice(0, -1) : joined);
      }
    }
    await emit();
    return await w.finish();
  } catch (e) {
    w.abort();
    throw e;
  }
}

/** Split concatenated top-level JSON objects `{ ... }\n{ ... }` (e.g. DBeaver/SQL Developer multi-query export). */
export function splitJsonObjects(raw: string): unknown[] {
  const out: unknown[] = [];
  let depth = 0;
  let inStr = false;
  let esc = false;
  let start = -1;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (inStr) {
      if (esc) esc = false;
      else if (ch === "\\") esc = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') { inStr = true; continue; }
    if (ch === "{") {
      if (depth === 0) start = i;
      depth++;
    } else if (ch === "}") {
      depth--;
      if (depth === 0 && start >= 0) {
        try { out.push(JSON.parse(raw.slice(start, i + 1))); } catch { /* skip broken chunk */ }
        start = -1;
      }
    }
  }
  return out;
}

/** Parse concatenated Oracle SQL query JSON exports (`dba_objects`, `dba_directories`, `v$sql`, etc.) into `oracle.sql_export`. */
export async function ingestOracleSqlExport(c: DuckDBConnection, f: LogRef): Promise<number> {
  const w = await createOracleWriter(c, f);
  const raw = await readFile(f.storedPath, "utf8");
  const objs = splitJsonObjects(raw);
  let rowNo = 0;
  try {
    for (const obj of objs) {
      if (!obj || typeof obj !== "object" || Array.isArray(obj)) continue;
      for (const [queryKey, val] of Object.entries(obj as Record<string, unknown>)) {
        if (!Array.isArray(val)) continue;
        const cleanQuery = queryKey.replace(/\s+/g, " ").trim();
        for (const item of val) {
          if (!item || typeof item !== "object" || Array.isArray(item)) continue;
          rowNo++;
          const rec = item as Record<string, unknown>;
          const upper = new Map<string, string>();
          const extra: Record<string, string> = { source_query: cleanQuery };
          for (const [k, v] of Object.entries(rec)) {
            if (v === null || v === undefined || v === "") continue;
            const sv = String(v);
            upper.set(k.toUpperCase(), sv);
            const ek = k.toLowerCase().replace(/[^a-z0-9_]+/g, "_").replace(/^_+|_+$/g, "");
            if (ek) extra[ek] = sv;
          }
          const ts = upper.get("LAST_ACTIVE_TIME") ?? upper.get("LAST_DDL_TIME") ?? upper.get("CREATED") ?? upper.get("TIMESTAMP");
          const owner = upper.get("OWNER") ?? upper.get("USERNAME");
          const sqlId = upper.get("SQL_ID");
          const objType = upper.get("OBJECT_TYPE");
          const objName = upper.get("OBJECT_NAME");
          const dirName = upper.get("DIRECTORY_NAME");
          const dirPath = upper.get("DIRECTORY_PATH");
          const sqlText = [...upper.entries()].find(([k]) => k.includes("SQL_TEXT"))?.[1];

          const action = objType ? objType.toLowerCase().replace(/\s+/g, "_")
            : sqlId ? "sql_query"
            : dirName ? "directory"
            : "query_row";
          const message = sqlText ? `[${sqlId ?? "sql"}] ${sqlText}`
            : objName ? `${owner ? owner + "." : ""}${objName}${objType ? ` (${objType})` : ""}`
            : dirName ? `${dirName} -> ${dirPath ?? ""}`
            : JSON.stringify(rec);

          await w.push({
            lineNo: rowNo,
            ts,
            ds: "oracle.sql_export",
            message,
            user: owner,
            ruleId: sqlId,
            action,
            extra,
          });
        }
      }
    }
    return await w.finish();
  } catch (e) {
    w.abort();
    throw e;
  }
}
