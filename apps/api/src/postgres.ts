import type { DuckDBConnection } from "@duckdb/node-api";
import { lines, type LogRef } from "./access.js";

const PG_FILE = /\.(?:log|txt)(?:[-.]\d{1,8})?(?:\.gz)?$/i;
// AWS RDS/Aurora PostgreSQL log_line_prefix (with optional leading "<export local ts>\t"):
// [YYYY-MM-DD HH:MM:SS.fff\t]YYYY-MM-DD HH:MM:SS[.fff] UTC:<host>[(<port>)]:<user>@<db>:[<pid>]:<LEVEL>:  <text>
const PG_LINE =
  /^(?:(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)\t)?(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?) (UTC|GMT|[+-]\d{2}:?\d{2}):(.*?):([^:@]*)@([^:]*):\[(\d+)\]:([A-Z]+):\s+(.*)$/;

const BATCH = 200_000;
// shortcut: skips bare PostgreSQL log_duration lines ("LOG:  duration: <ms> ms" with no SQL/error/auth)
// to keep 30GB+ RDS/Aurora logs tractable; remove or gate with an option if bare duration timings are ever needed.
const BARE_DURATION = /:LOG:\s+duration: [\d.]+ ms$/;

export interface PgParsed {
  ts: string;
  level: string;
  ip?: string;
  port?: string;
  user?: string;
  db?: string;
  pid: string;
  action?: string;
  outcome?: string;
  error?: string;
}

const cleanTok = (v: string) => {
  const s = v.trim();
  return !s || s === "[unknown]" || s === "[local]" ? undefined : s;
};

/** parse one AWS RDS/Aurora PostgreSQL header line; null for continuation or non-matching lines */
export function parsePgLine(line: string): PgParsed | null {
  const m = PG_LINE.exec(line);
  if (!m) return null;
  const tz = m[3] === "UTC" || m[3] === "GMT" ? "Z" : m[3].includes(":") ? m[3] : `${m[3].slice(0, 3)}:${m[3].slice(3)}`;
  const ts = `${m[2].replace(" ", "T")}${tz}`;
  if (Number.isNaN(Date.parse(ts))) return null;

  let hostRaw = m[4].trim();
  let port: string | undefined;
  const pm = /^(.*)\((\d+)\)$/.exec(hostRaw);
  if (pm) {
    hostRaw = pm[1].trim();
    port = Number(pm[2]) > 0 ? pm[2] : undefined;
  }
  const ip = cleanTok(hostRaw);
  const user = cleanTok(m[5]);
  const db = cleanTok(m[6]);
  const pid = m[7];
  const level = m[8];
  const body = m[9];

  let action: string | undefined;
  let outcome: string | undefined;
  if (/password authentication failed|pg_hba\.conf rejects|no pg_hba\.conf entry|authentication failed/i.test(body) || (level === "FATAL" && /role ".*" does not exist/i.test(body))) {
    action = "authentication";
    outcome = "failure";
  } else if (/^connection authorized:/i.test(body)) {
    action = "authentication";
    outcome = "success";
  } else if (/^(?:connection received|disconnection):/i.test(body)) {
    action = "connection";
  } else if (/^(?:duration:|statement:|execute )/i.test(body)) {
    action = "query";
  }
  const error = level === "ERROR" || level === "FATAL" || level === "PANIC" ? body : undefined;
  return { ts, level, ip, port, user, db, pid, action, outcome, error };
}

/** detect AWS RDS/Aurora PostgreSQL log files (plain or .gz) from the first non-empty line */
export async function isPostgresLog(file: string): Promise<boolean> {
  if (!PG_FILE.test(file)) return false;
  try {
    for await (const [, l] of lines(file)) {
      if (!l.trim()) continue;
      return parsePgLine(l) !== null;
    }
  } catch {
    return false;
  }
  return false;
}

const COLS: [string, string][] = [
  ["log.level", "VARCHAR"], ["process.name", "VARCHAR"], ["process.pid", "INTEGER"],
  ["source.ip", "VARCHAR"], ["source.port", "INTEGER"], ["user.name", "VARCHAR"],
  ["service.name", "VARCHAR"], ["event.action", "VARCHAR"], ["event.outcome", "VARCHAR"],
  ["error.message", "VARCHAR"],
];

/**
 * Stream an AWS RDS/Aurora PostgreSQL log (including multi-GB `.log.gz`) into `postgresql.log` in fixed-size batches
 * so memory stays bounded. Multi-line continuation lines carry their preceding header's timestamp and connection metadata.
 * Bare `LOG:  duration: <ms> ms` noise lines (with no SQL/error/auth) are skipped while preserving exact 1-based line_no.
 */
export async function ingestPostgresLog(c: DuckDBConnection, f: LogRef): Promise<{ lines: number; kept: number; skipped: number }> {
  await c.run(`CREATE OR REPLACE TEMP TABLE stage_pg(line_no INTEGER, ts VARCHAR, ds VARCHAR, message VARCHAR, ${COLS.map((_, i) => `c${i} VARCHAR`).join(", ")})`);
  const flushSql = `INSERT INTO events (id, host_id, acquisition_id, file_id, line_no, "@timestamp", "event.dataset", message, ${COLS.map(([k]) => `"${k}"`).join(", ")})
     SELECT left(sha1($1 || '|' || $2 || '|' || line_no), 32), $3, $1, $4, line_no, TRY_CAST(ts AS TIMESTAMPTZ), ds, message,
       ${COLS.map(([, t], i) => `TRY_CAST(c${i} AS ${t})`).join(", ")}
     FROM stage_pg`;

  let app = await c.createAppender("stage_pg");
  let pending = 0;
  let n = 0;
  let kept = 0;
  let skipped = 0;
  let prev: PgParsed | null = null;

  const flush = async () => {
    app.closeSync();
    if (pending > 0) {
      await c.run(flushSql, [f.acquisitionId, f.path, f.hostId, f.fileId]);
      await c.run(`DELETE FROM stage_pg`);
      pending = 0;
    }
  };

  try {
    for await (const [no, raw] of lines(f.storedPath)) {
      n = no;
      if (BARE_DURATION.test(raw)) {
        prev = null;
        if (no > (f.skipLines ?? 0)) skipped++;
        continue;
      }
      const parsed = parsePgLine(raw);
      if (parsed) prev = parsed;
      if (no <= (f.skipLines ?? 0)) continue;
      const cur = parsed ?? prev;
      let vals: (string | undefined)[];
      if (cur) {
        vals = [
          cur.ts, "postgresql.log", raw,
          cur.level, "postgres", cur.pid, cur.ip, cur.port, cur.user, cur.db,
          parsed ? cur.action : undefined, parsed ? cur.outcome : undefined, parsed ? cur.error : undefined,
        ];
      } else {
        vals = [undefined, "postgresql.log.unparsed", raw];
      }
      app.appendInteger(no);
      for (let i = 0; i < 3 + COLS.length; i++) vals[i] === undefined ? app.appendNull() : app.appendVarchar(vals[i]!);
      app.endRow();
      kept++;
      if (++pending >= BATCH) {
        await flush();
        app = await c.createAppender("stage_pg");
      }
    }
    await flush();
  } catch (e) {
    try { app.closeSync(); } catch { /* already closed */ }
    throw e;
  }
  return { lines: n, kept, skipped };
}
