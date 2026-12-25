import type { DuckDBConnection } from "@duckdb/node-api";
import { lines, stageLines, type LogRef } from "./access.js";

export const isAuditPath = (p: string) => /^\/var\/log\/audit\/audit\.log(?:\.\d+)?$/.test(p);

const AUDIT_FILE = /\.(?:log|txt)(?:\.\d+)?(?:\.gz)?$/i;
const AUDIT_HEAD = /^type=[A-Z0-9_]+ msg=audit\(\d+/;

/** Content sniffer for exported Linux auditd logs placed outside `/var/log/audit/` (e.g. `auditd.log`, `audit.log.1`). */
export async function isAuditLog(file: string): Promise<boolean> {
  if (!AUDIT_FILE.test(file)) return false;
  try {
    for await (const [, l] of lines(file)) {
      if (!l.trim()) continue;
      return AUDIT_HEAD.test(l);
    }
  } catch {
    return false;
  }
  return false;
}

// type=USER_LOGIN msg=audit(1767225609.000:100): pid=1003 uid=0 ... msg='op=login acct="root" exe="/usr/sbin/sshd" addr=192.0.2.1 res=success'
const LINE = String.raw`^type=(\S+) msg=audit\((\d+)(?:\.(\d+))?:(\d+)\): ?(.*)$`;
// a field as key=value or key="value"; anchored on a space (or the start / the inner msg=') so e.g. auid= is not read as uid=
const kv = (k: string) => String.raw`(?:^|[\s''])${k}=(?:"([^"]*)"|([^\s'']+))`; // '' = a quote inside the SQL string literal
// absent, empty and "?" are all NULL
const field = (k: string) => `NULLIF(NULLIF(COALESCE(NULLIF(regexp_extract(rest, '${kv(k)}', 1), ''), regexp_extract(rest, '${kv(k)}', 2)), ''), '?')`;

// Decode proctitle="..." (plain quoted string) or proctitle=<HEX> (uppercase hex bytes with NUL separators -> spaces).
const PROCTITLE_Q = String.raw`(?:^|\s)proctitle="([^"]*)"`;
const PROCTITLE_U = String.raw`(?:^|\s)proctitle=([^\s"]+)`;
export const DECODE_PROCTITLE_SQL = (col: string) =>
  `CASE
     WHEN regexp_matches(${col}, '${PROCTITLE_Q}') THEN NULLIF(NULLIF(regexp_extract(${col}, '${PROCTITLE_Q}', 1), ''), '(null)')
     WHEN regexp_matches(${col}, '${PROCTITLE_U}') THEN
       CASE
         WHEN regexp_matches(regexp_extract(${col}, '${PROCTITLE_U}', 1), '^[0-9A-F]{2,}$')
              AND length(regexp_extract(${col}, '${PROCTITLE_U}', 1)) % 2 = 0
           THEN NULLIF(trim(replace(try(decode(from_hex(regexp_extract(${col}, '${PROCTITLE_U}', 1)))), chr(0), ' ')), '')
         ELSE NULLIF(NULLIF(regexp_extract(${col}, '${PROCTITLE_U}', 1), '(null)'), '?')
       END
   END`;

/**
 * auditd log into auditd.log events: the epoch in msg=audit(...) is the time (UTC, exact), event.action = record type, process.pid / name
 * (comm, else the exe base name, else argv[0] from proctitle), process.command_line (decoded proctitle), user.name (acct), source.ip (addr),
 * event.outcome (res= / success=).
 * shortcut: hex-encoded acct= values are kept as written; records of one event (same serial) are not merged.
 */
export async function ingestAudit(c: DuckDBConnection, f: LogRef): Promise<number> {
  const n = await stageLines(c, f.storedPath, f.skipLines);
  await c.run(
    `INSERT INTO events (id, host_id, acquisition_id, file_id, line_no, "@timestamp", "event.dataset", message, "source.ip", "user.name",
       "process.pid", "process.name", "process.command_line", "event.action", "event.outcome")
     WITH x AS (
       SELECT line_no, message, regexp_extract(message, '${LINE}', ['type','sec','frac','serial','rest']) AS m, regexp_matches(message, '${LINE}') AS ok
       FROM stage_lines),
     y AS (SELECT *, m.rest AS rest, CASE WHEN ok THEN ${DECODE_PROCTITLE_SQL("m.rest")} END AS cmd FROM x)
     SELECT left(sha1($1 || '|' || $2 || '|' || line_no), 32), $3, $1, $4, line_no,
       CASE WHEN ok THEN to_timestamp(CAST(m.sec AS BIGINT) + COALESCE(TRY_CAST('0.' || NULLIF(m.frac, '') AS DOUBLE), 0)) END,
       CASE WHEN ok THEN 'auditd.log' ELSE 'auditd.log.unparsed' END,
       message,
       CASE WHEN ok THEN ${field("addr")} END,
       CASE WHEN ok THEN ${field("acct")} END,
       CASE WHEN ok THEN TRY_CAST(${field("pid")} AS INTEGER) END,
       CASE WHEN ok THEN COALESCE(${field("comm")}, NULLIF(regexp_extract(${field("exe")}, '[^/]+$'), ''), NULLIF(rtrim(regexp_extract(split_part(cmd, ' ', 1), '[^/]+$'), ':'), '')) END,
       cmd,
       CASE WHEN ok THEN lower(m.type) END,
       CASE WHEN NOT ok THEN NULL
            WHEN ${field("res")} IN ('success', 'yes') OR ${field("success")} = 'yes' THEN 'success'
            WHEN ${field("res")} IN ('failed', 'no') OR ${field("success")} = 'no' THEN 'failure' END
     FROM y`,
    [f.acquisitionId, f.path, f.hostId, f.fileId],
  );
  return n;
}
