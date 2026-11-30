import type { DuckDBConnection } from "@duckdb/node-api";
import { stageLines, type LogRef } from "./access.js";

// the server error log only; slow and general query logs have other formats (they go to the generic parser)
export const isMysqlLogPath = (p: string) =>
  /^\/var\/log\/(?:mysqld\.log|mysql\/(?:error|mysqld)\.log|mariadb\/mariadb\.log)(?:[.-][^/]*)?$/.test(p) && !/\.(tar|sha256|bz2|xz|zip|zst)$/.test(p);

// RE2. MySQL 5.7 / 8.0: "2026-01-01T00:00:01.123456Z 12 [Warning] [MY-010055] [Server] msg" (Z with log_timestamps=UTC, else +07:00)
const NEW = String.raw`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?)(Z|[+-]\d{2}:\d{2})? (\d+) \[(\w+)\](?: \[[^\]]*\] \[[^\]]*\])? (.*)$`;
// MySQL 5.5 / 5.6 and MariaDB: "260101  7:00:01 [Note] msg", "2026-01-01  7:00:01 12 [Note] msg" (server local time)
const OLD = String.raw`^(\d{6}|\d{4}-\d{2}-\d{2}) +(\d{1,2}:\d{2}:\d{2}) (?:(\d+) )?\[(\w+)\] (.*)$`;
// '' = a quote inside the SQL string literal
const DENIED = String.raw`Access denied for user ''([^'']*)''@''([^'']*)''`;

/**
 * MySQL / MariaDB error log into mysql.error events: log.level, and for "Access denied for user 'u'@'h'": event.action = authentication,
 * event.outcome = failure, user.name, source.ip (only when h is an address). Lines without a zone use the host `offset`.
 * shortcut: multi-line entries (InnoDB dumps, stack traces) stay one unparsed event per continuation line.
 */
export async function ingestMysqlLog(c: DuckDBConnection, f: LogRef, offset: string): Promise<number> {
  const n = await stageLines(c, f.storedPath, f.skipLines);
  await c.run(
    `INSERT INTO events (id, host_id, acquisition_id, file_id, line_no, "@timestamp", "event.dataset", message, "log.level", "user.name", "source.ip", "event.action", "event.outcome")
     WITH x AS (
       SELECT line_no, message,
         regexp_extract(message, '${NEW}', ['ts','zone','thread','level','msg']) AS a, regexp_matches(message, '${NEW}') AS is_a,
         regexp_extract(message, '${OLD}', ['day','time','thread','level','msg']) AS b, regexp_matches(message, '${OLD}') AS is_b
       FROM stage_lines),
     y AS (
       SELECT *,
         CASE WHEN is_a THEN a.msg WHEN is_b THEN b.msg END AS msg,
         CASE WHEN is_a THEN try_strptime(rpad(replace(a.ts, 'T', ' ') || CASE WHEN a.ts LIKE '%.%' THEN '' ELSE '.' END, 26, '0'), '%Y-%m-%d %H:%M:%S.%f')
              WHEN is_b THEN try_strptime(b.day || ' ' || lpad(b.time, 8, '0'), ['%y%m%d %H:%M:%S', '%Y-%m-%d %H:%M:%S']) END AS lt,
         CASE WHEN is_a AND a.zone = 'Z' THEN '+00:00' WHEN is_a AND a.zone <> '' THEN a.zone ELSE $5 END AS off
       FROM x),
     z AS (SELECT *, regexp_extract(msg, '${DENIED}', ['user','host']) AS d FROM y)
     SELECT left(sha1($1 || '|' || $2 || '|' || line_no), 32), $3, $1, $4, line_no,
       CAST(strftime(lt, '%Y-%m-%d %H:%M:%S.%f') || off AS TIMESTAMPTZ),
       CASE WHEN is_a OR is_b THEN 'mysql.error' ELSE 'mysql.error.unparsed' END,
       message,
       lower(CASE WHEN is_a THEN a.level WHEN is_b THEN b.level END),
       CASE WHEN regexp_matches(msg, '${DENIED}') THEN d.user END,
       CASE WHEN regexp_matches(d.host, '^(?:\\d{1,3}\\.){3}\\d{1,3}$|^[0-9a-fA-F:.]*:[0-9a-fA-F:.]*$') THEN d.host END,
       CASE WHEN regexp_matches(msg, '${DENIED}') THEN 'authentication' END,
       CASE WHEN regexp_matches(msg, '${DENIED}') THEN 'failure' END
     FROM z`,
    [f.acquisitionId, f.path, f.hostId, f.fileId, offset],
  );
  return n;
}
