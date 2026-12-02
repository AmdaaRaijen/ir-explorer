import type { DuckDBConnection } from "@duckdb/node-api";
import { stageLines, type LogRef } from "./access.js";

const LOG_PATH = /^\/(?:var\/log\/(?:httpd|nginx|apache2|php-fpm|virtualmin)|etc\/httpd\/logs)\/(?:.*\/)?[^/]*error[^/]*$|^\/var\/log\/[^/]*php[^/]*error[^/]*$/;
// .swp/.swo: vim swap files (binary) go to the generic parser, which skips binaries
export const isErrorLogPath = (p: string) => LOG_PATH.test(p) && !/\.(tar|sha256|bz2|xz|zip|zst|sw[a-p])$/.test(p);

// RE2, no lookarounds. Every line is tried against all three: PHP-FPM and mod_php messages end up in either file.
// Apache 2.2/2.4: [Wed Oct 11 14:32:52.123456 2023] [core:error] [pid 12:tid 34] [client 192.0.2.1:5678] AH00126: msg
// mod_php 2.4 writes an empty module: [:error]
const APACHE = String.raw`^\[(\w{3} \w{3} +\d{1,2} \d{2}:\d{2}:\d{2}(?:\.\d+)? \d{4})\] \[(?:[\w-]*:)?(\w+)\](?: \[pid (\d+)(?::tid \d+)?\])?(?: \[client ([^\]]+)\])? ?(.*)$`;
// nginx: 2023/10/11 14:32:52 [error] 12#0: *5 msg, client: 192.0.2.1, server: x, request: "GET / HTTP/1.1"
const NGINX = String.raw`^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) \[(\w+)\] (\d+)#\d+: (.*)$`;
// PHP error_log: [11-Oct-2023 14:32:52 UTC] PHP Warning:  msg
const PHP = String.raw`^\[(\d{2}-\w{3}-\d{4} \d{2}:\d{2}:\d{2})(?: ([^\]]+))?\] (.*)$`;
// "... in /var/www/x.php on line 12" (warnings) or "... in /var/www/x.php:12" (uncaught exceptions); the first one is where it happened
const ORIGIN = String.raw` in (/\S+?)(?: on line |:)(\d+)`;

/**
 * Apache / nginx / PHP error logs into events: level, pid, client, and the PHP `in <file> on line N` as log.origin.file.* (the resolver links it).
 * These logs carry no UTC offset: `offset` ("+07:00") is the host's; PHP lines that say UTC are UTC.
 * shortcut: one fixed offset per host (no DST); IPv6 clients without a port lose their last group; upgrade when real logs need it.
 */
export async function ingestErrorLog(c: DuckDBConnection, f: LogRef, offset: string): Promise<number> {
  const n = await stageLines(c, f.storedPath, f.skipLines);
  const dataset = f.path.startsWith("/var/log/nginx/") ? "nginx.error" : /php/.test(f.path) ? "php.error" : "apache.error";
  await c.run(
    `INSERT INTO events (id, host_id, acquisition_id, file_id, line_no, "@timestamp", "event.dataset", message, "source.ip",
       "log.level", "process.pid", "log.origin.file.name", "log.origin.file.line")
     WITH x AS (
       SELECT line_no, message,
         regexp_extract(message, '${APACHE}', ['ts','level','pid','client','msg']) AS a, regexp_matches(message, '${APACHE}') AS is_a,
         regexp_extract(message, '${NGINX}', ['ts','level','pid','msg']) AS b, regexp_matches(message, '${NGINX}') AS is_b,
         regexp_extract(message, '${PHP}', ['ts','zone','msg']) AS p, regexp_matches(message, '${PHP}') AS is_p
       FROM stage_lines),
     y AS (
       SELECT *,
         CASE WHEN is_a THEN a.msg WHEN is_b THEN b.msg WHEN is_p THEN p.msg END AS msg,
         CASE WHEN is_a THEN try_strptime(regexp_replace(a.ts, ' +', ' ', 'g'), ['%a %b %d %H:%M:%S.%f %Y', '%a %b %d %H:%M:%S %Y'])
              WHEN is_b THEN try_strptime(b.ts, '%Y/%m/%d %H:%M:%S')
              WHEN is_p THEN try_strptime(p.ts, '%d-%b-%Y %H:%M:%S') END AS lt,
         CASE WHEN is_p AND p.zone = 'UTC' THEN '+00:00' ELSE $5 END AS off
       FROM x),
     z AS (SELECT *, regexp_extract(msg, '${ORIGIN}', ['f','l']) AS o FROM y)
     SELECT left(sha1($1 || '|' || $2 || '|' || line_no), 32), $3, $1, $4, line_no,
       CAST(strftime(lt, '%Y-%m-%d %H:%M:%S.%f') || off AS TIMESTAMPTZ),
       CASE WHEN is_a OR is_b OR is_p THEN '${dataset}' ELSE '${dataset}.unparsed' END,
       message,
       CASE WHEN is_a THEN NULLIF(regexp_extract(a.client, '^(.*?)(?::\\d+)?$', 1), '') WHEN is_b THEN NULLIF(regexp_extract(b.msg, ', client: ([^,]+)', 1), '') END,
       lower(CASE WHEN is_a THEN a.level WHEN is_b THEN b.level WHEN is_p THEN NULLIF(regexp_extract(p.msg, '^(?:PHP )?(\\w[\\w ]*?):  ', 1), '') END),
       TRY_CAST(NULLIF(CASE WHEN is_a THEN a.pid WHEN is_b THEN b.pid END, '') AS INTEGER),
       NULLIF(o.f, ''),
       TRY_CAST(NULLIF(o.l, '') AS INTEGER)
     FROM z`,
    [f.acquisitionId, f.path, f.hostId, f.fileId, offset],
  );
  return n;
}
