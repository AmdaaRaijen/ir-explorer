import type { DuckDBConnection } from "@duckdb/node-api";
import { lines, stageLines, type LogRef } from "./access.js";

// application logs inside an app dir (never under /var/log, which has its own parsers)
const LARAVEL_PATH = /\/storage\/logs\/[^/]+\.log(?:\.\d+)?(?:\.gz)?$/;
const CI_PATH = /\/logs\/log-\d{4}-\d{2}-\d{2}\.php$/;
// pm2: ~/.pm2/logs/<app>-out-0.log, <app>-error.log, pm2-logrotate's <app>-out__2026-12-03_00-00-00.log[.gz]
const PM2_PATH = /\/\.pm2\/logs\/[^/]+\.log(?:\.gz)?$/;
export const isAppLogPath = (p: string) => !p.startsWith("/var/log/") && (LARAVEL_PATH.test(p) || CI_PATH.test(p) || PM2_PATH.test(p));
export const isLaravelLogPath = (p: string) => LARAVEL_PATH.test(p);

// Monolog LineFormatter: [2026-11-30 02:57:06] production.ERROR: msg {"exception":"[object] (E(code: 0): msg at /path/F.php:670)"}
const LARAVEL = String.raw`^\[(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(?:\.\d+)?([+-]\d{2}:?\d{2}|Z)?\] [\w-]+\.(\w+): `;
const LARAVEL_HEAD = new RegExp(LARAVEL);
const LARAVEL_FILE = /\.(?:log|txt)(?:\.\d+)?(?:\.gz)?$/i;

/** Content sniffer for exported Laravel/Lumen logs placed outside `storage/logs/`. */
export async function isLaravelLog(file: string): Promise<boolean> {
  if (!LARAVEL_FILE.test(file)) return false;
  try {
    for await (const [, l] of lines(file)) {
      if (!l.trim()) continue;
      return LARAVEL_HEAD.test(l);
    }
  } catch {
    return false;
  }
  return false;
}
// CodeIgniter 3 log_message(): ERROR - 2026-11-30 02:55:35 --> msg
const CI = String.raw`^(\w+) - (\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}) --> `;
// pm2 --time / log_date_format default "2026-12-03T08:57:59: ", or the app's own ISO time "2026-12-03T08:57:59.659Z " (Date#toISOString)
// shortcut: pm2 log_type json and JSON loggers (pino, bunyan) are not read as records; add them when an app logs that way
const PM2 = String.raw`^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?:? `;
/** a Node.js stack frame: "    at fn (/app/x.js:21:25)", "    at /app/x.js:21:25", ESM "at file:///app/x.mjs:3:9" -> file, line */
export const NODE_FRAME = String.raw`^\s+at (?:.+ \()?(?:file://)?(/[^\s()]+):(\d+):\d+\)?$`;
// where it happened: Laravel "... at /x.php:12)" and stack frames "#0 /x.php(12): ...", CI PHP errors "... /x.php 12"
const ORIGIN = String.raw` at (/\S+?\.php):(\d+)\)|^#\d+ (/\S+?\.php)\((\d+)\)|^\w+ - .* --> .* (/\S+?\.php) (\d+)$|` + NODE_FRAME;

/**
 * Laravel storage/logs/*.log -> laravel.log, CodeIgniter application/logs/log-*.php -> codeigniter.log, pm2 ~/.pm2/logs/*.log -> pm2.log
 * (Node apps; no level, stdout and stderr are separate files). A record header gives
 * @timestamp and log.level; the lines after it (stack trace, multi-line message) are the same record: they keep their own line_no and
 * carry the header's time and level. Lines before the first header are `.unparsed`. The PHP file:line or Node stack frame in a line is log.origin.file.*
 * (the resolver links it). `offset` is the zone the app writes in ("+00:00" for Laravel's default UTC), unless the header has one.
 */
export async function ingestAppLog(c: DuckDBConnection, f: LogRef, offset: string, forceKind?: "laravel"): Promise<number> {
  const n = await stageLines(c, f.storedPath, f.skipLines);
  const laravel = forceKind === "laravel" || isLaravelLogPath(f.path);
  const pm2 = PM2_PATH.test(f.path);
  const dataset = laravel ? "laravel.log" : pm2 ? "pm2.log" : "codeigniter.log";
  const header = laravel
    ? `CASE WHEN regexp_matches(message, '${LARAVEL}') THEN struct_pack(d := regexp_extract(message, '${LARAVEL}', 1), t := regexp_extract(message, '${LARAVEL}', 2),
         z := regexp_extract(message, '${LARAVEL}', 3), l := regexp_extract(message, '${LARAVEL}', 4)) END`
    : pm2
    ? `CASE WHEN regexp_matches(message, '${PM2}') THEN struct_pack(d := regexp_extract(message, '${PM2}', 1), t := regexp_extract(message, '${PM2}', 2),
         z := regexp_extract(message, '${PM2}', 3), l := '') END`
    : `CASE WHEN regexp_matches(message, '${CI}') THEN struct_pack(d := regexp_extract(message, '${CI}', 2), t := regexp_extract(message, '${CI}', 3),
         z := '', l := regexp_extract(message, '${CI}', 1)) END`;
  await c.run(
    `INSERT INTO events (id, host_id, acquisition_id, file_id, line_no, "@timestamp", "event.dataset", message, "log.level", "log.origin.file.name", "log.origin.file.line")
     WITH x AS (SELECT line_no, message, ${header} AS h FROM stage_lines),
     y AS (SELECT *,
         CASE WHEN h IS NOT NULL AND try_strptime(h.d || ' ' || h.t, '%Y-%m-%d %H:%M:%S') IS NOT NULL
           THEN h.d || ' ' || h.t || CASE WHEN h.z = 'Z' THEN '+00:00' WHEN h.z <> '' THEN h.z ELSE $5 END END AS ts,
         NULLIF(lower(h.l), '') AS lvl,
         regexp_extract(message, '${ORIGIN}', ['a', 'al', 'b', 'bl', 'c', 'cl', 'n', 'nl']) AS o
       FROM x),
     z AS (SELECT *,
         last_value(ts IGNORE NULLS) OVER w AS rec_ts,
         last_value(CASE WHEN ts IS NOT NULL THEN lvl END IGNORE NULLS) OVER w AS rec_lvl
       FROM y WINDOW w AS (ORDER BY line_no ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW))
     SELECT left(sha1($1 || '|' || $2 || '|' || line_no), 32), $3, $1, $4, line_no,
       CAST(rec_ts AS TIMESTAMPTZ),
       CASE WHEN rec_ts IS NULL THEN '${dataset}.unparsed' ELSE '${dataset}' END,
       message, rec_lvl,
       NULLIF(COALESCE(NULLIF(o.a, ''), NULLIF(o.b, ''), NULLIF(o.c, ''), o.n), ''),
       TRY_CAST(NULLIF(COALESCE(NULLIF(o.al, ''), NULLIF(o.bl, ''), NULLIF(o.cl, ''), o.nl), '') AS INTEGER)
     FROM z`,
    [f.acquisitionId, f.path, f.hostId, f.fileId, offset],
  );
  return n;
}

/** the zone a Laravel app logs in: config/app.php 'timezone' (literal or env() default). null = not UTC or unknown (use the host's) */
export function laravelLogOffset(appConfigPhp: string | null): string | null {
  const x = /['"]timezone['"]\s*=>\s*(?:env\(\s*['"]\w+['"]\s*,\s*)?['"]([^'"]+)['"]/.exec(appConfigPhp ?? "");
  // shortcut: named zones other than UTC fall back to the host offset; upgrade to a tz database lookup when an app logs in one
  return x && /^(?:UTC|GMT|Etc\/UTC|\+00:00)$/i.test(x[1]) ? "+00:00" : null;
}
