import type { DuckDBConnection } from "@duckdb/node-api";
import { createReadStream } from "node:fs";
import path from "node:path";
import { createGunzip } from "node:zlib";
import { stageLines, type LogRef } from "./access.js";
import { NODE_FRAME } from "./applog.js";
import { isMonth, wrapCtes, wrapYear } from "./syslog.js";

/** any other file under /var/log (callers try the specific parsers first); binary files are skipped at ingest, see `isTextFile` */
export const isOtherLogPath = (p: string) => p.startsWith("/var/log/") && !/\/journal\//.test(p) && !/\.(tar|sha256|bz2|xz|zip|zst)$/.test(p);

/**
 * event.dataset for a generic log: other.<file family>, rotation and date suffixes and .log/.txt/.out dropped, the sub directory of /var/log
 * in front unless the name already starts with it: /var/log/tomcat/catalina.2019-07-14.log -> other.tomcat_catalina, /var/log/ntp.log -> other.ntp.
 */
export function otherDataset(p: string): string {
  let b = path.posix.basename(p).replace(/\.gz$/, "");
  for (let prev = ""; prev !== b;) {
    prev = b;
    b = b.replace(/\.(?:log|txt|out)$/, "").replace(/[-._]\d{4}-?\d{2}-?\d{2}(?:T[\d:-]+(?:\.\d+)?)?$/, "").replace(/[-.]\d+$/, "");
  }
  const dir = path.posix.dirname(p).slice("/var/log/".length).split("/")[0] ?? "";
  const name = (dir && !b.startsWith(dir) ? `${dir}_${b}` : b).toLowerCase().replace(/[^a-z0-9_-]+/g, "_").replace(/^[^a-z0-9]+/, "").slice(0, 60);
  return `other.${name || "log"}`;
}

/** false when the first 8 KB (decompressed) hold a NUL byte: lastlog, tallylog, journal files and the like */
export async function isTextFile(file: string): Promise<boolean> {
  const src = createReadStream(file, file.endsWith(".gz") ? {} : { end: 8191 });
  const stream = file.endsWith(".gz") ? src.pipe(createGunzip()) : src;
  src.on("error", (e) => stream.destroy(e));
  try {
    for await (const chunk of stream) return !(chunk as Buffer).subarray(0, 8192).includes(0);
    return true; // empty
  } finally {
    src.destroy();
    stream.destroy();
  }
}

// RE2, tried in this order. ISO-like: 2026-01-01 07:00:00,123 / 2026/01/01 07:00:00 / [2026-01-01T07:00:00.1+07:00]
const ISO = String.raw`^\[?(\d{4})[-/](\d{2})[-/](\d{2})[T ](\d{2}:\d{2}:\d{2})(?:[.,](\d{1,9}))?(Z|[+-]\d{2}:?\d{2})?\]?(.*)$`;
// Java / catalina: 14-Jul-2019 10:00:00.123
const DMY = String.raw`^(\d{2})-(\w{3})-(\d{4}) (\d{2}:\d{2}:\d{2})(?:[.,](\d{1,9}))?(.*)$`;
// Java / Tomcat default: Jul 14, 2019 9:00:00 AM (the level is on the next line, which stays unparsed)
const JAVA = String.raw`^(\w{3}) (\d{1,2}), (\d{4}) (\d{1,2}:\d{2}:\d{2}) ([AP]M)(.*)$`;
// ctime: Wed Oct 01 10:00:00 2025
const CTIME = String.raw`^\w{3} (\w{3}) +(\d{1,2}) (\d{2}:\d{2}:\d{2}) (\d{4})(.*)$`;
// epoch seconds in brackets: [1767225600] (UTC)
const EPOCH = String.raw`^\[(\d{10})(?:\.(\d{1,6}))?\](.*)$`;
// syslog-like without a year: Jul 14 10:00:00 / [Jul 14 10:00:00.123]
const BSD = String.raw`^\[?(\w{3}) +(\d{1,2}) (\d{2}:\d{2}:\d{2})(?:[.,](\d{1,9}))?\]?(.*)$`;
// ntpd: "14 Jul 10:00:00", " 4 Jul 10:00:00"
const DM = String.raw`^ ?(\d{1,2}) (\w{3}) (\d{2}:\d{2}:\d{2})(.*)$`;
// access-log style anywhere in the line: [14/Jul/2019:10:00:00 +0700] (ssl_request_log, tomcat access logs), webmin.log [14/Jul/2019 10:00:00] (local)
const CLF = String.raw`\[(\d{2})/(\w{3})/(\d{4})[: ](\d{2}:\d{2}:\d{2})(?: ([+-]\d{4}))?\]`;
const PROG = String.raw`^ ?(?:\S+ )?([A-Za-z][\w./-]*)\[(\d+)\]: `;
// a level word near the start of what follows the time: INFO, [error], [ warning], <warn>, ...
const LEVEL = String.raw`(?:^|[\s\[(<|])(emerg|alert|critical|crit|fatal|severe|error|err|warning|warn|notice|info|debug|trace)(?:[\s\]):>|]|$)`;

/**
 * Every other text log under /var/log into other.<family> events: @timestamp from the first known time format at the start of the line
 * (or an access-log [dd/Mon/yyyy:...] anywhere), log.level from a level word right after it, process.name / pid from "prog[pid]: ".
 * Times without a zone are host local (`offset`); times without a year are counted back from the file's mtime (`ref`) like syslog.
 * Lines without a time (continuations, dmesg's seconds since boot) are kept as other.<family>.unparsed.
 * A Node.js stack frame (an app under systemd writing to /var/log/<app>/) is log.origin.file.*, which the resolver links.
 * shortcut: one format list for every file, no per-product parsing; add a dedicated parser when a log matters for an investigation.
 */
export async function ingestOtherLog(c: DuckDBConnection, f: LogRef, offset: string, ref: { year: number; month: number }): Promise<number> {
  const n = await stageLines(c, f.storedPath, f.skipLines);
  await c.run(
    `INSERT INTO events (id, host_id, acquisition_id, file_id, line_no, "@timestamp", "event.dataset", message, "log.level", "process.name", "process.pid", "log.origin.file.name", "log.origin.file.line")
     WITH x AS (
       SELECT line_no, message,
         regexp_extract(message, '${ISO}', ['y','mo','d','t','frac','zone','rest']) AS i, regexp_matches(message, '${ISO}') AS is_i,
         regexp_extract(message, '${DMY}', ['d','mon','y','t','frac','rest']) AS e, regexp_matches(message, '${DMY}') AS is_e,
         regexp_extract(message, '${BSD}', ['mon','d','t','frac','rest']) AS b, regexp_matches(message, '${BSD}') AS is_b,
         regexp_extract(message, '${DM}', ['d','mon','t','rest']) AS m, regexp_matches(message, '${DM}') AS is_m,
         regexp_extract(message, '${JAVA}', ['mon','d','y','t','ampm','rest']) AS j, regexp_matches(message, '${JAVA}') AS is_j,
         regexp_extract(message, '${CTIME}', ['mon','d','t','y','rest']) AS w, regexp_matches(message, '${CTIME}') AS is_w,
         regexp_extract(message, '${EPOCH}', ['sec','frac','rest']) AS u, regexp_matches(message, '${EPOCH}') AS is_u,
         regexp_extract(message, '${CLF}', ['d','mon','y','t','zone']) AS c, regexp_matches(message, '${CLF}') AS is_c
       FROM stage_lines),
     k AS (
       SELECT *,
         CASE WHEN is_i THEN 'i' WHEN is_e AND ${isMonth("e.mon")} THEN 'e' WHEN is_j AND ${isMonth("j.mon")} THEN 'j'
              WHEN is_w AND ${isMonth("w.mon")} THEN 'w' WHEN is_b AND ${isMonth("b.mon")} THEN 'b' WHEN is_m AND ${isMonth("m.mon")} THEN 'm'
              WHEN is_u THEN 'u' WHEN is_c AND ${isMonth("c.mon")} THEN 'c' END AS kind
       FROM x),
     ${wrapCtes("k", "CASE kind WHEN 'b' THEN b.mon ELSE m.mon END", "kind IN ('b', 'm')")},
     y AS (
       SELECT k.*,
         CASE kind WHEN 'i' THEN i.y || '-' || i.mo || '-' || i.d || ' ' || i.t
                   WHEN 'e' THEN e.y || ' ' || e.mon || ' ' || e.d || ' ' || e.t
                   WHEN 'c' THEN c.y || ' ' || c.mon || ' ' || c.d || ' ' || c.t
                   WHEN 'j' THEN j.y || ' ' || j.mon || ' ' || j.d || ' ' || lpad(j.t, 8, '0') || ' ' || j.ampm
                   WHEN 'w' THEN w.y || ' ' || w.mon || ' ' || w.d || ' ' || w.t
                   WHEN 'b' THEN ${wrapYear("$6", "$7")} || ' ' || b.mon || ' ' || b.d || ' ' || b.t
                   WHEN 'm' THEN ${wrapYear("$6", "$7")} || ' ' || m.mon || ' ' || m.d || ' ' || m.t END AS s,
         rpad(left(COALESCE(NULLIF(CASE kind WHEN 'i' THEN i.frac WHEN 'e' THEN e.frac WHEN 'b' THEN b.frac WHEN 'u' THEN u.frac END, ''), '0'), 6), 6, '0') AS us,
         CASE kind WHEN 'i' THEN i.zone WHEN 'c' THEN c.zone WHEN 'u' THEN 'Z' END AS zone,
         CASE kind WHEN 'i' THEN i.rest WHEN 'e' THEN e.rest WHEN 'j' THEN j.rest WHEN 'w' THEN w.rest WHEN 'b' THEN b.rest WHEN 'm' THEN m.rest WHEN 'u' THEN u.rest END AS rest
       FROM k LEFT JOIN m3 USING (line_no)),
     z AS (
       SELECT *,
         regexp_extract(rest, '${PROG}', ['prog','pid']) AS p,
         regexp_extract(lower(left(rest, 48)), '${LEVEL}', 1) AS lvl
       FROM y)
     SELECT left(sha1($1 || '|' || $2 || '|' || line_no), 32), $3, $1, $4, line_no,
       CAST(strftime(CASE WHEN kind = 'u' THEN make_timestamp(CAST(u.sec AS BIGINT) * 1000000)
                          ELSE try_strptime(s, ['%Y-%m-%d %H:%M:%S', '%Y %b %d %H:%M:%S', '%Y %b %d %I:%M:%S %p']) END, '%Y-%m-%d %H:%M:%S') || '.' || us
            || CASE WHEN zone = 'Z' THEN '+00:00' WHEN zone <> '' THEN regexp_replace(zone, '^([+-]\\d{2}):?(\\d{2})$', '\\1:\\2') ELSE $5 END AS TIMESTAMPTZ),
       CASE WHEN kind IS NULL THEN $8 || '.unparsed' ELSE $8 END,
       message,
       CASE lvl WHEN '' THEN NULL WHEN 'err' THEN 'error' WHEN 'warn' THEN 'warning' WHEN 'crit' THEN 'critical' ELSE lvl END,
       NULLIF(p.prog, ''),
       TRY_CAST(NULLIF(p.pid, '') AS INTEGER),
       NULLIF(regexp_extract(message, '${NODE_FRAME}', 1), ''),
       TRY_CAST(NULLIF(regexp_extract(message, '${NODE_FRAME}', 2), '') AS INTEGER)
     FROM z`,
    [f.acquisitionId, f.path, f.hostId, f.fileId, offset, ref.year, ref.month, otherDataset(f.path)],
  );
  return n;
}
