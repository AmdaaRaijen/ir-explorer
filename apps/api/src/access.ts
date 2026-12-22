import { decodeLoggedUrl } from "@ir/shared";
import type { DuckDBConnection } from "@duckdb/node-api";
import { createReadStream } from "node:fs";
import { StringDecoder } from "node:string_decoder";
import { createGunzip } from "node:zlib";

// httpd (RHEL), apache2 (Debian), nginx, tomcat/tomcat9 (AccessLogValve: localhost_access_log.2026-01-01.txt, common format), virtualmin (<domain>_access_log)
const LOG_PATH = /^\/(?:var\/log\/(?:httpd|apache2|nginx|tomcat\d*|virtualmin)|etc\/httpd\/logs)\/(?:.*\/)?[^/]*access[^/]*log[^/]*$/;
// .swp/.swo: vim swap files of a log someone opened
export const isAccessLogPath = (p: string) => LOG_PATH.test(p) && !/\.(tar|sha256|bz2|xz|zip|zst|sw[a-p])$/.test(p);

/** plain + .gz of the same rotation: keep the plain one, report the skipped .gz paths */
export function dedupeRotations(paths: string[]) {
  const all = new Set(paths);
  const skipped = paths.filter((p) => p.endsWith(".gz") && all.has(p.slice(0, -3)));
  return { keep: paths.filter((p) => !skipped.includes(p)), skipped };
}

const isAllZero = (b: Buffer) => {
  for (let i = 0; i < b.length; i++) if (b[i] !== 0) return false;
  return b.length > 0;
};

/**
 * Yields [line_no, line] with exact 1-based numbering. Done in Node, not read_csv: read_csv (DuckDB 2.0.1)
 * rejects invalid UTF-8 outright and gives no file_row_number for CSV, so numbering could not be proven.
 * Scans only newly arrived chunks (O(N), never re-scanning accumulated prefix) and skips pure-NUL padding blocks
 * left by pre-allocated/truncated downloads while preserving embedded NUL bytes inside real log lines.
 * shortcut: invalid UTF-8 bytes become U+FFFD and a trailing \r is stripped; upgrade to latin1 fallback if byte-exact messages are needed.
 */
export async function* lines(file: string): AsyncGenerator<[number, string]> {
  const src = createReadStream(file);
  const stream = file.endsWith(".gz") ? src.pipe(createGunzip()) : src;
  src.on("error", (e) => stream.destroy(e));
  const dec = new StringDecoder("utf8");
  const restParts: string[] = [];
  let n = 0;
  for await (const chunk of stream) {
    const buf = chunk as Buffer;
    // Skip pure 0x00 chunks (pre-allocated/truncated file tail) so a multi-hundred-MB zero tail never OOMs.
    if (isAllZero(buf)) continue;
    const text = dec.write(buf);
    let pos = 0;
    for (;;) {
      const nl = text.indexOf("\n", pos);
      if (nl < 0) break;
      const seg = text.slice(pos, nl);
      const l = restParts.length ? (restParts.push(seg), restParts.join("")) : seg;
      if (restParts.length) restParts.length = 0;
      yield [++n, l.endsWith("\r") ? l.slice(0, -1) : l];
      pos = nl + 1;
    }
    if (pos < text.length) restParts.push(text.slice(pos));
  }
  const end = dec.end();
  if (end) restParts.push(end);
  if (restParts.length) {
    let l = restParts.join("");
    if (l.endsWith("\r")) l = l.slice(0, -1);
    // Strip trailing NUL-byte padding on the final line (e.g. a mid-line truncated write followed by 0x00 fill)
    if (l.endsWith("\0")) l = l.replace(/\0+$/, "");
    if (l) yield [++n, l];
  }
}

// combined or common format; trailing extra fields tolerated. RE2: no lookarounds.
// Quoted fields allow mod_log_config backslash escapes (\" \\ \xhh); a plain [^"]* breaks on every escaped quote, i.e. on the SQLi probes.
const Q = String.raw`"((?:[^"\\]|\\.)*)"`;
const LOG_RE = String.raw`^(\S+) \S+ (\S+) \[([^\]]+)\] ${Q} (\d{3}|-) (\d+|-)(?: ${Q} ${Q})?(?: .*)?$`;
const REQ_RE = String.raw`^(\S+) (.*?)(?: (HTTP/[\d.]+))?$`;
const nd = (e: string) => `NULLIF(NULLIF(${e}, ''), '-')`;

// Apache unescape + URL decode (plus-as-space). Escapes become %hh and url_decode does the rest; `\\` is consumed first so `\\x41` stays a backslash + "x41".
// shortcut: bytes that are not valid UTF-8 after decoding make url.decoded NULL (url.original keeps the raw text); add a latin1 fallback if analysts need them.
const unescape = (e: string) =>
  String.raw`regexp_replace(regexp_replace(regexp_replace(${e}, '\\\\', '%5C', 'g'), '\\"', '%22', 'g'), '\\x([0-9a-fA-F]{2})', '%\1', 'g')`;
const DECODE = `try(url_decode(replace(${unescape(nd("r.target"))}, '+', ' ')))`;

/** skipLines: lines 1..n of this file were already ingested from an earlier acquisition of the same, since grown, log (see import.ts) */
export interface LogRef { hostId: string; acquisitionId: string; fileId: string; path: string; storedPath: string; skipLines?: number }

/** stream one file into TEMP TABLE stage_lines(line_no, message), lines after `skip` only; returns the line count of the whole file */
export async function stageLines(c: DuckDBConnection, storedPath: string, skip = 0): Promise<number> {
  await c.run(`CREATE OR REPLACE TEMP TABLE stage_lines(line_no INTEGER, message VARCHAR)`);
  const app = await c.createAppender("stage_lines");
  let n = 0;
  try {
    for await (const [no, l] of lines(storedPath)) {
      n = no;
      if (no <= skip) continue;
      app.appendInteger(no);
      app.appendVarchar(l);
      app.endRow();
    }
  } finally {
    app.closeSync();
  }
  return n;
}

/** Stream one file into a temp table, then parse it with DuckDB SQL into events. Returns the line count. */
export async function ingestAccessLog(c: DuckDBConnection, f: LogRef): Promise<number> {
  const n = await stageLines(c, f.storedPath, f.skipLines);
  const dataset = f.path.startsWith("/var/log/nginx/") ? "nginx.access" : /^\/var\/log\/tomcat\d*\//.test(f.path) ? "tomcat.access" : "apache.access";
  await c.run(
    `INSERT INTO events (id, host_id, acquisition_id, file_id, line_no, "@timestamp", "event.dataset", message, "source.ip", "http.request.method",
       "url.path", "url.query", "url.original", "url.decoded", "http.version", "http.response.status_code", "http.response.body.bytes",
       "http.request.referrer", "user_agent.original", "user.name")
     WITH a AS (
       SELECT line_no, message, regexp_extract(message, '${LOG_RE}', ['ip','user','ts','req','status','bytes','ref','ua']) AS m,
              regexp_matches(message, '${LOG_RE}') AS ok FROM stage_lines),
     b AS (
       SELECT *, regexp_extract(m.req, '${REQ_RE}', ['method','target','ver']) AS r FROM a)
     SELECT left(sha1($1 || '|' || $2 || '|' || line_no), 32), $3, $1, $4, line_no,
       CASE WHEN ok THEN try_strptime(m.ts, '%d/%b/%Y:%H:%M:%S %z') END,
       CASE WHEN ok THEN '${dataset}' ELSE '${dataset}.unparsed' END,
       message,
       ${nd("m.ip")},
       ${nd("r.method")},
       split_part(${nd("r.target")}, '?', 1),
       CASE WHEN strpos(r.target, '?') > 0 THEN NULLIF(substr(r.target, strpos(r.target, '?') + 1), '') END,
       ${nd("r.target")},
       ${DECODE},
       ${nd("replace(r.ver, 'HTTP/', '')")},
       TRY_CAST(${nd("m.status")} AS INTEGER),
       TRY_CAST(${nd("m.bytes")} AS BIGINT),
       ${nd("m.ref")},
       ${nd("m.ua")},
       ${nd("m.user")}
     FROM b`,
    [f.acquisitionId, f.path, f.hostId, f.fileId],
  );
  // SQL url_decode returns NULL for invalid UTF-8: redo those rows in Node (UTF-8 if valid, else latin1) so decoded is never NULL when original is set
  const bad = (await c.runAndReadAll(
    `SELECT id, "url.original" AS u FROM events WHERE file_id = $1 AND "url.decoded" IS NULL AND "url.original" IS NOT NULL`,
    [f.fileId],
  )).getRowObjectsJson() as { id: string; u: string }[];
  if (bad.length) {
    await c.run(`CREATE OR REPLACE TEMP TABLE fix_decoded(id VARCHAR, d VARCHAR)`);
    const fix = await c.createAppender("fix_decoded");
    for (const r of bad) {
      fix.appendVarchar(r.id);
      fix.appendVarchar(decodeLoggedUrl(r.u));
      fix.endRow();
    }
    fix.closeSync();
    await c.run(`UPDATE events SET "url.decoded" = s.d FROM fix_decoded s WHERE events.id = s.id`);
  }
  return n;
}
