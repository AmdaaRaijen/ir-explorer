import type { DuckDBConnection } from "@duckdb/node-api";
import { createReadStream } from "node:fs";
import { StringDecoder } from "node:string_decoder";
import { createGunzip } from "node:zlib";

const LOG_PATH = /^\/(?:var\/log\/(?:httpd|nginx)|etc\/httpd\/logs)\/(?:.*\/)?[^/]*access[^/]*log[^/]*$/;
export const isAccessLogPath = (p: string) => LOG_PATH.test(p) && !/\.(tar|sha256|bz2|xz|zip|zst)$/.test(p);

/** plain + .gz of the same rotation: keep the plain one, report the skipped .gz paths */
export function dedupeRotations(paths: string[]) {
  const all = new Set(paths);
  const skipped = paths.filter((p) => p.endsWith(".gz") && all.has(p.slice(0, -3)));
  return { keep: paths.filter((p) => !skipped.includes(p)), skipped };
}

/**
 * Yields [line_no, line] with exact 1-based numbering. Done in Node, not read_csv: read_csv (DuckDB 2.0.1)
 * rejects invalid UTF-8 outright and gives no file_row_number for CSV, so numbering could not be proven.
 * shortcut: invalid UTF-8 bytes become U+FFFD and a trailing \r is stripped; upgrade to latin1 fallback if byte-exact messages are needed.
 */
export async function* lines(file: string): AsyncGenerator<[number, string]> {
  const src = createReadStream(file);
  const stream = file.endsWith(".gz") ? src.pipe(createGunzip()) : src;
  src.on("error", (e) => stream.destroy(e));
  const dec = new StringDecoder("utf8");
  let rest = "";
  let n = 0;
  for await (const chunk of stream) {
    const parts = (rest + dec.write(chunk as Buffer)).split("\n");
    rest = parts.pop()!;
    for (const l of parts) yield [++n, l.endsWith("\r") ? l.slice(0, -1) : l];
  }
  rest += dec.end();
  if (rest) yield [++n, rest.endsWith("\r") ? rest.slice(0, -1) : rest];
}

// combined or common format; trailing extra fields tolerated. RE2: no lookarounds.
const LOG_RE = String.raw`^(\S+) \S+ (\S+) \[([^\]]+)\] "([^"]*)" (\d{3}|-) (\d+|-)(?: "([^"]*)" "([^"]*)")?(?: .*)?$`;
const REQ_RE = String.raw`^(\S+) (.*?)(?: (HTTP/[\d.]+))?$`;
const nd = (e: string) => `NULLIF(NULLIF(${e}, ''), '-')`;

export interface LogRef { hostId: string; acquisitionId: string; fileId: string; path: string; storedPath: string }

/** Stream one file into a temp table, then parse it with DuckDB SQL into events. Returns the line count. */
export async function ingestAccessLog(c: DuckDBConnection, f: LogRef): Promise<number> {
  await c.run(`CREATE OR REPLACE TEMP TABLE stage_lines(line_no INTEGER, message VARCHAR)`);
  const app = await c.createAppender("stage_lines");
  let n = 0;
  try {
    for await (const [no, l] of lines(f.storedPath)) {
      app.appendInteger(no);
      app.appendVarchar(l);
      app.endRow();
      n = no;
    }
  } finally {
    app.closeSync();
  }
  const dataset = f.path.startsWith("/var/log/nginx/") ? "nginx.access" : "apache.access";
  await c.run(
    `INSERT INTO events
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
       try(url_decode(replace(${nd("r.target")}, '+', ' '))),
       ${nd("replace(r.ver, 'HTTP/', '')")},
       TRY_CAST(${nd("m.status")} AS INTEGER),
       TRY_CAST(${nd("m.bytes")} AS BIGINT),
       ${nd("m.ref")},
       ${nd("m.ua")},
       ${nd("m.user")},
       NULL, NULL, NULL, NULL, NULL
     FROM b`,
    [f.acquisitionId, f.path, f.hostId, f.fileId],
  );
  return n;
}
