import type { DuckDBConnection } from "@duckdb/node-api";
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { readdir, lstat, readFile, stat } from "node:fs/promises";
import path from "node:path";
import { catalogDb, checkpoint, clearIncidentCache, hid, incidentDb, rows } from "./db.js";
import { dedupeRotations, ingestAccessLog, isAccessLogPath } from "./access.js";
import { ingestAkamaiCsv, isAkamaiCsv } from "./akamai.js";
import { ingestDynatraceCsv, isDynatraceCsv } from "./dynatrace.js";
import { ingestAppLog, isAppLogPath, isLaravelLog, isLaravelLogPath, laravelLogOffset } from "./applog.js";
import { ingestAudit, isAuditLog, isAuditPath } from "./audit.js";
import { ingestErrorLog, isErrorLogPath } from "./errorlog.js";
import { ingestGcpCsv, isGcpCsv } from "./gcp.js";
import { UTMP_SIZE, ingestLogin, isLoginPath } from "./login.js";
import { ingestMysqlLog, isMysqlLogPath } from "./mysql.js";
import { ingestOtherLog, isOtherLogPath, isTextFile } from "./otherlog.js";
import { ingestPackageLog, isPackageLogPath } from "./package.js";
import { ingestPostgresLog, isPostgresLog } from "./postgres.js";
import { ingestOracleAlert, ingestOracleAudit, ingestOracleListener, ingestOracleSqlExport, sniffOracle, type OracleKind } from "./oracle.js";
import { ingestBracketAppLog, ingestJavaLogback, sniffJavaLog, type JavaLogKind } from "./javalog.js";
import { ingestSangforCsv, ingestSophosCsv, ingestWazuhCsv, sniffSiemCsv, type SiemCsvKind } from "./siemcsv.js";
import { ingestCustomVrl, loadEnabledParsers, matchCustomParser } from "./vrl.js";
import type { CustomParser } from "@ir/shared";
import { ingestJsonlLog, sniffJsonl, type JsonlKind } from "./siem.js";
import { ingestSyslog, isSyslogPath, localMonth } from "./syslog.js";
import { parseListing, parseTimes, type ListingEntry } from "./listing.js";
import { detectIncident } from "./detect.js";
import { resolveIncident } from "./resolve.js";

/** name = the artifact folder name, or the name given with `as` (import.ts runImport); it is what the acquisition id is made of */
export interface Artifact { host: string; acquiredAt: string | null; kind: string; dir: string; name: string }

/** `<HOST>_<YYYYMMDDTHHMMSSZ>_<kind>` or `<HOST>_<kind>` (HOST has no underscore) */
export function parseArtifactName(name: string): Omit<Artifact, "dir" | "name"> | null {
  const m = /^([^_]+)_(?:(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z_)?(.+)$/.exec(name);
  if (!m) return null;
  return { host: m[1], acquiredAt: m[2] ? `${m[2]}-${m[3]}-${m[4]}T${m[5]}:${m[6]}:${m[7]}Z` : null, kind: m[8] };
}

export async function scanArtifacts(root: string, exclude: string[] = []): Promise<Artifact[]> {
  const out: Artifact[] = [];
  for (const e of await readdir(root, { withFileTypes: true })) {
    const a = e.isDirectory() && !exclude.includes(e.name) ? parseArtifactName(e.name) : null;
    if (a) out.push({ ...a, dir: path.join(root, e.name), name: e.name });
  }
  return out.sort((a, b) => a.dir.localeCompare(b.dir));
}

/** a folder name that parses as <HOST>_<kind> but whose "host" is a server top-level dir (var_log, etc_httpd): a prefix dir, i.e. the contents of one acquisition */
const looksLikePrefix = (host: string) => TOP.has(host.toLowerCase());

/**
 * What an import would pick up, without importing: matched folders (with a cheap top-level entry count), folders that did not match,
 * files directly in the folder (never imported, unless the folder is imported `as` one acquisition), matched folders that look like
 * the contents of one acquisition (`suspect`), and, when nothing usable is here, subfolders up to 3 levels down that hold artifact folders
 * (`nested`, relative to root with / separators).
 */
export async function previewArtifacts(root: string) {
  const artifacts: { name: string; host: string; kind: string; acquiredAt: string | null; files: number; suspect: boolean }[] = [];
  const unmatched: string[] = [];
  const looseFiles: string[] = [];
  for (const e of await readdir(root, { withFileTypes: true })) {
    if (e.isFile()) looseFiles.push(e.name);
    if (!e.isDirectory()) continue;
    const a = parseArtifactName(e.name);
    if (a) artifacts.push({ name: e.name, ...a, files: (await readdir(path.join(root, e.name))).length, suspect: looksLikePrefix(a.host) });
    else unmatched.push(e.name);
  }
  const nested: { path: string; artifacts: number }[] = [];
  if (!artifacts.some((a) => !a.suspect)) {
    // breadth first, so the shallowest wrapper folder comes first; capped so a big tree (a whole /var/www) is not walked
    let level = [root], seen = 0;
    for (let depth = 0; depth < 3 && level.length && nested.length < 5 && seen < 2000; depth++) {
      const next: string[] = [];
      for (const dir of level) {
        const subs = (await readdir(dir, { withFileTypes: true }).catch(() => [])).filter((e) => e.isDirectory());
        seen += subs.length;
        const n = subs.filter((e) => { const a = parseArtifactName(e.name); return a && !looksLikePrefix(a.host); }).length;
        if (n && dir !== root) nested.push({ path: path.relative(root, dir).split(path.sep).join("/"), artifacts: n });
        else next.push(...subs.map((e) => path.join(dir, e.name)));
      }
      level = next;
    }
  }
  return {
    artifacts: artifacts.sort((a, b) => a.name.localeCompare(b.name)), unmatched: unmatched.sort(), looseFiles: looseFiles.sort().slice(0, 20),
    nested: nested.slice(0, 5),
  };
}

export interface FileRow {
  path: string; stored_path: string | null; type: string; size: number | null; mode: string | null;
  owner: string | null; group: string | null; link_target: string | null; mtime: string | null; sha256: string | null;
  atime: string | null; ctime: string | null;
}

const TOP = new Set(["etc", "var", "tmp", "usr", "home", "root", "opt", "srv", "boot", "run", "proc"]);

/** server-path base for a prefix dir: "" when its children are an absolute tree, else the dir name with _ as / */
// shortcut: heuristic by child names; a prefix dir holding the contents of a dir that has a child named like a top-level dir (e.g. /var/log/tmp) is misread, upgrade to an explicit manifest.
export const prefixBase = (name: string, children: string[]) => {
  if (children.some((c) => TOP.has(c))) return "";
  const clean = name.replace(/_+/g, "/").replace(/^\/+|\/+$/g, "");
  return clean ? "/" + clean : "/_dir";
};

const sha256 = async (file: string) => {
  const h = createHash("sha256");
  for await (const c of createReadStream(file)) h.update(c);
  return h.digest("hex");
};

/** sha256 of the first `n` bytes of a file, and how many complete lines (
) they hold */
async function prefixHash(file: string, n: number) {
  const h = createHash("sha256");
  let lines = 0;
  if (n > 0) {
    for await (const c of createReadStream(file, { end: n - 1 }) as AsyncIterable<Buffer>) {
      h.update(c);
      for (let i = c.indexOf(10); i >= 0; i = c.indexOf(10, i + 1)) lines++;
    }
  }
  return { sha: h.digest("hex"), lines };
}

/**
 * The same log taken again later (another acquisition of this host, same path) has grown: its first bytes are exactly the earlier copy.
 * Returns how many leading lines (wtmp: records) are already ingested from that copy, or "all" when this copy is itself the start of a
 * later one. Rotated or truncated logs do not match and are ingested in full; .gz rotations do not change (same sha256, skipped before).
 */
async function alreadyIngested(c: DuckDBConnection, hostId: string, acqId: string, p: string, file: string, sha: string | null): Promise<number | "all"> {
  if (p.endsWith(".gz") || !sha) return 0;
  const earlier = (await c.runAndReadAll(
    `SELECT f.stored_path, f.sha256 FROM files f WHERE f.host_id = $1 AND f.path = $2 AND f.acquisition_id <> $3 AND f.type = 'f'
       AND f.stored_path IS NOT NULL AND f.sha256 IS NOT NULL AND EXISTS (SELECT 1 FROM events e WHERE e.file_id = f.id)`,
    [hostId, p, acqId])).getRowObjectsJson() as { stored_path: string; sha256: string }[];
  const size = (await stat(file)).size;
  let skip = 0;
  for (const e of earlier) {
    const old = await stat(e.stored_path).then((x) => x.size, () => null); // the earlier copy must still be readable to compare
    if (old === null || old === 0 || old === size) continue;
    if (old > size) {
      if ((await prefixHash(e.stored_path, size)).sha === sha) return "all";
      continue;
    }
    const pre = await prefixHash(file, old);
    if (pre.sha === e.sha256) skip = Math.max(skip, isLoginPath(p) ? Math.floor(old / UTMP_SIZE) : pre.lines);
  }
  return skip;
}

/**
 * Every subdirectory of the artifact dir is a prefix root (see prefixBase). Files directly in the artifact dir are indexed
 * as `/_acq/<artifact folder>/<file>`. Symlinks are listed, never followed. sha256 is computed for every regular file.
 */
export async function walkTree(artifactDir: string, name = path.basename(artifactDir)): Promise<FileRow[]> {
  const out: FileRow[] = [];
  const add = (abs: string, p: string, type: string) =>
    out.push({
      path: p, stored_path: abs, type, size: null, mode: null, owner: null, group: null, link_target: null, mtime: null, sha256: null,
      atime: null, ctime: null, // our copy's atime/ctime say nothing about the server; they only come from <kind>_times.txt
    });
  const walk = async (dir: string, root: string, base: string) => {
    for (const e of await readdir(dir, { withFileTypes: true })) {
      const abs = path.join(dir, e.name);
      const type = e.isDirectory() ? "d" : e.isSymbolicLink() ? "l" : e.isFile() ? "f" : "o";
      add(abs, base + "/" + path.relative(root, abs).split(path.sep).join("/"), type);
      if (type === "d") await walk(abs, root, base);
    }
  };
  for (const e of await readdir(artifactDir, { withFileTypes: true })) {
    if (e.name === "__MACOSX") continue;
    const abs = path.join(artifactDir, e.name);
    if (e.isDirectory()) await walk(abs, abs, prefixBase(e.name, await readdir(abs)));
    else if (e.isFile()) add(abs, `/_acq/${name}/${e.name}`, "f");
  }
  // lstat + sha256 16 at a time: in trees of many small files (vendor/, node_modules) the per-file cost, not disk bandwidth, is what takes the time
  let next = 0;
  await Promise.all(Array.from({ length: 16 }, async () => {
    while (next < out.length) {
      const f = out[next++];
      const st = await lstat(f.stored_path!);
      f.size = st.size;
      f.mtime = st.mtime.toISOString();
      if (f.type === "f") f.sha256 = await sha256(f.stored_path!);
    }
  }));
  return out;
}

/** merge by path: listing = original server metadata, tree = where the bytes are, times = server atime/ctime */
export function mergeFiles(tree: FileRow[], listing: ListingEntry[], times: Map<string, { atime: string; ctime: string }>): FileRow[] {
  const byPath = new Map(tree.map((f) => [f.path, f]));
  for (const l of listing) {
    const t = byPath.get(l.path);
    byPath.set(l.path, {
      path: l.path, stored_path: t?.stored_path ?? null, type: l.type, size: l.size ?? t?.size ?? null, mode: l.mode,
      owner: l.owner, group: l.group, link_target: l.linkTarget, mtime: l.mtime, sha256: t?.sha256 ?? null, atime: null, ctime: null,
    });
  }
  for (const f of byPath.values()) Object.assign(f, times.get(f.path));
  return [...byPath.values()];
}

/**
 * UTC offset ("+07:00") for logs that have none: hosts.timezone, else the most common offset in this host's access logs (then saved to hosts.timezone).
 * shortcut: 00_time.txt from the volatile acquisition is not used (it is imported after var_log); upgrade if hosts without access logs need it.
 */
async function hostOffset(c: DuckDBConnection, hostId: string): Promise<string | null> {
  const cat = await catalogDb();
  const [h] = await rows<{ timezone: string | null }>(cat, `SELECT timezone FROM hosts WHERE id = $1`, [hostId]);
  if (h?.timezone) return h.timezone;
  const [r] = (await c.runAndReadAll(
    String.raw`SELECT regexp_extract(message, '^\S+ \S+ \S+ \[[^\]]* ([+-]\d{4})\]', 1) AS o, count(*) AS n FROM events
     WHERE host_id = $1 AND "event.dataset" LIKE '%.access' GROUP BY 1 HAVING o <> '' ORDER BY n DESC LIMIT 1`, [hostId])).getRowObjectsJson() as { o: string }[];
  let tz = r ? `${r.o.slice(0, 3)}:${r.o.slice(3)}` : null;
  if (!tz) {
    const [oa] = (await c.runAndReadAll(
      String.raw`SELECT regexp_extract(message, '(?:^|\n)[A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2} \d{4} ([+-]\d{2}:\d{2})', 1) AS o, count(*) AS n FROM events
       WHERE host_id = $1 AND "event.dataset" = 'oracle.audit' GROUP BY 1 HAVING o <> '' ORDER BY n DESC LIMIT 1`, [hostId])).getRowObjectsJson() as { o: string }[];
    if (oa?.o) tz = oa.o;
  }
  if (!tz) return null;
  await rows(cat, `UPDATE hosts SET timezone = $1 WHERE id = $2`, [tz, hostId]);
  return tz;
}

async function importAcquisition(incidentId: string, a: Artifact, log: (s: string) => void) {
  const cat = await catalogDb();
  const hostId = hid(incidentId, a.host);
  const acqId = hid(hostId, a.name) /* not the absolute path: moving the evidence folder must not duplicate */;
  const hostRow = await rows(cat, `SELECT 1 FROM hosts WHERE id = $1`, [hostId]);
  if (!hostRow.length) await rows(cat, `INSERT INTO hosts VALUES ($1, $2, $3, NULL)`, [hostId, incidentId, a.host]);
  await rows(cat, `INSERT OR REPLACE INTO acquisitions VALUES ($1, $2, $3, $4, CAST($5 AS TIMESTAMPTZ), now())`, [acqId, hostId, a.kind, a.dir, a.acquiredAt]);

  const listing: ListingEntry[] = [];
  const times = new Map<string, { atime: string; ctime: string }>();
  for (const e of await readdir(a.dir, { withFileTypes: true })) {
    // loop, not push(...x): real listings have 500k+ entries, which overflow the call stack as spread arguments
    if (e.isFile() && e.name.endsWith("_listing.txt")) for (const l of parseListing(await readFile(path.join(a.dir, e.name), "utf8"))) listing.push(l);
    if (e.isFile() && e.name.endsWith("_times.txt")) for (const [p, v] of parseTimes(await readFile(path.join(a.dir, e.name), "utf8"))) times.set(p, v);
  }
  const files = mergeFiles(await walkTree(a.dir, a.name), listing, times);
  const fileId = (p: string) => hid(acqId, p);

  const c = await (await incidentDb(incidentId)).connect();
  try {
    await c.run("BEGIN");
    // re-import replaces this acquisition's rows (ids are deterministic, so the result is identical)
    await c.run(`DELETE FROM events WHERE acquisition_id = $1`, [acqId]);
    await c.run(`DELETE FROM files WHERE acquisition_id = $1`, [acqId]);
    // stage as text, cast in SQL: the appender is strict about column types
    await c.run(`CREATE OR REPLACE TEMP TABLE stage_files(id VARCHAR, host_id VARCHAR, acquisition_id VARCHAR, path VARCHAR, stored_path VARCHAR, type VARCHAR, size VARCHAR, mode VARCHAR, owner VARCHAR, "group" VARCHAR, link_target VARCHAR, mtime VARCHAR, sha256 VARCHAR, atime VARCHAR, ctime VARCHAR)`);
    const app = await c.createAppender("stage_files");
    const s = (v: string | number | null) => (v === null ? app.appendNull() : app.appendVarchar(String(v)));
    for (const f of files) {
      for (const v of [fileId(f.path), hostId, acqId, f.path, f.stored_path, f.type, f.size, f.mode, f.owner, f.group, f.link_target, f.mtime, f.sha256, f.atime, f.ctime]) s(v);
      app.endRow();
    }
    app.closeSync();
    // named columns: older DBs got atime/ctime by ALTER, so their column order differs
    await c.run(`INSERT INTO files (id, host_id, acquisition_id, path, stored_path, type, size, mode, owner, "group", link_target, mtime, sha256, atime, ctime)
      SELECT id, host_id, acquisition_id, path, stored_path, type, CAST(size AS BIGINT), mode, owner, "group", link_target, CAST(mtime AS TIMESTAMPTZ), sha256,
             CAST(atime AS TIMESTAMPTZ), CAST(ctime AS TIMESTAMPTZ) FROM stage_files`);

    // cloud, WAF, K8s audit, Aurora/RDS PostgreSQL, and SIEM exports are found by their header/first line, wherever they are in the acquisition
    const gcp = new Set<string>();
    const akamai = new Set<string>();
    const dynatrace = new Set<string>();
    const siemCsv = new Map<string, SiemCsvKind>();
    const postgres = new Set<string>();
    const auditSniff = new Set<string>();
    const laravelSniff = new Set<string>();
    const oracle = new Map<string, OracleKind>();
    const javaLog = new Map<string, JavaLogKind>();
    const jsonl = new Map<string, JsonlKind>();
    const custom = new Map<string, CustomParser>();
    const enabledCustom = await loadEnabledParsers();
    const macMeta = /(?:^|\/)__MACOSX(?:\/|$)|(?:^|\/)\._/;
    const knownPathLog = (p: string) =>
      isAccessLogPath(p) || isErrorLogPath(p) || isAuditPath(p) || isLoginPath(p) || isMysqlLogPath(p) || isSyslogPath(p) || isPackageLogPath(p) || isAppLogPath(p);
    // sniff 16 files at a time so archives with thousands of small .gz logs (e.g. AWS WAF, Akamai) do not stall
    const candidates = files.filter((f) => f.type === "f" && f.stored_path && !macMeta.test(f.path));
    let ci = 0;
    await Promise.all(Array.from({ length: 16 }, async () => {
      while (ci < candidates.length) {
        const f = candidates[ci++];
        if (await isGcpCsv(f.stored_path!)) gcp.add(f.path);
        else if (await isAkamaiCsv(f.stored_path!)) akamai.add(f.path);
        else if (await isDynatraceCsv(f.stored_path!)) dynatrace.add(f.path);
        else {
          const sc = await sniffSiemCsv(f.stored_path!);
          if (sc) siemCsv.set(f.path, sc);
          else if (!knownPathLog(f.path)) {
            const k = await sniffJsonl(f.stored_path!);
            if (k) jsonl.set(f.path, k);
            else if (await isAuditLog(f.stored_path!)) auditSniff.add(f.path);
            else if (await isPostgresLog(f.stored_path!)) postgres.add(f.path);
            else {
              const ok = await sniffOracle(f.stored_path!);
              if (ok) oracle.set(f.path, ok);
              else if (await isLaravelLog(f.stored_path!)) laravelSniff.add(f.path);
              else {
                const jvk = await sniffJavaLog(f.stored_path!);
                if (jvk) javaLog.set(f.path, jvk);
                else if (enabledCustom.length) {
                  const cp = await matchCustomParser(f.path, f.stored_path!, enabledCustom);
                  if (cp) custom.set(f.path, cp);
                }
              }
            }
          }
        }
      }
    }));
    // every file under /var/log is a log: the specific parsers first, then custom VRL parsers, then generic other.*
    const isLog = (p: string) => !macMeta.test(p) && (gcp.has(p) || akamai.has(p) || dynatrace.has(p) || siemCsv.has(p) || postgres.has(p) || auditSniff.has(p) || laravelSniff.has(p) || oracle.has(p) || javaLog.has(p) || jsonl.has(p) || custom.has(p) || isAccessLogPath(p) || isErrorLogPath(p) || isOtherLogPath(p) || isAppLogPath(p));
    const logFiles = new Map(files.filter((f) => f.type === "f" && f.stored_path && isLog(f.path)).map((f) => [f.path, f]));
    const { keep, skipped } = dedupeRotations([...logFiles.keys()]);
    for (const p of skipped) log(`skip ${a.host}:${p} (plain rotation of the same log exists)`);
    // access logs and Oracle .aud files first: their UTC offset is what the logs without one (error, syslog, listener, alert) are read with
    const tzSource = (p: string) => isAccessLogPath(p) || oracle.get(p) === "audit";
    keep.sort((x, y) => Number(!tzSource(x)) - Number(!tzSource(y)));
    // pre-load already-ingested content hashes for this host once (avoids thousands of per-file SQL queries on WAF archives)
    const seenSha = new Map<string, string>(
      ((await c.runAndReadAll(
        `SELECT f.sha256, min(f.path) AS path FROM files f WHERE f.host_id = $1 AND f.sha256 IS NOT NULL AND EXISTS (SELECT 1 FROM events e WHERE e.file_id = f.id) GROUP BY 1`,
        [hostId],
      )).getRowObjectsJson() as { sha256: string; path: string }[]).map((r) => [r.sha256, r.path]),
    );
    let offset: string | undefined;
    for (const p of keep) {
      const f = logFiles.get(p)!;
      // same bytes already ingested for this host (another acquisition, e.g. /etc/httpd/logs vs /var/log/httpd)
      const dup = f.sha256 ? seenSha.get(f.sha256) : undefined;
      if (dup) {
        log(`skip ${a.host}:${p} (same content as ${dup})`);
        continue;
      }
      if (f.sha256) seenSha.set(f.sha256, p);
      const grown = await alreadyIngested(c, hostId, acqId, p, f.stored_path!, f.sha256);
      if (grown === "all") {
        log(`skip ${a.host}:${p} (every line is in a later, longer copy of the same log)`);
        continue;
      }
      if (grown > 0) log(`${a.host}:${p} lines 1..${grown} already ingested from an earlier copy of the same log`);
      const ref = { hostId, acquisitionId: acqId, fileId: fileId(p), path: p, storedPath: f.stored_path!, skipLines: grown };
      if (isAccessLogPath(p) || isAuditPath(p) || auditSniff.has(p)) {
        log(`${a.host}:${p} ${await (isAccessLogPath(p) ? ingestAccessLog(c, ref) : ingestAudit(c, ref))} lines`);
        continue;
      }
      if (gcp.has(p)) {
        log(`${a.host}:${p} ${await ingestGcpCsv(c, ref)} records`);
        continue;
      }
      if (akamai.has(p)) {
        log(`${a.host}:${p} ${await ingestAkamaiCsv(c, ref)} records`);
        continue;
      }
      if (dynatrace.has(p)) {
        log(`${a.host}:${p} ${await ingestDynatraceCsv(c, ref)} records`);
        continue;
      }
      const jk = jsonl.get(p);
      if (jk) {
        log(`${a.host}:${p} ${await ingestJsonlLog(c, ref, jk)} lines`);
        continue;
      }
      if (postgres.has(p)) {
        const r = await ingestPostgresLog(c, ref);
        log(`${a.host}:${p} ${r.kept} events${r.skipped ? ` (${r.lines} lines, ${r.skipped} bare duration skipped)` : ""}`);
        continue;
      }
      const okind = oracle.get(p);
      if (okind === "audit") {
        log(`${a.host}:${p} ${await ingestOracleAudit(c, ref)} records`);
        continue;
      }
      if (okind === "sql_export") {
        log(`${a.host}:${p} ${await ingestOracleSqlExport(c, ref)} rows`);
        continue;
      }
      const cp = custom.get(p);
      if (cp) {
        const r = await ingestCustomVrl(c, ref, cp);
        log(`${a.host}:${p} [${cp.name}] ${r.kept} events (${r.lines} records${r.dropped ? `, ${r.dropped} dropped` : ""}${r.unparsed ? `, ${r.unparsed} unparsed` : ""})`);
        continue;
      }
      if (isLoginPath(p)) {
        log(`${a.host}:${p} ${await ingestLogin(c, ref)} records`);
        continue;
      }
      if (offset === undefined) {
        const known = await hostOffset(c, hostId);
        offset = known ?? "+00:00";
        log(`${a.host}: local log times read as UTC${offset}${known ? "" : " (no UTC offset known for this host)"}`);
      }
      const sck = siemCsv.get(p);
      if (sck === "sangfor") {
        log(`${a.host}:${p} ${await ingestSangforCsv(c, ref, offset)} alerts`);
        continue;
      }
      if (sck === "wazuh") {
        log(`${a.host}:${p} ${await ingestWazuhCsv(c, ref, offset)} events`);
        continue;
      }
      if (sck === "sophos") {
        log(`${a.host}:${p} ${await ingestSophosCsv(c, ref, offset)} events`);
        continue;
      }
      if (okind === "listener") {
        log(`${a.host}:${p} ${await ingestOracleListener(c, ref, offset)} records`);
        continue;
      }
      if (okind === "alert") {
        log(`${a.host}:${p} ${await ingestOracleAlert(c, ref, offset)} blocks`);
        continue;
      }
      const jvk = javaLog.get(p);
      if (jvk === "logback") {
        log(`${a.host}:${p} ${await ingestJavaLogback(c, ref, offset)} events`);
        continue;
      }
      if (jvk === "bracket_app") {
        log(`${a.host}:${p} ${await ingestBracketAppLog(c, ref, offset)} lines`);
        continue;
      }
      if (isAppLogPath(p) || laravelSniff.has(p)) {
        // Laravel writes in its config/app.php timezone (UTC by default), CodeIgniter in PHP's, i.e. the host's
        const root = isLaravelLogPath(p) ? p.slice(0, p.lastIndexOf("/storage/logs/")) : null;
        const conf = root ? files.find((x) => x.path === `${root}/config/app.php` && x.stored_path) : undefined;
        const off = (conf && laravelLogOffset(await readFile(conf.stored_path!, "utf8"))) || offset;
        log(`${a.host}:${p} ${await ingestAppLog(c, ref, off, laravelSniff.has(p) ? "laravel" : undefined)} lines`);
        continue;
      }
      if (isErrorLogPath(p)) {
        log(`${a.host}:${p} ${await ingestErrorLog(c, ref, offset)} lines`);
        continue;
      }
      if (isMysqlLogPath(p)) {
        log(`${a.host}:${p} ${await ingestMysqlLog(c, ref, offset)} lines`);
        continue;
      }
      // syslog, yum.log and some others have no year: count back from the file's mtime (server time from the listing when there is one)
      const month = localMonth(f.mtime ?? a.acquiredAt ?? new Date().toISOString(), offset);
      if (isSyslogPath(p)) log(`${a.host}:${p} ${await ingestSyslog(c, ref, offset, month)} lines`);
      else if (isPackageLogPath(p)) log(`${a.host}:${p} ${await ingestPackageLog(c, ref, offset, month)} lines`);
      else if (!(await isTextFile(f.stored_path!))) log(`skip ${a.host}:${p} (binary, no parser)`);
      else log(`${a.host}:${p} ${await ingestOtherLog(c, ref, offset, month)} lines (generic)`);
    }
    await c.run("COMMIT");
  } catch (e) {
    await c.run("ROLLBACK").catch(() => {});
    throw e;
  } finally {
    c.closeSync();
  }
}

export function jobUpdater(jobId: string) {
  const lines: string[] = [];
  const upd = async (status: string, progress: number, error: string | null = null) =>
    rows(await catalogDb(), `UPDATE jobs SET status = $1, progress = $2, error = $3, log = $4, finished_at = CASE WHEN $1 IN ('done','failed') THEN now() END WHERE id = $5`,
      [status, progress, error, lines.join("\n"), jobId]);
  return { log: (s: string) => lines.push(s), upd };
}

/** as: import `root` itself as one acquisition with this artifact name (`<HOST>_[<timestamp>_]<kind>`), for evidence not laid out as artifact folders */
export async function runImport(incidentId: string, jobId: string, root: string, exclude: string[] = [], as?: string) {
  const { log, upd } = jobUpdater(jobId);
  try {
    const named = as ? parseArtifactName(as) : null;
    const arts = named ? [{ ...named, dir: root, name: as! }] : await scanArtifacts(root, exclude);
    if (!arts.length) throw new Error("no artifact folders (<HOST>_<timestamp>_<kind>) found");
    await upd("running", 0);
    let i = 0;
    for (const a of arts) {
      await importAcquisition(incidentId, a, log);
      clearIncidentCache(incidentId);
      await upd("running", Math.round((++i / arts.length) * 90));
    }
    try {
      await resolveIncident(incidentId, log); // a resolver bug must not turn a good import into a failed one: it goes to the job log
    } catch (e) {
      log(`resolver failed: ${(e as Error).message ?? e}`);
    }
    try {
      await detectIncident(incidentId, log); // likewise, attack detection errors go to the job log
    } catch (e) {
      log(`detect failed: ${(e as Error).message ?? e}`);
    }
    clearIncidentCache(incidentId);
    await checkpoint(await incidentDb(incidentId)).catch(() => {});
    await upd("done", 100);
  } catch (e) {
    await upd("failed", 0, String((e as Error).message ?? e));
  }
}

/** re-run the vhost parser, resolver, and attack detector */
export async function runResolve(incidentId: string, jobId: string) {
  const { log, upd } = jobUpdater(jobId);
  try {
    await upd("running", 10);
    await resolveIncident(incidentId, log);
    await upd("running", 70);
    await detectIncident(incidentId, log);
    clearIncidentCache(incidentId);
    await checkpoint(await incidentDb(incidentId)).catch(() => {});
    await upd("done", 100);
  } catch (e) {
    await upd("failed", 0, String((e as Error).message ?? e));
  }
}

export const failInterruptedJobs = async () =>
  rows(await catalogDb(), `UPDATE jobs SET status = 'failed', error = 'interrupted by restart', finished_at = now() WHERE status IN ('queued', 'running')`);

// one job at a time per incident: chain onto the previous job's promise
const queues = new Map<string, Promise<unknown>>();
export function enqueue(incidentId: string, run: () => Promise<void>) {
  const next = (queues.get(incidentId) ?? Promise.resolve()).then(run);
  queues.set(incidentId, next);
  return next;
}
export const enqueueImport = (incidentId: string, jobId: string, root: string, exclude: string[] = [], as?: string) =>
  enqueue(incidentId, () => runImport(incidentId, jobId, root, exclude, as));
export const enqueueResolve = (incidentId: string, jobId: string) => enqueue(incidentId, () => runResolve(incidentId, jobId));
export const idle = (incidentId: string) => queues.get(incidentId) ?? Promise.resolve();
