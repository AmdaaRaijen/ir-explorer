import type { DuckDBConnection } from "@duckdb/node-api";
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { readdir, lstat, readFile, stat } from "node:fs/promises";
import path from "node:path";
import { catalogDb, hid, incidentDb, rows } from "./db.js";
import { dedupeRotations, ingestAccessLog, isAccessLogPath } from "./access.js";
import { ingestAppLog, isAppLogPath, isLaravelLogPath, laravelLogOffset } from "./applog.js";
import { ingestAudit, isAuditPath } from "./audit.js";
import { ingestErrorLog, isErrorLogPath } from "./errorlog.js";
import { UTMP_SIZE, ingestLogin, isLoginPath } from "./login.js";
import { ingestMysqlLog, isMysqlLogPath } from "./mysql.js";
import { ingestOtherLog, isOtherLogPath, isTextFile } from "./otherlog.js";
import { ingestPackageLog, isPackageLogPath } from "./package.js";
import { ingestSyslog, isSyslogPath, localMonth } from "./syslog.js";
import { parseListing, parseTimes, type ListingEntry } from "./listing.js";
import { resolveIncident } from "./resolve.js";

export interface Artifact { host: string; acquiredAt: string | null; kind: string; dir: string }

/** `<HOST>_<YYYYMMDDTHHMMSSZ>_<kind>` or `<HOST>_<kind>` (HOST has no underscore) */
export function parseArtifactName(name: string): Omit<Artifact, "dir"> | null {
  const m = /^([^_]+)_(?:(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z_)?(.+)$/.exec(name);
  if (!m) return null;
  return { host: m[1], acquiredAt: m[2] ? `${m[2]}-${m[3]}-${m[4]}T${m[5]}:${m[6]}:${m[7]}Z` : null, kind: m[8] };
}

export async function scanArtifacts(root: string, exclude: string[] = []): Promise<Artifact[]> {
  const out: Artifact[] = [];
  for (const e of await readdir(root, { withFileTypes: true })) {
    const a = e.isDirectory() && !exclude.includes(e.name) ? parseArtifactName(e.name) : null;
    if (a) out.push({ ...a, dir: path.join(root, e.name) });
  }
  return out.sort((a, b) => a.dir.localeCompare(b.dir));
}

/** what an import would pick up, without importing: matched folders (with a cheap top-level entry count) and folders that did not match */
export async function previewArtifacts(root: string) {
  const artifacts: { name: string; host: string; kind: string; acquiredAt: string | null; files: number }[] = [];
  const unmatched: string[] = [];
  for (const e of await readdir(root, { withFileTypes: true })) {
    if (!e.isDirectory()) continue;
    const a = parseArtifactName(e.name);
    if (a) artifacts.push({ name: e.name, ...a, files: (await readdir(path.join(root, e.name))).length });
    else unmatched.push(e.name);
  }
  return { artifacts: artifacts.sort((a, b) => a.name.localeCompare(b.name)), unmatched: unmatched.sort() };
}

export interface FileRow {
  path: string; stored_path: string | null; type: string; size: number | null; mode: string | null;
  owner: string | null; group: string | null; link_target: string | null; mtime: string | null; sha256: string | null;
  atime: string | null; ctime: string | null;
}

const TOP = new Set(["etc", "var", "tmp", "usr", "home", "root", "opt", "srv", "boot", "run", "proc"]);

/** server-path base for a prefix dir: "" when its children are an absolute tree, else the dir name with _ as / */
// shortcut: heuristic by child names; a prefix dir holding the contents of a dir that has a child named like a top-level dir (e.g. /var/log/tmp) is misread, upgrade to an explicit manifest.
export const prefixBase = (name: string, children: string[]) => (children.some((c) => TOP.has(c)) ? "" : "/" + name.replace(/_/g, "/"));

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
export async function walkTree(artifactDir: string): Promise<FileRow[]> {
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
    const abs = path.join(artifactDir, e.name);
    if (e.isDirectory()) await walk(abs, abs, prefixBase(e.name, await readdir(abs)));
    else if (e.isFile()) add(abs, `/_acq/${path.basename(artifactDir)}/${e.name}`, "f");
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
  if (!r) return null;
  const tz = `${r.o.slice(0, 3)}:${r.o.slice(3)}`;
  await rows(cat, `UPDATE hosts SET timezone = $1 WHERE id = $2`, [tz, hostId]);
  return tz;
}

async function importAcquisition(incidentId: string, a: Artifact, log: (s: string) => void) {
  const cat = await catalogDb();
  const hostId = hid(incidentId, a.host);
  const acqId = hid(hostId, path.basename(a.dir)) /* not the absolute path: moving the evidence folder must not duplicate */;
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
  const files = mergeFiles(await walkTree(a.dir), listing, times);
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

    // every file under /var/log is a log: the specific parsers first, the generic one for the rest (see ingest below)
    const isLog = (p: string) => isAccessLogPath(p) || isErrorLogPath(p) || isOtherLogPath(p) || isAppLogPath(p);
    const logFiles = new Map(files.filter((f) => f.type === "f" && f.stored_path && isLog(f.path)).map((f) => [f.path, f]));
    const { keep, skipped } = dedupeRotations([...logFiles.keys()]);
    for (const p of skipped) log(`skip ${a.host}:${p} (plain rotation of the same log exists)`);
    // access logs first: their UTC offset is what the logs without one (error, syslog) are read with
    keep.sort((x, y) => Number(!isAccessLogPath(x)) - Number(!isAccessLogPath(y)));
    let offset: string | undefined;
    for (const p of keep) {
      const f = logFiles.get(p)!;
      // same bytes already ingested for this host (another acquisition, e.g. /etc/httpd/logs vs /var/log/httpd)
      const dup = (await c.runAndReadAll(
        `SELECT f.path FROM files f WHERE f.host_id = $1 AND f.sha256 = $2 AND f.id <> $3 AND EXISTS (SELECT 1 FROM events e WHERE e.file_id = f.id) LIMIT 1`,
        [hostId, f.sha256, fileId(p)],
      )).getRowObjectsJson()[0]?.path;
      if (dup) {
        log(`skip ${a.host}:${p} (same content as ${dup})`);
        continue;
      }
      const grown = await alreadyIngested(c, hostId, acqId, p, f.stored_path!, f.sha256);
      if (grown === "all") {
        log(`skip ${a.host}:${p} (every line is in a later, longer copy of the same log)`);
        continue;
      }
      if (grown > 0) log(`${a.host}:${p} lines 1..${grown} already ingested from an earlier copy of the same log`);
      const ref = { hostId, acquisitionId: acqId, fileId: fileId(p), path: p, storedPath: f.stored_path!, skipLines: grown };
      if (isAccessLogPath(p) || isAuditPath(p)) {
        log(`${a.host}:${p} ${await (isAuditPath(p) ? ingestAudit(c, ref) : ingestAccessLog(c, ref))} lines`);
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
      if (isAppLogPath(p)) {
        // Laravel writes in its config/app.php timezone (UTC by default), CodeIgniter in PHP's, i.e. the host's
        const root = isLaravelLogPath(p) ? p.slice(0, p.lastIndexOf("/storage/logs/")) : null;
        const conf = root ? files.find((x) => x.path === `${root}/config/app.php` && x.stored_path) : undefined;
        const off = (conf && laravelLogOffset(await readFile(conf.stored_path!, "utf8"))) || offset;
        log(`${a.host}:${p} ${await ingestAppLog(c, ref, off)} lines`);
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

export async function runImport(incidentId: string, jobId: string, root: string, exclude: string[] = []) {
  const { log, upd } = jobUpdater(jobId);
  try {
    const arts = await scanArtifacts(root, exclude);
    if (!arts.length) throw new Error("no artifact folders (<HOST>_<timestamp>_<kind>) found");
    await upd("running", 0);
    let i = 0;
    for (const a of arts) {
      await importAcquisition(incidentId, a, log);
      await upd("running", Math.round((++i / arts.length) * 90));
    }
    try {
      await resolveIncident(incidentId, log); // a resolver bug must not turn a good import into a failed one: it goes to the job log
    } catch (e) {
      log(`resolver failed: ${(e as Error).message ?? e}`);
    }
    await upd("done", 100);
  } catch (e) {
    await upd("failed", 0, String((e as Error).message ?? e));
  }
}

/** re-run the vhost parser and the resolver only */
export async function runResolve(incidentId: string, jobId: string) {
  const { log, upd } = jobUpdater(jobId);
  try {
    await upd("running", 10);
    await resolveIncident(incidentId, log);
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
export const enqueueImport = (incidentId: string, jobId: string, root: string, exclude: string[] = []) => enqueue(incidentId, () => runImport(incidentId, jobId, root, exclude));
export const enqueueResolve = (incidentId: string, jobId: string) => enqueue(incidentId, () => runResolve(incidentId, jobId));
export const idle = (incidentId: string) => queues.get(incidentId) ?? Promise.resolve();
