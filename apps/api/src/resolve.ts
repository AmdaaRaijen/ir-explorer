import { percentDecode } from "@ir/shared";
import path from "node:path";
import { catalogDb, incidentDb, rows } from "./db.js";
import { readEvidence } from "./roots.js";
import { parseVhosts, vhostForLog, type Vhost } from "./vhost.js";

const posix = path.posix;

export interface FileRef { id: string; type: string; storedPath: string | null }
export type CodeMethod = "exact" | "route" | "guess" | "missing";
export interface Resolved { fileId: string | null; line: number | null; symbol: string | null; method: CodeMethod }

/** everything the resolver may look at: paths of one host (any acquisition, content preferred) and a content reader */
export interface ResolveEnv {
  index: Map<string, FileRef>;
  read(ref: FileRef): Promise<string | null>;
}

/** decode, collapse // and /./, resolve ..; null when it would climb above the docroot or contains NUL */
export function normalizeUrlPath(raw: string): { segs: string[]; dir: boolean } | null {
  const p = percentDecode(raw, { apache: true });
  if (p.includes("\0")) return null;
  const segs: string[] = [];
  for (const s of p.split("/")) {
    if (s === "" || s === ".") continue;
    if (s === "..") { if (!segs.length) return null; segs.pop(); } else segs.push(s);
  }
  return { segs, dir: p.endsWith("/") || /\/\.\.?$/.test(p) };
}

const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
const variants = (s: string) => [...new Set([cap(s), s, s.toLowerCase()])];
const KEYS_SKIPPED = new Set(["default_controller", "404_override", "translate_uri_dashes"]);

/** `$route['pattern'] = 'target';` lines in file order. shortcut: only single-line scalar routes (no per-verb arrays, no closures). */
export function parseRoutes(php: string): [string, string][] {
  const out: [string, string][] = [];
  for (const m of php.matchAll(/^\s*\$route\[\s*(['"])(.+?)\1\s*\]\s*=\s*(['"])(.+?)\3\s*;/gm)) if (!KEYS_SKIPPED.has(m[2])) out.push([m[2], m[4]]);
  return out;
}

/** CI3: literal match first, then regex in order; `(:any)` `(:num)`, `$1` back references. Long inputs are not matched (route files come from the evidence). */
export function applyRoutes(routes: [string, string][], uri: string): string | null {
  if (uri.length > 256) return null;
  const lit = routes.find(([k]) => k === uri);
  if (lit) return lit[1];
  for (const [k, target] of routes) {
    if (k.length > 200) continue;
    let m: RegExpExecArray | null = null;
    try { m = new RegExp("^" + k.replace(/\(:any\)/g, "(.+)").replace(/\(:num\)/g, "([0-9]+)") + "$").exec(uri); } catch { continue; }
    if (m) return target.replace(/\$(\d+)/g, (_, n) => m![Number(n)] ?? "");
  }
  return null;
}

export class Resolver {
  private lines = new Map<string, string[] | null>();
  private routes = new Map<string, [string, string][]>();
  constructor(private env: ResolveEnv) {}

  private f(p: string, type?: string) {
    const r = this.env.index.get(p);
    return r && (!type || r.type === type) ? r : undefined;
  }

  private async fileLines(ref: FileRef) {
    if (!this.lines.has(ref.id)) this.lines.set(ref.id, ref.storedPath ? (await this.env.read(ref))?.split(/\r?\n/) ?? null : null);
    return this.lines.get(ref.id)!;
  }

  private async methodLine(ref: FileRef, method: string): Promise<number | null> {
    const ls = await this.fileLines(ref);
    if (!ls) return null; // listing only, or content outside the import roots
    const re = new RegExp(`function\\s+${method.replace(/[^\w]/g, "")}\\s*\\(`, "i");
    const i = ls.findIndex((l) => re.test(l));
    return i < 0 ? null : i + 1;
  }

  private async routesFor(root: string) {
    if (!this.routes.has(root)) {
      const ref = this.f(`${root}/application/config/routes.php`, "f");
      this.routes.set(root, ref ? parseRoutes((await this.env.read(ref)) ?? "") : []);
    }
    return this.routes.get(root)!;
  }

  private async controller(ref: FileRef, p: string, method: string): Promise<Resolved> {
    const cls = posix.basename(p, ".php");
    return { fileId: ref.id, line: await this.methodLine(ref, method), symbol: `${cls}::${method}`, method: "route" };
  }

  /** CI3 (+ HMVC modules): routes.php, then module controllers (modules/ and application/modules/), then application/controllers/[subdir/] */
  private async route(root: string, rem: string[]): Promise<Resolved | null> {
    const mapped = applyRoutes(await this.routesFor(root), rem.join("/"));
    const segs = (mapped ?? rem.join("/")).split("/").filter(Boolean);
    if (!segs.length) return null;
    const ctl = (dir: string, name: string) => variants(name).map((v) => `${dir}/${v}.php`).find((p) => this.f(p, "f"));
    for (const mdir of [`${root}/modules`, `${root}/application/modules`]) {
      const cdir = `${mdir}/${segs[0]}/controllers`;
      const a = segs[1] && ctl(cdir, segs[1]); // module/controller/method
      if (a) return this.controller(this.f(a)!, a, segs[2] ?? "index");
      const b = ctl(cdir, segs[0]); // module/method, controller named like the module
      if (b) return this.controller(this.f(b)!, b, segs[1] ?? "index");
    }
    let dir = `${root}/application/controllers`;
    let i = 0;
    while (i < segs.length - 1 && this.f(`${dir}/${segs[i]}`, "d")) dir += `/${segs[i++]}`;
    const c = ctl(dir, segs[i]);
    return c ? this.controller(this.f(c)!, c, segs[i + 1] ?? "index") : null;
  }

  private exact(p: string): Resolved {
    return { fileId: this.f(p)!.id, line: 1, symbol: posix.basename(p), method: "exact" };
  }

  /** null = nothing to say about this request */
  async resolve(vhost: Vhost, rawPath: string): Promise<Resolved | null> {
    const n = normalizeUrlPath(rawPath);
    if (!n || !vhost.documentRoot) return null;
    let base = vhost.documentRoot;
    let segs = n.segs;
    for (const a of vhost.aliases) { // Alias /url /dir
      const au = a.url.replace(/\/$/, "").split("/").filter(Boolean);
      if (au.length && au.every((s, i) => segs[i] === s)) { base = a.path.replace(/\/$/, ""); segs = segs.slice(au.length); break; }
    }
    const at = (parts: string[]) => (parts.length ? `${base}/${parts.join("/")}` : base);

    const direct = this.f(at(segs));
    if (direct?.type === "f") return this.exact(at(segs));
    if (direct?.type === "d" || n.dir || !segs.length) {
      for (const name of vhost.directoryIndex) if (this.f(at([...segs, name]), "f")) return this.exact(at([...segs, name]));
      return null;
    }

    // PATH_INFO: the longest prefix ending in .php that exists is the script
    for (let i = segs.length - 1; i >= 0; i--) {
      if (!/\.php$/i.test(segs[i])) continue;
      const script = at(segs.slice(0, i + 1));
      if (this.f(script, "f")) {
        const root = posix.dirname(script);
        if (!this.f(`${root}/system/core/CodeIgniter.php`, "f")) return this.exact(script); // some other script handling PATH_INFO
        return (await this.route(root, segs.slice(i + 1))) ?? { fileId: this.f(script)!.id, line: 1, symbol: posix.basename(script), method: "guess" };
      }
    }

    const last = segs[segs.length - 1];
    if (/\.[A-Za-z0-9]{1,8}$/.test(last)) return { fileId: null, line: null, symbol: last, method: "missing" }; // only counts for 2xx, see the join
    // shortcut: extension-less paths in a docroot with a CI3 index.php are routed as if .htaccess rewrote them to index.php; Laravel/WordPress and `?c=x&m=y` style URLs are not handled
    if (this.f(`${base}/system/core/CodeIgniter.php`, "f") && this.f(`${base}/index.php`, "f")) return this.route(base, segs);
    return null;
  }
}

/** run the vhost parser and the resolver for every host of an incident; progress goes to `log` */
export async function resolveIncident(incidentId: string, log: (s: string) => void) {
  const cat = await catalogDb();
  const inc = await incidentDb(incidentId);
  const hosts = await rows<{ id: string; hostname: string }>(cat, `SELECT id, hostname FROM hosts WHERE incident_id = $1 ORDER BY hostname`, [incidentId]);
  for (const h of hosts) await resolveHost(inc, h, log);
}

async function resolveHost(inc: Awaited<ReturnType<typeof incidentDb>>, h: { id: string; hostname: string }, log: (s: string) => void) {
  const t0 = performance.now();
  // one entry per path across all acquisitions of the host; a row with stored content wins
  const all = await rows<{ id: string; path: string; type: string; stored_path: string | null; link_target: string | null }>(
    inc, `SELECT id, path, type, stored_path, link_target FROM files WHERE host_id = $1 ORDER BY (stored_path IS NOT NULL) ASC`, [h.id]);
  const index = new Map<string, FileRef>();
  const fsView = new Map<string, { type: string; linkTarget: string | null }>();
  const links = new Map<string, string>();
  for (const r of all) {
    index.set(r.path, { id: r.id, type: r.type, storedPath: r.stored_path }); // later rows (with content) overwrite
    fsView.set(r.path, { type: r.type, linkTarget: r.link_target });
    if (r.type === "l" && r.link_target) links.set(r.path, r.link_target);
  }
  const read = async (ref: FileRef) => (await readEvidence(ref.storedPath, 2 * 1024 * 1024))?.toString("utf8") ?? null;

  const vhosts = await parseVhosts(h.id, { files: fsView, read: async (p) => { const r = index.get(p); return r?.type === "f" ? read(r) : null; } });
  const c = await inc.connect();
  try {
    await c.run("BEGIN");
    await c.run(`DELETE FROM vhosts WHERE host_id = $1`, [h.id]);
    for (const v of vhosts) {
      await c.run(`INSERT INTO vhosts VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`, [
        v.id, h.id, v.serverName, JSON.stringify(v.serverAliases), v.documentRoot, JSON.stringify(v.accessLogs), v.errorLog,
        JSON.stringify(v.aliases), JSON.stringify(v.directoryIndex), v.confFile, v.confLine, v.isDefault,
      ]);
    }
    await c.run(`UPDATE events SET "ir.vhost_id" = NULL, "ir.code.file_id" = NULL, "ir.code.line" = NULL, "ir.code.symbol" = NULL, "ir.code.method" = NULL WHERE host_id = $1`, [h.id]);

    // log file -> vhost
    const logs = (await c.runAndReadAll(`SELECT DISTINCT e.file_id, f.path FROM events e JOIN files f ON f.id = e.file_id WHERE e.host_id = $1`, [h.id])).getRowObjectsJson() as { file_id: string; path: string }[];
    await c.run(`CREATE OR REPLACE TEMP TABLE stage_lv(file_id VARCHAR, vhost_id VARCHAR)`);
    const a1 = await c.createAppender("stage_lv");
    const vhostById = new Map(vhosts.map((v) => [v.id, v]));
    for (const l of logs) {
      const v = vhostForLog(l.path, vhosts, links);
      if (!v) continue;
      a1.appendVarchar(l.file_id); a1.appendVarchar(v.id); a1.endRow();
    }
    a1.closeSync();
    await c.run(`UPDATE events SET "ir.vhost_id" = m.vhost_id FROM stage_lv m WHERE events.file_id = m.file_id`);

    // one resolution per unique (vhost, method, url.path)
    const uniq = (await c.runAndReadAll(
      `SELECT COALESCE("ir.vhost_id", '') AS v, COALESCE("http.request.method", '') AS m, "url.path" AS p FROM events WHERE host_id = $1 AND "url.path" IS NOT NULL GROUP BY ALL`,
      [h.id])).getRowObjectsJson() as { v: string; m: string; p: string }[];
    const resolver = new Resolver({ index, read });
    await c.run(`CREATE OR REPLACE TEMP TABLE stage_res(v VARCHAR, m VARCHAR, p VARCHAR, file_id VARCHAR, line INTEGER, symbol VARCHAR, method VARCHAR)`);
    const a2 = await c.createAppender("stage_res");
    for (const u of uniq) {
      const vh = vhostById.get(u.v);
      const r = vh ? await resolver.resolve(vh, u.p) : null;
      if (!r) continue;
      a2.appendVarchar(u.v); a2.appendVarchar(u.m); a2.appendVarchar(u.p);
      r.fileId === null ? a2.appendNull() : a2.appendVarchar(r.fileId);
      r.line === null ? a2.appendNull() : a2.appendInteger(r.line);
      r.symbol === null ? a2.appendNull() : a2.appendVarchar(r.symbol);
      a2.appendVarchar(r.method);
      a2.endRow();
    }
    a2.closeSync();
    // `missing` only applies to 2xx requests: a 404 for a file that does not exist is not an IoC
    await c.run(
      `UPDATE events SET "ir.code.file_id" = r.file_id, "ir.code.line" = r.line, "ir.code.symbol" = r.symbol, "ir.code.method" = r.method
       FROM stage_res r
       WHERE events.host_id = $1 AND COALESCE(events."ir.vhost_id", '') = r.v AND COALESCE(events."http.request.method", '') = r.m AND events."url.path" = r.p
         AND (r.method <> 'missing' OR events."http.response.status_code" BETWEEN 200 AND 299)`, [h.id]);
    const by = Object.fromEntries(((await c.runAndReadAll(`SELECT COALESCE("ir.code.method", 'none') AS k, count(*) AS n FROM events WHERE host_id = $1 GROUP BY 1`, [h.id])).getRowObjectsJson() as any[]).map((r) => [r.k, Number(r.n)]));
    await c.run("COMMIT");
    log(`resolver ${h.hostname}: ${vhosts.length} vhosts, ${uniq.length} unique requests, exact ${by.exact ?? 0}, route ${by.route ?? 0}, guess ${by.guess ?? 0}, missing ${by.missing ?? 0}, unresolved ${by.none ?? 0} events, ${Math.round(performance.now() - t0)} ms`);
  } catch (e) {
    await c.run("ROLLBACK").catch(() => {});
    throw e;
  } finally {
    c.closeSync();
  }
}
