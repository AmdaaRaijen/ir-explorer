import { percentDecode } from "@ir/shared";
import path from "node:path";
import { catalogDb, incidentDb, rows } from "./db.js";
import { readEvidence } from "./roots.js";
import { parseNginx, parseVhosts, vhostForLog, type Vhost } from "./vhost.js";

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
const KEYS_SKIPPED = new Set(["404_override", "translate_uri_dashes"]);

/**
 * `$route['pattern'] = 'target';` lines in file order; default_controller is the route of the empty URI ("" -> 'welcome').
 * shortcut: only single-line scalar routes (no per-verb arrays, no closures).
 */
export function parseRoutes(php: string): [string, string][] {
  const out: [string, string][] = [];
  for (const m of php.matchAll(/^\s*\$route\[\s*(['"])(.+?)\1\s*\]\s*=\s*(['"])(.+?)\3\s*;/gm)) if (!KEYS_SKIPPED.has(m[2])) out.push([m[2] === "default_controller" ? "" : m[2], m[4]]);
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

export interface LaravelRoute { verbs: string[]; uri: string; line: number; ctl: string | null; action: string | null }

/**
 * Laravel `Route::verb('uri', handler)` / `Route::match([...], 'uri', handler)`, one per line, in file order. Handler: `[C::class, 'm']`, `'C@m'`,
 * invokable `C::class` (action __invoke), or a closure (ctl null). verbs [] = any.
 * shortcut: group prefixes, resource routes and multi-line registrations are not followed; upgrade when real apps need them.
 */
export function parseLaravelRoutes(php: string, prefix = ""): LaravelRoute[] {
  const out: LaravelRoute[] = [];
  php.split(/\r?\n/).forEach((l, i) => {
    const m = /Route::(get|post|put|patch|delete|options|any)\(\s*(['"])(.*?)\2\s*,(.*)$/i.exec(l)
      ?? /Route::match\(\s*\[([^\]]*)\]\s*,\s*(['"])(.*?)\2\s*,(.*)$/i.exec(l);
    if (!m) return;
    const v = m[1].toLowerCase();
    const verbs = v === "any" ? [] : v === "get" ? ["GET", "HEAD"] : /^\w+$/.test(v) ? [v.toUpperCase()] : [...v.matchAll(/['"](\w+)['"]/g)].map((x) => x[1].toUpperCase());
    const rest = m[4];
    const h = /\[\s*\\?([\w\\]+)::class\s*,\s*['"](\w+)['"]/.exec(rest) ?? /^\s*['"]\\?([\w\\]+)@(\w+)['"]/.exec(rest);
    const inv = !h && /^\s*\\?([\w\\]+)::class/.exec(rest);
    const uri = [prefix, m[3]].map((s) => s.replace(/^\/+|\/+$/g, "")).filter(Boolean).join("/");
    out.push({ verbs, uri, line: i + 1, ctl: h ? h[1] : inv ? inv[1] : null, action: h ? h[2] : inv ? "__invoke" : null });
  });
  return out;
}

/** first route (file order) whose verb and pattern match; `{x}` = one segment, `{x?}` = optional segment */
export function matchLaravel<T extends LaravelRoute>(routes: T[], method: string, uri: string): T | null {
  if (uri.length > 256) return null;
  const req = "/" + uri.replace(/^\/+|\/+$/g, "");
  for (const r of routes) {
    if (method && r.verbs.length && !r.verbs.includes(method.toUpperCase())) continue;
    const rx = r.uri.split("/").filter(Boolean).map((seg) =>
      /^\{\w+\?\}$/.test(seg) ? "(?:/[^/]+)?" : "/" + seg.split(/(\{\w+\??\})/).map((p) => (/^\{\w+\??\}$/.test(p) ? "[^/]+" : p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))).join(""));
    if (new RegExp(`^${rx.join("")}/?$`).test(req)) return r;
  }
  return null;
}

interface Hit { ref: FileRef; line: number; symbol: string }
interface WpHooks { ajax: Map<string, Hit>; rest: { rx: RegExp; hit: Hit }[] }

export class Resolver {
  private lines = new Map<string, string[] | null>();
  private routes = new Map<string, [string, string][]>();
  private laravelRoutes = new Map<string, (LaravelRoute & { ref: FileRef; uses: Map<string, string> })[]>();
  private wp = new Map<string, WpHooks>();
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

  private guess(p: string): Resolved {
    return { fileId: this.f(p)!.id, line: 1, symbol: posix.basename(p), method: "guess" };
  }

  private hit(h: Hit): Resolved {
    return { fileId: h.ref.id, line: h.line, symbol: h.symbol, method: "route" };
  }

  /** the line of `function name(` in the file, else the fallback line */
  private async defLine(ref: FileRef, name: string | null, fallback: number) {
    return (name && (await this.methodLine(ref, name))) || fallback;
  }

  /** Laravel app root for a docroot: `<root>/public` (the usual) or the root itself */
  private laravelRoot(base: string) {
    return [posix.dirname(base), base].find((r) => this.f(`${r}/artisan`, "f") && this.f(`${r}/routes`, "d")) ?? null;
  }

  private async laravel(root: string, method: string, segs: string[]): Promise<Resolved | null> {
    if (!this.laravelRoutes.has(root)) {
      const all: (LaravelRoute & { ref: FileRef; uses: Map<string, string> })[] = [];
      for (const [file, prefix] of [["web.php", ""], ["api.php", "api"]]) {
        const ref = this.f(`${root}/routes/${file}`, "f");
        const php = ref && (await this.env.read(ref));
        if (!php) continue;
        const uses = new Map([...php.matchAll(/^\s*use\s+\\?([\w\\]+?)(?:\s+as\s+(\w+))?\s*;/gm)].map((m) => [m[2] ?? m[1].split("\\").pop()!, m[1]]));
        for (const r of parseLaravelRoutes(php, prefix)) all.push({ ...r, ref: ref!, uses });
      }
      this.laravelRoutes.set(root, all);
    }
    const r = matchLaravel(this.laravelRoutes.get(root)!, method, segs.join("/"));
    if (!r) return null;
    if (!r.ctl) return { fileId: r.ref.id, line: r.line, symbol: "closure", method: "route" };
    // FQCN, else a `use` import, else relative to the default controller namespace (also what 'Admin\C@m' strings mean)
    const full = r.ctl.startsWith("App\\") ? r.ctl : r.uses.get(r.ctl) ?? `App\\Http\\Controllers\\${r.ctl}`;
    const p = `${root}/app/${full.replace(/^App\\/, "").replace(/\\/g, "/")}.php`;
    const symbol = `${full.split("\\").pop()}::${r.action}`;
    const ref = this.f(p, "f");
    // controller not acquired: the route line is still the best evidence
    return ref ? { fileId: ref.id, line: await this.methodLine(ref, r.action!), symbol, method: "route" } : { fileId: r.ref.id, line: r.line, symbol, method: "route" };
  }

  /**
   * wp_ajax_* and register_rest_route registrations under wp-content, scanned once per WordPress root.
   * shortcut: a namespace or route held in a variable ($this->namespace, i.e. most of core's /wp/v2) is not matched; those requests fall back to guess index.php.
   */
  private async wpHooks(root: string): Promise<WpHooks> {
    let h = this.wp.get(root);
    if (h) return h;
    h = { ajax: new Map(), rest: [] };
    this.wp.set(root, h);
    for (const [p, ref] of this.env.index) {
      if (!p.startsWith(`${root}/wp-content/`) || !/\.php$/i.test(p) || ref.type !== "f" || !ref.storedPath) continue;
      const php = await this.env.read(ref);
      if (!php || (!php.includes("wp_ajax_") && !php.includes("register_rest_route"))) continue;
      const ls = php.split(/\r?\n/);
      for (let i = 0; i < ls.length; i++) {
        const cb = (s: string) => /(?:\$this|__CLASS__|['"][\w\\]+['"])\s*,\s*['"](\w+)['"]/.exec(s)?.[1] ?? /^\s*['"](\w+)['"]/.exec(s)?.[1] ?? null;
        const a = /add_action\s*\(\s*['"]wp_ajax_(?:nopriv_)?([\w-]+)['"]\s*,(.*)$/.exec(ls[i]);
        if (a && !h.ajax.has(a[1])) {
          const name = cb(a[2]);
          h.ajax.set(a[1], { ref, line: await this.defLine(ref, name, i + 1), symbol: name ?? `wp_ajax_${a[1]}` });
        }
        const r = /register_rest_route\s*\(\s*['"]([^'"]{1,100})['"]\s*,\s*['"]([^'"]{1,200})['"]/.exec(ls[i]);
        if (r) {
          const ns = r[1].replace(/^\/+|\/+$/g, "");
          const route = "/" + r[2].replace(/^\/+/, "");
          const c = /['"]callback['"]\s*=>(.*)$/.exec(ls.slice(i, i + 12).join(" "));
          const name = c ? cb(c[1].replace(/^\s*(?:array\(|\[)\s*/, "")) : null;
          let rx: RegExp;
          try { rx = new RegExp(`^/${ns}${route.replace(/\(\?P</g, "(?<")}/?$`); } catch { continue; }
          h.rest.push({ rx, hit: { ref, line: await this.defLine(ref, name, i + 1), symbol: name ?? `${ns}${route}` } });
        }
      }
    }
    return h;
  }

  /** admin-ajax.php?action=X -> its wp_ajax_X callback; /wp-json/<route> or ?rest_route=<route> -> register_rest_route */
  private async wordpress(root: string, segs: string[], key: string): Promise<Resolved | null> {
    const p = segs.join("/");
    if (p === "wp-admin/admin-ajax.php" && key) {
      const h = (await this.wpHooks(root)).ajax.get(percentDecode(key));
      return h ? this.hit(h) : null;
    }
    const route = segs[0] === "wp-json" ? "/" + segs.slice(1).join("/") : key && (p === "" || p === "index.php") ? "/" + percentDecode(key).replace(/^\/+/, "") : null;
    if (!route || route.length > 256) return null;
    const h = (await this.wpHooks(root)).rest.find((x) => x.rx.test(route));
    return h ? this.hit(h.hit) : null;
  }

  /**
   * null = nothing to say about this request. `method` is the HTTP method (Laravel routes by verb); `key` is the WordPress dispatch
   * key from the query string: `action` for admin-ajax.php, else `rest_route` (see ROUTE_KEY).
   */
  async resolve(vhost: Vhost, rawPath: string, req: { method?: string; key?: string } = {}): Promise<Resolved | null> {
    const n = normalizeUrlPath(rawPath);
    if (!n || !vhost.documentRoot) return null;
    let base = vhost.documentRoot;
    let segs = n.segs;
    for (const a of vhost.aliases) { // Alias /url /dir
      const au = a.url.replace(/\/$/, "").split("/").filter(Boolean);
      if (au.length && au.every((s, i) => segs[i] === s)) { base = a.path.replace(/\/$/, ""); segs = segs.slice(au.length); break; }
    }
    const at = (parts: string[]) => (parts.length ? `${base}/${parts.join("/")}` : base);
    // shortcut: WordPress and Laravel are only recognised at the docroot (Laravel: its parent), not in a subdirectory or behind an Alias
    const wp = this.f(`${base}/wp-includes/version.php`, "f") ? base : null;
    const lv = this.laravelRoot(base);
    const front = (wp || lv) && this.f(`${base}/index.php`, "f") ? `${base}/index.php` : null;

    if (wp) {
      const r = await this.wordpress(wp, segs, req.key ?? "");
      if (r) return r;
    }
    const direct = this.f(at(segs));
    if (direct?.type === "f") return this.exact(at(segs));
    // a trailing slash on a path that does not exist is a directory hint only without a front controller (WordPress /2025/12/post/)
    if (direct?.type === "d" || (n.dir && !front) || !segs.length) {
      if (lv && !segs.length) { const r = await this.laravel(lv, req.method ?? "", []); if (r) return r; }
      // CI3 at the docroot: / runs default_controller
      if (!segs.length && this.f(`${base}/system/core/CodeIgniter.php`, "f") && this.f(`${base}/index.php`, "f")) { const r = await this.route(base, []); if (r) return r; }
      for (const name of vhost.directoryIndex) if (this.f(at([...segs, name]), "f")) return this.exact(at([...segs, name]));
      return null;
    }

    // PATH_INFO: the longest prefix ending in .php that exists is the script
    for (let i = segs.length - 1; i >= 0; i--) {
      if (!/\.php$/i.test(segs[i])) continue;
      const script = at(segs.slice(0, i + 1));
      if (this.f(script, "f")) {
        const root = posix.dirname(script);
        if (lv && script === front) return (await this.laravel(lv, req.method ?? "", segs.slice(i + 1))) ?? this.guess(script);
        if (!this.f(`${root}/system/core/CodeIgniter.php`, "f")) return this.exact(script); // some other script handling PATH_INFO
        return (await this.route(root, segs.slice(i + 1))) ?? this.guess(script);
      }
    }

    if (lv) {
      const r = await this.laravel(lv, req.method ?? "", segs);
      if (r) return r;
    }
    const last = segs[segs.length - 1];
    if (/\.[A-Za-z0-9]{1,8}$/.test(last)) return { fileId: null, line: null, symbol: last, method: "missing" }; // only counts for 2xx, see the join
    // shortcut: extension-less paths in a docroot with a CI3 index.php are routed as if .htaccess rewrote them to index.php; `?c=x&m=y` style CI URLs are not handled
    if (this.f(`${base}/system/core/CodeIgniter.php`, "f") && this.f(`${base}/index.php`, "f")) return this.route(base, segs);
    // WordPress pretty permalinks and unmatched Laravel paths go through the front controller
    return front ? this.guess(front) : null;
  }
}

/** WordPress dispatch key, part of the unique request: `action` for admin-ajax.php, else `rest_route`; '' when absent (raw, still URL-encoded) */
export const ROUTE_KEY = `COALESCE(CASE WHEN ends_with(lower("url.path"), '/admin-ajax.php') THEN regexp_extract("url.query", '(?:^|&)action=([^&]*)', 1)
  ELSE regexp_extract("url.query", '(?:^|&)rest_route=([^&]*)', 1) END, '')`;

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

  const hostFs = { files: fsView, read: async (p: string) => { const r = index.get(p); return r?.type === "f" ? read(r) : null; } };
  // a host can run both (nginx in front of Apache, or side by side): logs are matched to vhosts by path, so the two never collide
  const vhosts = [...(await parseVhosts(h.id, hostFs)), ...(await parseNginx(h.id, hostFs))];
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

    // one resolution per unique (vhost, method, url.path, WordPress dispatch key)
    const uniq = (await c.runAndReadAll(
      `SELECT COALESCE("ir.vhost_id", '') AS v, COALESCE("http.request.method", '') AS m, "url.path" AS p, ${ROUTE_KEY} AS k FROM events WHERE host_id = $1 AND "url.path" IS NOT NULL GROUP BY ALL`,
      [h.id])).getRowObjectsJson() as { v: string; m: string; p: string; k: string }[];
    const resolver = new Resolver({ index, read });
    await c.run(`CREATE OR REPLACE TEMP TABLE stage_res(v VARCHAR, m VARCHAR, p VARCHAR, k VARCHAR, file_id VARCHAR, line INTEGER, symbol VARCHAR, method VARCHAR)`);
    const a2 = await c.createAppender("stage_res");
    for (const u of uniq) {
      const vh = vhostById.get(u.v);
      const r = vh ? await resolver.resolve(vh, u.p, { method: u.m, key: u.k }) : null;
      if (!r) continue;
      a2.appendVarchar(u.v); a2.appendVarchar(u.m); a2.appendVarchar(u.p); a2.appendVarchar(u.k);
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
       WHERE events.host_id = $1 AND COALESCE(events."ir.vhost_id", '') = r.v AND COALESCE(events."http.request.method", '') = r.m AND events."url.path" = r.p AND ${ROUTE_KEY} = r.k
         AND (r.method <> 'missing' OR events."http.response.status_code" BETWEEN 200 AND 299)`, [h.id]);
    // error logs name the code themselves ("in /var/www/x.php on line 12"): exact when the file is in an acquisition, else missing
    await c.run(
      `UPDATE events SET "ir.code.file_id" = f.id, "ir.code.line" = events."log.origin.file.line", "ir.code.symbol" = regexp_extract(f.path, '[^/]+$'), "ir.code.method" = 'exact'
       FROM (SELECT id, path FROM files WHERE host_id = $1 AND type = 'f' QUALIFY row_number() OVER (PARTITION BY path ORDER BY (stored_path IS NOT NULL) DESC, acquisition_id) = 1) f
       WHERE events.host_id = $1 AND events."log.origin.file.name" = f.path`, [h.id]);
    await c.run(
      `UPDATE events SET "ir.code.symbol" = regexp_extract("log.origin.file.name", '[^/]+$'), "ir.code.method" = 'missing'
       WHERE host_id = $1 AND "log.origin.file.name" IS NOT NULL AND "ir.code.method" IS NULL`, [h.id]);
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
