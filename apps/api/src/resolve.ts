import { percentDecode } from "@ir/shared";
import path from "node:path";
import { catalogDb, clearIncidentCache, incidentDb, rows } from "./db.js";
import { readEvidence } from "./roots.js";
import { addRoute, classTraits, matchLaravel, packageProviders, parseLaravelRoutes, parsePsr4, phpImports, val, type LaravelRoute } from "./laravel.js";
import { matchPhpRoute, parsePhpRouter, type PhpRoute } from "./phprouter.js";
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

/**
 * CI3 front controller: the `$system_path` / `$application_folder` assignment, as CodeIgniter resolves it (relative to the index.php
 * directory, then - for the application folder - relative to the system folder). `'x'`, `'../x'`, `__DIR__.'/../x'`, `dirname(__FILE__).'/x'`,
 * absolute. Returns the candidate directories in that order; bases[0] is the index.php directory.
 */
export function ciFolder(php: string, name: "system_path" | "application_folder", bases: string[]): string[] {
  const x = new RegExp(String.raw`^\s*\$${name}\s*=\s*(.+?)\s*;`, "m").exec(php);
  if (!x) return [];
  const parts = x[1].split(/\s*\.\s*(?=(?:__DIR__|dirname|['"]))/).map((p) =>
    /^(?:__DIR__|dirname\s*\(\s*__FILE__\s*\))$/.test(p.trim()) ? bases[0] : /^\s*(['"])([^'"$]*)\1\s*$/.exec(p)?.[2] ?? null);
  if (!parts.length || parts.some((p) => p === null)) return [];
  const v = parts.join("");
  return v.startsWith("/") ? [posix.normalize(v).replace(/\/$/, "")] : bases.map((b) => posix.join(b, v).replace(/\/$/, ""));
}

/** a PHP callback value: [$this, 'm'] / array( Foo::class, 'm' ) -> m, 'fn' / 'Foo::m' -> fn / m; null = a closure or unknown */
const phpCallback = (s: string) =>
  /^\s*(?:array\s*\(|\[)\s*(?:\$this|__CLASS__|(?:self|static|[\w\\]+)::class|['"][\w\\]+['"])\s*,\s*['"](\w+)['"]/.exec(s)?.[1] ??
  /^\s*['"](?:[\w\\]+::)?(\w+)['"]/.exec(s)?.[1] ?? null;

const PHP_TERM = /\s*(?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\$]|\\.)*)"|(?:self|static|[A-Za-z_\\][\w\\]*)::([A-Za-z_]\w*)|\$this->(\w+)|\$(\w+))\s*/y;
// `= 'literal'` or `= "literal"` (no interpolation) after a name
const PHP_LIT = String.raw`\s*=\s*(?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\$]|\\.)*)")`;
const unquote = (m: RegExpExecArray | null | undefined) => (m ? (m[1] ?? m[2]).replace(/\\(['"\\])/g, "$1") : null);

/**
 * The PHP string expression at `pos` in `src`: literals, class constants, properties and variables joined with `.`, the names looked up
 * as literal assignments in the same file (`php`; a variable: its last assignment before `at`). value null = something not resolvable.
 */
export function phpStringAt(src: string, pos: number, php: string, at: number): { value: string | null; end: number } {
  let value: string | null = "";
  for (;;) {
    PHP_TERM.lastIndex = pos;
    const m = PHP_TERM.exec(src);
    if (!m) return { value: null, end: pos };
    pos = PHP_TERM.lastIndex;
    let v: string | null;
    if (m[1] !== undefined || m[2] !== undefined) v = unquote(m);
    else if (m[3]) v = unquote(new RegExp(`\\bconst\\s+(?:\\w+\\s+)?${m[3]}${PHP_LIT}`).exec(php));
    else if (m[4]) v = unquote(new RegExp(`(?:(?:public|protected|private|var|static)\\s+(?:static\\s+)?(?:\\??\\w+\\s+)?\\$|\\$this->)${m[4]}${PHP_LIT}`).exec(php));
    else v = unquote([...php.slice(0, at).matchAll(new RegExp(`\\$${m[5]}${PHP_LIT}\\s*;`, "g"))].pop());
    value = value !== null && v !== null ? value + v : null;
    if (src[pos] !== ".") return { value, end: pos };
    pos++;
  }
}

const REST_VERBS: Record<string, string[]> = { READABLE: ["GET"], CREATABLE: ["POST"], EDITABLE: ["POST", "PUT", "PATCH"], DELETABLE: ["DELETE"] };
/** 'methods' => 'GET' | 'GET, POST' | array('GET', 'POST') | WP_REST_Server::READABLE ...; null = any (ALLMETHODS, unknown) */
const restVerbs = (s: string) => {
  const v = (s.match(/\b(?:GET|POST|PUT|PATCH|DELETE|READABLE|CREATABLE|EDITABLE|DELETABLE)\b/g) ?? []).flatMap((w) => REST_VERBS[w] ?? [w]);
  return v.length ? v : null;
};

interface Ci { app: string; root: string }
type LaravelEntry = LaravelRoute & { ref: FileRef; uses: Map<string, string>; fileNs: string | null };
type PhpEntry = PhpRoute & { ref: FileRef; file: string };
interface PhpTable { routes: PhpEntry[]; subs: { prefix: string; path: string }[] }
interface Hit { ref: FileRef; line: number; symbol: string }
interface WpHooks { ajax: Map<string, Hit>; rest: { rx: RegExp; eps: { verbs: string[] | null; hit: Hit }[] }[] }

export class Resolver {
  private lines = new Map<string, string[] | null>();
  private routes = new Map<string, [string, string][]>();
  private laravelRoutes = new Map<string, LaravelEntry[]>();
  private psr4s = new Map<string, [string, string[]][]>();
  private cis = new Map<string, Ci | null>();
  private wp = new Map<string, WpHooks>();
  private phpRouters = new Map<string, PhpTable>();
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

  private async routesFor(app: string) {
    if (!this.routes.has(app)) {
      const ref = this.f(`${app}/config/routes.php`, "f");
      this.routes.set(app, ref ? parseRoutes((await this.env.read(ref)) ?? "") : []);
    }
    return this.routes.get(app)!;
  }

  /**
   * CI3 behind this front controller: system/ and application/ next to it (read nothing), else where its `$system_path` and
   * `$application_folder` point (production layout: index.php alone in public/, the rest one level up). null = not CodeIgniter.
   */
  private async ci(front: string): Promise<Ci | null> {
    if (this.cis.has(front)) return this.cis.get(front)!;
    const dir = posix.dirname(front);
    let r: Ci | null = null;
    if (this.f(`${dir}/system/core/CodeIgniter.php`, "f")) r = { app: `${dir}/application`, root: dir };
    else {
      const ref = this.f(front, "f");
      const php = ref?.storedPath ? (await this.env.read(ref)) ?? "" : "";
      const sys = ciFolder(php, "system_path", [dir]).find((d) => this.f(`${d}/core/CodeIgniter.php`, "f"));
      const app = sys && (ciFolder(php, "application_folder", [dir, sys]).find((d) => this.f(d, "d")) ?? (this.f(`${dir}/application`, "d") ? `${dir}/application` : undefined));
      if (app) r = { app, root: posix.dirname(app) };
    }
    this.cis.set(front, r);
    return r;
  }

  private async controller(ref: FileRef, p: string, method: string): Promise<Resolved> {
    const cls = posix.basename(p, ".php");
    return { fileId: ref.id, line: await this.methodLine(ref, method), symbol: `${cls}::${method}`, method: "route" };
  }

  /** CI3 (+ HMVC modules): routes.php, then module controllers (modules/ next to application/, and application/modules/), then application/controllers/[subdir/] */
  private async route(ci: Ci, rem: string[]): Promise<Resolved | null> {
    const mapped = applyRoutes(await this.routesFor(ci.app), rem.join("/"));
    const segs = (mapped ?? rem.join("/")).split("/").filter(Boolean);
    if (!segs.length) return null;
    const ctl = (dir: string, name: string) => variants(name).map((v) => `${dir}/${v}.php`).find((p) => this.f(p, "f"));
    for (const mdir of [`${ci.root}/modules`, `${ci.app}/modules`]) {
      const cdir = `${mdir}/${segs[0]}/controllers`;
      const a = segs[1] && ctl(cdir, segs[1]); // module/controller/method
      if (a) return this.controller(this.f(a)!, a, segs[2] ?? "index");
      const b = ctl(cdir, segs[0]); // module/method, controller named like the module
      if (b) return this.controller(this.f(b)!, b, segs[1] ?? "index");
    }
    let dir = `${ci.app}/controllers`;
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

  /** file of a class: composer's autoload_psr4.php (app and vendor), else App\ -> app/ */
  private async classFile(root: string, fqcn: string): Promise<string | null> {
    if (!this.psr4s.has(root)) {
      const ref = this.f(`${root}/vendor/composer/autoload_psr4.php`, "f");
      this.psr4s.set(root, ref ? parsePsr4((await this.env.read(ref)) ?? "", root) : []);
    }
    const rel = (ns: string) => fqcn.slice(ns.length).replace(/\\/g, "/") + ".php";
    for (const [ns, dirs] of this.psr4s.get(root)!) {
      if (!fqcn.startsWith(ns)) continue;
      const p = dirs.map((d) => posix.join(d, rel(ns))).find((x) => this.f(x, "f"));
      if (p) return p;
    }
    const app = `${root}/app/${rel("App\\")}`;
    return fqcn.startsWith("App\\") && this.f(app, "f") ? app : null;
  }

  /** a route's controller as FQCN: App\..., a `use` import, an existing FQCN, else relative to the group namespace (or the file's) */
  private async fqcn(root: string, r: LaravelEntry): Promise<string> {
    const c = r.ctl!;
    if (c.startsWith("App\\")) return c;
    const [first, ...rest] = c.split("\\");
    const u = r.uses.get(first);
    if (u) return [u, ...rest].join("\\");
    if (rest.length && (await this.classFile(root, c))) return c;
    return r.ns ? `${r.ns}\\${c}` : r.fileNs ? `${r.fileNs}\\${c}` : c;
  }

  /** `function method(` in the class, else in a trait it uses (laravel/ui's AuthenticatesUsers & co); line null when neither has it */
  private async methodIn(root: string, ref: FileRef, method: string): Promise<{ ref: FileRef; line: number | null }> {
    const line = await this.methodLine(ref, method);
    const ls = line ? null : await this.fileLines(ref);
    if (!ls) return { ref, line };
    const { uses, ns } = phpImports(ls.join("\n"));
    for (const t of classTraits(ls)) {
      const [first, ...rest] = t.replace(/^\\/, "").split("\\");
      const full = t.startsWith("\\") ? t.slice(1) : uses.has(first) ? [uses.get(first)!, ...rest].join("\\") : ns ? `${ns}\\${t}` : t;
      const p = await this.classFile(root, full);
      const tref = p ? this.f(p, "f") : undefined;
      const tl = tref ? await this.methodLine(tref, method) : null;
      if (tl) return { ref: tref!, line: tl };
    }
    return { ref, line: null };
  }

  /** config('file.key') of the app: the literal value of `'key' => ...` in config/<file>.php (shortcut: last key segment only, first match) */
  private async laravelConfig(root: string): Promise<(key: string) => string | null> {
    const files = new Map<string, string>();
    for (const [p, ref] of this.env.index) {
      const x = p.startsWith(`${root}/config/`) && /^([\w-]+)\.php$/.exec(p.slice(root.length + 8));
      if (x && ref.type === "f") files.set(x[1], (await this.env.read(ref)) ?? "");
    }
    return (key) => {
      const [file, ...rest] = key.split(".");
      const php = files.get(file);
      const k = rest.pop();
      if (!php || !k) return null;
      const x = new RegExp(String.raw`^\s*(['"])${k.replace(/[^\w-]/g, "")}\1\s*=>\s*(.+?)\s*,?\s*(?://.*)?$`, "m").exec(php);
      return x ? val(x[2]) : null;
    };
  }

  /**
   * The app's route table in registration order: routes of package service providers first (inline Route:: calls and their
   * loadRoutesFrom files: Fortify, Jetstream, Livewire, Sanctum, ...; they register while providers boot), then routes/web.php and api.php.
   */
  private async laravelTable(root: string): Promise<LaravelEntry[]> {
    const cached = this.laravelRoutes.get(root);
    if (cached) return cached;
    const list: LaravelEntry[] = [];
    const keys = new Map<string, number>();
    const add = (rs: LaravelRoute[], ref: FileRef, php: string) => {
      const { uses, ns } = phpImports(php);
      for (const r of rs) addRoute(list, keys, { ...r, ref, uses, fileNs: ns });
    };
    const text = async (p: string) => { const ref = this.f(p, "f"); const php = ref && (await this.env.read(ref)); return php ? { ref: ref!, php } : null; };
    const pk = await text(`${root}/bootstrap/cache/packages.php`);
    if (pk) {
      const config = await this.laravelConfig(root);
      const providers = packageProviders(pk.php, (await text(`${root}/config/app.php`))?.php ?? "");
      for (const cls of providers) {
        const p = await this.classFile(root, cls);
        const src = p && (await text(p));
        if (!src) continue;
        const { routes, includes } = parseLaravelRoutes(src.php, { config, dir: posix.dirname(p!) });
        add(routes, src.ref, src.php);
        for (const inc of includes) {
          const f = await text(inc.path);
          if (f) add(parseLaravelRoutes(f.php, { prefix: inc.prefix, ns: inc.ns, config, dir: posix.dirname(inc.path) }).routes, f.ref, f.php);
        }
      }
    }
    for (const [file, prefix] of [["web.php", ""], ["api.php", "api"]]) {
      const f = await text(`${root}/routes/${file}`);
      // relative controller names resolve against the default controller namespace (also what 'Admin\C@m' strings mean)
      if (f) add(parseLaravelRoutes(f.php, { prefix, ns: "App\\Http\\Controllers", dir: `${root}/routes` }).routes, f.ref, f.php);
    }
    this.laravelRoutes.set(root, list);
    return list;
  }

  private async laravelTarget(root: string, r: LaravelEntry): Promise<Resolved> {
    if (!r.ctl) return { fileId: r.ref.id, line: r.line, symbol: r.action ?? "closure", method: "route" };
    const full = await this.fqcn(root, r);
    const symbol = `${full.split("\\").pop()}::${r.action}`;
    const p = await this.classFile(root, full);
    const ref = p ? this.f(p, "f") : undefined;
    if (!ref) return { fileId: r.ref.id, line: r.line, symbol, method: "route" }; // controller not acquired: the route line is still the best evidence
    const m = await this.methodIn(root, ref, r.action!);
    return { fileId: m.ref.id, line: m.line, symbol, method: "route" };
  }

  private async laravel(root: string, method: string, segs: string[]): Promise<Resolved | null> {
    const list = await this.laravelTable(root);
    const uri = segs.join("/");
    const r = matchLaravel(list, method, uri);
    if (r) return this.laravelTarget(root, r);
    if (method.toUpperCase() !== "POST") return null;
    // HTML forms send PUT/PATCH/DELETE as POST + _method, which the access log does not show
    const alts = [...new Map((["PUT", "PATCH", "DELETE"].map((v) => matchLaravel(list, v, uri)).filter(Boolean) as LaravelEntry[]).map((x) => [`${x.ctl}@${x.action}`, x])).values()];
    if (alts.length === 1) return this.laravelTarget(root, alts[0]);
    if (!alts.length) return null;
    // update or destroy: the access log cannot tell, so the route line with both names
    const names = await Promise.all(alts.map(async (x) => (x.ctl ? `${(await this.fqcn(root, x)).split("\\").pop()}::${x.action}` : x.action ?? "closure")));
    const cls = names.map((n) => n.split("::")[0]);
    const symbol = cls.every((c) => c === cls[0]) && names[0].includes("::") ? `${cls[0]}::${names.map((n) => n.split("::")[1]).join("|")}` : names.join("|");
    return { fileId: alts[0].ref.id, line: alts[0].line, symbol, method: "route" };
  }

  /**
   * wp_ajax_* and register_rest_route registrations under wp-content, scanned once per WordPress root. A route's namespace and path may
   * span lines and be built from literals, class constants, properties and variables of the same file (phpStringAt); each endpoint of
   * a route keeps its 'methods' so a request picks the callback for its verb.
   * shortcut: a name defined in another file (a parent class's $namespace) is not followed, and core's /wp/v2 (wp-includes) is not
   * scanned; those requests fall back to guess index.php.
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
        const a = /add_action\s*\(\s*['"]wp_ajax_(?:nopriv_)?([\w-]+)['"]\s*,(.*)$/.exec(ls[i]);
        if (a && !h.ajax.has(a[1])) {
          const name = phpCallback(a[2]);
          h.ajax.set(a[1], { ref, line: await this.defLine(ref, name, i + 1), symbol: name ?? `wp_ajax_${a[1]}` });
        }
      }
      const lineAt = (off: number) => php.slice(0, off).split("\n").length;
      const calls = [...php.matchAll(/\bregister_rest_route\s*\(/g)].map((m) => [m.index!, m.index! + m[0].length]);
      for (const [k, [start, args]] of calls.entries()) {
        const ns = phpStringAt(php, args, php, start);
        if (ns.value === null || php[ns.end] !== ",") continue;
        const rt = phpStringAt(php, ns.end + 1, php, start);
        if (rt.value === null || ns.value.length > 100 || rt.value.length > 200) continue;
        const nsv = ns.value.replace(/^\/+|\/+$/g, "");
        const route = "/" + rt.value.replace(/^\/+/, "");
        let rx: RegExp;
        try { rx = new RegExp(`^/${nsv}${route.replace(/\(\?P</g, "(?<")}/?$`); } catch { continue; }
        // the rest of this call: up to the next register_rest_route in the file
        const end = Math.min(calls[k + 1]?.[0] ?? php.length, rt.end + 8000);
        const body = php.slice(rt.end, end);
        // each key's value: the rest of its line up to the next `=>` (both keys may share a line)
        const keys = [...body.matchAll(/['"](callback|methods)['"]\s*=>/g)].map((m) => {
          const from = m.index! + m[0].length;
          return { key: m[1], at: m.index!, val: body.slice(from, (body.indexOf("\n", from) + 1 || body.length + 1) - 1).split("=>")[0] };
        });
        const eps: WpHooks["rest"][number]["eps"] = [];
        for (const [j, c] of keys.entries()) {
          if (c.key !== "callback") continue;
          // its 'methods': the one since the previous callback, else the next one before the next callback
          const prev = keys.slice(0, j).reverse().find((x) => x.key === "callback" || x.key === "methods");
          const next = keys.slice(j + 1).find((x) => x.key === "callback" || x.key === "methods");
          const m = prev?.key === "methods" ? prev : next?.key === "methods" ? next : undefined;
          const name = phpCallback(c.val);
          const line = lineAt(rt.end + c.at);
          eps.push({ verbs: m ? restVerbs(m.val) : null, hit: { ref, line: await this.defLine(ref, name, line), symbol: name ?? `${nsv}${route}` } });
        }
        if (!eps.length) eps.push({ verbs: null, hit: { ref, line: lineAt(start), symbol: `${nsv}${route}` } });
        h.rest.push({ rx, eps });
      }
    }
    return h;
  }

  /** admin-ajax.php?action=X -> its wp_ajax_X callback; /wp-json/<route> or ?rest_route=<route> -> the register_rest_route callback for the verb */
  private async wordpress(root: string, segs: string[], key: string, method: string): Promise<Resolved | null> {
    const p = segs.join("/");
    if (p === "wp-admin/admin-ajax.php" && key) {
      const h = (await this.wpHooks(root)).ajax.get(percentDecode(key));
      return h ? this.hit(h) : null;
    }
    const route = segs[0] === "wp-json" ? "/" + segs.slice(1).join("/") : key && (p === "" || p === "index.php") ? "/" + percentDecode(key).replace(/^\/+/, "") : null;
    if (!route || route.length > 256) return null;
    const eps = (await this.wpHooks(root)).rest.filter((x) => x.rx.test(route)).flatMap((x) => x.eps);
    const verb = method.toUpperCase() === "HEAD" ? "GET" : method.toUpperCase();
    const ep = eps.find((e) => !e.verbs || e.verbs.includes(verb)) ?? eps[0]; // no verb match (OPTIONS, unknown): the first endpoint
    return ep ? this.hit(ep.hit) : null;
  }

  /** custom PHP front controller route table (front file + prefix-guarded require/include sub-routers), scanned once per front file */
  private async phpTable(front: string): Promise<PhpTable> {
    const cached = this.phpRouters.get(front);
    if (cached) return cached;
    const routes: PhpEntry[] = [];
    const subs: { prefix: string; path: string }[] = [];
    const seen = new Set<string>();
    const load = async (file: string, prefix: string, depth: number) => {
      if (depth > 4 || seen.has(`${prefix}|${file}`)) return;
      seen.add(`${prefix}|${file}`);
      const ref = this.f(file, "f");
      const php = ref?.storedPath ? await this.env.read(ref) : null;
      if (!ref || !php) return;
      const parsed = parsePhpRouter(php, posix.dirname(file), prefix);
      for (const r of parsed.routes) routes.push({ ...r, ref, file });
      for (const inc of parsed.includes) {
        if (this.f(inc.path, "f")) {
          subs.push({ prefix: inc.prefix, path: inc.path });
          await load(inc.path, inc.prefix, depth + 1);
        }
      }
    };
    await load(front, "", 0);
    // longest sub-router prefix first so nested prefixes win for `guess` fallback
    subs.sort((a, b) => b.prefix.length - a.prefix.length);
    const table: PhpTable = { routes, subs };
    this.phpRouters.set(front, table);
    return table;
  }

  private async phpRoute(front: string, method: string, segs: string[]): Promise<Resolved | null> {
    const { routes } = await this.phpTable(front);
    const hit = matchPhpRoute(routes, method, "/" + segs.join("/"));
    return hit ? { fileId: hit.ref.id, line: hit.line, symbol: posix.basename(hit.file), method: "route" } : null;
  }

  private async phpGuess(front: string, segs: string[]): Promise<Resolved> {
    const reqPath = "/" + segs.join("/");
    const { subs } = await this.phpTable(front);
    const sub = subs.find((s) => reqPath === s.prefix || reqPath.startsWith(s.prefix + "/"));
    return this.guess(sub ? sub.path : front);
  }

  /**
   * null = nothing to say about this request. `method` is the HTTP method (Laravel/custom PHP route by verb); `key` is the WordPress
   * dispatch key from the query string: `action` for admin-ajax.php, else `rest_route` (see ROUTE_KEY).
   */
  async resolve(vhost: Vhost, rawPath: string, req: { method?: string; key?: string } = {}): Promise<Resolved | null> {
    const n = normalizeUrlPath(rawPath);
    if (!n || (!vhost.documentRoot && !vhost.frontController)) return null;
    let base = vhost.documentRoot;
    let segs = n.segs;
    for (const a of vhost.aliases) { // Alias /url /dir
      const au = a.url.replace(/\/$/, "").split("/").filter(Boolean);
      if (au.length && au.every((s, i) => segs[i] === s)) { base = a.path.replace(/\/$/, ""); segs = segs.slice(au.length); break; }
    }
    const at = (parts: string[]) => (base ? (parts.length ? `${base}/${parts.join("/")}` : base) : "");
    // shortcut: WordPress and Laravel are only recognised at the docroot (Laravel: its parent), not in a subdirectory or behind an Alias
    const wp = base && this.f(`${base}/wp-includes/version.php`, "f") ? base : null;
    const lv = base ? this.laravelRoot(base) : null;
    const customFront = !wp && !lv && vhost.frontController && this.f(vhost.frontController, "f") ? vhost.frontController : null;
    const front = ((wp || lv) && base && this.f(`${base}/index.php`, "f") ? `${base}/index.php` : null) ?? customFront;

    if (wp) {
      const r = await this.wordpress(wp, segs, req.key ?? "", req.method ?? "");
      if (r) return r;
    }
    const direct = base ? this.f(at(segs)) : undefined;
    if (direct?.type === "f") return this.exact(at(segs));
    // a trailing slash on a path that does not exist is a directory hint only without a front controller (WordPress /2025/12/post/)
    if (direct?.type === "d" || (n.dir && !front) || !segs.length) {
      if (lv && !segs.length) { const r = await this.laravel(lv, req.method ?? "", []); if (r) return r; }
      // CI3 at the docroot: / runs default_controller
      const ci = !segs.length && base && this.f(`${base}/index.php`, "f") ? await this.ci(`${base}/index.php`) : null;
      if (ci) { const r = await this.route(ci, []); if (r) return r; }
      if (!ci && customFront && !segs.length) { const r = await this.phpRoute(customFront, req.method ?? "", []); if (r) return r; }
      if (base) for (const name of vhost.directoryIndex) if (this.f(at([...segs, name]), "f")) return this.exact(at([...segs, name]));
      return !ci && customFront && !segs.length ? this.guess(customFront) : null;
    }

    // PATH_INFO: the longest prefix ending in .php that exists is the script
    if (base) {
      for (let i = segs.length - 1; i >= 0; i--) {
        if (!/\.php$/i.test(segs[i])) continue;
        const script = at(segs.slice(0, i + 1));
        if (this.f(script, "f")) {
          if (lv && script === front) return (await this.laravel(lv, req.method ?? "", segs.slice(i + 1))) ?? this.guess(script);
          const ci = await this.ci(script);
          if (!ci) return this.exact(script); // some other script handling PATH_INFO
          return (await this.route(ci, segs.slice(i + 1))) ?? this.guess(script);
        }
      }
    }

    if (lv) {
      const r = await this.laravel(lv, req.method ?? "", segs);
      if (r) return r;
    }
    const ci = !wp && !lv && base && this.f(`${base}/index.php`, "f") ? await this.ci(`${base}/index.php`) : null;
    if (!ci && customFront) {
      const r = await this.phpRoute(customFront, req.method ?? "", segs);
      if (r) return r;
    }
    const last = segs[segs.length - 1];
    if (/\.[A-Za-z0-9]{1,8}$/.test(last)) return { fileId: null, line: null, symbol: last, method: "missing" }; // only counts for 2xx, see the join
    // shortcut: extension-less paths in a docroot with a CI3 index.php are routed as if .htaccess rewrote them to index.php; `?c=x&m=y` style CI URLs are not handled
    if (ci) return this.route(ci, segs);
    if (!ci && customFront) return this.phpGuess(customFront, segs);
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
  clearIncidentCache(incidentId);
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
