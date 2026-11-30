import path from "node:path";

/**
 * Laravel route registrations read from PHP source text (evidence: parsed, never executed): routes/web.php + api.php and the service
 * providers of installed packages with the files they pass to loadRoutesFrom. A light scanner, not a PHP parser: comments and string
 * contents are masked, then every `Route::...` statement chain is read call by call, group closures recursively.
 * shortcut: `$router->get(...)` (Lumen / Laravel 5.2), routes required from other files, grouped `use A\{B, C}` imports and non-literal
 * URIs are not followed; those requests stay `guess`.
 */

export interface LaravelRoute {
  verbs: string[]; // [] = any
  uri: string; // group prefixes applied, no leading or trailing slash
  line: number;
  ctl: string | null; // as written (short, relative to `ns`, or FQCN); null = closure, view or redirect
  action: string | null; // method; "view" / "redirect" for those, null for a closure
  ns: string | null; // controller namespace in effect (relative class names resolve against it)
}
export interface RouteInclude { path: string; prefix: string; ns: string | null }
export interface ParseOpts {
  prefix?: string;
  ns?: string | null;
  /** value of config('file.key') when the evidence has it as a literal */
  config?: (key: string) => string | null;
  /** __DIR__ of the file, for loadRoutesFrom(__DIR__ . '/../routes/x.php') */
  dir?: string;
}
interface Ctx { prefix: string; ns: string | null; ctl: string | null }

const GET = ["GET", "HEAD"];
const VERBS: Record<string, string[]> = { get: GET, post: ["POST"], put: ["PUT"], patch: ["PATCH"], delete: ["DELETE"], options: ["OPTIONS"], any: [] };
// Route::resource in Laravel's registration order (create before show, so /x/create is not taken for {id})
const RESOURCE: [string, string[], string][] = [
  ["index", GET, ""], ["create", GET, "/create"], ["store", ["POST"], ""], ["show", GET, "/{id}"],
  ["edit", GET, "/{id}/edit"], ["update", ["PUT", "PATCH"], "/{id}"], ["destroy", ["DELETE"], "/{id}"],
];
const API_ACTIONS = new Set(["index", "store", "show", "update", "destroy"]);
// laravel/ui Auth::routes(): [option ('' = always), verbs, uri, controller (relative to the namespace), action]
const AUTH: [string, string[], string, string, string][] = [
  ["", GET, "login", "LoginController", "showLoginForm"], ["", ["POST"], "login", "LoginController", "login"], ["", ["POST"], "logout", "LoginController", "logout"],
  ["register", GET, "register", "RegisterController", "showRegistrationForm"], ["register", ["POST"], "register", "RegisterController", "register"],
  ["reset", GET, "password/reset", "ForgotPasswordController", "showLinkRequestForm"], ["reset", ["POST"], "password/email", "ForgotPasswordController", "sendResetLinkEmail"],
  ["reset", GET, "password/reset/{token}", "ResetPasswordController", "showResetForm"], ["reset", ["POST"], "password/reset", "ResetPasswordController", "reset"],
  ["confirm", GET, "password/confirm", "ConfirmPasswordController", "showConfirmForm"], ["confirm", ["POST"], "password/confirm", "ConfirmPasswordController", "confirm"],
  ["verify", GET, "email/verify", "VerificationController", "show"], ["verify", GET, "email/verify/{id}/{hash}", "VerificationController", "verify"],
  ["verify", ["POST"], "email/resend", "VerificationController", "resend"],
];

/** same length as `php`, newlines kept: comments become spaces, string contents `_` (quotes stay), so brackets and `;` are code only */
export function mask(php: string): string {
  const o = php.split("");
  const n = php.length;
  const blank = (a: number, b: number, ch: string) => { for (let k = a; k < b; k++) if (o[k] !== "\n") o[k] = ch; };
  let i = 0;
  while (i < n) {
    const c = php[i], d = php[i + 1];
    if ((c === "/" && d === "/") || (c === "#" && d !== "[")) { const e = php.indexOf("\n", i); const end = e < 0 ? n : e; blank(i, end, " "); i = end; continue; }
    if (c === "/" && d === "*") { const e = php.indexOf("*/", i + 2); const end = e < 0 ? n : e + 2; blank(i, end, " "); i = end; continue; }
    if (c === "'" || c === '"') {
      let j = i + 1;
      while (j < n && php[j] !== c) j += php[j] === "\\" ? 2 : 1;
      blank(i + 1, Math.min(j, n), "_");
      i = j + 1;
      continue;
    }
    i++;
  }
  return o.join("");
}

const OPEN = "([{", CLOSE = ")]}";
/** index of the bracket that closes m[at], or -1 */
function close(m: string, at: number): number {
  let depth = 0;
  for (let k = at; k < m.length; k++) {
    if (OPEN.includes(m[k])) depth++;
    else if (CLOSE.includes(m[k]) && --depth === 0) return k;
  }
  return -1;
}
/** [start, end) of each top-level comma-separated part of m[s, e) */
function split(m: string, s: number, e: number, sep = ","): [number, number][] {
  const out: [number, number][] = [];
  let depth = 0, a = s;
  for (let k = s; k < e; k++) {
    if (OPEN.includes(m[k])) depth++;
    else if (CLOSE.includes(m[k])) depth--;
    else if (depth === 0 && m[k] === sep) { out.push([a, k]); a = k + 1; }
  }
  if (m.slice(a, e).trim()) out.push([a, e]);
  return out;
}

const SQ = /^\s*'((?:[^'\\]|\\.)*)'\s*$/s, DQ = /^\s*"((?:[^"\\]|\\.)*)"\s*$/s;
/** a PHP string literal, `RoutePath::for('name', X)`, `config('a.b', default)` or `env('X', default)`; null when not literal */
export function val(t: string, config?: (key: string) => string | null): string | null {
  let x;
  if ((x = SQ.exec(t))) return x[1].replace(/\\(['\\])/g, "$1");
  if ((x = DQ.exec(t))) return x[1].includes("$") ? null : x[1].replace(/\\(["\\])/g, "$1");
  if ((x = /^\s*\\?(?:[\w\\]*\\)?RoutePath::for\s*\(\s*(['"])[^'"]*\1\s*,([\s\S]*)\)\s*$/.exec(t))) return val(x[2], config);
  if ((x = /^\s*config\s*\(\s*(['"])([\w.-]+)\1\s*(?:,([\s\S]*))?\)\s*$/.exec(t))) return config?.(x[2]) ?? (x[3] !== undefined ? val(x[3], config) : null);
  if ((x = /^\s*env\s*\(\s*(['"])[\w.-]+\1\s*,([\s\S]*)\)\s*$/.exec(t))) return val(x[2], config);
  return null;
}

const join = (...p: string[]) => p.map((s) => s.replace(/^\/+|\/+$/g, "")).filter(Boolean).join("/");
const joinNs = (outer: string | null, inner: string | null) => (!inner ? outer : inner.startsWith("\\") ? inner.slice(1) : outer ? `${outer}\\${inner}` : inner);
const unslash = (s: string) => s.replace(/\\\\/g, "\\").replace(/^\\/, "");
/** `X::class` or a class name string */
function cls(t: string | undefined): string | null {
  if (t === undefined) return null;
  const x = /^\s*(\\?[\w\\]+)::class\s*$/.exec(t);
  if (x) return unslash(x[1]);
  const s = val(t);
  return s && /^[\w\\]+$/.test(s) ? unslash(s) : null;
}

/** the handler argument: [C::class, 'm'], 'C@m', C::class (invokable), C::class . '@m', 'm' inside a controller group, ['uses' => 'C@m'], or a closure */
function handler(t: string, groupCtl: string | null): { ctl: string | null; action: string | null } {
  let x;
  if ((x = /^\s*\[\s*(\\?[\w\\]+)::class\s*,\s*['"](\w+)['"]/.exec(t))) return { ctl: unslash(x[1]), action: x[2] };
  if ((x = /^\s*\[\s*['"](\\?[\w\\]+)['"]\s*,\s*['"](\w+)['"]/.exec(t))) return { ctl: unslash(x[1]), action: x[2] };
  if ((x = /^\s*(\\?[\w\\]+)::class\s*\.\s*['"]@(\w+)['"]/.exec(t))) return { ctl: unslash(x[1]), action: x[2] };
  if ((x = /^\s*(\\?[\w\\]+)::class\s*$/.exec(t))) return { ctl: unslash(x[1]), action: "__invoke" };
  if ((x = /^\s*['"](\\?[\w\\]+)@(\w+)['"]\s*$/.exec(t))) return { ctl: unslash(x[1]), action: x[2] };
  if (groupCtl && (x = /^\s*['"](\w+)['"]\s*$/.exec(t))) return { ctl: groupCtl, action: x[1] };
  if ((x = /['"]uses['"]\s*=>\s*['"](\\?[\w\\]+)@(\w+)['"]/.exec(t))) return { ctl: unslash(x[1]), action: x[2] };
  return { ctl: null, action: null };
}

/** routes and loadRoutesFrom() targets of one PHP file, in registration order */
export function parseLaravelRoutes(php: string, opts: ParseOpts = {}): { routes: LaravelRoute[]; includes: RouteInclude[] } {
  const m = mask(php);
  const nl: number[] = [];
  for (let i = 0; i < php.length; i++) if (php[i] === "\n") nl.push(i);
  const lineAt = (pos: number) => { let lo = 0, hi = nl.length; while (lo < hi) { const mid = (lo + hi) >> 1; if (nl[mid] < pos) lo = mid + 1; else hi = mid; } return lo + 1; };
  const facades = new Set(["route"]);
  for (const x of php.matchAll(/^\s*use\s+\\?Illuminate\\Support\\Facades\\Route\s+as\s+(\w+)\s*;/gim)) facades.add(x[1].toLowerCase());
  const routes: LaravelRoute[] = [];
  const includes: RouteInclude[] = [];
  const text = ([a, b]: [number, number]) => php.slice(a, b);
  const v = (t: string | undefined) => (t === undefined ? null : val(t, opts.config));

  /** `key => value` entries of the array literal in m[s, e) */
  const entries = (s: number, e: number) => {
    const out = new Map<string, [number, number]>();
    const o = m.slice(s, e).search(/\[|\barray\s*\(/);
    if (o < 0) return out;
    const open = m.indexOf(m[s + o] === "[" ? "[" : "(", s + o);
    const end = close(m, open);
    if (end < 0 || end > e) return out;
    for (const [a, b] of split(m, open + 1, end)) {
      const arrow = m.slice(a, b).indexOf("=>");
      const k = arrow < 0 ? null : val(php.slice(a, a + arrow));
      if (k !== null) out.set(k, [a + arrow + 2, b]);
    }
    return out;
  };
  /** __DIR__ . '/x' . config('y') . '.php' */
  const concat = (s: number, e: number) => {
    const parts = split(m, s, e, ".").map((r) => {
      const t = text(r).trim();
      return /^(?:__DIR__|dirname\s*\(\s*__FILE__\s*\))$/.test(t) ? (opts.dir ?? null) : v(t);
    });
    return parts.some((p) => p === null) ? null : path.posix.normalize(parts.join(""));
  };
  /** names listed in an only()/except() argument or option */
  const names = (t: string | undefined) => new Set([...(t ?? "").matchAll(/['"](\w+)['"]/g)].map((x) => x[1]));

  const chain = (calls: { name: string; s: number; e: number; pos: number }[], ctx: Ctx) => {
    const c = { ...ctx };
    let res: LaravelRoute[] = []; // resource routes of this statement, for ->only() / ->except()
    const emit = (verbs: string[], uri: string, h: { ctl: string | null; action: string | null }, line: number) => {
      const r = { verbs, uri: join(c.prefix, uri), line, ctl: h.ctl, action: h.action, ns: c.ns };
      routes.push(r);
      return r;
    };
    const resource = (name: string, ctl: string, line: number, api: boolean, opt: Map<string, [number, number]>) => {
      const parts = name.split(".");
      const base = parts.map((p, i) => (i < parts.length - 1 ? `${p}/{${p}}` : p)).join("/");
      const only = opt.has("only") ? names(text(opt.get("only")!)) : null;
      const except = opt.has("except") ? names(text(opt.get("except")!)) : new Set<string>();
      for (const [action, verbs, suffix] of RESOURCE) {
        if ((api && !API_ACTIONS.has(action)) || (only && !only.has(action)) || except.has(action)) continue;
        res.push(emit(verbs, base + suffix, { ctl, action }, line));
      }
    };
    const drop = (keep: (action: string) => boolean) => {
      for (const r of res) if (!keep(r.action!)) routes.splice(routes.indexOf(r), 1);
      res = res.filter((r) => keep(r.action!));
    };
    for (const k of calls) {
      const rs = split(m, k.s, k.e);
      const a = rs.map(text);
      const line = lineAt(k.pos);
      switch (k.name) {
        case "prefix": c.prefix = join(c.prefix, v(a[0]) ?? ""); break;
        case "namespace": c.ns = joinNs(c.ns, v(a[0])); break;
        case "controller": c.ctl = cls(a[0]) ?? c.ctl; break;
        case "group":
          for (const r of rs) {
            const t = text(r).trimStart();
            if (t.startsWith("[") || /^array\s*\(/i.test(t)) {
              const at = entries(r[0], r[1]);
              if (at.has("prefix")) c.prefix = join(c.prefix, v(text(at.get("prefix")!)) ?? "");
              if (at.has("namespace")) c.ns = joinNs(c.ns, v(text(at.get("namespace")!)));
              if (at.has("controller")) c.ctl = cls(text(at.get("controller")!)) ?? c.ctl;
            } else if (/\b(?:function|fn)\b/.test(m.slice(r[0], r[1]))) {
              const open = m.indexOf("{", r[0]);
              const end = open >= 0 && open < r[1] ? close(m, open) : -1;
              if (end > 0) scan(open + 1, end, c);
              else scan(r[0], r[1], c); // fn () => Route::get(...)
            }
          }
          break;
        case "match": {
          const verbs = [...names(a[0])].map((x) => x.toUpperCase());
          if (verbs.includes("GET") && !verbs.includes("HEAD")) verbs.push("HEAD");
          const u = v(a[1]);
          if (u !== null) emit(verbs, u, handler(a[2] ?? "", c.ctl), line);
          break;
        }
        case "view": { const u = v(a[0]); if (u !== null) emit(GET, u, { ctl: null, action: "view" }, line); break; }
        case "redirect": case "permanentredirect": { const u = v(a[0]); if (u !== null) emit([], u, { ctl: null, action: "redirect" }, line); break; }
        case "resource": case "apiresource": {
          const name = v(a[0]), ctl = cls(a[1]);
          if (name && ctl) resource(name, ctl, line, k.name === "apiresource", rs[2] ? entries(rs[2][0], rs[2][1]) : new Map());
          break;
        }
        case "resources": case "apiresources":
          if (rs[0]) for (const [name, r] of entries(rs[0][0], rs[0][1])) { const ctl = cls(text(r)); if (ctl) resource(name, ctl, line, k.name === "apiresources", new Map()); }
          break;
        case "only": { const n = names(a[0]); drop((x) => n.has(x)); break; }
        case "except": { const n = names(a[0]); drop((x) => !n.has(x)); break; }
        case "routes": case "auth": { // Auth::routes([...]) / Route::auth([...])
          const t = a[0] ?? "";
          const on = (o: string) => (o === "verify" ? new RegExp(`['"]verify['"]\\s*=>\\s*true`).test(t) : !new RegExp(`['"]${o}['"]\\s*=>\\s*false`).test(t));
          for (const [o, verbs, uri, ctl, action] of AUTH) if (!o || on(o)) emit(verbs, uri, { ctl: `Auth\\${ctl}`, action }, line);
          break;
        }
        default: {
          const verbs = VERBS[k.name];
          const u = verbs && v(a[0]);
          if (verbs && u !== null && u !== undefined) emit(verbs, u, handler(a[1] ?? "", c.ctl), line);
        }
      }
    }
  };

  const scan = (s: number, e: number, ctx: Ctx) => {
    const re = /\b(\w+)\s*::\s*(\w+)\s*\(|\$this\s*->\s*loadRoutesFrom\s*\(/g;
    re.lastIndex = s;
    for (let x; (x = re.exec(m)) && x.index < e;) {
      const open = x.index + x[0].length - 1;
      const end = close(m, open);
      if (end < 0 || end > e) break;
      if (!x[1]) { // $this->loadRoutesFrom(...)
        const p = concat(open + 1, end);
        if (p) includes.push({ path: p, prefix: ctx.prefix, ns: ctx.ns });
        re.lastIndex = end + 1;
        continue;
      }
      const head = x[1].toLowerCase(), first = x[2].toLowerCase();
      if (!facades.has(head) && !(head === "auth" && first === "routes")) { re.lastIndex = x.index + x[0].length; continue; }
      // the statement chain: Route::a(...)->b(...)->c(...)
      const calls = [{ name: first, s: open + 1, e: end, pos: x.index + x[0].lastIndexOf(x[2]) }];
      let j = end + 1;
      for (;;) {
        const y = /^\s*->\s*(\w+)\s*\(/.exec(m.slice(j, Math.min(e, j + 400)));
        if (!y) break;
        const o = j + y[0].length - 1;
        const cl = close(m, o);
        if (cl < 0 || cl > e) break;
        calls.push({ name: y[1].toLowerCase(), s: o + 1, e: cl, pos: j + y[0].lastIndexOf(y[1]) });
        j = cl + 1;
      }
      chain(calls, ctx);
      re.lastIndex = j;
    }
  };
  scan(0, m.length, { prefix: join(opts.prefix ?? ""), ns: opts.ns ?? null, ctl: null });
  return { routes, includes };
}

/** Laravel keeps one route per verbs + URI: a later registration replaces the earlier one in its place (RouteCollection) */
export function addRoute<T extends LaravelRoute>(list: T[], keys: Map<string, number>, r: T) {
  const k = `${r.verbs.join(",")} ${r.uri}`;
  const i = keys.get(k);
  if (i === undefined) { keys.set(k, list.length); list.push(r); } else list[i] = r;
}

/** first route (registration order) whose verb and pattern match; `{x}` = one segment, `{x?}` = optional segment */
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

/** service providers: auto-discovered ones from bootstrap/cache/packages.php, plus non-App, non-framework ones listed in config/app.php */
export function packageProviders(packagesPhp: string, appConfigPhp: string): string[] {
  const out = [...packagesPhp.matchAll(/\d+\s*=>\s*'((?:[^'\\]|\\.)*)'/g)].map((x) => unslash(x[1])); // aliases have string keys
  for (const x of mask(appConfigPhp).matchAll(/(\\?[\w\\]+ServiceProvider)::class/g)) if (!/^\\?(App|Illuminate)\\/.test(x[1])) out.push(unslash(x[1]));
  return [...new Set(out.filter((p) => /^[\w\\]+$/.test(p)))];
}

/** vendor/composer/autoload_psr4.php: [namespace prefix, dirs], longest prefix first */
export function parsePsr4(php: string, root: string): [string, string[]][] {
  const out: [string, string[]][] = [];
  for (const x of php.matchAll(/^\s*'((?:[^'\\]|\\.)*)'\s*=>\s*array\s*\((.*)\)\s*,?\s*$/gm)) {
    const dirs = [...x[2].matchAll(/\$(vendorDir|baseDir)\s*\.\s*'([^']*)'/g)].map((d) => path.posix.normalize(`${d[1] === "vendorDir" ? `${root}/vendor` : root}${d[2]}`));
    out.push([x[1].replace(/\\\\/g, "\\"), dirs]);
  }
  return out.sort((a, b) => b[0].length - a[0].length);
}

/** `use` imports (alias -> FQCN) and the namespace of a PHP file; `use` inside a class body is a trait, not an import */
export function phpImports(php: string): { uses: Map<string, string>; ns: string | null } {
  const body = php.search(/^\s*(?:(?:abstract|final|readonly)\s+)*(?:class|trait|interface|enum)\s+\w+/m);
  const head = body < 0 ? php : php.slice(0, body);
  const uses = new Map([...head.matchAll(/^\s*use\s+\\?([\w\\]+?)(?:\s+as\s+(\w+))?\s*;/gm)].map((x) => [x[2] ?? x[1].split("\\").pop()!, x[1]]));
  return { uses, ns: /^\s*namespace\s+([\w\\]+)\s*;/m.exec(php)?.[1] ?? null };
}

/** traits a class body uses: `use A, B;` after the class line */
export function classTraits(lines: string[]): string[] {
  const at = lines.findIndex((l) => /^\s*(?:(?:abstract|final|readonly)\s+)*class\s+\w+/.test(l));
  if (at < 0) return [];
  const out: string[] = [];
  for (const l of lines.slice(at + 1)) {
    const x = /^\s*use\s+(\\?[\w\\]+(?:\s*,\s*\\?[\w\\]+)*)\s*[;{]/.exec(l);
    if (x) out.push(...x[1].split(",").map((s) => s.trim()));
  }
  return out;
}
