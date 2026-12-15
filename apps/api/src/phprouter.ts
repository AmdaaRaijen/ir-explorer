import path from "node:path";
import { mask } from "./laravel.js";

/**
 * Custom / native PHP front-controller route scanner (evidence: parsed, never executed).
 * Covers the common hand-rolled PHP router idioms:
 *   - prefix sub-router dispatch: `if (str_starts_with($uri, '/api/')) { require __DIR__ . '/src/api.php'; }`
 *   - literal path checks: `if ($path === '/login' && $method === 'POST')`, `switch ($path) { case '/x': ... }`
 *   - regex path checks: `if (preg_match('#^/users/(\d+)$#', $path, $m))` (including inner `if ($method === '...')` blocks)
 *   - route-map arrays indexed by a request variable: `$routes = ['/login' => ...]; if (isset($routes[$uri])) ...`
 * shortcut: dynamic path expressions, controller method dispatch inside custom routers, and non-literal require paths are not
 * followed; unmatched paths on a configured front controller fall back to `guess` on the sub-router or front controller.
 */

export interface PhpRoute {
  verbs: string[]; // [] = any
  path: string | null; // normalized literal path starting with "/", or null for regex
  rx: RegExp | null;
  line: number;
}

export interface PhpSubRouter {
  prefix: string; // normalized non-root prefix, e.g. "/api"
  path: string; // resolved absolute path of the included PHP file
  line: number;
}

const posix = path.posix;
const OPEN = "([{", CLOSE = ")]}";
const HTTP_VERBS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]);
const DELIMS = new Set(["#", "/", "~", "@", "%", "!"]);
const VAR_OR_SRV = String.raw`(?:\$[A-Za-z_]\w*(?!\s*\[)|\$_SERVER\s*\[\s*['"](?:REQUEST_URI|PATH_INFO)['"]\s*\])`;
const METHOD_VAR = String.raw`(?:\$[A-Za-z_]\w*(?!\s*\[)|\$_SERVER\s*\[\s*['"]REQUEST_METHOD['"]\s*\])`;

function close(m: string, at: number): number {
  let depth = 0;
  for (let k = at; k < m.length; k++) {
    if (OPEN.includes(m[k])) depth++;
    else if (CLOSE.includes(m[k]) && --depth === 0) return k;
  }
  return -1;
}

function splitTop(m: string, s: number, e: number, sep = ","): [number, number][] {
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

function normPath(p: string): string {
  const s = "/" + p.replace(/^\/+|\/+$/g, "").replace(/\/{2,}/g, "/");
  return s === "/" ? "/" : s;
}

function withPrefix(p: string, prefix: string): string {
  const np = normPath(p);
  if (!prefix) return np;
  if (np === "/") return prefix;
  if (np === prefix || np.startsWith(prefix + "/")) return np;
  return prefix + np;
}

function withPrefixRx(pattern: string, prefix: string): string {
  if (!prefix) return pattern;
  const esc = prefix.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  if (pattern.startsWith("^" + prefix + "/") || pattern.startsWith("^" + esc + "/") || pattern === "^" + prefix + "$" || pattern === "^" + esc + "$") return pattern;
  return "^" + esc + pattern.slice(1);
}

function unquotePhp(quote: string, body: string): string | null {
  if (quote === '"') {
    if (/(?<!\\)\$/.test(body)) return null;
    return body.replace(/\\(["\\])/g, "$1");
  }
  return body.replace(/\\(['\\])/g, "$1");
}

/** resolve a simple PHP include path expression (`__DIR__ . '/src/api.php'`, `dirname(__DIR__) . '/x.php'`, literal) */
export function resolvePhpPath(expr: string, dir: string): string | null {
  const clean = expr.trim().replace(/^\(([\s\S]*)\)$/, "$1").trim();
  const parts = clean.split(/\s*\.\s*(?=(?:__DIR__|dirname|['"]))/).map((raw) => {
    const p = raw.trim();
    if (/^(?:__DIR__|dirname\s*\(\s*__FILE__\s*\))$/.test(p)) return dir;
    if (/^dirname\s*\(\s*__DIR__\s*\)$/.test(p)) return posix.dirname(dir);
    const m = /^(['"])([\s\S]*)\1$/.exec(p);
    return m ? unquotePhp(m[1], m[2]) : null;
  });
  if (!parts.length || parts.some((p) => p === null)) return null;
  const joined = parts.join("");
  if (!joined) return null;
  return posix.normalize(joined.startsWith("/") ? joined : posix.join(dir, joined));
}

function extractVerbs(cond: string): string[] {
  const found = new Set<string>();
  const add = (v: string) => {
    const u = v.toUpperCase();
    if (!HTTP_VERBS.has(u)) return;
    found.add(u);
    if (u === "GET") found.add("HEAD");
  };
  for (const m of cond.matchAll(new RegExp(`${METHOD_VAR}\\s*===?\\s*['"]([A-Za-z]+)['"]`, "g"))) add(m[1]);
  for (const m of cond.matchAll(new RegExp(`['"]([A-Za-z]+)['"]\\s*===?\\s*${METHOD_VAR}`, "g"))) add(m[1]);
  for (const m of cond.matchAll(new RegExp(`in_array\\s*\\(\\s*${METHOD_VAR}\\s*,\\s*(?:\\[([^\\]]+)\\]|array\\s*\\(([^)]+)\\))`, "g"))) {
    for (const w of (m[1] ?? m[2]).matchAll(/['"]([A-Za-z]+)['"]/g)) add(w[1]);
  }
  return [...found];
}

function extractLiteralPaths(cond: string): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  const push = (p: string) => { if (!seen.has(p)) { seen.add(p); out.push(p); } };
  for (const m of cond.matchAll(new RegExp(`${VAR_OR_SRV}\\s*===?\\s*(['"])(\\/[^'"\\\\$\\s]*)\\1`, "g"))) push(m[2]);
  for (const m of cond.matchAll(new RegExp(`(['"])(\\/[^'"\\\\$\\s]*)\\1\\s*===?\\s*${VAR_OR_SRV}`, "g"))) push(m[2]);
  return out;
}

function extractPrefix(cond: string): string | null {
  const pats = [
    new RegExp(`\\bstr_starts_with\\s*\\(\\s*${VAR_OR_SRV}\\s*,\\s*(['"])(\\/[^'"\\\\$\\s]+)\\1\\s*\\)`),
    new RegExp(`\\bstrpos\\s*\\(\\s*${VAR_OR_SRV}\\s*,\\s*(['"])(\\/[^'"\\\\$\\s]+)\\1\\s*\\)\\s*===?\\s*0\\b`),
    new RegExp(`\\b0\\s*===?\\s*strpos\\s*\\(\\s*${VAR_OR_SRV}\\s*,\\s*(['"])(\\/[^'"\\\\$\\s]+)\\1\\s*\\)`),
    new RegExp(`\\bpreg_match\\s*\\(\\s*(['"])([#/~@])\\^(\\/[\\w-]+)(?:\\(\\?:\\/\\|\\$\\)|\\/)\\2[a-z]*\\1\\s*,\\s*${VAR_OR_SRV}`),
  ];
  for (const re of pats) {
    const m = re.exec(cond);
    const raw = m ? (m[3] ?? m[2]) : null;
    if (raw) {
      const p = normPath(raw);
      if (p !== "/") return p;
    }
  }
  return null;
}

function extractPregPath(cond: string): { pattern: string; flags: string } | null {
  const m = new RegExp(`\\bpreg_match\\s*\\(\\s*(['"])([^\\r\\n]+?)\\1\\s*,\\s*${VAR_OR_SRV}`).exec(cond);
  if (!m) return null;
  const lit = unquotePhp(m[1], m[2]);
  if (!lit || lit.length < 4 || !DELIMS.has(lit[0])) return null;
  const last = lit.lastIndexOf(lit[0]);
  if (last <= 1) return null;
  const pattern = lit.slice(1, last);
  const flags = lit.slice(last + 1);
  if (!pattern.startsWith("^/") || pattern.length > 200 || !/^[a-zA-Z]*$/.test(flags)) return null;
  return { pattern, flags };
}

function skipWs(s: string, i: number, end: number): number {
  while (i < end && /\s/.test(s[i])) i++;
  return i;
}

function makeLineAt(php: string) {
  const starts = [0];
  for (let i = 0; i < php.length; i++) if (php[i] === "\n") starts.push(i + 1);
  return (off: number) => {
    let lo = 0, hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= off) lo = mid; else hi = mid - 1;
    }
    return lo + 1;
  };
}

/** scan top-level `if ($method === '...')` branches inside a preg_match route body */
function scanMethodBranches(masked: string, php: string, start: number, end: number, rx: RegExp, lineAt: (o: number) => number, out: PhpRoute[]) {
  let i = start;
  while (i < end) {
    const m = /\b(?:else\s*if|elseif|if)\s*\(/g;
    m.lastIndex = i;
    const hit = m.exec(masked);
    if (!hit || hit.index >= end) break;
    const open = hit.index + hit[0].length - 1;
    const cl = close(masked, open);
    if (cl < 0 || cl >= end) break;
    const cond = php.slice(open + 1, cl);
    const verbs = extractVerbs(cond);
    if (verbs.length && !extractLiteralPaths(cond).length && !extractPregPath(cond)) {
      out.push({ verbs, path: null, rx, line: lineAt(hit.index) });
    }
    const next = skipWs(masked, cl + 1, end);
    if (masked[next] === "{") {
      const bcl = close(masked, next);
      i = bcl > next && bcl < end ? bcl + 1 : next + 1;
    } else i = cl + 1;
  }
}

export function parsePhpRouter(php: string, dir: string, prefix = ""): { routes: PhpRoute[]; includes: PhpSubRouter[] } {
  const masked = mask(php);
  const lineAt = makeLineAt(php);
  const routes: PhpRoute[] = [];
  const includes: PhpSubRouter[] = [];
  const normPref = prefix ? normPath(prefix) : "";
  const effPref = normPref === "/" ? "" : normPref;

  // 1. Route-map arrays (`$routes = ['/login' => ...]`) that are indexed with a variable elsewhere in the file
  const arrRe = /\$([A-Za-z_]\w*)\s*=\s*(?:\[|array\s*\()/g;
  for (let m; (m = arrRe.exec(masked));) {
    const name = m[1];
    const open = m.index + m[0].length - 1;
    const cl = close(masked, open);
    if (cl < 0) continue;
    const indexed = new RegExp(`\\$${name}\\s*\\[\\s*\\$|\\barray_key_exists\\s*\\([^,]+,\\s*\\$${name}\\b`).test(masked);
    if (!indexed) continue;
    for (const [a, b] of splitTop(masked, open + 1, cl)) {
      const entry = php.slice(a, b);
      const km = /^(\s*)(['"])(\/[^'"\\$\s]*)\2\s*=>/.exec(entry);
      if (!km) continue;
      routes.push({ verbs: [], path: withPrefix(km[3], effPref), rx: null, line: lineAt(a + km[1].length) });
    }
  }

  // 2. Top-level / statement scan: if / elseif (prefix require, preg_match, literal paths) and switch / case
  const kwRe = /\b(?:elseif|if|switch)\s*\(/g;
  for (let i = 0; i < masked.length;) {
    kwRe.lastIndex = i;
    const hit = kwRe.exec(masked);
    if (!hit) break;
    const kw = hit[0].startsWith("switch") ? "switch" : "if";
    const open = hit.index + hit[0].length - 1;
    const cl = close(masked, open);
    if (cl < 0) { i = open + 1; continue; }
    const next = skipWs(masked, cl + 1, masked.length);
    const bodyClose = masked[next] === "{" ? close(masked, next) : -1;

    if (kw === "switch") {
      if (bodyClose > next) {
        // scan top-level `case '/...':` inside switch body
        let depth = 0;
        const caseRe = /\bcase\s+(['"])(\/[^'"\\$\s]*)\1\s*:/g;
        for (let k = next + 1; k < bodyClose; k++) {
          if (masked[k] === "{") depth++;
          else if (masked[k] === "}") depth--;
          else if (depth === 0 && masked.startsWith("case", k)) {
            caseRe.lastIndex = k;
            const cm = caseRe.exec(php);
            if (cm && cm.index === k) {
              routes.push({ verbs: [], path: withPrefix(cm[2], effPref), rx: null, line: lineAt(k) });
            }
          }
        }
        i = bodyClose + 1;
      } else i = cl + 1;
      continue;
    }

    const cond = php.slice(open + 1, cl);
    const body = bodyClose > next ? php.slice(next + 1, bodyClose) : "";

    // 2a. Sub-router prefix dispatch (`if (str_starts_with($uri, '/api/')) { require __DIR__ . '/src/api.php'; }`)
    const subPref = extractPrefix(cond);
    if (subPref && body) {
      const req = /\b(?:require_once|require|include_once|include)(?:\s+|\s*(?=\())([^;]+);/.exec(body);
      const target = req ? resolvePhpPath(req[1], dir) : null;
      if (target && /\.php$/i.test(target)) {
        includes.push({ prefix: withPrefix(subPref, effPref), path: target, line: lineAt(next + 1 + req!.index) });
        i = bodyClose + 1;
        continue;
      }
    }

    // 2b. Regex route (`if (preg_match('#^/users/(\d+)$#', $path, $m))`)
    const preg = extractPregPath(cond);
    if (preg) {
      const pat = withPrefixRx(preg.pattern, effPref);
      let rx: RegExp | null = null;
      try { rx = new RegExp(pat, preg.flags.includes("i") ? "i" : ""); } catch { rx = null; }
      if (rx) {
        const verbs = extractVerbs(cond);
        if (!verbs.length && bodyClose > next) {
          scanMethodBranches(masked, php, next + 1, bodyClose, rx, lineAt, routes);
        }
        routes.push({ verbs, path: null, rx, line: lineAt(hit.index) });
      }
      i = bodyClose > next ? bodyClose + 1 : cl + 1;
      continue;
    }

    // 2c. Literal path comparison (`if ($path === '/auth/login' && $method === 'POST')`)
    const paths = extractLiteralPaths(cond);
    if (paths.length) {
      const verbs = extractVerbs(cond);
      for (const p of paths) routes.push({ verbs, path: withPrefix(p, effPref), rx: null, line: lineAt(hit.index) });
      i = bodyClose > next ? bodyClose + 1 : cl + 1;
      continue;
    }

    i = cl + 1;
  }

  return { routes, includes };
}

/** match (method, normalizedPath) against parsed PHP routes: literal routes first, then regex routes */
export function matchPhpRoute<T extends PhpRoute>(routes: T[], method: string, reqPath: string): T | null {
  const verb = method.toUpperCase();
  const norm = normPath(reqPath);
  const verbOk = (r: T) => !r.verbs.length || !verb || r.verbs.includes(verb);
  for (const r of routes) if (r.path !== null && r.path === norm && verbOk(r)) return r;
  if (norm.length > 256) return null;
  for (const r of routes) if (r.rx && verbOk(r) && r.rx.test(norm)) return r;
  return null;
}
