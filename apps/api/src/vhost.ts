import path from "node:path";
import { hid } from "./db.js";

// Apache: RHEL layout (/etc/httpd/conf/httpd.conf) and Debian/Ubuntu layout (/etc/apache2/apache2.conf, sites-enabled symlinks, envvars).
// nginx: /etc/nginx/nginx.conf, see parseNginx.
// shortcut: Alias/DirectoryIndex are not inherited from the global config into vhosts (only a global DirectoryIndex is); add inheritance if real configs rely on it.

export interface Vhost {
  id: string;
  serverName: string;
  serverAliases: string[];
  documentRoot: string | null;
  accessLogs: string[]; // resolved against ServerRoot, symlinks not followed yet
  errorLog: string | null;
  aliases: { url: string; path: string }[];
  directoryIndex: string[];
  frontController?: string | null; // nginx location / fastcgi_param SCRIPT_FILENAME or try_files PHP fallback
  confFile: string;
  confLine: number;
  isDefault: boolean;
}

/** what the parser may see of a host's files: every known path (any acquisition) with its type and symlink target, plus a content reader */
export interface HostFs {
  files: Map<string, { type: string; linkTarget: string | null }>;
  read(p: string): Promise<string | null>;
}

const posix = path.posix;
const DEFAULT_INDEX = ["index.php", "index.html"];
const SKIP_SECTIONS = new Set(["directory", "directorymatch", "files", "filesmatch", "location", "locationmatch", "proxy", "proxymatch"]);

/** comment lines dropped, `\` continuations joined; each logical line keeps the number of its first physical line */
export function logicalLines(text: string): { no: number; text: string }[] {
  const out: { no: number; text: string }[] = [];
  let buf: { no: number; text: string } | null = null;
  text.split(/\r?\n/).forEach((raw, i) => {
    const t = raw.trim();
    if (!buf && (t === "" || t.startsWith("#"))) return;
    const cont = t.endsWith("\\");
    const piece = cont ? t.slice(0, -1).trimEnd() : t;
    buf = buf ? { no: buf.no, text: buf.text + " " + piece } : { no: i + 1, text: piece };
    if (!cont) { out.push(buf); buf = null; }
  });
  if (buf) out.push(buf);
  return out;
}

export const splitArgs = (s: string) => [...s.matchAll(/"([^"]*)"|'([^']*)'|(\S+)/g)].map((m) => m[1] ?? m[2] ?? m[3]);

function globToRegExp(g: string) {
  let re = "";
  for (let i = 0; i < g.length; i++) {
    const c = g[i];
    if (c === "*") re += "[^/]*";
    else if (c === "?") re += "[^/]";
    else if (c === "[") { const j = g.indexOf("]", i); if (j > i) { re += g.slice(i, j + 1); i = j; } else re += "\\["; }
    else re += c.replace(/[.+^${}()|\\]/g, "\\$&");
  }
  return new RegExp(`^${re}$`);
}

/** the file a path stands for: itself, or the target of its symlink chain (Debian's sites-enabled/x.conf -> ../sites-available/x.conf); null if none */
function realFile(p: string, files: HostFs["files"]): string | null {
  for (let n = 0; n < 10; n++) {
    const e = files.get(p);
    if (e?.type === "f") return p;
    if (e?.type !== "l" || !e.linkTarget) return null;
    p = posix.normalize(posix.isAbsolute(e.linkTarget) ? e.linkTarget : posix.join(posix.dirname(p), e.linkTarget));
  }
  return null;
}

/** Include / IncludeOptional target: a file, a directory (everything below it) or a glob, sorted like Apache does (by the included name; symlinks followed) */
function expandInclude(pattern: string, serverRoot: string, files: HostFs["files"]): string[] {
  const abs = posix.normalize(posix.isAbsolute(pattern) ? pattern : posix.join(serverRoot, pattern));
  let hits: string[];
  if (/[*?[]/.test(abs)) {
    const re = globToRegExp(abs);
    hits = [...files.keys()].filter((p) => re.test(p));
  } else if (realFile(abs, files)) hits = [abs];
  else hits = [...files.keys()].filter((p) => p.startsWith(abs.replace(/\/$/, "") + "/"));
  return hits.sort().map((p) => realFile(p, files)).filter((p): p is string => p !== null);
}

/** `export NAME=value` lines of Debian's /etc/apache2/envvars (APACHE_LOG_DIR, ...); $X / ${X} expanded from earlier exports, unknown ones (SUFFIX) empty */
export function parseEnvvars(text: string): Map<string, string> {
  const vars = new Map<string, string>();
  for (const m of text.matchAll(/^\s*export\s+([A-Za-z_]\w*)=(.*)$/gm)) {
    const v = m[2].trim().replace(/^(["'])(.*)\1$/, "$2");
    vars.set(m[1], v.replace(/\$\{?([A-Za-z_]\w*)\}?/g, (_, n) => vars.get(n) ?? ""));
  }
  return vars;
}

function resolveLogArg(arg: string, serverRoot: string): string | null {
  if (!arg || arg.startsWith("|") || arg.startsWith("syslog")) return null; // piped loggers and syslog have no file
  return posix.normalize(posix.isAbsolute(arg) ? arg : posix.join(serverRoot, arg));
}

const STARTS = ["/etc/httpd/conf/httpd.conf", "/etc/apache2/apache2.conf"];

/**
 * Parse the active Apache config of one host: httpd.conf (RHEL) or apache2.conf (Debian/Ubuntu) and what it includes.
 * Backups that are not included are never read. ${VAR} is replaced from Define and, on Debian, /etc/apache2/envvars.
 */
export async function parseVhosts(hostId: string, fs: HostFs, start = STARTS.find((p) => realFile(p, fs.files)) ?? STARTS[0]): Promise<Vhost[]> {
  const vhosts: Vhost[] = [];
  const global: Vhost = {
    id: "", serverName: "(default)", serverAliases: [], documentRoot: null, accessLogs: [], errorLog: null, aliases: [],
    directoryIndex: [], confFile: start, confLine: 0, isDefault: true,
  };
  let serverRoot = start.startsWith("/etc/apache2/") ? "/etc/apache2" : "/etc/httpd";
  let globalSeen = false;
  const vars = start.startsWith("/etc/apache2/") ? parseEnvvars((await fs.read("/etc/apache2/envvars")) ?? "") : new Map<string, string>();

  async function walk(file: string, depth: number, seen: Set<string>) {
    if (depth > 16 || seen.has(file)) return;
    seen.add(file);
    const text = await fs.read(file);
    if (text === null) return;
    let cur: Vhost | null = null;
    let skip = 0;
    for (const { no, text: raw } of logicalLines(text)) {
      const line = raw.replace(/\$\{([A-Za-z_]\w*)\}/g, (all, n) => vars.get(n) ?? all);
      const tag = /^<\s*(\/?)\s*([A-Za-z]+)\s*(.*?)>$/.exec(line);
      if (tag) {
        const name = tag[2].toLowerCase();
        if (name === "virtualhost") {
          if (tag[1]) cur = null;
          else {
            const addr = splitArgs(tag[3])[0] ?? "*";
            cur = { id: "", serverName: addr, serverAliases: [], documentRoot: null, accessLogs: [], errorLog: null, aliases: [], directoryIndex: [], confFile: file, confLine: no, isDefault: false };
            vhosts.push(cur);
          }
        } else if (SKIP_SECTIONS.has(name)) skip += tag[1] ? -1 : 1;
        continue;
      }
      if (skip > 0) continue;
      const m = /^(\S+)\s*(.*)$/.exec(line);
      if (!m) continue;
      const d = m[1].toLowerCase();
      const args = splitArgs(m[2]);
      const target = cur ?? global;
      if (d === "serverroot" && args[0]) serverRoot = posix.normalize(args[0]);
      else if (d === "define" && args[0]) vars.set(args[0], args[1] ?? "");
      else if ((d === "include" || d === "includeoptional") && args[0]) {
        for (const f of expandInclude(args[0], serverRoot, fs.files)) await walk(f, depth + 1, new Set(seen));
      } else if (d === "servername" && cur && args[0]) cur.serverName = args[0];
      else if (d === "serveralias" && cur) cur.serverAliases.push(...args);
      else if (d === "documentroot" && args[0]) {
        target.documentRoot = posix.normalize(args[0]).replace(/(.)\/$/, "$1");
        if (!cur) { global.confFile = file; global.confLine = no; globalSeen = true; }
      } else if (d === "customlog" && args[0]) {
        const p = resolveLogArg(args[0], serverRoot);
        if (p) target.accessLogs.push(p);
      } else if (d === "errorlog" && args[0]) target.errorLog = resolveLogArg(args[0], serverRoot);
      else if (d === "alias" && args.length >= 2) target.aliases.push({ url: args[0], path: posix.normalize(args[1]) });
      else if (d === "directoryindex") target.directoryIndex = args;
    }
  }
  await walk(start, 0, new Set());

  const inherited = global.directoryIndex.length ? global.directoryIndex : DEFAULT_INDEX;
  for (const v of vhosts) {
    if (!v.directoryIndex.length) v.directoryIndex = inherited;
    v.id = hid(hostId, v.confFile, v.confLine);
  }
  if (globalSeen || global.accessLogs.length) {
    global.directoryIndex = inherited;
    global.id = hid(hostId, global.confFile, "default");
    vhosts.push(global);
  }
  return vhosts;
}

/** nginx config tokens: words (quotes removed), ";", "{", "}", each with its line; `#` at the start of a token comments out the rest of the line */
export function nginxTokens(text: string): { t: string; line: number }[] {
  const out: { t: string; line: number }[] = [];
  let line = 1;
  for (let i = 0; i < text.length;) {
    const c = text[i];
    if (c === "\n") { line++; i++; }
    else if (/\s/.test(c)) i++;
    else if (c === "#") { while (i < text.length && text[i] !== "\n") i++; }
    else if (c === ";" || c === "{" || c === "}") { out.push({ t: c, line }); i++; }
    else if (c === '"' || c === "'") {
      const at = line;
      let s = "";
      let j = i + 1;
      for (; j < text.length && text[j] !== c; j++) {
        if (text[j] === "\\" && j + 1 < text.length) j++;
        if (text[j] === "\n") line++;
        s += text[j];
      }
      out.push({ t: s, line: at });
      i = j + 1;
    } else {
      let j = i;
      while (j < text.length && !/[\s;{}]/.test(text[j])) j++;
      out.push({ t: text.slice(i, j), line });
      i = j;
    }
  }
  return out;
}

/**
 * Parse the active nginx config of one host: nginx.conf and what it includes (sites-enabled symlinks followed), one Vhost per
 * `server {}` inside `http {}`: server_name, root (a `location /` root wins over the server's), access_log / error_log / index
 * (inherited from `http {}`, else nginx's defaults), prefix locations with alias or root as aliases.
 * shortcut: regex locations, `if`, variables in root and `set` are ignored; servers that share one access_log (the inherited
 * http-level one, whose default format has no host) all match it and the first one in config order wins. Upgrade when real hosts need it.
 */
export async function parseNginx(hostId: string, fs: HostFs, start = "/etc/nginx/nginx.conf"): Promise<Vhost[]> {
  if (!realFile(start, fs.files)) return [];
  const prefix = posix.dirname(start);
  type Frame = { name: string; args: string[]; v?: Vhost };
  type Own = { logs: boolean; index: boolean; locRoot: boolean; scriptFront: string | null; tryFront: string | null };
  const vhosts: Vhost[] = [];
  const own = new Map<Vhost, Own>();
  const http: { logs: string[] | null; index: string[] | null } = { logs: null, index: null };
  const stack: Frame[] = [];

  const directive = async (d: string, args: string[], depth: number) => {
    const top = stack[stack.length - 1];
    if (d === "include" && args[0]) {
      for (const f of expandInclude(args[0], prefix, fs.files)) await walk(f, depth + 1);
      return;
    }
    const log = (a: string[]) => (a[0] === "off" ? [] : [resolveLogArg(a[0] ?? "", prefix)].filter((p): p is string => p !== null));
    if (top?.name === "http") {
      if (d === "access_log") http.logs = [...(http.logs ?? []), ...log(args)];
      else if (d === "index") http.index = args;
      return;
    }
    const v = top?.v;
    if (!v) return;
    const o = own.get(v)!;
    if (top.name === "server") {
      if (d === "server_name") { v.serverName = args[0] ?? "_"; v.serverAliases.push(...args.slice(1)); }
      else if (d === "root" && args[0] && !o.locRoot) v.documentRoot = posix.normalize(args[0]).replace(/(.)\/$/, "$1");
      else if (d === "access_log") { v.accessLogs.push(...log(args)); o.logs = true; }
      else if (d === "error_log" && args[0]) v.errorLog = resolveLogArg(args[0], prefix);
      else if (d === "index") { v.directoryIndex = args; o.index = true; }
    } else if (top.name === "location") {
      // prefix locations only: `location /x`, `location ^~ /x`, `location = /x`; regex ones (~, ~*) cannot be mapped to a directory
      const uri = top.args.length === 1 ? top.args[0] : ["^~", "="].includes(top.args[0]) ? top.args[1] : null;
      if (!uri || !uri.startsWith("/")) return;
      if ((d === "root" || d === "alias") && args[0]) {
        const dir = posix.normalize(args[0]).replace(/(.)\/$/, "$1");
        if (uri === "/" && d === "root") { v.documentRoot = dir; o.locRoot = true; }
        else v.aliases.push({ url: uri, path: d === "alias" ? dir : posix.join(dir, uri) });
      } else if (uri === "/" && d === "fastcgi_param" && args[0] === "SCRIPT_FILENAME" && args[1]) {
        // literal absolute path or $document_root/<file>; dynamic vars ($request_filename, $fastcgi_script_name) are not a fixed front controller
        if (args[1].startsWith("/") && !args[1].includes("$")) o.scriptFront = posix.normalize(args[1]);
        else {
          const m = /^\$document_root(\/[^$]+)$/.exec(args[1]);
          if (m) o.scriptFront = `$docroot${m[1]}`;
        }
      } else if (uri === "/" && d === "try_files" && args.length >= 2) {
        const last = args[args.length - 1].split("?")[0];
        if (last.startsWith("/") && !last.includes("$") && /\.php$/i.test(last)) o.tryFront = last;
      }
    }
  };

  async function walk(file: string, depth: number) {
    if (depth > 16) return;
    const text = await fs.read(file);
    if (text === null) return;
    let words: { t: string; line: number }[] = [];
    for (const tok of nginxTokens(text)) {
      if (tok.t === ";") {
        if (words.length) await directive(words[0].t, words.slice(1).map((w) => w.t), depth);
        words = [];
      } else if (tok.t === "{") {
        const name = words[0]?.t ?? "";
        const parent = stack[stack.length - 1];
        const frame: Frame = { name, args: words.slice(1).map((w) => w.t), v: parent?.v };
        if (name === "server" && parent?.name === "http") {
          const v: Vhost = { id: "", serverName: "_", serverAliases: [], documentRoot: null, accessLogs: [], errorLog: null, aliases: [], directoryIndex: [], frontController: null, confFile: file, confLine: words[0].line, isDefault: false };
          vhosts.push(v);
          own.set(v, { logs: false, index: false, locRoot: false, scriptFront: null, tryFront: null });
          frame.v = v;
        }
        stack.push(frame);
        words = [];
      } else if (tok.t === "}") {
        stack.pop();
        words = [];
      } else words.push(tok);
    }
  }
  await walk(start, 0);

  // http-level values apply to every server that does not set its own, whatever their order in the file
  for (const v of vhosts) {
    const o = own.get(v)!;
    if (!o.logs) v.accessLogs = http.logs ?? ["/var/log/nginx/access.log"];
    if (!o.index) v.directoryIndex = http.index ?? ["index.html"];
    const rawFront = o.scriptFront ?? (o.tryFront ? `$docroot${o.tryFront}` : null);
    if (rawFront) {
      v.frontController = rawFront.startsWith("$docroot")
        ? (v.documentRoot ? posix.normalize(posix.join(v.documentRoot, rawFront.slice("$docroot".length))) : null)
        : rawFront;
    }
    v.id = hid(hostId, v.confFile, v.confLine);
  }
  return vhosts;
}

/** follow symlinks from the listing (path -> target); /etc/httpd/logs falls back to the RHEL default when the listing does not have it */
export function followSymlinks(p: string, links: Map<string, string>): string {
  for (let n = 0; n < 10; n++) {
    const parts = p.split("/");
    let changed = false;
    for (let i = 2; i <= parts.length; i++) {
      const prefix = parts.slice(0, i).join("/");
      const t = links.get(prefix);
      if (t !== undefined) {
        const abs = posix.isAbsolute(t) ? t : posix.join(posix.dirname(prefix), t);
        p = posix.normalize([abs, ...parts.slice(i)].join("/"));
        changed = true;
        break;
      }
    }
    if (!changed) break;
  }
  return p.startsWith("/etc/httpd/logs/") ? "/var/log/httpd/" + p.slice("/etc/httpd/logs/".length) : p;
}

/** dir + base name of a log with symlinks followed and rotation suffixes (.gz, -YYYYMMDD, .N) removed */
export function logKey(p: string, links: Map<string, string>): string {
  const real = followSymlinks(posix.normalize(p), links);
  const base = posix.basename(real).replace(/\.gz$/, "").replace(/-\d{8}$/, "").replace(/\.\d+$/, "");
  return posix.join(posix.dirname(real), base);
}

/** the vhost whose CustomLog / access_log is this log file; otherwise Apache's default vhost (global DocumentRoot), never for an nginx log; otherwise none */
export function vhostForLog(logPath: string, vhosts: Vhost[], links: Map<string, string>): Vhost | null {
  const key = logKey(logPath, links);
  const hit = vhosts.find((v) => !v.isDefault && v.accessLogs.some((l) => logKey(l, links) === key));
  return hit ?? (key.startsWith("/var/log/nginx/") ? null : vhosts.find((v) => v.isDefault) ?? null);
}
