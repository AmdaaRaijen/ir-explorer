import path from "node:path";
import { hid } from "./db.js";

// shortcut: Apache only. nginx (server { ... access_log ...; root ...; }) is not parsed; add a second parser here when a nginx host shows up.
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

/** Include / IncludeOptional target: a file, a directory (everything below it) or a glob, sorted like Apache does */
function expandInclude(pattern: string, serverRoot: string, files: HostFs["files"]): string[] {
  const abs = posix.normalize(posix.isAbsolute(pattern) ? pattern : posix.join(serverRoot, pattern));
  const isFile = (p: string) => files.get(p)?.type === "f";
  let hits: string[];
  if (/[*?[]/.test(abs)) {
    const re = globToRegExp(abs);
    hits = [...files.keys()].filter((p) => isFile(p) && re.test(p));
  } else if (isFile(abs)) hits = [abs];
  else hits = [...files.keys()].filter((p) => isFile(p) && p.startsWith(abs.replace(/\/$/, "") + "/"));
  return hits.sort();
}

function resolveLogArg(arg: string, serverRoot: string): string | null {
  if (!arg || arg.startsWith("|") || arg.startsWith("syslog")) return null; // piped loggers and syslog have no file
  return posix.normalize(posix.isAbsolute(arg) ? arg : posix.join(serverRoot, arg));
}

/** Parse the active Apache config of one host: httpd.conf and what it includes. Backups that are not included are never read. */
export async function parseVhosts(hostId: string, fs: HostFs, start = "/etc/httpd/conf/httpd.conf"): Promise<Vhost[]> {
  const vhosts: Vhost[] = [];
  const global: Vhost = {
    id: "", serverName: "(default)", serverAliases: [], documentRoot: null, accessLogs: [], errorLog: null, aliases: [],
    directoryIndex: [], confFile: start, confLine: 0, isDefault: true,
  };
  let serverRoot = "/etc/httpd";
  let globalSeen = false;

  async function walk(file: string, depth: number, seen: Set<string>) {
    if (depth > 16 || seen.has(file)) return;
    seen.add(file);
    const text = await fs.read(file);
    if (text === null) return;
    let cur: Vhost | null = null;
    let skip = 0;
    for (const { no, text: line } of logicalLines(text)) {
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

/** the vhost whose CustomLog is this log file; otherwise the default vhost (global DocumentRoot), otherwise none */
export function vhostForLog(logPath: string, vhosts: Vhost[], links: Map<string, string>): Vhost | null {
  const key = logKey(logPath, links);
  const hit = vhosts.find((v) => !v.isDefault && v.accessLogs.some((l) => logKey(l, links) === key));
  return hit ?? vhosts.find((v) => v.isDefault) ?? null;
}
