import { createWriteStream } from "node:fs";
import { chmod, copyFile, mkdir, utimes } from "node:fs/promises";
import path from "node:path";
import { once } from "node:events";

export interface TarStats {
  files: number;
  dirs: number;
  bytes: number;
  /** entries that were not extracted, by reason; the archive is evidence, the listing already records links and devices */
  skipped: { unsafe: number; symlinks: number; hardlinks: number; special: number; /** zip only: encrypted or another compression method */ unreadable?: number };
  unsafeExamples: string[];
}

const BLOCK = 512;
const octal = (b: Buffer) => {
  if (b[0] & 0x80) { // GNU base-256 for sizes above 8 GiB
    let n = 0;
    for (let i = 1; i < b.length; i++) n = n * 256 + b[i];
    return n;
  }
  const s = b.toString("latin1").replace(/\0.*$/s, "").trim();
  return s === "" ? 0 : parseInt(s, 8);
};
const cstr = (b: Buffer) => b.toString("utf8").replace(/\0.*$/s, "");

/** the path of an entry is safe if it is relative, has no `..` segment (either slash), no NUL and no drive letter */
export function safeRelPath(p: string): string | null {
  if (!p || p.includes("\0") || p.startsWith("/") || p.startsWith("\\")) return null;
  const segs = p.split(/[\\/]/).filter((s) => s !== "" && s !== ".");
  if (!segs.length || segs.some((s) => s === ".." || /^[A-Za-z]:/.test(s))) return null;
  return segs.join("/");
}

function parsePax(data: Buffer): Record<string, string> {
  const out: Record<string, string> = {};
  let i = 0;
  while (i < data.length) {
    const sp = data.indexOf(0x20, i);
    if (sp < 0) break;
    const len = parseInt(data.subarray(i, sp).toString(), 10);
    if (!(len > 0)) break;
    const rec = data.subarray(sp + 1, i + len - 1).toString("utf8"); // "key=value" without the trailing newline
    const eq = rec.indexOf("=");
    if (eq > 0) out[rec.slice(0, eq)] = rec.slice(eq + 1);
    i += len;
  }
  return out;
}

/**
 * Minimal tar reader (ustar prefix, GNU 'L' long names, pax 'x' path/size) that extracts regular files and directories only.
 * Anything that could escape the destination or create something other than a plain file is skipped and counted:
 * absolute paths, `..`, symlinks (never created), devices and fifos. A hardlink to a file already extracted from the same archive is
 * extracted as a copy of it (GNU tar stores the second name of an inode that way); other hardlinks are skipped.
 * `maxBytes` bounds the extracted data (bomb guard).
 * mtimes are restored from the header (pax mtime first): without a listing, the extracted file's mtime is the only one files.mtime gets.
 * shortcut: sparse files ('S') and multi-volume archives are not supported; modes and mtimes are kept but owners and atimes are not.
 */
export async function extractTar(src: AsyncIterable<Buffer>, dest: string, opts: { maxBytes: number }): Promise<TarStats> {
  const it = src[Symbol.asyncIterator]();
  let pending: Buffer = Buffer.alloc(0);
  let ended = false;
  const take = async (n: number): Promise<Buffer> => {
    while (pending.length < n && !ended) {
      const r = await it.next();
      if (r.done) ended = true;
      else pending = pending.length ? Buffer.concat([pending, r.value]) : r.value;
    }
    const out = pending.subarray(0, Math.min(n, pending.length));
    pending = pending.subarray(out.length);
    return out;
  };
  const skip = async (n: number) => { while (n > 0) { const b = await take(Math.min(n, 1 << 20)); if (!b.length) throw new Error("unexpected end of archive"); n -= b.length; } };

  const stats: TarStats = { files: 0, dirs: 0, bytes: 0, skipped: { unsafe: 0, symlinks: 0, hardlinks: 0, special: 0 }, unsafeExamples: [] };
  const root = path.resolve(dest);
  await mkdir(root, { recursive: true });
  const dirModes: [string, number, number][] = [];
  let longName: string | null = null;
  let longLink: string | null = null;
  let pax: Record<string, string> = {};
  const extracted = new Map<string, { abs: string; size: number }>(); // safe relative name -> extracted file

  for (;;) {
    const h = await take(BLOCK);
    if (h.length === 0) break;
    if (h.length < BLOCK) throw new Error("unexpected end of archive");
    if (h.every((x) => x === 0)) break; // end-of-archive marker
    let sum = 0;
    for (let i = 0; i < BLOCK; i++) sum += i >= 148 && i < 156 ? 0x20 : h[i];
    if (sum !== octal(h.subarray(148, 156))) throw new Error("corrupt tar header (bad checksum)");

    const type = String.fromCharCode(h[156] || 0x30);
    let size = octal(h.subarray(124, 136));
    const magic = h.subarray(257, 262).toString("latin1");
    let name = cstr(h.subarray(0, 100));
    if (magic === "ustar") { const prefix = cstr(h.subarray(345, 500)); if (prefix) name = `${prefix}/${name}`; }
    if (pax.path) name = pax.path;
    else if (longName !== null) name = longName;
    if (pax.size) size = Number(pax.size);
    const padded = Math.ceil(size / BLOCK) * BLOCK;

    // metadata entries apply to the next real entry
    if (type === "L" || type === "x" || type === "g" || type === "K") {
      if (size > 1 << 20) throw new Error("oversized tar metadata entry");
      const data = (await take(padded)).subarray(0, size);
      if (data.length < size) throw new Error("unexpected end of archive");
      if (type === "L") longName = cstr(data);
      else if (type === "K") longLink = cstr(data);
      else if (type === "x") pax = parsePax(data);
      continue;
    }
    const link = pax.linkpath ?? longLink ?? cstr(h.subarray(157, 257));
    const mtime = pax.mtime && Number.isFinite(Number(pax.mtime)) ? Number(pax.mtime) : octal(h.subarray(136, 148)); // epoch seconds
    longName = null;
    longLink = null;
    pax = {};

    if (type === "2") { stats.skipped.symlinks++; await skip(padded); continue; }
    if (type === "1") {
      await skip(padded);
      const rel = safeRelPath(name), src = safeRelPath(link);
      const from = src ? extracted.get(src) : undefined;
      const target = rel ? path.resolve(root, rel) : null;
      if (!rel || !from || !target || !target.startsWith(root + path.sep) || extracted.has(rel)) { stats.skipped.hardlinks++; continue; }
      if (stats.bytes + from.size > opts.maxBytes) throw new Error(`extracted size exceeds the limit of ${opts.maxBytes} bytes`);
      await mkdir(path.dirname(target), { recursive: true });
      await copyFile(from.abs, target);
      await utimes(target, mtime, mtime);
      extracted.set(rel, { abs: target, size: from.size });
      stats.files++;
      stats.bytes += from.size;
      continue;
    }
    const isDir = type === "5";
    const isFile = type === "0" || type === "7";
    if (!isDir && !isFile) { stats.skipped.special++; await skip(padded); continue; }

    const rel = safeRelPath(name);
    const target = rel ? path.resolve(root, rel) : null;
    if (!rel || !target || (target !== root && !target.startsWith(root + path.sep))) {
      stats.skipped.unsafe++;
      if (stats.unsafeExamples.length < 5) stats.unsafeExamples.push(name.slice(0, 120));
      await skip(padded);
      continue;
    }
    const mode = octal(h.subarray(100, 108)) & 0o777;
    if (isDir) {
      await mkdir(target, { recursive: true });
      dirModes.push([target, mode, mtime]);
      stats.dirs++;
      continue;
    }
    if (stats.bytes + size > opts.maxBytes) throw new Error(`extracted size exceeds the limit of ${opts.maxBytes} bytes`);
    await mkdir(path.dirname(target), { recursive: true });
    const ws = createWriteStream(target, { flags: "w" });
    let left = size;
    while (left > 0) {
      const b = await take(Math.min(left, 1 << 20));
      if (!b.length) { ws.destroy(); throw new Error("unexpected end of archive"); }
      left -= b.length;
      if (!ws.write(b)) await once(ws, "drain");
    }
    ws.end();
    await once(ws, "finish");
    await skip(padded - size);
    await utimes(target, mtime, mtime); // before chmod: Windows refuses to touch a read-only file
    await chmod(target, (mode || 0o644) & 0o555); // extracted evidence is read-only
    extracted.set(rel, { abs: target, size });
    stats.files++;
    stats.bytes += size;
  }
  // children first; a dir's mtime is set after its children are written, which would otherwise bump it
  for (const [d, m, t] of dirModes.reverse()) {
    await utimes(d, t, t).catch(() => {});
    await chmod(d, (m || 0o755) & 0o555).catch(() => {}); // read-only
  }
  return stats;
}
