import { createReadStream, createWriteStream } from "node:fs";
import { chmod, mkdir, open, utimes, type FileHandle } from "node:fs/promises";
import path from "node:path";
import { Readable, Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import { crc32, createInflateRaw } from "node:zlib";
import { safeRelPath, type TarStats } from "./tar.js";

const u16 = (b: Buffer, at: number) => b.readUInt16LE(at);
const u32 = (b: Buffer, at: number) => b.readUInt32LE(at);
const u64 = (b: Buffer, at: number) => Number(b.readBigUInt64LE(at));

async function readAt(fh: FileHandle, at: number, len: number) {
  const b = Buffer.alloc(len);
  const { bytesRead } = await fh.read(b, 0, len, at);
  if (bytesRead < len) throw new Error("unexpected end of zip archive");
  return b;
}

/** DOS date/time (no zone) as epoch seconds, read as UTC */
const dosTime = (time: number, date: number) =>
  Date.UTC(1980 + (date >> 9), ((date >> 5) & 15) - 1, date & 31, time >> 11, (time >> 5) & 63, (time & 31) * 2) / 1000;

interface Entry { name: string; method: number; flags: number; crc: number; csize: number; usize: number; local: number; mode: number | null; mtime: number }

/** end of central directory (zip64 when a field overflows): where the central directory is and how many entries it has */
async function centralDirectory(fh: FileHandle, size: number) {
  const tailLen = Math.min(size, 22 + 0xffff);
  const tail = await readAt(fh, size - tailLen, tailLen);
  let e = -1;
  for (let i = tailLen - 22; i >= 0; i--) if (u32(tail, i) === 0x06054b50) { e = i; break; }
  if (e < 0) throw new Error("not a zip archive (no end of central directory record)");
  let count = u16(tail, e + 10), cdSize = u32(tail, e + 12), cdOff = u32(tail, e + 16);
  if (count === 0xffff || cdSize === 0xffffffff || cdOff === 0xffffffff) {
    if (e < 20 || u32(tail, e - 20) !== 0x07064b50) throw new Error("corrupt zip64 archive (no zip64 locator)");
    const z = await readAt(fh, u64(tail, e - 12), 56);
    if (u32(z, 0) !== 0x06064b50) throw new Error("corrupt zip64 archive (bad zip64 end record)");
    count = u64(z, 32); cdSize = u64(z, 40); cdOff = u64(z, 48);
  }
  if (cdOff + cdSize > size) throw new Error("corrupt zip archive (central directory outside the file)");
  return { count, cd: await readAt(fh, cdOff, cdSize) };
}

function parseEntries(cd: Buffer, count: number): Entry[] {
  const out: Entry[] = [];
  let p = 0;
  for (let i = 0; i < count; i++) {
    if (p + 46 > cd.length || u32(cd, p) !== 0x02014b50) throw new Error("corrupt zip archive (bad central directory entry)");
    const flags = u16(cd, p + 8), nlen = u16(cd, p + 28), xlen = u16(cd, p + 30), clen = u16(cd, p + 32);
    // general purpose bit 11 = UTF-8 names
    // shortcut: other names are CP437 by the spec and are read as latin1 (only non-ASCII names differ); upgrade if such archives show up
    const name = cd.subarray(p + 46, p + 46 + nlen).toString(flags & 0x800 ? "utf8" : "latin1");
    let usize = u32(cd, p + 24), csize = u32(cd, p + 20), local = u32(cd, p + 42);
    let mtime = dosTime(u16(cd, p + 12), u16(cd, p + 14));
    const extra = cd.subarray(p + 46 + nlen, p + 46 + nlen + xlen);
    for (let x = 0; x + 4 <= extra.length;) {
      const id = u16(extra, x), len = u16(extra, x + 2), d = extra.subarray(x + 4, x + 4 + len);
      if (id === 0x0001) { // zip64: only the fields that overflowed, in this order
        let k = 0;
        if (usize === 0xffffffff && k + 8 <= d.length) { usize = u64(d, k); k += 8; }
        if (csize === 0xffffffff && k + 8 <= d.length) { csize = u64(d, k); k += 8; }
        if (local === 0xffffffff && k + 8 <= d.length) local = u64(d, k);
      }
      if (id === 0x5455 && d.length >= 5 && d[0] & 1) mtime = u32(d, 1); // extended timestamp: UTC mtime
      x += 4 + len;
    }
    const madeOnUnix = cd[p + 5] === 3;
    out.push({ name, method: u16(cd, p + 10), flags, crc: u32(cd, p + 16), csize, usize, local, mode: madeOnUnix ? u32(cd, p + 38) >>> 16 : null, mtime });
    p += 46 + nlen + xlen + clen;
  }
  return out;
}

/**
 * Zip reader on top of node:zlib (stored and deflate entries, zip64) with the same rules as extractTar: regular files and directories only,
 * absolute paths, `..` and duplicate names skipped as unsafe, symlinks never created, encrypted entries and other compression methods
 * (deflate64, bzip2, ...) skipped as `unreadable`. Every file is checked against its CRC-32; `maxBytes` bounds the bytes actually inflated
 * (bomb guard, sizes in the archive are not trusted). Extracted files and directories are read-only, mtimes restored.
 */
export async function extractZip(file: string, dest: string, opts: { maxBytes: number }): Promise<TarStats> {
  const stats: TarStats = { files: 0, dirs: 0, bytes: 0, skipped: { unsafe: 0, symlinks: 0, hardlinks: 0, special: 0, unreadable: 0 }, unsafeExamples: [] };
  const root = path.resolve(dest);
  await mkdir(root, { recursive: true });
  const fh = await open(file, "r");
  const dirs: [string, number][] = [];
  try {
    const { count, cd } = await centralDirectory(fh, (await fh.stat()).size);
    const seen = new Set<string>();
    for (const e of parseEntries(cd, count)) {
      const isDir = e.name.endsWith("/") || e.name.endsWith("\\");
      const type = e.mode === null ? 0 : e.mode & 0o170000;
      if (type === 0o120000) { stats.skipped.symlinks++; continue; }
      if (type !== 0 && type !== 0o100000 && type !== 0o040000) { stats.skipped.special++; continue; }
      const rel = safeRelPath(e.name);
      const target = rel ? path.resolve(root, rel) : null;
      if (!rel || !target || !target.startsWith(root + path.sep) || (!isDir && seen.has(rel))) {
        stats.skipped.unsafe++;
        if (stats.unsafeExamples.length < 5) stats.unsafeExamples.push(e.name.slice(0, 120));
        continue;
      }
      if (isDir || type === 0o040000) {
        await mkdir(target, { recursive: true });
        dirs.push([target, e.mtime]);
        stats.dirs++;
        continue;
      }
      if (e.flags & 1 || (e.method !== 0 && e.method !== 8)) { stats.skipped.unreadable!++; continue; }
      seen.add(rel);
      const lh = await readAt(fh, e.local, 30);
      if (u32(lh, 0) !== 0x04034b50) throw new Error(`corrupt zip archive (bad local header for ${e.name})`);
      const start = e.local + 30 + u16(lh, 26) + u16(lh, 28);
      await mkdir(path.dirname(target), { recursive: true });
      let crc = 0, n = 0;
      const check = new Transform({
        transform(chunk: Buffer, _enc, cb) {
          n += chunk.length;
          if (stats.bytes + n > opts.maxBytes) return cb(new Error(`extracted size exceeds the limit of ${opts.maxBytes} bytes`));
          crc = crc32(chunk, crc);
          cb(null, chunk);
        },
      });
      const raw = e.csize ? createReadStream(file, { start, end: start + e.csize - 1 }) : Readable.from([]);
      const out = createWriteStream(target, { flags: "wx" });
      await (e.method === 8 ? pipeline(raw, createInflateRaw(), check, out) : pipeline(raw, check, out));
      if (crc !== e.crc || n !== e.usize) throw new Error(`corrupt zip archive (CRC or size mismatch for ${e.name})`);
      await utimes(target, e.mtime, e.mtime); // before chmod: Windows refuses to touch a read-only file
      await chmod(target, e.mode ? e.mode & 0o555 : 0o444);
      stats.files++;
      stats.bytes += n;
    }
  } finally {
    await fh.close();
  }
  for (const [d, t] of dirs.reverse()) {
    await utimes(d, t, t).catch(() => {});
    await chmod(d, 0o555).catch(() => {});
  }
  return stats;
}
