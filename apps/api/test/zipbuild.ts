import { crc32, deflateRawSync } from "node:zlib";

/** tiny zip writer for tests: stored or deflate entries, unix modes, encrypted flag, a forced bad CRC, zip64 end records */
export interface ZipEnt { name: string; data?: string | Buffer; deflate?: boolean; mode?: number; encrypted?: boolean; badCrc?: boolean; method?: number }

export function zip(entries: ZipEnt[], opts: { zip64?: boolean } = {}): Buffer {
  const locals: Buffer[] = [], central: Buffer[] = [];
  let off = 0;
  for (const e of entries) {
    const data = Buffer.from(e.data ?? "");
    const body = e.deflate ? deflateRawSync(data) : data;
    const name = Buffer.from(e.name, "utf8");
    const crc = (crc32(data) ^ (e.badCrc ? 1 : 0)) >>> 0;
    const method = e.method ?? (e.deflate ? 8 : 0);
    const flags = 0x800 | (e.encrypted ? 1 : 0);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(flags, 6); lh.writeUInt16LE(method, 8);
    lh.writeUInt32LE(crc, 14); lh.writeUInt32LE(body.length, 18); lh.writeUInt32LE(data.length, 22); lh.writeUInt16LE(name.length, 26);
    const z64 = opts.zip64 ? Buffer.alloc(28) : Buffer.alloc(0); // usize, csize, local offset
    if (opts.zip64) { z64.writeUInt16LE(1, 0); z64.writeUInt16LE(24, 2); z64.writeBigUInt64LE(BigInt(data.length), 4); z64.writeBigUInt64LE(BigInt(body.length), 12); z64.writeBigUInt64LE(BigInt(off), 20); }
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(e.mode === undefined ? 20 : 0x0314, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(flags, 8);
    ch.writeUInt16LE(method, 10); ch.writeUInt16LE(0x6000, 12); ch.writeUInt16LE(0x5c21, 14); // 2026-01-01 12:00:00
    ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(opts.zip64 ? 0xffffffff : body.length, 20); ch.writeUInt32LE(opts.zip64 ? 0xffffffff : data.length, 24);
    ch.writeUInt16LE(name.length, 28); ch.writeUInt16LE(z64.length, 30);
    ch.writeUInt32LE(((e.mode ?? 0) << 16) >>> 0, 38); ch.writeUInt32LE(opts.zip64 ? 0xffffffff : off, 42);
    locals.push(lh, name, body);
    central.push(ch, name, z64);
    off += 30 + name.length + body.length;
  }
  const cd = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(opts.zip64 ? 0xffff : entries.length, 8); end.writeUInt16LE(opts.zip64 ? 0xffff : entries.length, 10);
  end.writeUInt32LE(opts.zip64 ? 0xffffffff : cd.length, 12); end.writeUInt32LE(opts.zip64 ? 0xffffffff : off, 16);
  if (!opts.zip64) return Buffer.concat([...locals, cd, end]);
  const z = Buffer.alloc(56);
  z.writeUInt32LE(0x06064b50, 0); z.writeBigUInt64LE(44n, 4); z.writeBigUInt64LE(BigInt(entries.length), 24); z.writeBigUInt64LE(BigInt(entries.length), 32);
  z.writeBigUInt64LE(BigInt(cd.length), 40); z.writeBigUInt64LE(BigInt(off), 48);
  const loc = Buffer.alloc(20);
  loc.writeUInt32LE(0x07064b50, 0); loc.writeBigUInt64LE(BigInt(off + cd.length), 8); loc.writeUInt32LE(1, 16);
  return Buffer.concat([...locals, cd, z, loc, end]);
}
