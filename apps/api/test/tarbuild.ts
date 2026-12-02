/** tiny tar writer for tests (ustar, GNU long names, pax paths) */
const pad = (b: Buffer) => Buffer.concat([b, Buffer.alloc((512 - (b.length % 512)) % 512)]);

export interface Ent { name: string; data?: string | Buffer; type?: string; linkname?: string; prefix?: string; mode?: number; sizeOverride?: number; mtime?: number }

export function header(e: Ent): Buffer {
  const data = Buffer.from(e.data ?? "");
  const h = Buffer.alloc(512);
  h.write(e.name, 0, 100, "utf8");
  h.write((e.mode ?? 0o644).toString(8).padStart(7, "0") + "\0", 100);
  h.write("0000000\0", 108);
  h.write("0000000\0", 116);
  h.write((e.sizeOverride ?? data.length).toString(8).padStart(11, "0") + "\0", 124);
  h.write((e.mtime ?? Math.floor(Date.now() / 1000)).toString(8).padStart(11, "0") + "\0", 136);
  h.write("        ", 148);
  h.write(e.type ?? "0", 156);
  if (e.linkname) h.write(e.linkname, 157, 100, "utf8");
  h.write("ustar\0" + "00", 257);
  if (e.prefix) h.write(e.prefix, 345, 155, "utf8");
  let sum = 0;
  for (const x of h) sum += x;
  h.write(sum.toString(8).padStart(6, "0") + "\0 ", 148);
  return h;
}

export const entry = (e: Ent) => Buffer.concat([header(e), pad(Buffer.from(e.data ?? ""))]);
export const gnuLong = (name: string) => entry({ name: "././@LongLink", type: "L", data: name + "\0" });
export const paxPath = (p: string) => {
  const body = ` path=${p}\n`;
  const bl = Buffer.byteLength(body);
  let len = bl + String(bl).length;
  if (String(len).length !== String(bl).length) len++;
  return entry({ name: "PaxHeader/x", type: "x", data: `${len}${body}` });
};
export const tar = (...parts: Buffer[]) => Buffer.concat([...parts, Buffer.alloc(1024)]);
