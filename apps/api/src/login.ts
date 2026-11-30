import type { DuckDBConnection } from "@duckdb/node-api";
import { readFile } from "node:fs/promises";
import { gunzipSync } from "node:zlib";
import type { LogRef } from "./access.js";

export const isLoginPath = (p: string) => /^\/var\/log\/[bw]tmp(?:[.-][^/]*)?$/.test(p) && !/\.(tar|sha256|bz2|xz|zip|zst)$/.test(p);

// glibc struct utmp on Linux (x86_64 and i386 alike): 384 bytes, little endian
export const UTMP_SIZE = 384;
const SIZE = UTMP_SIZE;
const TYPES = ["EMPTY", "RUN_LVL", "BOOT_TIME", "NEW_TIME", "OLD_TIME", "INIT_PROCESS", "LOGIN_PROCESS", "USER_PROCESS", "DEAD_PROCESS", "ACCOUNTING"];
const str = (b: Buffer, at: number, len: number) => { const s = b.subarray(at, at + len); const z = s.indexOf(0); return s.toString("utf8", 0, z < 0 ? len : z); };

function addr(b: Buffer, at: number): string | null {
  const a = b.subarray(at, at + 16);
  if (a.every((x) => x === 0)) return null;
  if (a.subarray(4).every((x) => x === 0)) return [...a.subarray(0, 4)].join("."); // IPv4 in the first word, network order
  return Array.from({ length: 8 }, (_, i) => a.readUInt16BE(i * 2).toString(16)).join(":").replace(/(^|:)0(:0)+(:|$)/, "::");
}

export interface LoginRecord { type: string; pid: number; tty: string; user: string; host: string; addr: string | null; sec: number; usec: number }

/** utmp records of a wtmp/btmp file (a number = an unknown ut_type); a short tail (truncated copy) comes back as its byte count */
export function parseUtmp(buf: Buffer): { records: (LoginRecord | number)[]; tail: number } {
  const records: (LoginRecord | number)[] = [];
  for (let at = 0; at + SIZE <= buf.length; at += SIZE) {
    const t = buf.readInt16LE(at);
    records.push(t < 0 || t >= TYPES.length ? t : {
      type: TYPES[t], pid: buf.readInt32LE(at + 4), tty: str(buf, at + 8, 32), user: str(buf, at + 44, 32), host: str(buf, at + 76, 256),
      addr: addr(buf, at + 348), sec: buf.readInt32LE(at + 340), usec: buf.readInt32LE(at + 344),
    });
  }
  return { records, tail: buf.length % SIZE };
}

/**
 * wtmp (logins, logouts, boots) and btmp (failed logins) into system.login events. line_no = 1-based record number, message = the record
 * as key=value text. event.action: login (USER_PROCESS, and every btmp record), logout, boot, shutdown, else the record type; btmp = failure.
 * shortcut: big-endian and non-glibc layouts are not detected (their records come out as unparsed or nonsense); lastlog/tallylog are not read.
 */
export async function ingestLogin(c: DuckDBConnection, f: LogRef): Promise<number> {
  const raw = await readFile(f.storedPath);
  const { records, tail } = parseUtmp(f.storedPath.endsWith(".gz") ? gunzipSync(raw) : raw);
  const failed = /\/btmp[^/]*$/.test(f.path);
  // every column DOUBLE or VARCHAR so one append helper fits; cast on insert
  await c.run(`CREATE OR REPLACE TEMP TABLE stage_login(line_no DOUBLE, ts DOUBLE, action VARCHAR, outcome VARCHAR, usr VARCHAR, ip VARCHAR, pid DOUBLE, message VARCHAR)`);
  const app = await c.createAppender("stage_login");
  const v = (x: string | number | null) => (x === null ? app.appendNull() : typeof x === "number" ? app.appendDouble(x) : app.appendVarchar(x));
  records.forEach((r, i) => {
    if (typeof r === "number") {
      for (const x of [i + 1, null, null, null, null, null, null, `unknown utmp record type ${r}`]) v(x);
    } else {
      const ip = /^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-f:]*:[0-9a-f:]*$/i.test(r.host) ? r.host : r.addr;
      const action = failed || r.type === "USER_PROCESS" ? "login" : r.type === "DEAD_PROCESS" ? "logout" : r.type === "BOOT_TIME" ? "boot"
        : r.type === "RUN_LVL" && r.user === "shutdown" ? "shutdown" : r.type.toLowerCase();
      const person = failed || r.type === "USER_PROCESS" || r.type === "LOGIN_PROCESS";
      const msg = [`type=${r.type}`, r.user && `user=${r.user}`, r.tty && `tty=${r.tty}`, r.host && `host=${r.host}`, r.addr && r.addr !== r.host && `addr=${r.addr}`, `pid=${r.pid}`]
        .filter(Boolean).join(" ");
      for (const x of [i + 1, r.sec + r.usec / 1e6, action, action === "login" ? (failed ? "failure" : "success") : null, person && r.user ? r.user : null, ip, r.pid, msg]) v(x);
    }
    app.endRow();
  });
  if (tail) {
    for (const x of [records.length + 1, null, null, null, null, null, null, `truncated record (${tail} bytes)`]) v(x);
    app.endRow();
  }
  app.closeSync();
  await c.run(
    `INSERT INTO events (id, host_id, acquisition_id, file_id, line_no, "@timestamp", "event.dataset", message, "source.ip", "user.name", "process.pid", "event.action", "event.outcome")
     SELECT left(sha1($1 || '|' || $2 || '|' || CAST(line_no AS INTEGER)), 32), $3, $1, $4, CAST(line_no AS INTEGER), CASE WHEN ts > 0 THEN to_timestamp(ts) END,
       CASE WHEN action IS NULL THEN 'system.login.unparsed' ELSE 'system.login' END, message, ip, usr, CAST(pid AS INTEGER), action, outcome
     FROM stage_login WHERE line_no > $5`,
    [f.acquisitionId, f.path, f.hostId, f.fileId, f.skipLines ?? 0],
  );
  return records.length + (tail ? 1 : 0);
}
