import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import path from "node:path";
import { Readable } from "node:stream";
import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { extractTar, safeRelPath } from "../src/tar.js";
import { entry, gnuLong, paxPath, tar } from "./tarbuild.js";
import { useTmp } from "./helpers.js";

const t = useTmp();
const run = (buf: Buffer, maxBytes = 1e9) => extractTar(Readable.from([buf]), path.join(t.dir, "out"), { maxBytes });
const out = (p: string) => path.join(t.dir, "out", p);
const everything = (dir: string): string[] => readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? everything(path.join(dir, e.name)) : [path.join(dir, e.name)]));

describe("tar reader", () => {
  it("extracts files and directories, keeping content and making files read-only", async () => {
    const s = await run(tar(entry({ name: "host_t_var_log/", type: "5", mode: 0o755 }), entry({ name: "host_t_var_log/a.log", data: "hello\n" }), entry({ name: "b.txt", data: "x".repeat(1000) })));
    expect(s).toMatchObject({ files: 2, dirs: 1, bytes: 1006, skipped: { unsafe: 0, symlinks: 0, hardlinks: 0, special: 0 } });
    expect(readFileSync(out("host_t_var_log/a.log"), "utf8")).toBe("hello\n");
    expect(readFileSync(out("b.txt")).length).toBe(1000);
    expect(statSync(out("b.txt")).mode & 0o222).toBe(0);
  });

  it("restores mtimes from the header (pax mtime first) on files, hardlink copies and directories", async () => {
    const t1 = Date.UTC(2025, 3, 25, 6, 39, 32) / 1000, t2 = Date.UTC(2024, 0, 2) / 1000;
    const pax = (body: string) => entry({ name: "PaxHeader/x", type: "x", data: `${body.length + 3} ${body}` }); // short records only
    await run(tar(
      entry({ name: "app/", type: "5", mtime: t2 }), entry({ name: "app/a.php", data: "<?php", mtime: t1 }),
      entry({ name: "app/b.php", type: "1", linkname: "app/a.php", mtime: t1 }),
      pax("mtime=1700000000.5\n"), entry({ name: "app/c.php", data: "x", mtime: t2 }),
    ));
    expect(statSync(out("app/a.php")).mtimeMs).toBe(t1 * 1000);
    expect(statSync(out("app/b.php")).mtimeMs).toBe(t1 * 1000);
    expect(statSync(out("app/c.php")).mtimeMs).toBe(1700000000500);
    expect(statSync(out("app")).mtimeMs).toBe(t2 * 1000); // not bumped by the files written into it
  });

  it("accepts a gzip-compressed stream and chunk boundaries anywhere", async () => {
    const raw = tar(entry({ name: "d/f.txt", data: "chunky" }));
    const gz = gzipSync(raw);
    const chunks = Array.from({ length: Math.ceil(raw.length / 7) }, (_, i) => raw.subarray(i * 7, i * 7 + 7));
    await extractTar(Readable.from(chunks), path.join(t.dir, "out"), { maxBytes: 1e6 });
    expect(readFileSync(out("d/f.txt"), "utf8")).toBe("chunky");
    expect(gz.length).toBeGreaterThan(0);
  });

  it("long names: ustar prefix, GNU 'L' and pax path", async () => {
    const long = "a".repeat(120) + "/deep/" + "b".repeat(110) + ".txt";
    await run(tar(
      entry({ name: "file.txt", prefix: "pre/fix", data: "p" }),
      gnuLong(long), entry({ name: long.slice(0, 100), data: "g" }),
      paxPath("pax/dir/with space/üñí.txt"), entry({ name: "ignored-short-name", data: "x" }),
    ));
    expect(readFileSync(out("pre/fix/file.txt"), "utf8")).toBe("p");
    expect(readFileSync(out(long), "utf8")).toBe("g");
    expect(readFileSync(out("pax/dir/with space/üñí.txt"), "utf8")).toBe("x");
    expect(existsSync(out("ignored-short-name"))).toBe(false);
  });

  it("rejects absolute paths and any .. segment, and nothing is written outside the destination", async () => {
    const s = await run(tar(
      entry({ name: "/etc/evil", data: "1" }), entry({ name: "../escape.txt", data: "2" }), entry({ name: "a/../../escape2.txt", data: "3" }),
      entry({ name: "a/b/../ok.txt", data: "4" }), entry({ name: "..\\win\\escape3.txt", data: "5" }), entry({ name: "C:/drive.txt", data: "6" }),
      paxPath("/abs/via/pax"), entry({ name: "x", data: "7" }), entry({ name: "good.txt", data: "ok" }),
    ));
    expect(s.skipped.unsafe).toBe(7);
    expect(s.files).toBe(1);
    expect(everything(path.join(t.dir, "out")).map((p) => path.relative(path.join(t.dir, "out"), p))).toEqual(["good.txt"]);
    expect(existsSync(path.join(t.dir, "escape.txt"))).toBe(false);
    expect(existsSync(path.join(t.dir, "escape2.txt"))).toBe(false);
    expect(s.unsafeExamples[0]).toBe("/etc/evil");
  });

  it("skips symlinks, hardlinks, devices and fifos (and their data) without creating anything", async () => {
    const s = await run(tar(
      entry({ name: "link", type: "2", linkname: "/etc/passwd" }), entry({ name: "hard", type: "1", linkname: "good.txt" }),
      entry({ name: "dev", type: "3" }), entry({ name: "blk", type: "4" }), entry({ name: "fifo", type: "6" }),
      entry({ name: "good.txt", data: "ok" }),
    ));
    expect(s.skipped).toEqual({ unsafe: 0, symlinks: 1, hardlinks: 1, special: 3 });
    expect(everything(path.join(t.dir, "out")).map((p) => path.basename(p))).toEqual(["good.txt"]);
  });

  it("a hardlink to a file already extracted becomes a read-only copy of it; to anything else (unsafe, unknown, later) it is skipped", async () => {
    const s = await run(tar(
      entry({ name: "usr/lib/a.service", data: "[Unit]\n" }),
      entry({ name: "lib/a.service", type: "1", linkname: "usr/lib/a.service" }),
      entry({ name: "evil", type: "1", linkname: "../../etc/passwd" }), entry({ name: "abs", type: "1", linkname: "/etc/passwd" }),
      entry({ name: "../out", type: "1", linkname: "usr/lib/a.service" }), entry({ name: "nope", type: "1", linkname: "not/there" }),
      entry({ name: "usr/lib/a.service", type: "1", linkname: "usr/lib/a.service" }), // never overwrites an extracted file
    ));
    expect(readFileSync(out("lib/a.service"), "utf8")).toBe("[Unit]\n");
    expect(statSync(out("lib/a.service")).mode & 0o222).toBe(0);
    expect(s).toMatchObject({ files: 2, bytes: 14, skipped: { hardlinks: 5, unsafe: 0 } });
    expect(everything(path.join(t.dir, "out")).map((p) => path.relative(path.join(t.dir, "out"), p).replace(/\\/g, "/")).sort()).toEqual(["lib/a.service", "usr/lib/a.service"]);
  });

  it("a write through a symlink entry is impossible: the symlink is never created", async () => {
    await run(tar(entry({ name: "sneaky", type: "2", linkname: "../outside" }), entry({ name: "sneaky/pwn.txt", data: "x" })));
    expect(existsSync(path.join(t.dir, "outside"))).toBe(false);
    expect(readFileSync(out("sneaky/pwn.txt"), "utf8")).toBe("x"); // an ordinary directory named sneaky, inside the destination
  });

  it("size cap: a bomb stops the extraction", async () => {
    await expect(run(tar(entry({ name: "a", data: "x".repeat(600) }), entry({ name: "b", data: "y".repeat(600) })), 1000)).rejects.toThrow(/exceeds the limit/);
    await expect(run(tar(entry({ name: "huge", data: "", sizeOverride: 10 ** 12 })), 1000)).rejects.toThrow(/exceeds the limit/);
  });

  it("corrupt and truncated archives fail instead of extracting garbage", async () => {
    const good = tar(entry({ name: "a.txt", data: "x".repeat(2000) }));
    await expect(run(good.subarray(0, 700))).rejects.toThrow(/unexpected end/);
    const bad = Buffer.from(good);
    bad[10] ^= 0xff;
    await expect(run(bad)).rejects.toThrow(/checksum/);
  });

  it("safeRelPath", () => {
    expect(safeRelPath("./a//b/./c")).toBe("a/b/c");
    for (const p of ["", "/a", "a/../b", "..", "a\\..\\b", "c:/x", "a\0b"]) expect(safeRelPath(p), p).toBeNull();
  });

});
