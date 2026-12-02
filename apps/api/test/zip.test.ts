import { existsSync, readFileSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { incidentDb, rows } from "../src/db.js";
import { idle } from "../src/import.js";
import { buildApp } from "../src/server.js";
import { extractZip } from "../src/zip.js";
import { useTmp } from "./helpers.js";
import { zip } from "./zipbuild.js";

const t = useTmp();
const LOG = '192.0.2.10 - - [01/Jan/2026:07:00:05 +0700] "GET /index.php HTTP/1.1" 200 5 "-" "curl/8"\n';

async function unzip(buf: Buffer, maxBytes = 1e9) {
  const file = path.join(t.dir, `a${Math.random()}.zip`);
  writeFileSync(file, buf);
  const dest = path.join(t.dir, "out");
  return { s: await extractZip(file, dest, { maxBytes }), dest };
}

describe("zip extraction", () => {
  it("stored and deflate files, directories, CRC-checked, read-only, mtime from the archive; zip64 end records too", async () => {
    for (const zip64 of [false, true]) {
      const { s, dest } = await unzip(zip([
        { name: "WEB09_var_log/", mode: 0o040755 },
        { name: "WEB09_var_log/var_log/var/log/httpd/access_log", data: LOG.repeat(50), deflate: true, mode: 0o100644 },
        { name: "WEB09_var_log/notes.txt", data: "plain" },
        { name: "WEB09_var_log/empty" },
      ], { zip64 }));
      expect(s).toMatchObject({ files: 3, dirs: 1, bytes: LOG.length * 50 + 5, skipped: { unsafe: 0, symlinks: 0, unreadable: 0 } });
      const f = path.join(dest, "WEB09_var_log/var_log/var/log/httpd/access_log");
      expect(readFileSync(f, "utf8")).toBe(LOG.repeat(50));
      expect(statSync(f).mtime.toISOString()).toBe("2026-01-01T12:00:00.000Z");
      if (process.platform !== "win32") expect(statSync(f).mode & 0o222).toBe(0);
      await import("node:fs/promises").then((fs) => fs.rm(dest, { recursive: true, force: true }));
    }
  });

  it("skips unsafe paths, duplicates, symlinks, encrypted and unsupported entries without writing them", async () => {
    const { s, dest } = await unzip(zip([
      { name: "../../escape.txt", data: "no" },
      { name: "/abs.txt", data: "no" },
      { name: "a\\..\\..\\b.txt", data: "no" },
      { name: "ok.txt", data: "1" },
      { name: "ok.txt", data: "2" },
      { name: "link", data: "/etc/passwd", mode: 0o120777 },
      { name: "secret.txt", data: "x", encrypted: true },
      { name: "bz.txt", data: "x", method: 12 },
    ]));
    expect(s.skipped).toEqual({ unsafe: 4, symlinks: 1, hardlinks: 0, special: 0, unreadable: 2 });
    expect(readFileSync(path.join(dest, "ok.txt"), "utf8")).toBe("1");
    expect(existsSync(path.join(t.dir, "escape.txt")) || existsSync(path.join(dest, "link")) || existsSync(path.join(dest, "secret.txt"))).toBe(false);
  });

  it("fails on a bad CRC, on more inflated bytes than allowed, and on a file that is not a zip", async () => {
    await expect(unzip(zip([{ name: "a", data: "abc", badCrc: true }]))).rejects.toThrow(/CRC/);
    await expect(unzip(zip([{ name: "zeros", data: Buffer.alloc(100_000), deflate: true }]), 50_000)).rejects.toThrow(/limit/);
    await expect(unzip(Buffer.from("PK not really"))).rejects.toThrow(/not a zip/);
  });
});

describe("zip and csv upload", () => {
  async function upload(name: string, body: Buffer) {
    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "Z" } });
    const r = await app.inject({ method: "PUT", url: `/api/incidents/z/uploads?name=${name}`, payload: body, headers: { "content-type": "application/octet-stream" } });
    expect(r.statusCode).toBe(201);
    await idle("z");
    const job = (await app.inject({ url: "/api/incidents/z/jobs" })).json()[0];
    expect(job.status).toBe("done");
    return { app, up: r.json(), job };
  }

  it("a .zip is extracted like a tar and its folders imported", async () => {
    const { app, up, job } = await upload("ev.zip", zip([{ name: "WEB09_var_log/var_log/var/log/httpd/access_log", data: LOG, deflate: true }]));
    expect(job.log).toContain("extracted 1 files");
    expect((await app.inject({ method: "POST", url: "/api/incidents/z/import/preview", payload: { path: up.extractedPath } })).json().artifacts[0].name).toBe("WEB09_var_log");
  });

  it("a single .csv lands alone in extracted/ and is imported as one acquisition", async () => {
    const csv = "insertId,logName,timestamp\na1,projects/p/logs/compute.googleapis.com%2Ffirewall,2026-01-01T00:00:00Z\n";
    const { app, up } = await upload("cloud-logs.csv", Buffer.from(csv));
    const pv = (await app.inject({ method: "POST", url: "/api/incidents/z/import/preview", payload: { path: up.extractedPath } })).json();
    expect(pv).toMatchObject({ artifacts: [], looseFiles: ["cloud-logs.csv"] });
    expect((await app.inject({ method: "POST", url: "/api/incidents/z/import", payload: { path: up.extractedPath, as: "CLOUD01_gcp_logs" } })).statusCode).toBe(202);
    await idle("z");
    expect(await rows(await incidentDb("z"), `SELECT "event.dataset" AS ds FROM events`)).toEqual([{ ds: "gcp.firewall" }]);
  });
});
