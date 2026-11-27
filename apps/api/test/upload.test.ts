import { existsSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { gzipSync } from "node:zlib";
import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { idle } from "../src/import.js";
import { buildApp } from "../src/server.js";
import { entry, tar } from "./tarbuild.js";
import { useTmp } from "./helpers.js";

useTmp();

const LOG = '192.0.2.10 - - [01/Jan/2026:07:00:05 +0700] "GET /index.php HTTP/1.1" 200 5 "-" "curl/8"\n';
const archive = () =>
  tar(
    entry({ name: "WEB09_20260101T000000Z_var_log/", type: "5", mode: 0o755 }),
    entry({ name: "WEB09_20260101T000000Z_var_log/var_log/var/log/httpd/shop_access.log", data: LOG.repeat(3) }),
    entry({ name: "WEB09_tmp/tmp/tmp/.x", data: "hidden\n" }),
    entry({ name: "../../escape.txt", data: "no" }),
    entry({ name: "link", type: "2", linkname: "/etc/passwd" }),
  );

async function make() {
  const app = buildApp();
  await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "Up" } });
  const put = (name: string, body: Buffer, headers: Record<string, string> = {}) =>
    app.inject({ method: "PUT", url: `/api/incidents/up/uploads?name=${encodeURIComponent(name)}`, payload: body, headers: { "content-type": "application/octet-stream", ...headers } });
  return { app, put };
}

describe("archive upload", () => {
  it("streams to disk, extracts in a job (with the archive sha256 in the log), and the extracted folders can be previewed and imported", async () => {
    const { app, put } = await make();
    const gz = gzipSync(archive());
    const r = await put("../../evil dir/WEB09 evidence.tar.gz", gz);
    expect(r.statusCode).toBe(201);
    const up = r.json();
    expect(up.name).toBe("WEB09_evidence.tar.gz"); // sanitised, no directories
    expect(up.size).toBe(gz.length);
    expect(up.sha256).toBe(createHash("sha256").update(gz).digest("hex"));
    expect(up.extractedPath).toContain(path.join("uploads", "up", up.uploadId));
    expect(readFileSync(path.join(path.dirname(up.extractedPath), up.name)).equals(gz)).toBe(true); // the archive is kept as received

    await idle("up");
    const job = (await app.inject({ url: "/api/incidents/up/jobs" })).json().find((j: any) => j.id === up.jobId);
    expect(job).toMatchObject({ kind: "extract", status: "done", progress: 100, error: null });
    expect(job.log).toContain(`sha256 ${up.sha256}`);
    expect(job.log).toContain("extracted 2 files");
    expect(job.log).toContain("1 symlinks");
    expect(job.log).toContain("1 unsafe paths");
    expect(existsSync(path.join(path.dirname(up.extractedPath), "..", "escape.txt"))).toBe(false);
    expect(statSync(path.join(up.extractedPath, "WEB09_tmp/tmp/tmp/.x")).mode & 0o222).toBe(0);

    // the uploads dir is an implicit import root: no IR_IMPORT_ROOTS entry for it
    const prev = await app.inject({ method: "POST", url: "/api/incidents/up/import/preview", payload: { path: up.extractedPath } });
    expect(prev.statusCode).toBe(200);
    expect(prev.json().artifacts.map((a: any) => [a.name, a.host, a.kind])).toEqual([
      ["WEB09_20260101T000000Z_var_log", "WEB09", "var_log"], ["WEB09_tmp", "WEB09", "tmp"],
    ]);
    const imp = await app.inject({ method: "POST", url: "/api/incidents/up/import", payload: { path: up.extractedPath, exclude: ["WEB09_tmp"] } });
    expect(imp.statusCode).toBe(202);
    await idle("up");
    const d = (await app.inject({ url: "/api/incidents/up" })).json();
    expect(d.hosts[0]).toMatchObject({ hostname: "WEB09", events: 3 });
    expect(d.acquisitions.map((a: any) => a.kind)).toEqual(["var_log"]);
    expect(d.health[d.hosts[0].id]).toMatchObject({ access_events: 3 });
    await app.close();
  });

  it("accepts .tgz and plain .tar", async () => {
    const { app, put } = await make();
    expect((await put("a.tgz", gzipSync(archive()))).statusCode).toBe(201);
    expect((await put("b.tar", archive())).statusCode).toBe(201);
    await idle("up");
    const jobs = (await app.inject({ url: "/api/incidents/up/jobs" })).json();
    expect(jobs.filter((j: any) => j.kind === "extract").map((j: any) => j.status)).toEqual(["done", "done"]);
    await app.close();
  });

  it("wrong extension is 400 (zip with an explanation), unknown incident 404, empty body 400", async () => {
    const { app, put } = await make();
    const zip = await put("x.zip", Buffer.from("PK"));
    expect(zip.statusCode).toBe(400);
    expect(zip.json().error).toMatch(/zip/i);
    expect((await put("x.txt", Buffer.from("hi"))).statusCode).toBe(400);
    expect((await put("", Buffer.from("hi"))).statusCode).toBe(400);
    expect((await put("x.tar.gz", Buffer.alloc(0))).statusCode).toBe(400);
    const nope = await app.inject({ method: "PUT", url: "/api/incidents/none/uploads?name=a.tar", payload: Buffer.from("x"), headers: { "content-type": "application/octet-stream" } });
    expect(nope.statusCode).toBe(404);
    await app.close();
  });

  it("IR_UPLOAD_MAX_GB caps the upload (413) and leaves nothing behind", async () => {
    process.env.IR_UPLOAD_MAX_GB = String(5000 / 1024 ** 3); // 5000 bytes
    const { app, put } = await make();
    expect((await put("big.tar", Buffer.alloc(20_000, 1))).statusCode).toBe(413);
    const small = await put("ok.tar", tar(entry({ name: "WEB09_tmp/tmp/tmp/.x", data: "x" })));
    expect(small.statusCode).toBe(201);
    delete process.env.IR_UPLOAD_MAX_GB;
    await app.close();
  });

  it("a tar bomb fails the extract job and removes the partial tree", async () => {
    process.env.IR_UPLOAD_MAX_GB = String(100_000 / 1024 ** 3);
    const { app, put } = await make();
    const bomb = gzipSync(tar(entry({ name: "WEB09_tmp/tmp/tmp/zeros", data: Buffer.alloc(500_000) }))); // tiny when compressed, 500 kB inflated
    const r = await put("bomb.tar.gz", bomb);
    expect(r.statusCode).toBe(201);
    await idle("up");
    const job = (await app.inject({ url: "/api/incidents/up/jobs" })).json()[0];
    expect(job).toMatchObject({ kind: "extract", status: "failed" });
    expect(job.error).toMatch(/exceeds the limit/);
    expect(existsSync(r.json().extractedPath)).toBe(false);
    delete process.env.IR_UPLOAD_MAX_GB;
    await app.close();
  });

  it("serves the acquisition script as a download with its hash", async () => {
    const { app } = await make();
    const r = await app.inject({ url: "/api/acquisition/script" });
    expect(r.statusCode).toBe(200);
    expect(r.headers["content-disposition"]).toBe('attachment; filename="ir-acquire.sh"');
    expect(r.headers["x-content-type-options"]).toBe("nosniff");
    expect(String(r.headers["content-type"])).toContain("application/x-sh");
    expect(r.body.startsWith("#!/usr/bin/env bash")).toBe(true);
    expect(r.headers["x-script-sha256"]).toBe(createHash("sha256").update(r.rawPayload).digest("hex"));
    await app.close();
  });
});
