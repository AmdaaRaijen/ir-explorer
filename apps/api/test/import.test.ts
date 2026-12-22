import { createHash } from "node:crypto";
import { cpSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { gunzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { catalogDb, incidentDb, rows } from "../src/db.js";
import { failInterruptedJobs, idle, parseArtifactName, prefixBase, scanArtifacts, walkTree } from "../src/import.js";
import { buildApp } from "../src/server.js";
import { FIXTURE, useTmp } from "./helpers.js";

const t = useTmp();
const LOGDIR = path.join(FIXTURE, "WEB01_20260101T000000Z_var_log/var_log/var/log/httpd");
const ERRLOG = "WEB01_20260101T000300Z_httpd_errors/var_log/var/log/httpd/error_log";
const readLines = (f: string) => {
  const b = readFileSync(path.join(LOGDIR, f));
  const s = (f.endsWith(".gz") ? gunzipSync(b) : b).toString("utf8");
  return s.replace(/\n$/, "").split("\n");
};

async function importFixture(app: ReturnType<typeof buildApp>) {
  await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "Sample Incident" } }); // 409 on repeat, fine
  const r = await app.inject({ method: "POST", url: "/api/incidents/sample-incident/import", payload: { path: FIXTURE } });
  expect(r.statusCode).toBe(202);
  await idle("sample-incident");
  return (await app.inject({ url: "/api/incidents/sample-incident/jobs" })).json();
}

describe("artifact scan and path stripping", () => {
  it("parses artifact folder names", () => {
    expect(parseArtifactName("WEB01_20261124T071819Z_var_log")).toEqual({ host: "WEB01", acquiredAt: "2026-11-24T07:18:19Z", kind: "var_log" });
    expect(parseArtifactName("WEB01_volatile")).toEqual({ host: "WEB01", acquiredAt: null, kind: "volatile" });
    expect(parseArtifactName("notes")).toBeNull();
  });
  it("finds both fixture artifacts", async () => {
    expect((await scanArtifacts(FIXTURE)).map((a) => a.kind).sort()).toEqual(["data_volatile", "etc_httpd", "etc_httpd_logs", "httpd_errors", "system", "tmp", "var_log", "var_www"]);
  });
  it("maps prefix dirs: absolute trees vs contents-of-dir (name with _ as /)", () => {
    expect(prefixBase("var_log", ["var"])).toBe("");
    expect(prefixBase("var_www", ["etc", "httpd"])).toBe("");
    expect(prefixBase("tmp", ["tmp"])).toBe("");
    expect(prefixBase("var_log", ["audit", "secure"])).toBe("/var/log");
    expect(prefixBase("__MACOSX", ["file"])).toBe("/MACOSX");
    expect(prefixBase("_backup__2026_", ["a.txt"])).toBe("/backup/2026");
  });
  it("strips artifact folder and prefix dir from stored paths", async () => {
    const f = await walkTree(path.join(FIXTURE, "WEB01_20260101T000000Z_var_log"));
    const log = f.find((x) => x.path === "/var/log/httpd/shop_access.log")!;
    expect(log.stored_path).toBe(path.join(LOGDIR, "shop_access.log"));
    expect(f.filter((x) => x.type === "f").every((x) => /^[0-9a-f]{64}$/.test(x.sha256!))).toBe(true);
    expect(log.sha256).toBe(createHash("sha256").update(readFileSync(log.stored_path!)).digest("hex")); // hashed in parallel: still its own hash
    expect(f.some((x) => x.path.includes("var_log/"))).toBe(false);
  });
});

describe("import end to end", () => {
  it("event count == non-deduped line count, and line N message == source line N", async () => {
    const app = buildApp();
    const jobs = await importFixture(app);
    expect(jobs[0]).toMatchObject({ status: "done", progress: 100, error: null });
    expect(jobs[0].log).toContain("skip WEB01:/var/log/httpd/shop_access.log-20251231.gz");
    expect(jobs[0].log).toContain("skip WEB01:/etc/httpd/logs/shop_access.log (same content as /var/log/httpd/shop_access.log)");

    const present = readdirSync(LOGDIR).filter((n) => n.includes("access"));
    const kept = present.filter((n) => !(n.endsWith(".gz") && present.includes(n.slice(0, -3))));
    const total = kept.reduce((s, n) => s + readLines(n).length, 0);
    expect(total).toBe(95 + 10 + 6);
    const inc = await incidentDb("sample-incident");
    // the other parsers keep the same contract: one event per line, line N == source line N
    let other = 0;
    for (const [rel, server] of [[ERRLOG, "/var/log/httpd/error_log"], ["WEB01_system/var_log/secure", "/var/log/secure"], ["WEB01_system/var_log/audit/audit.log", "/var/log/audit/audit.log"]]) {
      const want = readFileSync(path.join(FIXTURE, rel), "utf8").replace(/\n$/, "").split("\n");
      const got = await rows<any>(inc, `SELECT e.line_no, e.message FROM events e JOIN files f ON f.id = e.file_id WHERE f.path = $1 ORDER BY 1`, [server]);
      expect(got.map((r) => r.message), server).toEqual(want);
      expect(got.map((r) => r.line_no)).toEqual(want.map((_, i) => i + 1));
      other += want.length;
    }
    expect((await rows(inc, `SELECT count(*) AS n FROM events`))[0].n).toBe(String(total + other));

    for (const n of kept) {
      const want = readLines(n);
      const got = await rows<any>(
        inc,
        `SELECT e.line_no, e.message FROM events e JOIN files f ON f.id = e.file_id WHERE f.path = $1 ORDER BY 1`,
        ["/var/log/httpd/" + n],
      );
      expect(got.map((r) => r.message)).toEqual(want);
      expect(got.map((r) => r.line_no)).toEqual(want.map((_, i) => i + 1));
    }
    const ds = await rows<any>(inc, `SELECT "event.dataset" d, count(*) n FROM events GROUP BY 1 ORDER BY 1`);
    expect(ds).toEqual([{ d: "apache.access", n: "108" }, { d: "apache.access.unparsed", n: "3" }, { d: "apache.error", n: "3" }, { d: "apache.error.unparsed", n: "3" },
      { d: "auditd.log", n: "1" }, { d: "system.auth", n: "2" }]);
    // the fixture's secure has no year: 2026 comes from the listing mtime; times are host local (+07:00, learnt from the access logs)
    expect(await rows(inc, `SELECT strftime("@timestamp" AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S') t, "event.action" a, "event.outcome" o, "user.name" u
      FROM events WHERE "event.dataset" = 'system.auth' ORDER BY line_no`)).toEqual([
      { t: "2026-01-01T00:00:01", a: "ssh_login", o: "failure", u: "admin" }, { t: "2026-01-01T00:00:09", a: "ssh_login", o: "success", u: "deploy" }]);

    const d = (await app.inject({ url: "/api/incidents/sample-incident" })).json();
    expect(d.hosts.map((h: any) => h.hostname)).toEqual(["WEB01"]);
    expect(d.hosts[0]).toMatchObject({ acquisitions: 8, events: 120 }); // 111 access + 6 error_log + 2 secure + 1 audit lines
    expect(d.acquisitions.every((a: any) => a.files > 0)).toBe(true);
    expect((await app.inject({ url: "/api/incidents" })).json()).toMatchObject([{ id: "sample-incident", hosts: 1, events: 120 }]);
    expect(d.acquisitions.map((a: any) => a.kind).sort()).toEqual(["data_volatile", "etc_httpd", "etc_httpd_logs", "httpd_errors", "system", "tmp", "var_log", "var_www"]);
    await app.close();
  });

  it("maps prefix roots and acquisition-level files; every stored file has a sha256", async () => {
    const app = buildApp();
    await importFixture(app);
    const inc = await incidentDb("sample-incident");
    const f = await rows<any>(inc, `SELECT path, stored_path, type, sha256 FROM files WHERE type = 'f'`);
    const paths = f.map((x) => x.path);
    for (const p of [
      "/var/log/secure", "/var/log/audit/audit.log", "/etc/httpd/logs/shop_access.log", "/tmp/.x", "/var/www/html/shop/index.php",
      "/_acq/WEB01_20260101T000200Z_data_volatile/ps_tree.txt", "/_acq/WEB01_20260101T000100Z_var_www/var_www_listing.txt",
    ]) expect(paths).toContain(p);
    expect(f.filter((x) => x.stored_path).every((x) => /^[0-9a-f]{64}$/.test(x.sha256))).toBe(true);
    // the duplicate copy is indexed but has no events
    expect((await rows(inc, `SELECT count(*) n FROM events e JOIN files f ON f.id = e.file_id WHERE f.path LIKE '/etc/httpd/logs/%'`))[0].n).toBe("0");
    await app.close();
  });

  it("merges listing and tree: listing-only files have no stored_path; listing gives owner/mtime", async () => {
    const app = buildApp();
    await importFixture(app);
    const inc = await incidentDb("sample-incident");
    const f = await rows<any>(
      inc,
      `SELECT path, stored_path IS NULL AS missing, owner, type, link_target, strftime(mtime AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S') AS mt
       FROM files WHERE path LIKE '/var/www/%' ORDER BY path`,
    );
    const by = Object.fromEntries(f.map((x) => [x.path, x]));
    expect(by["/var/www/html/shop/missing_backdoor.php"]).toMatchObject({ missing: true, owner: "apache" });
    expect(by["/var/www/html/shop/old copy.php"]).toMatchObject({ missing: false, owner: "apache", mt: "2025-12-02T04:30:00" });
    expect(by["/var/www/html/shop/current"]).toMatchObject({ type: "l", link_target: "releases/v1", missing: true });
    expect(by["/var/www/html/shop/uploads/shell.php"].missing).toBe(false);
    await app.close();
  });

  it("takes atime/ctime from <kind>_times.txt, also for listing-only files; never from our own copy", async () => {
    const app = buildApp();
    await importFixture(app);
    const inc = await incidentDb("sample-incident");
    const t = await rows<any>(inc,
      `SELECT path, strftime(atime AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S') AS a, strftime(ctime AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S') AS c
       FROM files WHERE path IN ('/var/www/html/shop/uploads/shell.php', '/var/www/html/shop/missing_backdoor.php', '/var/www/html/shop/index.php') ORDER BY path`);
    expect(t).toEqual([
      { path: "/var/www/html/shop/index.php", a: null, c: null },
      { path: "/var/www/html/shop/missing_backdoor.php", a: "2025-12-04T01:02:03", c: "2025-12-02T21:15:09" },
      { path: "/var/www/html/shop/uploads/shell.php", a: "2025-12-05T08:00:00", c: "2025-12-02T21:15:09" },
    ]);
    const [{ host_id }] = await rows<any>(inc, `SELECT host_id FROM files WHERE path = '/var/www/html/shop/uploads/shell.php'`);
    const tree = (await app.inject({ url: `/api/incidents/sample-incident/hosts/${host_id}/tree?path=/var/www/html/shop/uploads` })).json();
    expect(tree.entries.find((e: any) => e.name === "shell.php")).toMatchObject({ atime: "2025-12-05T08:00:00.000000Z", ctime: "2025-12-02T21:15:09.000000Z" });
    await app.close();
  });

  it("re-import does not duplicate rows and keeps ids", async () => {
    const app = buildApp();
    await importFixture(app);
    const inc = await incidentDb("sample-incident");
    const cat = await catalogDb();
    const snap = async () => ({
      ev: await rows(inc, `SELECT count(*) n, md5(string_agg(id, ',' ORDER BY id)) h FROM events`),
      fi: await rows(inc, `SELECT count(*) n, md5(string_agg(id, ',' ORDER BY id)) h FROM files`),
      hosts: (await rows(cat, `SELECT count(*) n FROM hosts`))[0].n,
      acq: (await rows(cat, `SELECT count(*) n FROM acquisitions`))[0].n,
    });
    const before = await snap();
    const jobs = await importFixture(app);
    expect(jobs.length).toBe(2);
    expect(jobs.every((j: any) => j.status === "done")).toBe(true);
    expect(await snap()).toEqual(before);
    expect(before.hosts).toBe("1");
    expect(before.acq).toBe("8");
    await app.close();
  });

  it("moving the evidence folder and re-importing does not duplicate", async () => {
    const app = buildApp();
    await importFixture(app);
    const cat = await catalogDb();
    const inc = await incidentDb("sample-incident");
    const count = async () => [(await rows(cat, `SELECT count(*) n FROM acquisitions`))[0].n, (await rows(inc, `SELECT count(*) n FROM events`))[0].n];
    const before = await count();
    cpSync(FIXTURE, path.join(t.dir, "moved"), { recursive: true });
    await app.inject({ method: "POST", url: "/api/incidents/sample-incident/import", payload: { path: path.join(t.dir, "moved") } });
    await idle("sample-incident");
    expect(await count()).toEqual(before);
    expect((await rows<any>(cat, `SELECT source_path FROM acquisitions LIMIT 1`))[0].source_path).toContain("moved");
    await app.close();
  });

  it("marks queued/running jobs as failed on startup", async () => {
    const cat = await catalogDb();
    await rows(cat, `INSERT INTO jobs(id, incident_id, kind, status) VALUES ('j1', 'x', 'import', 'running'), ('j2', 'x', 'import', 'queued'), ('j3', 'x', 'import', 'done')`);
    await failInterruptedJobs();
    expect(await rows(cat, `SELECT id, status, error FROM jobs ORDER BY id`)).toEqual([
      { id: "j1", status: "failed", error: "interrupted by restart" }, { id: "j2", status: "failed", error: "interrupted by restart" },
      { id: "j3", status: "done", error: null },
    ]);
  });

  it("rejects bad paths and fails (not crashes) on a folder without artifacts", async () => {
    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "x" } });
    const post = (p: string) => app.inject({ method: "POST", url: "/api/incidents/x/import", payload: { path: p } });
    expect((await post(path.join(t.dir, "nope"))).statusCode).toBe(400);
    expect((await post(path.join(FIXTURE, "WEB01_20260101T000100Z_var_www/var_www_listing.txt"))).statusCode).toBe(400);
    expect((await post("relative")).statusCode).toBe(400);
    process.env.IR_IMPORT_ROOTS = FIXTURE; // t.dir is now outside the allowlist
    const outside = await post(t.dir);
    expect(outside.statusCode).toBe(400);
    expect(outside.json().error).toContain("IR_IMPORT_ROOTS");
    expect((await post(path.join(FIXTURE, "..", "sample-incident", ".."))).statusCode).toBe(400); // parent of the allowed root
    process.env.IR_IMPORT_ROOTS = [FIXTURE, t.dir].join(",");
    expect((await app.inject({ method: "POST", url: "/api/incidents/none/import", payload: { path: FIXTURE } })).statusCode).toBe(404);
    cpSync(path.join(FIXTURE, "WEB01_20260101T000100Z_var_www/var_www_listing.txt"), path.join(t.dir, "empty", "f.txt"));
    expect((await post(path.join(t.dir, "empty"))).statusCode).toBe(202);
    await idle("x");
    expect((await app.inject({ url: "/api/incidents/x/jobs" })).json()[0]).toMatchObject({ status: "failed" });
    await app.close();
  });
});

describe("preview and exclude", () => {
  const post = (app: ReturnType<typeof buildApp>, suffix: string, payload: object) =>
    app.inject({ method: "POST", url: `/api/incidents/pv${suffix}`, payload });

  it("preview lists detected folders and the unmatched ones without importing", async () => {
    const root = path.join(t.dir, "ev");
    cpSync(FIXTURE, root, { recursive: true });
    mkdirSync(path.join(root, "notes"));
    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "pv" } });
    const r = await post(app, "/import/preview", { path: root });
    expect(r.statusCode).toBe(200);
    const body = r.json();
    expect(body.unmatched).toEqual(["notes"]);
    expect(body.artifacts.map((a: any) => a.name)).toEqual([
      "WEB01_20260101T000000Z_var_log", "WEB01_20260101T000100Z_var_www", "WEB01_20260101T000200Z_data_volatile", "WEB01_20260101T000300Z_httpd_errors",
      "WEB01_etc_httpd", "WEB01_etc_httpd_logs", "WEB01_system", "WEB01_tmp",
    ]);
    expect(body.artifacts[0]).toEqual({ name: "WEB01_20260101T000000Z_var_log", host: "WEB01", kind: "var_log", acquiredAt: "2026-01-01T00:00:00Z", files: 1, suspect: false });
    expect(body.nested).toEqual([]);
    expect(body.artifacts[1].files).toBe(3); // prefix dir + listing + times
    expect((await app.inject({ url: "/api/incidents/pv" })).json().acquisitions).toEqual([]);
    await app.close();
  });

  it("exclude skips folders; names with separators are rejected", async () => {
    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "pv" } });
    const r = await post(app, "/import", { path: FIXTURE, exclude: ["WEB01_tmp", "WEB01_system", "not_there"] });
    expect(r.statusCode).toBe(202);
    await idle("pv");
    const d = (await app.inject({ url: "/api/incidents/pv" })).json();
    expect(d.acquisitions.map((a: any) => a.kind).sort()).toEqual(["data_volatile", "etc_httpd", "etc_httpd_logs", "httpd_errors", "var_log", "var_www"]);
    const f = await rows(await incidentDb("pv"), `SELECT 1 FROM files WHERE path = '/tmp/.x' OR path = '/var/log/secure'`);
    expect(f).toEqual([]);
    for (const bad of [["../x"], ["a/b"], ["a\\b"], [".."], [""], "WEB01_tmp"]) {
      expect((await post(app, "/import", { path: FIXTURE, exclude: bad })).statusCode).toBe(400);
      expect((await post(app, "/import/preview", { path: FIXTURE, exclude: bad })).statusCode).toBe(400);
    }
    await app.close();
  });
});

describe("large listings", () => {
  it("imports a 300k-entry listing without overflowing the stack", async () => {
    const art = path.join(t.dir, "BIG_20260101T000000Z_var_www");
    mkdirSync(art, { recursive: true });
    const n = 300_000;
    const body = Array.from({ length: n }, (_, i) => `-rw-r--r-- 1 root root 10 2020-01-01 00:00:00.000000000 +0700 f${i}.php`);
    writeFileSync(path.join(art, "var_www_listing.txt"), `/var/www/html:\ntotal 1\n${body.join("\n")}\n`);
    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "big" } });
    expect((await app.inject({ method: "POST", url: "/api/incidents/big/import", payload: { path: t.dir } })).statusCode).toBe(202);
    await idle("big");
    const job = (await app.inject({ url: "/api/incidents/big/jobs" })).json()[0];
    expect(job.error).toBeNull();
    expect(job.status).toBe("done");
    const [{ c }] = await rows(await incidentDb("big"), `SELECT count(*) c FROM files WHERE path LIKE '/var/www/html/f%'`);
    expect(Number(c)).toBe(n);
    await app.close();
  }, 60_000);
});
