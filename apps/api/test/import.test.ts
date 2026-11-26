import { cpSync, readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { gunzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { catalogDb, incidentDb, rows } from "../src/db.js";
import { idle, parseArtifactName, scanArtifacts, walkTree } from "../src/import.js";
import { buildApp } from "../src/server.js";
import { FIXTURE, useTmp } from "./helpers.js";

const t = useTmp();
const LOGDIR = path.join(FIXTURE, "WEB01_20260101T000000Z_var_log/var_log/var/log/httpd");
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
    expect((await scanArtifacts(FIXTURE)).map((a) => [a.host, a.kind])).toEqual([["WEB01", "var_log"], ["WEB01", "var_www"]]);
  });
  it("strips artifact folder and prefix dir from stored paths", async () => {
    const f = await walkTree(path.join(FIXTURE, "WEB01_20260101T000000Z_var_log"), "var_log");
    const log = f.find((x) => x.path === "/var/log/httpd/shop_access.log")!;
    expect(log.stored_path).toBe(path.join(LOGDIR, "shop_access.log"));
    expect(log.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(f.some((x) => x.path.includes("var_log/"))).toBe(false);
  });
});

describe("import end to end", () => {
  it("event count == non-deduped line count, and line N message == source line N", async () => {
    const app = buildApp();
    const jobs = await importFixture(app);
    expect(jobs[0]).toMatchObject({ status: "done", progress: 100, error: null });
    expect(jobs[0].log).toContain("skip WEB01:/var/log/httpd/shop_access.log-20251231.gz");

    const present = readdirSync(LOGDIR).filter((n) => n.includes("access"));
    const kept = present.filter((n) => !(n.endsWith(".gz") && present.includes(n.slice(0, -3))));
    const total = kept.reduce((s, n) => s + readLines(n).length, 0);
    expect(total).toBe(50 + 10 + 6);
    const inc = await incidentDb("sample-incident");
    expect((await rows(inc, `SELECT count(*) AS n FROM events`))[0].n).toBe(String(total));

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
    expect(ds).toEqual([{ d: "apache.access", n: "63" }, { d: "apache.access.unparsed", n: "3" }]);

    const d = (await app.inject({ url: "/api/incidents/sample-incident" })).json();
    expect(d.hosts.map((h: any) => h.hostname)).toEqual(["WEB01"]);
    expect(d.acquisitions.map((a: any) => a.kind)).toEqual(["var_log", "var_www"]);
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
    expect(before.acq).toBe("2");
    await app.close();
  });

  it("rejects bad paths and fails (not crashes) on a folder without artifacts", async () => {
    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "x" } });
    const post = (p: string) => app.inject({ method: "POST", url: "/api/incidents/x/import", payload: { path: p } });
    expect((await post(path.join(t.dir, "nope"))).statusCode).toBe(400);
    expect((await post(path.join(FIXTURE, "WEB01_20260101T000100Z_var_www/var_www_listing.txt"))).statusCode).toBe(400);
    expect((await post("relative")).statusCode).toBe(400);
    expect((await app.inject({ method: "POST", url: "/api/incidents/none/import", payload: { path: FIXTURE } })).statusCode).toBe(404);
    cpSync(path.join(FIXTURE, "WEB01_20260101T000100Z_var_www/var_www_listing.txt"), path.join(t.dir, "empty", "f.txt"));
    expect((await post(path.join(t.dir, "empty"))).statusCode).toBe(202);
    await idle("x");
    expect((await app.inject({ url: "/api/incidents/x/jobs" })).json()[0]).toMatchObject({ status: "failed" });
    await app.close();
  });
});
