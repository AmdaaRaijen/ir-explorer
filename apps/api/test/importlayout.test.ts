import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { incidentDb, rows } from "../src/db.js";
import { idle } from "../src/import.js";
import { buildApp } from "../src/server.js";
import { useTmp } from "./helpers.js";

const t = useTmp();
const put = (rel: string, data = "x\n") => {
  const p = path.join(t.dir, rel);
  mkdirSync(path.dirname(p), { recursive: true });
  writeFileSync(p, data);
};
const ACCESS = `192.0.2.1 - - [01/Jan/2026:07:00:00 +0700] "GET / HTTP/1.1" 200 5 "-" "curl/8.4.0"\n`;

async function app() {
  const a = buildApp();
  await a.inject({ method: "POST", url: "/api/incidents", payload: { name: "L" } });
  return a;
}
const preview = async (a: Awaited<ReturnType<typeof app>>, p: string) =>
  (await a.inject({ method: "POST", url: "/api/incidents/l/import/preview", payload: { path: p } })).json();

describe("import layout checks", () => {
  it("preview: a wrapper folder around the artifact folders is found, loose files are listed", async () => {
    put("up/evidence/case1/WEB01_20260101T000000Z_var_log/var_log/httpd/access_log", ACCESS);
    put("up/evidence/case1/WEB01_etc_httpd/x.conf");
    put("up/readme.txt");
    const r = await preview(await app(), path.join(t.dir, "up"));
    expect(r.artifacts).toEqual([]);
    expect(r.looseFiles).toEqual(["readme.txt"]);
    expect(r.nested).toEqual([{ path: "evidence/case1", artifacts: 2 }]);
  });

  it("preview: folders like var_log at the top are flagged as the contents of one acquisition", async () => {
    put("raw/var_log/httpd/access_log", ACCESS);
    put("raw/WEB01_tmp/a");
    const r = await preview(await app(), path.join(t.dir, "raw"));
    expect(r.artifacts.map((a: any) => [a.name, a.suspect])).toEqual([["var_log", true], ["WEB01_tmp", false]]);
    expect(r.nested).toEqual([]); // a usable artifact is here: no search
  });

  it("import `as`: the folder itself becomes one acquisition with that name; bad names are rejected", async () => {
    put("one/var_log/httpd/access_log", ACCESS);
    put("one/notes.txt");
    const a = await app();
    const bad = await a.inject({ method: "POST", url: "/api/incidents/l/import", payload: { path: path.join(t.dir, "one"), as: "../x_y" } });
    expect(bad.statusCode).toBe(400);
    expect((await a.inject({ method: "POST", url: "/api/incidents/l/import", payload: { path: path.join(t.dir, "one"), as: "nohost" } })).statusCode).toBe(400);
    const r = await a.inject({ method: "POST", url: "/api/incidents/l/import", payload: { path: path.join(t.dir, "one"), as: "WEB02_20260102T030405Z_logs" } });
    expect(r.statusCode).toBe(202);
    await idle("l");
    const detail = (await a.inject({ url: "/api/incidents/l" })).json();
    expect(detail.hosts.map((h: any) => h.hostname)).toEqual(["WEB02"]);
    expect(detail.acquisitions[0]).toMatchObject({ kind: "logs" });
    const files = await rows<any>(await incidentDb("l"), `SELECT path FROM files WHERE type = 'f' ORDER BY path`);
    expect(files.map((f) => f.path)).toEqual(["/_acq/WEB02_20260102T030405Z_logs/notes.txt", "/var/log/httpd/access_log"]);
    expect((await rows<any>(await incidentDb("l"), `SELECT count(*) AS n FROM events WHERE "event.dataset" = 'apache.access'`))[0].n).toBe("1");
  });

  it("GET /api/import-roots lists the configured roots", async () => {
    const r = (await (await app()).inject({ url: "/api/import-roots" })).json();
    expect(r.roots).toContain(t.dir);
    expect(typeof r.docker).toBe("boolean");
  });
});
