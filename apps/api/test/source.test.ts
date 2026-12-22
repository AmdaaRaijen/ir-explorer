import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { incidentDb, rows } from "../src/db.js";
import { appRelative } from "../src/source.js";
import { idle } from "../src/import.js";
import { buildApp } from "../src/server.js";
import { FIXTURE, useTmp } from "./helpers.js";

const t = useTmp();
const SHOP = "/var/www/html/shop";
const SETTINGS_FS = path.join(FIXTURE, "WEB01_20260101T000100Z_var_www/var_www/var/www/html/shop/modules/settings/controllers/Settings.php");

async function setup(extra = false) {
  const app = buildApp();
  await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "Src" } });
  const run = async (p: string) => {
    expect((await app.inject({ method: "POST", url: "/api/incidents/src/import", payload: { path: p } })).statusCode).toBe(202);
    await idle("src");
  };
  await run(FIXTURE);
  if (extra) {
    const dir = path.join(t.dir, "extra/WEB01_20260102T000000Z_var_www/var_www/var/www/html/extra");
    mkdirSync(path.join(dir, "many"), { recursive: true });
    writeFileSync(path.join(dir, "bin.dat"), Buffer.from([0x50, 0x4b, 0, 3, 4, 0, 0xff, 0xfe]));
    writeFileSync(path.join(dir, "junk.bin"), Buffer.from(Array.from({ length: 2000 }, (_, i) => 0x80 + (i % 0x70)))); // no NUL, but not text
    writeFileSync(path.join(dir, "latin1.txt"), Buffer.concat([Buffer.from("plain text ".repeat(30)), Buffer.from([0xc3])])); // one stray byte in real text is not binary
    writeFileSync(path.join(dir, "mixed.txt"), Buffer.concat([Buffer.from("café "), Buffer.from([0xa5]), Buffer.from(" end")]));
    writeFileSync(path.join(dir, "page.html"), "<script>alert(1)</script>");
    writeFileSync(path.join(dir, "big.txt"), "line of text\n".repeat(500_000)); // 6.5 MB
    for (let i = 0; i < 2005; i++) writeFileSync(path.join(dir, "many", `f${String(i).padStart(4, "0")}.txt`), "");
    await run(path.join(t.dir, "extra"));
  }
  const get = async (url: string) => {
    const r = await app.inject({ url: `/api/incidents/src${url}` });
    return { status: r.statusCode, body: r.headers["content-type"]?.toString().includes("json") ? r.json() : null, headers: r.headers, raw: r.rawPayload };
  };
  const host = (await app.inject({ url: "/api/incidents/src" })).json().hosts[0].id as string;
  const byPath = async (p: string) => (await get(`/files/by-path?host=${host}&path=${encodeURIComponent(p)}`)).body.files[0]?.id as string;
  return { app, get, host, byPath };
}

describe("tree", () => {
  it("root: directories first, and directories that only exist implicitly are synthesised", async () => {
    const { app, get, host } = await setup();
    const r = await get(`/hosts/${host}/tree?path=/`);
    const names = r.body.entries.map((e: any) => e.name);
    expect(names).toEqual(["_acq", "etc", "tmp", "var"]);
    expect(r.body.entries.every((e: any) => e.type === "d" && e.child_count > 0)).toBe(true);
    expect(r.body.entries[0].id).toBeNull(); // /_acq has no row of its own: synthesised from the paths below it
    expect(r.body.truncated).toBe(false);
    await app.close();
  });

  it("a directory lists its direct children with listing metadata and content flags", async () => {
    const { app, get, host } = await setup();
    const r = await get(`/hosts/${host}/tree?path=${SHOP}`);
    const e = Object.fromEntries(r.body.entries.map((x: any) => [x.name, x]));
    expect(r.body.entries.map((x: any) => x.name)).toEqual(["application", "modules", "system", "uploads", "current", "index.php", "login.php", "missing_backdoor.php", "old copy.php"]);
    expect(e.modules).toMatchObject({ type: "d", child_count: 2, path: `${SHOP}/modules` }); // settings (tree) + orders (listing only)
    expect(e["missing_backdoor.php"]).toMatchObject({ type: "f", has_content: false, owner: "apache", size: 77 });
    expect(e["index.php"]).toMatchObject({ type: "f", has_content: true });
    expect(e.current).toMatchObject({ type: "l", link_target: "releases/v1" });
    expect(e["old copy.php"].mtime).toBe("2025-12-02T04:30:00.000000Z");
    expect((await get(`/hosts/${host}/tree?path=${SHOP}/`)).body.entries.length).toBe(r.body.entries.length); // trailing slash is the same dir
    expect((await get(`/hosts/${host}/tree?path=/nope`)).body.entries).toEqual([]);
    expect((await get(`/hosts/${host}/tree?path=relative`)).status).toBe(400);
    expect((await get(`/hosts/nohost/tree?path=/`)).body.entries).toEqual([]);
    await app.close();
  });

  it("ignores malformed leading double-slash paths instead of returning an empty-name root loop", async () => {
    const { app, get, host } = await setup();
    const inc = await incidentDb("src");
    await rows(inc, `INSERT INTO files (id, host_id, acquisition_id, path, stored_path, type) VALUES ('bad1', $1, 'a1', '///MACOSX/._foo.json', NULL, 'f')`, [host]);
    const r = await get(`/hosts/${host}/tree?path=/`);
    expect(r.body.entries.some((e: any) => e.name === "" || e.path === "/")).toBe(false);
    await app.close();
  });

  it("caps at 2000 entries and says so", async () => {
    const { app, get, host } = await setup(true);
    const r = await get(`/hosts/${host}/tree?path=/var/www/html/extra/many`);
    expect(r.body.entries.length).toBe(2000);
    expect(r.body.truncated).toBe(true);
    await app.close();
  });
});

describe("file content", () => {
  it("text files come back with metadata; the content is the file", async () => {
    const { app, get, byPath } = await setup();
    const id = await byPath(`${SHOP}/modules/settings/controllers/Settings.php`);
    const r = (await get(`/files/${id}`)).body;
    expect(r).toMatchObject({ path: `${SHOP}/modules/settings/controllers/Settings.php`, type: "f", binary: false, truncated: false, has_content: true, host: { hostname: "WEB01" } });
    expect(r.content).toBe(readFileSync(SETTINGS_FS, "utf8"));
    expect(r.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(r.size).toBe(readFileSync(SETTINGS_FS).length);
    await app.close();
  });

  it("listing-only files say so, and unknown ids are 404", async () => {
    const { app, get, byPath } = await setup();
    const r = (await get(`/files/${await byPath(`${SHOP}/modules/orders/controllers/Orders.php`)}`)).body;
    expect(r).toMatchObject({ content: null, has_content: false, reason: "listing only", owner: "apache", mode: "-rw-r--r--" });
    expect((await get(`/files/nope`)).status).toBe(404);
    expect((await get(`/files/nope/raw`)).status).toBe(404);
    await app.close();
  });

  it("binary detection: NUL in the first 8 KB, or mostly undecodable bytes; invalid bytes in real text are decoded per sequence", async () => {
    const { app, get, byPath } = await setup(true);
    const f = async (n: string) => (await get(`/files/${await byPath(`/var/www/html/extra/${n}`)}`)).body;
    expect(await f("bin.dat")).toMatchObject({ binary: true, content: null });
    expect(await f("junk.bin")).toMatchObject({ binary: true, content: null });
    expect((await f("mixed.txt")).content).toBe("café ¥ end");
    expect(await f("mixed.txt")).toMatchObject({ binary: false });
    expect((await f("latin1.txt")).binary).toBe(false);
    await app.close();
  });

  it("text beyond 5 MB is cut and flagged", async () => {
    const { app, get, byPath } = await setup(true);
    const r = (await get(`/files/${await byPath("/var/www/html/extra/big.txt")}`)).body;
    expect(r.truncated).toBe(true);
    expect(r.content.length).toBe(5 * 1024 * 1024);
    expect(r.size).toBe(6_500_000);
    await app.close();
  });

  it("by-path needs host and path and returns the ids", async () => {
    const { app, get, host } = await setup();
    expect((await get(`/files/by-path?host=${host}`)).status).toBe(400);
    const r = (await get(`/files/by-path?host=${host}&path=${encodeURIComponent("/etc/httpd/conf/httpd.conf")}`)).body.files;
    expect(r.length).toBe(1);
    expect(r[0]).toMatchObject({ type: "f", has_content: true });
    expect((await get(`/files/by-path?host=${host}&path=/nope`)).body.files).toEqual([]);
    await app.close();
  });
});

describe("raw download and the stored_path guard", () => {
  it("evidence is only ever an attachment: octet-stream, nosniff, sanitised name, exact bytes", async () => {
    const { app, get, byPath } = await setup(true);
    const html = await get(`/files/${await byPath("/var/www/html/extra/page.html")}/raw`);
    expect(html.status).toBe(200);
    expect(html.headers["content-type"]).toBe("application/octet-stream");
    expect(html.headers["content-disposition"]).toBe('attachment; filename="page.html"');
    expect(html.headers["x-content-type-options"]).toBe("nosniff");
    expect(html.raw.toString()).toBe("<script>alert(1)</script>");
    const sp = await get(`/files/${await byPath(`${SHOP}/old copy.php`)}/raw`);
    expect(sp.headers["content-disposition"]).toBe('attachment; filename="old_copy.php"');
    expect((await get(`/files/${await byPath(`${SHOP}/modules/orders/controllers/Orders.php`)}/raw`)).status).toBe(404); // listing only
    await app.close();
  });

  it("content is read only when the stored path is inside an import root", async () => {
    const { app, get, byPath } = await setup();
    const id = await byPath(`${SHOP}/modules/settings/controllers/Settings.php`);
    expect((await get(`/files/${id}`)).body.content).toContain("get_list");
    process.env.IR_IMPORT_ROOTS = path.join(t.dir, "elsewhere"); // the evidence is no longer under a configured root
    mkdirSync(process.env.IR_IMPORT_ROOTS, { recursive: true });
    const r = (await get(`/files/${id}`)).body;
    expect(r).toMatchObject({ content: null, has_content: true });
    expect(r.reason).toContain("import roots");
    expect((await get(`/files/${id}/raw`)).status).toBe(404);
    await app.close();
  });

  it("no request parameter ever becomes a filesystem path", async () => {
    const { app, get, host } = await setup();
    for (const p of ["/files/..%2F..%2Fpackage.json", "/files/%2Fetc%2Fpasswd", `/files/by-path?host=${host}&path=${encodeURIComponent("../../package.json")}`]) {
      const r = await get(p);
      expect([200, 404], p).toContain(r.status);
      if (r.body?.files) expect(r.body.files).toEqual([]);
    }
    await app.close();
  });
});

describe("requests and similar files", () => {
  it("requests: total, first/last seen, top IPs, statuses and the KQL that reproduces them", async () => {
    const { app, get, byPath } = await setup();
    const id = await byPath(`${SHOP}/modules/settings/controllers/Settings.php`);
    const r = (await get(`/files/${id}/requests`)).body;
    expect(r.total).toBe(2);
    expect(r.statuses).toEqual([{ status: 200, count: 2 }]);
    expect(r.top_ips.reduce((s: number, x: any) => s + x.count, 0)).toBe(2);
    expect(r.first_seen <= r.last_seen).toBe(true);
    expect(r.kql).toBe(`ir.code.file_id:"${id}"`);
    const found = await app.inject({ url: "/api/incidents/src/events/search", query: { q: r.kql } });
    expect(found.json().total).toBe(2);
    const none = (await get(`/files/${await byPath(`${SHOP}/login.php`)}/requests`)).body;
    expect(none.total).toBeGreaterThan(0);
    expect((await get(`/files/${await byPath(`${SHOP}/old copy.php`)}/requests`)).body).toMatchObject({ total: 0, top_ips: [], first_seen: null });
    await app.close();
  });

  it("similar: same sha256 first, then same size, then suffix only", async () => {
    const { app, get, byPath } = await setup();
    const s = (await get(`/files/${await byPath(`${SHOP}/modules/settings/controllers/Settings.php`)}/similar`)).body;
    expect(s.suffix).toBe("modules/settings/controllers/Settings.php");
    expect(s.files).toEqual([expect.objectContaining({ path: "/var/www/html/blog/modules/settings/controllers/Settings.php", match: "sha256", has_content: true })]);
    // the shop's Orders controller is listing only: the sibling app's copy has the same size
    const o = (await get(`/files/${await byPath(`${SHOP}/modules/orders/controllers/Orders.php`)}/similar`)).body;
    expect(o.files).toEqual([expect.objectContaining({ path: "/var/www/html/blog/modules/orders/controllers/Orders.php", match: "size", has_content: true })]);
    expect((await get(`/files/${await byPath(`${SHOP}/login.php`)}/similar`)).body.files).toEqual([]);
    await app.close();
  });

  it("appRelative: after the docroot, else after /var/www/<x>/<app>/, else the base name", () => {
    expect(appRelative("/srv/a/x/y.php", ["/srv/a"])).toBe("x/y.php");
    expect(appRelative("/srv/ab/x.php", ["/srv/a"])).toBe("x.php");
    expect(appRelative("/var/www/html/app/modules/m/c.php", [])).toBe("modules/m/c.php");
    expect(appRelative("/tmp/z.php", [])).toBe("z.php");
  });
});
