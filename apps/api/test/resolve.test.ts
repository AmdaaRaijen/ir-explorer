import { describe, expect, it } from "vitest";
import { incidentDb, rows } from "../src/db.js";
import { idle } from "../src/import.js";
import { Resolver, applyRoutes, normalizeUrlPath, parseRoutes, type FileRef } from "../src/resolve.js";
import { buildApp } from "../src/server.js";
import type { Vhost } from "../src/vhost.js";
import { FIXTURE, useTmp } from "./helpers.js";

useTmp();

const SETTINGS = ["<?php", "class Settings extends MX_Controller", "{", "    function index() {}", "    public function get_list()", "    {", "    }", "}"].join("\n");
const ROUTES = ["<?php", "$route['default_controller'] = 'welcome';", "$route['my/settings'] = 'settings/get_list';", "$route['product/(:num)'] = 'orders/show/$1';", "$route['blog/(:any)'] = 'blog/post/view/$1';"].join("\n");

/** [path, type, content]; content undefined = listing only */
function env(entries: [string, string, string?][]) {
  const index = new Map<string, FileRef>();
  const content = new Map<string, string>();
  let reads = 0;
  entries.forEach(([p, type, c], i) => {
    index.set(p, { id: `f${i}`, type, storedPath: c === undefined ? null : `/x${i}` });
    if (c !== undefined) content.set(`f${i}`, c);
  });
  const id = (p: string) => index.get(p)!.id;
  return { r: new Resolver({ index, read: async (ref) => (reads++, content.get(ref.id) ?? null) }), id, reads: () => reads };
}
const vhost = (over: Partial<Vhost> = {}): Vhost => ({
  id: "v", serverName: "x.test", serverAliases: [], documentRoot: "/var/www/html/shop", accessLogs: [], errorLog: null, aliases: [],
  directoryIndex: ["index.php", "index.html"], confFile: "/etc/httpd/conf.d/ssl.conf", confLine: 1, isDefault: false, ...over,
});
const R = "/var/www/html/shop";
const CI: [string, string, string?][] = [
  [R, "d"], [`${R}/index.php`, "f", "<?php"], [`${R}/system/core/CodeIgniter.php`, "f", "<?php"],
  [`${R}/application/config/routes.php`, "f", ROUTES],
];

describe("normalizeUrlPath", () => {
  it("collapses // and /./ and resolves ..", () => expect(normalizeUrlPath("//a/./b/../c//d")).toEqual({ segs: ["a", "c", "d"], dir: false }));
  it("a path that climbs above the docroot is unresolved, however it is encoded", () => {
    expect(normalizeUrlPath("/../x")).toBeNull();
    expect(normalizeUrlPath("/a/../../x")).toBeNull();
    expect(normalizeUrlPath("/a/%2e%2e/%2e%2e/x")).toBeNull();
    expect(normalizeUrlPath(String.raw`/a/\x2e\x2e/\x2e\x2e/x`)).toBeNull();
    expect(normalizeUrlPath("/a%00.php")).toBeNull();
  });
  it("keeps the trailing slash as a directory hint", () => {
    expect(normalizeUrlPath("/")).toEqual({ segs: [], dir: true });
    expect(normalizeUrlPath("/a/")).toEqual({ segs: ["a"], dir: true });
    expect(normalizeUrlPath("/a/..")?.dir).toBe(true);
  });
});

describe("CI3 routes", () => {
  const routes = parseRoutes(ROUTES);
  it("parses single-line $route entries and skips the reserved keys", () =>
    expect(routes).toEqual([["my/settings", "settings/get_list"], ["product/(:num)", "orders/show/$1"], ["blog/(:any)", "blog/post/view/$1"]]));
  it("literal first, then (:num) / (:any) with back references", () => {
    expect(applyRoutes(routes, "my/settings")).toBe("settings/get_list");
    expect(applyRoutes(routes, "product/42")).toBe("orders/show/42");
    expect(applyRoutes(routes, "product/abc")).toBeNull();
    expect(applyRoutes(routes, "blog/a/b")).toBe("blog/post/view/a/b");
    expect(applyRoutes(routes, "x".repeat(300))).toBeNull();
  });
  it("a bad regex in the file does not throw", () => expect(applyRoutes([["(", "a/b"]], "x")).toBeNull());
});

describe("Resolver", () => {
  it("direct file is exact (line 1, symbol = file name); DirectoryIndex for / and directories", async () => {
    const { r, id } = env([...CI, [`${R}/uploads`, "d"], [`${R}/uploads/x.php`, "f", "<?php"], [`${R}/docs`, "d"], [`${R}/docs/index.html`, "f", ""]]);
    expect(await r.resolve(vhost(), "/uploads/x.php")).toEqual({ fileId: id(`${R}/uploads/x.php`), line: 1, symbol: "x.php", method: "exact" });
    expect(await r.resolve(vhost(), "/")).toMatchObject({ fileId: id(`${R}/index.php`), method: "exact", symbol: "index.php" });
    expect(await r.resolve(vhost(), "/docs/")).toMatchObject({ fileId: id(`${R}/docs/index.html`), method: "exact" });
    expect(await r.resolve(vhost(), "/docs")).toMatchObject({ fileId: id(`${R}/docs/index.html`) });
    expect(await r.resolve(vhost(), "/uploads/")).toBeNull(); // directory without an index
    expect(await r.resolve(vhost({ directoryIndex: ["default.htm"] }), "/")).toBeNull();
  });

  it("normalises before looking up, and a traversal never escapes", async () => {
    const { r, id } = env([...CI, [`${R}/uploads`, "d"]]);
    expect(await r.resolve(vhost(), "/uploads/../index.php")).toMatchObject({ fileId: id(`${R}/index.php`), method: "exact" });
    expect(await r.resolve(vhost(), "//uploads/./../index.php")).toMatchObject({ method: "exact" });
    expect(await r.resolve(vhost(), "/../../../etc/passwd")).toBeNull();
    expect(await r.resolve(vhost(), "/uploads/../../index.php")).toBeNull();
    expect(await r.resolve(vhost({ documentRoot: null }), "/index.php")).toBeNull();
  });

  it("CI3 + HMVC: module controller by convention, method line from the content, default method index", async () => {
    const { r, id } = env([...CI, [`${R}/modules/settings/controllers/Settings.php`, "f", SETTINGS]]);
    expect(await r.resolve(vhost(), "/index.php/settings/get_list")).toEqual({
      fileId: id(`${R}/modules/settings/controllers/Settings.php`), line: 5, symbol: "Settings::get_list", method: "route",
    });
    expect(await r.resolve(vhost(), "/index.php/settings")).toMatchObject({ symbol: "Settings::index", line: 4 });
    expect(await r.resolve(vhost(), "/index.php/settings/GET_LIST/extra/args")).toMatchObject({ symbol: "Settings::GET_LIST", line: 5 }); // method match is case-insensitive
    expect(await r.resolve(vhost(), "/index.php/settings/nope")).toMatchObject({ symbol: "Settings::nope", line: null, method: "route" });
  });

  it("also looks in application/modules, module/controller/method and application/controllers/subdir", async () => {
    const { r, id } = env([
      ...CI,
      [`${R}/application/modules/blog/controllers/Post.php`, "f", "<?php\nclass Post {\n function view() {}\n}"],
      [`${R}/application/controllers/admin`, "d"], [`${R}/application/controllers/admin/Users.php`, "f", "<?php\nclass Users {\n function edit() {}\n}"],
      [`${R}/application/controllers/Home.php`, "f", "<?php\nclass Home {\n function index() {}\n}"],
    ]);
    expect(await r.resolve(vhost(), "/index.php/blog/post/view")).toMatchObject({ fileId: id(`${R}/application/modules/blog/controllers/Post.php`), symbol: "Post::view", line: 3 });
    expect(await r.resolve(vhost(), "/index.php/admin/users/edit/7")).toMatchObject({ fileId: id(`${R}/application/controllers/admin/Users.php`), symbol: "Users::edit", line: 3 });
    expect(await r.resolve(vhost(), "/index.php/home")).toMatchObject({ symbol: "Home::index", line: 3 });
  });

  it("applies application/config/routes.php before the convention", async () => {
    const { r, id } = env([
      ...CI, [`${R}/modules/settings/controllers/Settings.php`, "f", SETTINGS],
      [`${R}/modules/orders/controllers/Orders.php`, "f", "<?php\nclass Orders {\n function show($id) {}\n}"],
    ]);
    expect(await r.resolve(vhost(), "/index.php/my/settings")).toMatchObject({ fileId: id(`${R}/modules/settings/controllers/Settings.php`), symbol: "Settings::get_list", line: 5 });
    expect(await r.resolve(vhost(), "/index.php/product/42")).toMatchObject({ symbol: "Orders::show", line: 3 });
  });

  it("a controller that only exists in the listing is still a route, with line NULL", async () => {
    const { r, id, reads } = env([...CI, [`${R}/modules/orders/controllers/Orders.php`, "f"]]);
    expect(await r.resolve(vhost(), "/index.php/orders/show/12")).toEqual({
      fileId: id(`${R}/modules/orders/controllers/Orders.php`), line: null, symbol: "Orders::show", method: "route",
    });
    expect(reads()).toBe(1); // only routes.php was read
  });

  it("only the front controller is known -> guess; no routes.php still works", async () => {
    const { r, id } = env([[R, "d"], [`${R}/index.php`, "f", "<?php"], [`${R}/system/core/CodeIgniter.php`, "f", "<?php"]]);
    expect(await r.resolve(vhost(), "/index.php/nosuch/thing")).toEqual({ fileId: id(`${R}/index.php`), line: 1, symbol: "index.php", method: "guess" });
  });

  it("a non-CI script gets PATH_INFO as exact; the longest existing .php prefix wins", async () => {
    const { r, id } = env([[R, "d"], [`${R}/services/x.php`, "f", "<?php"], [`${R}/services/x.php/y.php`, "f", "<?php"]]);
    expect(await r.resolve(vhost(), "/services/x.php/extra")).toMatchObject({ fileId: id(`${R}/services/x.php`), method: "exact" });
    expect(await r.resolve(vhost(), "/services/x.php/y.php")).toMatchObject({ fileId: id(`${R}/services/x.php/y.php`) });
  });

  it("missing: something with an extension that no acquisition has; extension-less unknown paths stay unresolved", async () => {
    const { r } = env(CI);
    expect(await r.resolve(vhost(), "/nonexistent_backdoor.php")).toEqual({ fileId: null, line: null, symbol: "nonexistent_backdoor.php", method: "missing" });
    expect(await r.resolve(vhost(), "/favicon.ico")).toMatchObject({ method: "missing" });
    const plain = env([[R, "d"]]);
    expect(await plain.r.resolve(vhost(), "/whatever")).toBeNull();
  });

  it("extension-less paths in a CI3 docroot are routed as if rewritten to index.php", async () => {
    const { r } = env([...CI, [`${R}/modules/settings/controllers/Settings.php`, "f", SETTINGS]]);
    expect(await r.resolve(vhost(), "/settings/get_list")).toMatchObject({ symbol: "Settings::get_list", method: "route" });
    expect(await r.resolve(vhost(), "/nothing/here")).toBeNull();
  });

  it("Alias maps a URL prefix to another directory", async () => {
    const { r, id } = env([...CI, ["/var/www/static", "d"], ["/var/www/static/app.js", "f", ""]]);
    expect(await r.resolve(vhost({ aliases: [{ url: "/static", path: "/var/www/static" }] }), "/static/app.js")).toMatchObject({ fileId: id("/var/www/static/app.js"), method: "exact" });
  });

  it("reads each controller once however many requests hit it", async () => {
    const { r, reads } = env([...CI, [`${R}/modules/settings/controllers/Settings.php`, "f", SETTINGS]]);
    for (let i = 0; i < 200; i++) await r.resolve(vhost(), `/index.php/settings/get_list/${i}`);
    expect(reads()).toBe(2); // routes.php + the controller
  });
});

describe("resolver on the imported fixture", () => {
  async function imported() {
    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "Res" } });
    await app.inject({ method: "POST", url: "/api/incidents/res/import", payload: { path: FIXTURE } });
    await idle("res");
    const search = async (q: string) => (await app.inject({ url: "/api/incidents/res/events/search", query: { q, limit: "500" } })).json().rows as Record<string, any>[];
    return { app, search };
  }
  const SET = "/var/www/html/shop/modules/settings/controllers/Settings.php";

  it("resolves every case in the fixture", async () => {
    const { app, search } = await imported();
    const one = async (q: string) => {
      const r = await search(q);
      expect(r.length, q).toBe(1);
      return r[0];
    };
    expect(await one(`path:/index.php/settings/get_list`)).toMatchObject({ "ir.code.method": "route", "ir.code.symbol": "Settings::get_list", "ir.code.line": 16, "ir.code.path": SET });
    expect(await one(`path:/index.php/my/settings`)).toMatchObject({ "ir.code.method": "route", "ir.code.symbol": "Settings::get_list", "ir.code.line": 16, "ir.code.path": SET });
    expect(await one(`path:/uploads/x.php`)).toMatchObject({ "ir.code.method": "exact", "ir.code.symbol": "x.php", "ir.code.line": 1, "ir.code.path": "/var/www/html/shop/uploads/x.php" });
    expect(await one(`path:/index.php/orders/show/12`)).toMatchObject({
      "ir.code.method": "route", "ir.code.symbol": "Orders::show", "ir.code.line": null, "ir.code.path": "/var/www/html/shop/modules/orders/controllers/Orders.php",
    });
    expect(await one(`path:/nonexistent_backdoor.php`)).toMatchObject({ "ir.code.method": "missing", "ir.code.file_id": null, "http.response.status_code": 200 });
    expect(await one(`path:/index.php/nosuchmodule/run`)).toMatchObject({ "ir.code.method": "guess", "ir.code.symbol": "index.php" });
    expect(await one(`url:"/uploads/../index.php"`)).toMatchObject({ "ir.code.method": "exact", "ir.code.symbol": "index.php" });
    const trav = await one(`path:/../../../etc/passwd`);
    expect(trav["ir.code.method"]).toBeNull(); // never escapes the docroot
    expect(trav["ir.vhost_id"]).not.toBeNull();
    const slash = await search(`path:/ AND status:200`);
    expect(slash.length).toBeGreaterThan(1);
    expect(slash.every((e) => e["ir.code.method"] === "exact" && e["ir.code.symbol"] === "index.php")).toBe(true);

    // generated lines: login.php exists, search.php (200) is missing, missing.php (404) is just a 404
    expect((await search(`path:/login.php`)).every((e) => e["ir.code.method"] === "exact")).toBe(true);
    expect((await search(`path:/search.php AND status:200`)).every((e) => e["ir.code.method"] === "missing")).toBe(true);
    expect((await search(`path:/missing.php`)).every((e) => e["ir.code.method"] === null)).toBe(true);
    await app.close();
  });

  it("vhosts: the active config only, conf_file:line kept, logs matched by name through rotation and the symlinked path", async () => {
    const { app, search } = await imported();
    const v = (await app.inject({ url: "/api/incidents/res/vhosts" })).json();
    expect(v.map((x: any) => x.server_name).sort()).toEqual(["(default)", "blog.example.test", "shop.example.test"]);
    expect(v.find((x: any) => x.document_root === "/var/www/old/shop")).toBeUndefined(); // ssl.conf.ORG is not included
    const shop = v.find((x: any) => x.server_name === "shop.example.test");
    expect(shop).toMatchObject({ document_root: "/var/www/html/shop", conf_file: "/etc/httpd/conf.d/ssl.conf", conf_line: 2, hostname: "WEB01", server_aliases: ["www.shop.example.test", "m.shop.example.test"] });
    expect(shop.conf_file_id).toBeTruthy();
    // every ingested access log (plain, rotated plain, rotated gz) belongs to the shop vhost
    const ev = await search("");
    expect(new Set(ev.map((e) => e["ir.vhost_id"]))).toEqual(new Set([shop.id]));
    await app.close();
  });

  it("runs once per unique (vhost, method, path), and POST /resolve re-runs only the resolver, idempotently", async () => {
    const { app, search } = await imported();
    const jobs = (await app.inject({ url: "/api/incidents/res/jobs" })).json();
    const m = /resolver WEB01: (\d+) vhosts, (\d+) unique requests, exact (\d+), route (\d+), guess (\d+), missing (\d+), unresolved (\d+) events, (\d+) ms/.exec(jobs[0].log);
    expect(m).not.toBeNull();
    const inc = await incidentDb("res");
    const uniq = Number((await rows(inc, `SELECT count(*) AS n FROM (SELECT DISTINCT COALESCE("ir.vhost_id", ''), COALESCE("http.request.method", ''), "url.path" FROM events WHERE "url.path" IS NOT NULL)`))[0].n);
    const total = Number((await rows(inc, `SELECT count(*) AS n FROM events`))[0].n);
    expect(Number(m![2])).toBe(uniq);
    expect(uniq).toBeLessThan(total / 2); // many events share a path: far fewer resolutions than events
    expect(Number(m![3]) + Number(m![4]) + Number(m![5]) + Number(m![6]) + Number(m![7])).toBe(total);

    const before = JSON.stringify(await search(""));
    const r = await app.inject({ method: "POST", url: "/api/incidents/res/resolve" });
    expect(r.statusCode).toBe(202);
    await idle("res");
    const after = (await app.inject({ url: "/api/incidents/res/jobs" })).json();
    expect(after[0]).toMatchObject({ kind: "resolve", status: "done" });
    expect(after[0].log).toContain(`${uniq} unique requests`);
    expect(JSON.stringify(await search(""))).toBe(before);
    expect((await app.inject({ method: "POST", url: "/api/incidents/nope/resolve" })).statusCode).toBe(404);
    await app.close();
  });

  it("KQL aliases code and code.method", async () => {
    const { app, search } = await imported();
    expect((await search(`code:Settings::get_list`)).length).toBe(2);
    expect((await search(`code.method:missing`)).length).toBeGreaterThan(0);
    expect((await search(`ir.code.method:missing`)).length).toBe((await search(`code.method:missing`)).length);
    expect((await search(`code:x.php`)).length).toBe(1);
    await app.close();
  });
});
