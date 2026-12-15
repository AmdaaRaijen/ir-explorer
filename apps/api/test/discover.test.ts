import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { gunzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { QueryAborted, incidentDb, rows } from "../src/db.js";
import { STEPS, pickStep } from "../src/discover.js";
import { ecsDoc, validIndex } from "../src/export.js";
import { idle } from "../src/import.js";
import { FIELDS } from "../src/kql.js";
import { buildApp } from "../src/server.js";
import { FIXTURE, useTmp } from "./helpers.js";

useTmp();

const LOGDIR = path.join(FIXTURE, "WEB01_20260101T000000Z_var_log/var_log/var/log/httpd");
const readLines = (f: string) => {
  const b = readFileSync(path.join(LOGDIR, f));
  return (f.endsWith(".gz") ? gunzipSync(b) : b).toString("utf8").replace(/\n$/, "").split("\n");
};
// the access lines that get ingested (same dedupe as the importer: plain wins over .gz)
const present = readdirSync(LOGDIR).filter((n) => n.includes("access"));
const allLines = present.filter((n) => !(n.endsWith(".gz") && present.includes(n.slice(0, -3)))).flatMap(readLines);
const N = allLines.length;
const PARSED = N - 3;

async function setup() {
  const app = buildApp();
  await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "Disc" } });
  // error / system log folders are covered by the import, resolver and parser tests; these are about the 75 access lines
  await app.inject({ method: "POST", url: "/api/incidents/disc/import", payload: { path: FIXTURE, exclude: ["WEB01_20260101T000300Z_httpd_errors", "WEB01_system"] } });
  await idle("disc");
  const get = async (p: string, query: Record<string, string | number> = {}) => {
    const r = await app.inject({ url: `/api/incidents/disc/events/${p}`, query: query as any });
    return { status: r.statusCode, body: r.json() };
  };
  return { app, get };
}

describe("discover endpoints", () => {
  it("fields: whitelist equals the events columns, with aliases", async () => {
    const { app, get } = await setup();
    const { body } = await get("fields");
    const cols = (await rows<any>(await incidentDb("disc"), `SELECT column_name FROM information_schema.columns WHERE table_name = 'events'`)).map((r) => r.column_name);
    expect(body.fields.map((f: any) => f.name).sort()).toEqual([...cols].sort());
    expect(body.fields.find((f: any) => f.name === "source.ip")).toMatchObject({ type: "text", aliases: ["ip"] });
    expect(Object.keys(FIELDS).sort()).toEqual([...cols].sort());
    await app.close();
  });

  it("search with a filter returns the expected count", async () => {
    const { app, get } = await setup();
    const want404 = allLines.filter((l) => /" 404 /.test(l)).length;
    expect(want404).toBeGreaterThan(0);
    const r = await get("search", { q: "status:404" });
    expect(r.body.total).toBe(want404);
    expect(r.body.rows.length).toBe(want404);
    expect(r.body.rows.every((x: any) => x["http.response.status_code"] === 404)).toBe(true);
    expect((await get("search", { q: "status >= 400 AND method:get" })).body.total).toBe(allLines.filter((l) => /"GET [^"]*" (4|5)\d\d /.test(l)).length);
    expect((await get("search", { q: "NOT status:404" })).body.total).toBe(N - want404); // NULL status (unparsed) rows are included
    expect((await get("search", { q: "status:*" })).body.total).toBe(PARSED);
    expect((await get("search", { q: "NOT status:*" })).body.total).toBe(N - PARSED);
    expect((await get("search", { q: "shell.php" })).body.total).toBe(allLines.filter((l) => l.toLowerCase().includes("shell.php")).length);
    expect((await get("search", { q: `url:"/search.php?q=red shoes&page=2"` })).body.total).toBeGreaterThan(0); // url.decoded has plus-as-space
    expect((await get("search", { q: "" })).body.total).toBe(N);
    await app.close();
  });

  it("NULL-timestamp events sort last and are still findable", async () => {
    const { app, get } = await setup();
    const r = await get("search", { limit: 500 });
    const ts = r.body.rows.map((x: any) => x["@timestamp"]);
    expect(ts.length).toBe(N);
    const firstNull = ts.indexOf(null);
    expect(firstNull).toBe(PARSED);
    expect(ts.slice(firstNull).every((t: unknown) => t === null)).toBe(true);
    const sorted = ts.slice(0, firstNull);
    expect([...sorted].sort().reverse()).toEqual(sorted);
    expect((await get("search", { q: "event.dataset:*unparsed" })).body.total).toBe(3);
    await app.close();
  });

  it.each(["desc", "asc"])("keyset pagination (sort=%s) visits every row once, across the NULL timestamps", async (sort) => {
    const { app, get } = await setup();
    const seen: string[] = [];
    let after: string | undefined;
    let pages = 0;
    do {
      const r = await get("search", { limit: 10, sort, ...(after ? { after } : {}) });
      expect(r.status).toBe(200);
      expect(r.body.total).toBe(after ? null : N);
      seen.push(...r.body.rows.map((x: any) => x.id));
      after = r.body.next ?? undefined;
      pages++;
    } while (after);
    expect(pages).toBe(Math.ceil(N / 10));
    expect(new Set(seen).size).toBe(N);
    const all = (await get("search", { limit: 500, sort })).body.rows;
    expect(seen).toEqual(all.map((x: any) => x.id));
    const ts = all.map((x: any) => x["@timestamp"]).filter((t: any) => t !== null);
    expect(ts).toEqual([...ts].sort(sort === "asc" ? undefined : (a: string, b: string) => b.localeCompare(a)));
    expect(all[all.length - 1]["@timestamp"]).toBeNull(); // NULLS LAST both ways
    await app.close();
  });

  it("limit is capped at 500 and bad values are 400", async () => {
    const { app, get } = await setup();
    expect((await get("search", { limit: 100000 })).body.rows.length).toBe(N);
    expect((await get("search", { limit: "x" })).status).toBe(400);
    expect((await get("search", { after: "not-a-cursor" })).status).toBe(400);
    expect((await get("search", { sort: "id; drop" })).status).toBe(400);
    await app.close();
  });

  it("histogram buckets sum to total (+ missing when the range is unbounded)", async () => {
    const { app, get } = await setup();
    const h = await get("histogram");
    expect(h.body.buckets.length).toBeGreaterThan(0);
    expect(h.body.buckets.length).toBeLessThanOrEqual(100);
    expect(h.body.buckets.reduce((s: number, b: any) => s + b.count, 0) + h.body.missing).toBe(N);
    expect(h.body.missing).toBe(3);
    const range = (await get("range")).body;
    const bounded = await get("histogram", { from: range.min, to: range.max });
    expect(bounded.body.buckets.reduce((s: number, b: any) => s + b.count, 0)).toBe((await get("search", { from: range.min, to: range.max })).body.total);
    expect(bounded.body.buckets.reduce((s: number, b: any) => s + b.count, 0)).toBe(PARSED);
    const f = await get("histogram", { q: "status:404" });
    expect(f.body.buckets.reduce((s: number, b: any) => s + b.count, 0)).toBe((await get("search", { q: "status:404" })).body.total);
    expect(["1s", "5s", "30s", "1m", "5m", "30m", "1h", "3h", "12h", "1d", "7d", "30d"]).toContain(h.body.interval);
    expect(new Date(h.body.buckets[0].t).getTime() % h.body.intervalMs).toBe(0);
    await app.close();
  });

  it("histogram on no matching timestamps is empty", async () => {
    const { app, get } = await setup();
    expect((await get("histogram", { q: "nothing-matches-this" })).body).toEqual({ interval: null, intervalMs: null, buckets: [], missing: 0 });
    await app.close();
  });

  it("from/to are inclusive and filter by time", async () => {
    const { app, get } = await setup();
    const range = (await get("range")).body;
    expect((await get("search", { from: range.min, to: range.max })).body.total).toBe(PARSED);
    expect((await get("search", { from: range.max, to: range.max })).body.total).toBeGreaterThanOrEqual(1);
    expect((await get("search", { from: "2030-01-01" })).body.total).toBe(0);
    expect((await get("search", { from: "nonsense" })).status).toBe(400);
    await app.close();
  });

  it("host filter", async () => {
    const { app, get } = await setup();
    const detail = (await app.inject({ url: "/api/incidents/disc" })).json();
    expect((await get("search", { host: detail.hosts[0].id })).body.total).toBe(N);
    expect((await get("search", { host: "nope" })).body.total).toBe(0);
    await app.close();
  });

  it("top values are correct, aliases work, unknown fields are 400", async () => {
    const { app, get } = await setup();
    const want = new Map<string, number>();
    for (const l of allLines) {
      const m = /" (\d{3}) /.exec(l);
      if (m) want.set(m[1], (want.get(m[1]) ?? 0) + 1);
    }
    const expected = [...want].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 10).map(([value, count]) => ({ value, count }));
    const r = await get("top", { field: "status" });
    expect(r.body).toEqual({ field: "http.response.status_code", total: N, values: expected });
    const ip = await get("top", { field: "ip", q: "status:404" });
    expect(ip.body.field).toBe("source.ip");
    expect(ip.body.values.reduce((s: number, v: any) => s + v.count, 0)).toBe(ip.body.total);
    expect((await get("top", { field: "nope" })).status).toBe(400);
    expect((await get("top", { field: `message"; drop table events; --` })).status).toBe(400);
    expect((await get("top", {})).status).toBe(400);
    await app.close();
  });

  it("event detail and context", async () => {
    const { app, get } = await setup();
    const line10 = readLines("shop_access.log")[9];
    const all = (await get("search", { limit: 500 })).body.rows;
    const ev = all.find((x: any) => x.line_no === 10 && x.message === line10);
    expect(ev).toBeTruthy();
    const d = await get(ev.id);
    expect(d.status).toBe(200);
    expect(d.body).toMatchObject({ id: ev.id, line_no: 10, message: line10, host: { hostname: "WEB01" }, file: { path: "/var/log/httpd/shop_access.log" } });

    const c = await get(`${ev.id}/context`, { before: 3, after: 2 });
    expect(c.body.line_no).toBe(10);
    expect(c.body.rows.map((r: any) => r.line_no)).toEqual([7, 8, 9, 10, 11, 12]);
    expect(c.body.rows.map((r: any) => r.message)).toEqual(readLines("shop_access.log").slice(6, 12));
    // line 13 is an unparsed line in the fixture: context shows it like any other event
    const c2 = await get(`${ev.id}/context`, { before: 0, after: 4 });
    expect(c2.body.rows.map((r: any) => r.line_no)).toEqual([10, 11, 12, 13, 14]);
    expect(c2.body.rows[3]["event.dataset"]).toBe("apache.access.unparsed");
    // clipped at the start of the file; defaults are 20/20
    const first = all.find((x: any) => x.line_no === 2 && x.message === readLines("shop_access.log")[1]);
    expect((await get(`${first.id}/context`, { before: 20, after: 0 })).body.rows.map((r: any) => r.line_no)).toEqual([1, 2]);
    expect((await get(`${ev.id}/context`)).body.rows.length).toBe(30); // lines 1..30 of a 50-line file
    expect((await get("0000/context")).status).toBe(404);
    expect((await get("0000")).status).toBe(404);
    // file + line hints (what Discover sends) find the same event; hints that do not match its id find nothing
    const at = { file: ev.file_id, line: "10" };
    expect((await get(ev.id, at)).body).toEqual(d.body);
    expect((await get(`${ev.id}/context`, { ...at, before: "3", after: "2" })).body).toEqual(c.body);
    expect((await get(ev.id, { ...at, line: "11" })).status).toBe(404);
    expect((await get(ev.id, { ...at, line: "x" })).status).toBe(400);
    await app.close();
  });

  it("bad queries are 400 with a position; unknown incident is 404", async () => {
    const { app, get } = await setup();
    for (const [q, pos] of [["status:abc", 7], ["nope:1", 0], ["status:200 AND (ip:x", 20], [`"open`, 0]] as const) {
      const r = await get("search", { q });
      expect(r.status, q).toBe(400);
      expect(r.body.position, q).toBe(pos);
      expect(typeof r.body.error).toBe("string");
    }
    for (const p of ["histogram", "top"]) expect((await get(p, { q: "status:abc", field: "ip" })).status).toBe(400);
    const r = await app.inject({ url: "/api/incidents/nope/events/search" });
    expect(r.statusCode).toBe(404);
    await app.close();
  });

  it("injection through q cannot change results or break the table", async () => {
    const { app, get } = await setup();
    const r = await get("search", { q: `ua:"x' OR 1=1 --"` });
    expect(r.status).toBe(200);
    expect(r.body.total).toBe(0);
    expect((await get("search", { q: `message:"'); DROP TABLE events; --"` })).body.total).toBe(0);
    expect((await get("search", {})).body.total).toBe(N);
    await app.close();
  });
});

describe("histogram step selection", () => {
  const buckets = (lo: number, hi: number) => {
    const [, ms] = pickStep(lo, hi);
    return Math.floor(hi / ms) - Math.floor(lo / ms) + 1;
  };
  const DAY = 86_400_000;
  const t0 = Date.UTC(2026, 0, 1, 7, 13, 5);

  it("the presets and the real 2018-2026 span land in 50-100 buckets", () => {
    for (const span of [DAY, 7 * DAY, 30 * DAY, 8.3 * 365 * DAY]) {
      const n = buckets(t0 - span, t0);
      expect(n, `span ${span / DAY}d`).toBeGreaterThanOrEqual(50);
      expect(n, `span ${span / DAY}d`).toBeLessThanOrEqual(100);
    }
  });

  it("never exceeds 100 buckets for any span from 0 to 50 years, whatever the alignment", () => {
    const worstRatio = Math.max(...STEPS.slice(1).map(([, ms], i) => ms / STEPS[i][1]));
    for (let span = 0, k = 0; span < 50 * 365 * DAY; span = span * 1.07 + 997, k++) {
      for (const off of [0, 1, 3_599_999, 86_399_999]) {
        const n = buckets(t0 + off - span, t0 + off);
        expect(n).toBeLessThanOrEqual(100);
        if (span >= 200_000) expect(n).toBeGreaterThanOrEqual(Math.floor(100 / worstRatio) - 1); // coarse steps only where the ratio forces it
      }
    }
  });

  it("includes the intermediate steps", () => {
    const names = STEPS.map(([n]) => n);
    for (const n of ["10s", "15m", "6h", "2d"]) expect(names).toContain(n);
    expect(STEPS.every(([, ms], i) => i === 0 || ms > STEPS[i - 1][1])).toBe(true);
  });
});

describe("Elasticsearch _bulk export", () => {
  it("nests dotted ECS names, moves our own fields under ir.*, drops NULLs", () => {
    expect(ecsDoc({ id: "e1", host_id: "h", line_no: 3, "@timestamp": "2026-01-01T00:00:00Z", "url.path": "/a", "http.response.status_code": 200, "user.name": null, "ir.code.method": "exact" }, { "host.name": "WEB01" }))
      .toEqual({ "@timestamp": "2026-01-01T00:00:00Z", url: { path: "/a" }, http: { response: { status_code: 200 } }, ir: { host_id: "h", line_no: 3, code: { method: "exact" } }, host: { name: "WEB01" } });
    expect(validIndex("ir-case-1")).toBe(true);
    for (const bad of ["Ir", "-x", "a b", "a/b", "a*", ""]) expect(validIndex(bad), bad).toBe(false);
  });

  it("one action + one document per matching event, ids = event ids, same filter as search", async () => {
    const { app, get } = await setup();
    const r = await app.inject({ url: "/api/incidents/disc/events/export", query: { q: "status:404", es_index: "case-x" } });
    expect(r.statusCode).toBe(200);
    expect(r.headers["content-type"]).toContain("application/x-ndjson");
    expect(r.headers["content-disposition"]).toBe('attachment; filename="case-x.ndjson"');
    const lines = r.body.trimEnd().split("\n").map((l) => JSON.parse(l));
    const want = (await get("search", { q: "status:404", limit: 500 })).body.rows;
    expect(lines.length).toBe(2 * want.length);
    expect(new Set(lines.filter((_, i) => i % 2 === 0).map((a) => a.index._id))).toEqual(new Set(want.map((e: any) => e.id)));
    expect(lines[0].index._index).toBe("case-x");
    expect(lines[1]).toMatchObject({ http: { response: { status_code: 404 } }, host: { name: "WEB01" }, log: { file: { path: expect.stringMatching(/^\/var\/log\/httpd\//) } }, event: { dataset: "apache.access" } });
    expect((await app.inject({ url: "/api/incidents/disc/events/export" })).body.trimEnd().split("\n").length).toBe(2 * N); // default index ir-<incident>
    expect((await app.inject({ url: "/api/incidents/disc/events/export", query: { es_index: "Bad Index" } })).statusCode).toBe(400);
    expect((await app.inject({ url: "/api/incidents/disc/events/export", query: { q: "status:abc" } })).statusCode).toBe(400);
    expect((await app.inject({ url: "/api/incidents/nope/events/export" })).statusCode).toBe(404);
    await app.close();
  });
});

describe("index patterns (Kibana-style, over event.dataset)", () => {
  it("indices lists datasets; index narrows search/histogram/top/export; fields count per index; bad patterns are 400", async () => {
    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "Idx" } });
    await app.inject({ method: "POST", url: "/api/incidents/idx/import", payload: { path: FIXTURE } });
    await idle("idx");
    const get = async (p: string, query: Record<string, string> = {}) => (await app.inject({ url: `/api/incidents/idx/events/${p}`, query })).json();

    const { indices } = await get("indices");
    expect(indices.map((i: any) => i.name)).toEqual(["apache.access", "apache.access.unparsed", "apache.error", "apache.error.unparsed", "auditd.log", "system.auth"]);
    const n = (name: string) => indices.find((i: any) => i.name === name).count;

    expect((await get("search", { index: "apache.access*" })).total).toBe(n("apache.access") + n("apache.access.unparsed"));
    expect((await get("search", { index: "apache.access" })).total).toBe(n("apache.access")); // no wildcard: exact
    expect((await get("search", { index: "system.*, auditd.log" })).total).toBe(n("system.auth") + n("auditd.log"));
    expect((await get("search", { index: "*" })).total).toBe(indices.reduce((s: number, i: any) => s + i.count, 0));
    expect((await get("search", { index: "apache_access" })).total).toBe(0); // _ is literal, not LIKE's any-char
    expect((await get("search", { index: "system.auth", q: "event.outcome:failure" })).rows.map((r: any) => r["user.name"])).toEqual(["admin"]);
    const h = await get("histogram", { index: "system.auth" });
    expect(h.buckets.reduce((s: number, b: any) => s + b.count, 0) + h.missing).toBe(n("system.auth"));
    expect((await get("top", { index: "system.auth", field: "event.dataset" })).values).toEqual([{ value: "system.auth", count: n("system.auth") }]);
    const ex = await app.inject({ url: "/api/incidents/idx/events/export", query: { index: "auditd.log" } });
    expect(ex.body.trimEnd().split("\n").length).toBe(2 * n("auditd.log"));

    const fields = (await get("fields", { index: "system.auth" })).fields;
    const c = (name: string) => fields.find((f: any) => f.name === name).count;
    expect(c("event.action")).toBe(n("system.auth"));
    expect(c("url.path")).toBe(0); // not a web log: the sidebar hides it
    expect((await get("fields")).fields.find((f: any) => f.name === "url.path").count).toBeGreaterThan(0);

    // range of the index: one dataset with an outlier stamp must not move the default range of another
    const r = await get("range", { index: "system.auth" });
    const s = await get("search", { index: "system.auth", sort: "desc", limit: "1" });
    expect(r.max).toBe(s.rows[0]["@timestamp"]);
    expect((await get("range", { index: "nothing.here" })).max).toBeNull();

    for (const bad of ["Apache*", "a b", "a;drop", "a/b", "'", Array(12).fill("a").join(",")])
      expect((await app.inject({ url: "/api/incidents/idx/events/search", query: { index: bad } })).statusCode, bad).toBe(400);
    await app.close();
  });

  it("cached summaries invalidate after a new import and aborted queries reject with QueryAborted", async () => {
    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "CacheCheck" } });
    // prime caches before any import
    expect((await app.inject({ url: "/api/incidents/cachecheck/events/indices" })).json().indices).toEqual([]);
    expect((await app.inject({ url: "/api/incidents/cachecheck/events/fields" })).json().fields.find((f: any) => f.name === "source.ip").count).toBe(0);
    expect((await app.inject({ url: "/api/incidents/cachecheck" })).json().hosts).toEqual([]);

    await app.inject({ method: "POST", url: "/api/incidents/cachecheck/import", payload: { path: FIXTURE } });
    await idle("cachecheck");
    expect((await app.inject({ url: "/api/incidents/cachecheck/events/indices" })).json().indices.length).toBeGreaterThan(0);
    expect((await app.inject({ url: "/api/incidents/cachecheck/events/fields" })).json().fields.find((f: any) => f.name === "source.ip").count).toBeGreaterThan(0);
    expect((await app.inject({ url: "/api/incidents/cachecheck" })).json().hosts[0].events).toBeGreaterThan(0);

    const ac = new AbortController();
    ac.abort();
    await expect(rows(await incidentDb("cachecheck"), `SELECT count(*) FROM events`, undefined, ac.signal)).rejects.toBeInstanceOf(QueryAborted);
    await app.close();
  });
});

describe("saved queries", () => {
  it("supports per-incident and global CRUD, isolation, and validation", async () => {
    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "Case A" } });
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "Case B" } });

    expect((await app.inject({ url: "/api/incidents/case-a/queries" })).json()).toEqual([]);

    const createInc = await app.inject({
      method: "POST",
      url: "/api/incidents/case-a/queries",
      payload: {
        name: "404 on php",
        q: "status:404 AND url.path:*.php",
        index: "apache.access*",
        cols: "source.ip,url.path",
        host: "h1",
        from: "2026-01-01T00:00:00Z",
        to: "2026-01-02T00:00:00Z",
        sort: "asc",
      },
    });
    expect(createInc.statusCode).toBe(201);
    const incQ = createInc.json();
    expect(incQ).toMatchObject({
      incident_id: "case-a",
      name: "404 on php",
      q: "status:404 AND url.path:*.php",
      index: "apache.access*",
      cols: "source.ip,url.path",
      host: "h1",
      from: "2026-01-01T00:00:00.000Z",
      to: "2026-01-02T00:00:00.000Z",
      all: false,
      sort: "asc",
    });

    // global queries strip incident-specific host and are visible from every incident
    const createGlob = await app.inject({
      method: "POST",
      url: "/api/incidents/case-a/queries",
      payload: { name: "All errors", global: true, q: "status >= 500", index: "*", host: "h1" },
    });
    expect(createGlob.statusCode).toBe(201);
    const globQ = createGlob.json();
    expect(globQ).toMatchObject({ incident_id: null, name: "All errors", q: "status >= 500", index: "", cols: null, host: "", all: false, sort: "desc" });

    // incident A sees both (incident-scoped first), incident B sees only global
    const listA = (await app.inject({ url: "/api/incidents/case-a/queries" })).json();
    expect(listA.map((x: any) => x.id)).toEqual([incQ.id, globQ.id]);
    const listB = (await app.inject({ url: "/api/incidents/case-b/queries" })).json();
    expect(listB.map((x: any) => x.id)).toEqual([globQ.id]);

    // incident B cannot edit or delete incident A's private query
    expect((await app.inject({ method: "PUT", url: `/api/incidents/case-b/queries/${incQ.id}`, payload: { name: "Hijack" } })).statusCode).toBe(404);
    expect((await app.inject({ method: "DELETE", url: `/api/incidents/case-b/queries/${incQ.id}` })).statusCode).toBe(404);

    // update clears from/to when all=true and can switch scope
    const upd = await app.inject({
      method: "PUT",
      url: `/api/incidents/case-a/queries/${incQ.id}`,
      payload: { name: "All 404", q: "status:404", all: true, from: "2026-01-01T00:00:00Z", sort: "desc" },
    });
    expect(upd.statusCode).toBe(200);
    expect(upd.json()).toMatchObject({ id: incQ.id, name: "All 404", all: true, from: "", to: "", sort: "desc" });

    // validation errors and unknown incident
    const badKql = await app.inject({ method: "POST", url: "/api/incidents/case-a/queries", payload: { name: "Bad", q: "status:abc" } });
    expect(badKql.statusCode).toBe(400);
    expect(badKql.json().position).toBe(7);
    for (const payload of [
      { name: "   " },
      { name: "Bad idx", index: "a;drop" },
      { name: "Bad date", from: "nope" },
      { name: "Bad sort", sort: "sideways" },
    ]) {
      expect((await app.inject({ method: "POST", url: "/api/incidents/case-a/queries", payload })).statusCode).toBe(400);
    }
    expect((await app.inject({ url: "/api/incidents/nope/queries" })).statusCode).toBe(404);

    // delete
    expect((await app.inject({ method: "DELETE", url: `/api/incidents/case-a/queries/${incQ.id}` })).statusCode).toBe(200);
    expect((await app.inject({ method: "DELETE", url: `/api/incidents/case-a/queries/${incQ.id}` })).statusCode).toBe(404);
    expect((await app.inject({ url: "/api/incidents/case-a/queries" })).json().map((x: any) => x.id)).toEqual([globQ.id]);

    await app.close();
  });
});
