import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { ingestAppLog, isAppLogPath, laravelLogOffset } from "../src/applog.js";
import { incidentDb, rows } from "../src/db.js";
import { idle } from "../src/import.js";
import { buildApp } from "../src/server.js";
import { useTmp } from "./helpers.js";

const t = useTmp();
const COLS = `line_no, strftime("@timestamp" AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S') AS ts, "event.dataset" AS ds, "log.level" AS level,
  "log.origin.file.name" AS file, "log.origin.file.line" AS line, message`;

async function load(data: string, logical: string, offset: string) {
  const file = path.join(t.dir, `l${Math.random()}`);
  writeFileSync(file, data);
  const inst = await incidentDb("t");
  const c = await inst.connect();
  const n = await ingestAppLog(c, { hostId: "h", acquisitionId: "a", fileId: file, path: logical, storedPath: file }, offset);
  c.closeSync();
  return { n, ev: await rows<any>(inst, `SELECT ${COLS} FROM events WHERE file_id = $1 ORDER BY line_no`, [file]) };
}

const LARAVEL = [
  "stray text before any record",
  `[2026-11-30 02:57:06] production.ERROR: Attempt to read property "email" on null {"exception":"[object] (ErrorException(code: 0): Attempt to read property \\"email\\" on null at /var/www/shop/app/Http/Controllers/HomeController.php:312)`,
  "[stacktrace]",
  "#0 /var/www/shop/vendor/laravel/framework/src/Illuminate/Routing/Controller.php(54): App\\\\Http\\\\Controllers\\\\HomeController->reservation_confirm()",
  "#1 {main}",
  '"}',
  "[2026-11-30 03:00:02] production.DEBUG: Message-ID: <x@example.test>",
  "Subject: Order confirmed",
  "[2026-11-30T03:01:00.123456+07:00] local.INFO: with its own zone",
].join("\n");

describe("application logs", () => {
  it("Laravel: header time and level, carried to the record's other lines; origin from 'at file:line' and stack frames; stray lines unparsed", async () => {
    const { n, ev } = await load(LARAVEL, "/var/www/shop/storage/logs/laravel-2026-11-30.log", "+00:00");
    expect(n).toBe(9);
    expect(ev).toHaveLength(9); // every line kept, line_no exact
    expect(ev.map((e) => e.line_no)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);
    expect(ev[0]).toMatchObject({ ds: "laravel.log.unparsed", ts: null, level: null });
    expect(ev[1]).toMatchObject({ ds: "laravel.log", ts: "2026-11-30T02:57:06", level: "error", file: "/var/www/shop/app/Http/Controllers/HomeController.php", line: 312 });
    expect(ev[2]).toMatchObject({ ds: "laravel.log", ts: "2026-11-30T02:57:06", level: "error", file: null });
    expect(ev[3]).toMatchObject({ ts: "2026-11-30T02:57:06", file: "/var/www/shop/vendor/laravel/framework/src/Illuminate/Routing/Controller.php", line: 54 });
    expect(ev[4]).toMatchObject({ ts: "2026-11-30T02:57:06", file: null });
    expect(ev[7]).toMatchObject({ ds: "laravel.log", ts: "2026-11-30T03:00:02", level: "debug", message: "Subject: Order confirmed" });
    expect(ev[8]).toMatchObject({ ts: "2026-11-29T20:01:00", level: "info" }); // its own +07:00 wins over the app zone
  });

  it("CodeIgniter: level and time from the header, in the host offset; PHP error file + line; the PHP guard line is unparsed", async () => {
    const log = [
      "<?php defined('BASEPATH') OR exit('No direct script access allowed'); ?>",
      "",
      "ERROR - 2026-11-30 02:55:35 --> 404 Page Not Found: Application/config",
      "ERROR - 2026-11-30 02:56:00 --> Severity: Warning --> Undefined variable $slug /var/www/news/application/views/news/view.php 7",
    ].join("\n");
    const { ev } = await load(log, "/var/www/news/application/logs/log-2026-11-30.php", "+07:00");
    expect(ev.map((e) => e.ds)).toEqual(["codeigniter.log.unparsed", "codeigniter.log.unparsed", "codeigniter.log", "codeigniter.log"]);
    expect(ev[2]).toMatchObject({ ts: "2026-11-29T19:55:35", level: "error", file: null });
    expect(ev[3]).toMatchObject({ file: "/var/www/news/application/views/news/view.php", line: 7 });
  });

  it("pm2: pm2 --time and ISO headers, carried to the stack trace; every Node frame form is the origin; no level", async () => {
    const log = [
      "nodeapp listening on 3005",
      "2026-12-03T08:57:59.659Z GET /api/v1/crash TypeError: Cannot read properties of undefined (reading 'value')",
      "    at /home/nodeapp/app/routes/api.js:21:25",
      "    at Layer.handle [as handle_request] (/home/nodeapp/app/node_modules/express/lib/router/layer.js:95:5)",
      "    at async Promise.all (index 0)",
      "    at file:///srv/esm/app.mjs:3:9",
      "2026-12-03T16:00:00: Error: boom",
    ].join("\n");
    const { ev } = await load(log, "/home/nodeapp/.pm2/logs/nodeapp-error-0.log", "+07:00");
    expect(ev.map((e) => e.ds)).toEqual(["pm2.log.unparsed", "pm2.log", "pm2.log", "pm2.log", "pm2.log", "pm2.log", "pm2.log"]);
    expect(ev[1]).toMatchObject({ ts: "2026-12-03T08:57:59", level: null, file: null });
    expect(ev[2]).toMatchObject({ ts: "2026-12-03T08:57:59", file: "/home/nodeapp/app/routes/api.js", line: 21 });
    expect(ev[3]).toMatchObject({ file: "/home/nodeapp/app/node_modules/express/lib/router/layer.js", line: 95 });
    expect(ev[4]).toMatchObject({ file: null });
    expect(ev[5]).toMatchObject({ file: "/srv/esm/app.mjs", line: 3 });
    expect(ev[6]).toMatchObject({ ts: "2026-12-03T09:00:00" }); // pm2 --time is local: the host offset
  });

  it("paths: only inside app dirs, never /var/log; the Laravel zone from config/app.php", () => {
    expect(isAppLogPath("/home/nodeapp/.pm2/logs/nodeapp-out-0.log")).toBe(true);
    expect(isAppLogPath("/root/.pm2/logs/api-error__2026-12-03_00-00-00.log.gz")).toBe(true);
    expect(isAppLogPath("/home/nodeapp/.pm2/pm2.log")).toBe(false); // the daemon's own log
    expect(isAppLogPath("/home/nodeapp/.pm2/logs/nodeapp-out-0.log.bak")).toBe(false);
    expect(isAppLogPath("/var/www/shop/storage/logs/laravel.log")).toBe(true);
    expect(isAppLogPath("/var/www/shop/storage/logs/laravel-2026-11-30.log")).toBe(true);
    expect(isAppLogPath("/var/www/news/application/logs/log-2026-11-30.php")).toBe(true);
    expect(isAppLogPath("/var/www/news/application/logs/index.html")).toBe(false);
    expect(isAppLogPath("/var/log/storage/logs/x.log")).toBe(false);
    expect(laravelLogOffset("'timezone' => 'UTC',")).toBe("+00:00");
    expect(laravelLogOffset("'timezone' => env('APP_TIMEZONE', 'UTC'),")).toBe("+00:00");
    expect(laravelLogOffset("'timezone' => 'Asia/Jakarta',")).toBeNull();
    expect(laravelLogOffset(null)).toBeNull();
  });

  it("import picks them up from var_www, Laravel in its UTC, CodeIgniter in the host offset, and the resolver links the origin", async () => {
    const acq = (kind: string) => path.join(t.dir, "ev", `APP01_20261130T040000Z_${kind}`, kind);
    const put = (kind: string, p: string, s: string) => { const f = path.join(acq(kind), p); mkdirSync(path.dirname(f), { recursive: true }); writeFileSync(f, s); };
    put("var_log", "var/log/nginx/access.log", '192.0.2.1 - - [30/Nov/2026:09:00:00 +0700] "GET / HTTP/1.1" 200 5 "-" "x"\n');
    put("var_www", "var/www/shop/artisan", "#!/usr/bin/env php\n");
    put("var_www", "var/www/shop/config/app.php", "<?php return [\n    'timezone' => 'UTC',\n];\n");
    put("var_www", "var/www/shop/app/Http/Controllers/HomeController.php", "<?php\n".repeat(400));
    put("var_www", "var/www/shop/storage/logs/laravel-2026-11-30.log", LARAVEL + "\n");
    put("var_www", "var/www/news/application/logs/log-2026-11-30.php", "ERROR - 2026-11-30 09:00:00 --> boom /var/www/news/application/gone.php 3\n");
    put("app", "home/nodeapp/app/routes/api.js", "x\n".repeat(30));
    put("app", "home/nodeapp/.pm2/logs/nodeapp-error-0.log", "2026-11-30T02:00:00.000Z TypeError: x\n    at /home/nodeapp/app/routes/api.js:21:25\n    at /home/nodeapp/app/gone.js:1:1\n");
    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "apps" } });
    expect((await app.inject({ method: "POST", url: "/api/incidents/apps/import", payload: { path: path.join(t.dir, "ev") } })).statusCode).toBe(202);
    await idle("apps");
    const job = (await app.inject({ url: "/api/incidents/apps/jobs" })).json()[0];
    expect(job.status).toBe("done");
    expect(job.log).toContain("APP01:/var/www/shop/storage/logs/laravel-2026-11-30.log 9 lines");
    expect(job.log).toContain("APP01: local log times read as UTC+07:00\n"); // known from the access log: no "no offset known"
    const inc = await incidentDb("apps");
    const ev = await rows<any>(inc, `SELECT ${COLS}, "ir.code.method" AS m, "ir.code.line" AS cl FROM events WHERE "event.dataset" IN ('laravel.log', 'codeigniter.log') ORDER BY ts, line_no`);
    expect(ev.find((e) => e.line === 312)).toMatchObject({ ts: "2026-11-30T02:57:06", m: "exact", cl: 312 });
    expect(ev.find((e) => e.ds === "codeigniter.log")).toMatchObject({ ts: "2026-11-30T02:00:00", m: "missing" });
    expect(job.log).toContain("APP01:/home/nodeapp/.pm2/logs/nodeapp-error-0.log 3 lines");
    const node = await rows<any>(inc, `SELECT ${COLS}, "ir.code.method" AS m, "ir.code.line" AS cl FROM events WHERE "event.dataset" = 'pm2.log' ORDER BY line_no`);
    expect(node.map((e) => [e.ts, e.m, e.cl])).toEqual([["2026-11-30T02:00:00", null, null], ["2026-11-30T02:00:00", "exact", 21], ["2026-11-30T02:00:00", "missing", null]]);
    await app.close();
  });
});
