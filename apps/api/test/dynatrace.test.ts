import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { incidentDb, rows } from "../src/db.js";
import { dynatraceFields, isDynatraceCsv, parseFilterHeaders } from "../src/dynatrace.js";
import { idle } from "../src/import.js";
import { buildApp } from "../src/server.js";
import { useTmp } from "./helpers.js";

const t = useTmp();

const csvEscape = (v: string) => (/[",\r\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v);
const csvRow = (ts: string, status: string, content: string) => [ts, status, content].map(csvEscape).join(",");

const INBOUND_REC = [
  "2026-01-02T00:18:00.645+07:00  INFO [portal-service,aaaa1111bbbb2222cccc3333dddd4444,1111222233334444] 1 --- [nio-8080-exec-5] c.e.app.filter.HttpLogFilter : ",
  "========================================================================",
  "INBOUND >> ",
  "URI            : {/api/portal/users?q=a%20b}",
  "Method         : {POST}",
  "Headers        : {{user-agent=[python-requests/2.31.0]}{true-client-ip=[198.51.100.42]}{device-id=[dev-abc-001]}{referer=[https://portal.example.test/]}{host=[api.example.test]}{x-akamai-edgescape=[georegion=105,country_code=ID,city=JAKARTA,asnum=64512]}}",
  'Request Body   : {"page":0}',
  "OUTBOUND << ",
  "Status code   : {200}",
  'Response Body : {"code":"00"}',
].join("\n");

const FEIGN_REC = [
  "2026-01-02T00:18:01.100+07:00  INFO [reg-service,aaaa1111bbbb2222cccc3333dddd4444,5555666677778888] 1 --- [nio-8080-exec-2] c.e.app.logging.LogFeign : [AccountClient#getByCode] ",
  "========================================================================",
  "INTEGRATION OUTBOUND >> ",
  "URI            : {http://account-service.internal:8080/api/core/product/getByCode?code=TEST%201}",
  "Method         : {GET}",
  "Headers        : {{channel=[[WEB]]}{device-id=[[dev-abc-001]]}}",
].join("\n");

const AUTH_ERR_REC =
  "2026-01-02T00:19:00.000+07:00 ERROR [integration-service,bbbb2222cccc3333dddd4444eeee5555,9999000011112222] 1 --- [nio-8080-exec-8] c.e.app.security.AuthFilter : JWT Token is not match for : Email : analyst@example.test, userProfileId : 42, Channel: WEB, Device ID : dev-abc-001";

const NUL_PROBE_REC = [
  "2026-01-02T00:20:00.000+07:00  INFO [user-service,cccc3333dddd4444eeee5555ffff6666,3333444455556666] 1 --- [nio-8080-exec-3] c.e.app.filter.HttpLogFilter : ",
  "INBOUND >> ",
  "URI            : {/api/user/profile}",
  "Method         : {POST}",
  "Headers        : {{user-agent=[sqlmap/1.8]}{true-client-ip=[198.51.100.42]}{device-id=[dev-abc-001]}{host=[api.example.test]}}",
  "Request Body   : \u0000\u0005t\u0000\u0004test",
  "OUTBOUND << ",
  "Status code   : {415}",
].join("\n");

const NONE_REC = "  Detail: Failing row contains (42, null, test).";

const SAMPLE_CSV =
  "\uFEFFtimestamp,status,content\r\n" +
  [
    csvRow("2026-01-01T17:18:00.645Z", "INFO", INBOUND_REC),
    csvRow("2026-01-01T17:18:01.100Z", "INFO", FEIGN_REC),
    csvRow("2026-01-01T17:19:00.000Z", "ERROR", AUTH_ERR_REC),
    csvRow("2026-01-01T17:20:00.000Z", "INFO", NUL_PROBE_REC),
    csvRow("2026-01-01T17:21:00.000Z", "NONE", NONE_REC),
    "not-a-timestamp,INFO,bad ts row",
  ].join("\r\n") +
  "\r\n";

describe("Dynatrace / Spring application log CSV", () => {
  it("detects timestamp,status,content CSV (plain, BOM, .gz) and rejects unrelated CSV", async () => {
    const dir = path.join(t.dir, "sniff");
    mkdirSync(dir, { recursive: true });
    const a = path.join(dir, "logs.csv");
    const b = path.join(dir, "logs.csv.gz");
    const c = path.join(dir, "other.csv");
    writeFileSync(a, SAMPLE_CSV);
    writeFileSync(b, gzipSync(SAMPLE_CSV));
    writeFileSync(c, "a,b,c\n1,2,3\n");
    expect(await isDynatraceCsv(a)).toBe(true);
    expect(await isDynatraceCsv(b)).toBe(true);
    expect(await isDynatraceCsv(c)).toBe(false);
  });

  it("extracts ECS, HTTP, EdgeScape geo, Feign double-bracket headers, auth failure, and device/trace IDs", () => {
    expect(parseFilterHeaders("{channel=[[WEB]]}{device-id=[[dev-1]]}")).toEqual({ channel: "WEB", "device-id": "dev-1" });

    expect(dynatraceFields("INFO", INBOUND_REC)).toMatchObject({
      "log.level": "INFO",
      "service.name": "portal-service",
      "process.pid": "1",
      "trace.id": "aaaa1111bbbb2222cccc3333dddd4444",
      "device.id": "dev-abc-001",
      "network.direction": "inbound",
      "host.hostname": "api.example.test",
      "source.ip": "198.51.100.42",
      "source.geo.country_iso_code": "ID",
      "source.geo.city_name": "JAKARTA",
      "source.as.number": "64512",
      "http.request.method": "POST",
      "http.response.status_code": "200",
      "http.request.referrer": "https://portal.example.test/",
      "user_agent.original": "python-requests/2.31.0",
      "url.path": "/api/portal/users",
      "url.query": "q=a%20b",
      "url.decoded": "/api/portal/users?q=a b",
      "event.outcome": "success",
    });

    expect(dynatraceFields("INFO", FEIGN_REC)).toMatchObject({
      "service.name": "reg-service",
      "network.direction": "outbound",
      "host.hostname": "account-service.internal",
      "http.request.method": "GET",
      "url.path": "/api/core/product/getByCode",
      "url.query": "code=TEST%201",
      "device.id": "dev-abc-001",
    });

    expect(dynatraceFields("ERROR", AUTH_ERR_REC)).toMatchObject({
      "log.level": "ERROR",
      "service.name": "integration-service",
      "device.id": "dev-abc-001",
      "user.name": "analyst@example.test",
      "event.action": "authentication",
      "event.outcome": "failure",
    });
  });

  it("uploads and imports CSV, preserves NUL-byte probes safely, detects scan UA, and supports KQL on device.id & trace.id", async () => {
    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "DtInc" } });

    const up = await app.inject({
      method: "PUT",
      url: "/api/incidents/dtinc/uploads?name=logs.csv",
      payload: Buffer.from(SAMPLE_CSV, "utf8"),
      headers: { "content-type": "application/octet-stream" },
    });
    expect(up.statusCode).toBe(201);
    await idle("dtinc");

    const imp = await app.inject({
      method: "POST",
      url: "/api/incidents/dtinc/import",
      payload: { path: up.json().extractedPath, as: "APP01_dynatrace" },
    });
    expect(imp.statusCode).toBe(202);
    await idle("dtinc");

    const job = (await app.inject({ url: "/api/incidents/dtinc/jobs" })).json()[0];
    expect(job.status).toBe("done");
    expect(job.log).toContain("logs.csv 6 records");

    const idx = (await app.inject({ url: "/api/incidents/dtinc/events/indices" })).json();
    expect(idx.indices).toEqual([
      { name: "dynatrace.log", count: 5 },
      { name: "dynatrace.log.unparsed", count: 1 },
    ]);

    const ev = await rows<any>(
      await incidentDb("dtinc"),
      `SELECT line_no, "service.name" AS svc, "source.ip" AS ip, "device.id" AS dev, "http.response.status_code" AS sc,
              "ir.attack.type" AS atype, "ir.attacker" AS attacker, message
       FROM events WHERE "event.dataset" = 'dynatrace.log' ORDER BY line_no`,
    );
    expect(ev).toHaveLength(5);
    // NUL bytes in Java deserialization probe are escaped rather than truncated/dropped, and sqlmap UA flags attacker IP
    expect(ev[3]).toMatchObject({ svc: "user-service", ip: "198.51.100.42", dev: "dev-abc-001", sc: 415, atype: "web_scan", attacker: "true" });
    expect(ev[3].message).toContain("\\x00\u0005t\\x00\u0004test");
    // Cross-log propagation tags record 1 from the same IP as attacker
    expect(ev[0].attacker).toBe("true");

    const devQ = (await app.inject({ url: "/api/incidents/dtinc/events/search", query: { q: 'device.id:"dev-abc-001" AND trace.id:aaaa1111bbbb2222cccc3333dddd4444' } })).json();
    expect(devQ.total).toBe(2);
    await app.close();
  });
});
