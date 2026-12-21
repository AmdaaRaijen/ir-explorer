import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { akamaiFields, akamaiTimestamp, headerVal, isAkamaiCsv } from "../src/akamai.js";
import { incidentDb, rows } from "../src/db.js";
import { idle } from "../src/import.js";
import { buildApp } from "../src/server.js";
import { useTmp } from "./helpers.js";

const t = useTmp();

const HEAD = [
  "start_wib", "start_utc", "httpMessage.start", "source_file", "type", "format", "version",
  "attackData.configId", "attackData.policyId", "attackData.clientIP", "attackData.clientReputation",
  "attackData.appliedAction", "attackData.rules", "attackData.ruleVersions", "attackData.ruleMessages",
  "attackData.ruleTags", "attackData.ruleData", "attackData.ruleSelectors", "attackData.ruleActions",
  "httpMessage.requestId", "httpMessage.protocol", "httpMessage.tls", "httpMessage.method",
  "httpMessage.host", "httpMessage.port", "httpMessage.path", "httpMessage.query",
  "httpMessage.status", "httpMessage.bytes", "httpMessage.requestHeaders", "httpMessage.responseHeaders",
  "geo.continent", "geo.country", "geo.regionCode", "geo.city", "geo.asn",
  "identity.tlsFingerprintV2", "identity.tlsFingerprintV3",
];

const esc = (v: string) => (/[",\r\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v);
const mkRow = (o: Record<string, string>) => HEAD.map((k) => esc(o[k] ?? "")).join(",");

const CSV = [
  "\uFEFF" + HEAD.join(","),
  // 1: alert with IPv6, quoted headers, User-Agent, Referer, query with base64
  mkRow({
    start_wib: "2026-01-02 07:44:48",
    start_utc: "2026-01-02 00:44:48",
    "httpMessage.start": "1767314688",
    source_file: "ak-0001-ds.gz",
    type: "akamai_siem",
    format: "json",
    version: "1.0",
    "attackData.configId": "10001",
    "attackData.policyId": "pol_100",
    "attackData.clientIP": "2001:db8::10",
    "attackData.appliedAction": "alert",
    "attackData.rules": "IPBLOCK-BURST4-1",
    "attackData.ruleMessages": "Excessive burst rate",
    "attackData.ruleTags": "IPBLOCK/ADAPTIVE/BURST",
    "attackData.ruleData": "5 message units per second",
    "attackData.ruleActions": "alert",
    "httpMessage.requestId": "req0001",
    "httpMessage.protocol": "h3",
    "httpMessage.tls": "tls1.3",
    "httpMessage.method": "GET",
    "httpMessage.host": "api.example.test",
    "httpMessage.port": "443",
    "httpMessage.path": "/api/export",
    "httpMessage.query": "q=hello%20world&b=aGVsbG8td29ybGQ=",
    "httpMessage.status": "200",
    "httpMessage.bytes": "460",
    "httpMessage.requestHeaders": 'Host: api.example.test | Sec-CH-UA: "Test";v="1" | User-Agent: Mozilla/5.0 TestBrowser | Referer: https://example.test/',
    "httpMessage.responseHeaders": "Content-Type: application/json | Content-Length: 460",
    "geo.continent": "AS",
    "geo.country": "ID",
    "geo.regionCode": "JK",
    "geo.city": "JAKARTA",
    "geo.asn": "64512",
    "identity.tlsFingerprintV2": "aabbcc",
    "identity.tlsFingerprintV3": "3~aabbcc",
  }),
  // 2: deny with SQLi payload in query + HTTP/1.1 + epoch fallback timestamp (no start_utc)
  mkRow({
    "httpMessage.start": "1767314702",
    type: "akamai_siem",
    "attackData.policyId": "pol_200",
    "attackData.clientIP": "198.51.100.77",
    "attackData.appliedAction": "deny",
    "attackData.rules": "942100",
    "attackData.ruleMessages": "SQL Injection Attack Detected",
    "attackData.ruleTags": "OWASP_CRS/WEB_ATTACK/SQLI",
    "attackData.ruleData": "UNION SELECT",
    "attackData.ruleSelectors": "ARGS:id",
    "httpMessage.requestId": "req0002",
    "httpMessage.protocol": "HTTP/1.1",
    "httpMessage.method": "GET",
    "httpMessage.host": "www.example.test",
    "httpMessage.port": "443",
    "httpMessage.path": "/item",
    "httpMessage.query": "id=1%20UNION%20SELECT%201,2",
    "httpMessage.status": "403",
    "httpMessage.bytes": "388",
    "httpMessage.requestHeaders": "Host: www.example.test | User-Agent: sqlmap/1.8",
    "geo.country": "SG",
    "geo.city": "SINGAPORE",
    "geo.asn": "64513",
    "identity.tlsFingerprintV2": "ddeeff",
  }),
  // 3: short malformed row -> akamai.siem.unparsed
  "bad,row,short",
].join("\r\n") + "\r\n";

describe("Akamai SIEM CSV", () => {
  it("detects Akamai CSV (plain and .gz) and rejects GCP / generic CSV", async () => {
    const dir = path.join(t.dir, "sniff");
    mkdirSync(dir, { recursive: true });
    const a = path.join(dir, "akamai.csv");
    const b = path.join(dir, "akamai.csv.gz");
    const c = path.join(dir, "other.csv");
    writeFileSync(a, CSV);
    writeFileSync(b, gzipSync(CSV));
    writeFileSync(c, "insertId,logName,timestamp\n1,2,3\n");

    expect(await isAkamaiCsv(a)).toBe(true);
    expect(await isAkamaiCsv(b)).toBe(true);
    expect(await isAkamaiCsv(c)).toBe(false);
  });

  it("parses timestamps (UTC, epoch, WIB fallback), pipe headers, and fields", () => {
    expect(akamaiTimestamp({ start_utc: "2026-01-02 00:44:48" })).toBe("2026-01-02T00:44:48Z");
    expect(akamaiTimestamp({ "httpMessage.start": "1767314688" })).toBe("2026-01-02T00:44:48.000Z");
    expect(akamaiTimestamp({ start_wib: "2026-01-02 07:44:48" })).toBe("2026-01-02T07:44:48+07:00");
    expect(akamaiTimestamp({})).toBeUndefined();

    expect(headerVal("Host: a.test | User-Agent: Foo/1.0 (a|b) | Referer: https://x.test/", "user-agent")).toBe("Foo/1.0 (a|b)");
    expect(headerVal("Host: a.test | Referer: https://x.test/", "referer")).toBe("https://x.test/");

    const f = akamaiFields({
      type: "akamai_siem",
      "attackData.appliedAction": "deny",
      "attackData.clientIP": "198.51.100.77",
      "httpMessage.method": "GET",
      "httpMessage.protocol": "HTTP/1.1",
      "httpMessage.path": "/a",
      "httpMessage.query": "&k=1",
      "httpMessage.status": "403",
      "httpMessage.bytes": "0",
      "identity.tlsFingerprintV2": "v2fp",
    });
    expect(f).toMatchObject({
      "event.action": "deny",
      "event.outcome": "failure",
      "http.version": "1.1",
      "url.original": "/a?&k=1",
      "http.response.body.bytes": "0",
      "akamai.tls_fingerprint": "v2fp",
    });
  });

  it("uploads and imports Akamai SIEM CSV with ECS + GeoIP + Akamai fields, attack detection, and _bulk export", async () => {
    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "Akamai" } });

    const up = await app.inject({
      method: "PUT",
      url: "/api/incidents/akamai/uploads?name=akamai-logs-2026-01-02.csv",
      payload: Buffer.from(CSV),
      headers: { "content-type": "application/octet-stream" },
    });
    expect(up.statusCode).toBe(201);
    await idle("akamai");

    const imp = await app.inject({
      method: "POST",
      url: "/api/incidents/akamai/import",
      payload: { path: up.json().extractedPath, as: "WAF01_akamai_siem" },
    });
    expect(imp.statusCode).toBe(202);
    await idle("akamai");

    const job = (await app.inject({ url: "/api/incidents/akamai/jobs" })).json()[0];
    expect(job.status).toBe("done");
    expect(job.log).toContain("akamai-logs-2026-01-02.csv 3 records");

    const ev = await rows<any>(
      await incidentDb("akamai"),
      `SELECT line_no, strftime("@timestamp" AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S') AS ts, "event.dataset" AS ds,
              "event.action" AS action, "event.outcome" AS outcome, "source.ip" AS ip, "source.geo.country_iso_code" AS cc,
              "source.geo.city_name" AS city, "source.as.number" AS asn, "host.hostname" AS host, "destination.port" AS dport,
              "http.request.method" AS method, "http.version" AS ver, "http.response.status_code" AS st, "http.response.body.bytes" AS bytes,
              "user_agent.original" AS ua, "http.request.referrer" AS ref, "url.decoded" AS url, "ir.url.base64" AS b64,
              "rule.id" AS rid, "rule.name" AS rname, "rule.category" AS rcat,
              "akamai.policy_id" AS pol, "akamai.request_id" AS reqid, "akamai.rule_data" AS rdata,
              "akamai.rule_selectors" AS rsel, "akamai.tls_fingerprint" AS tlsfp, "ir.attack.type" AS atype, message
       FROM events ORDER BY line_no`,
    );
    expect(ev.map((x) => x.line_no)).toEqual([2, 3, 4]);
    expect(ev[0]).toMatchObject({
      ts: "2026-01-02T00:44:48",
      ds: "akamai.siem",
      action: "alert",
      outcome: "success",
      ip: "2001:db8::10",
      cc: "ID",
      city: "JAKARTA",
      asn: 64512,
      host: "api.example.test",
      dport: 443,
      method: "GET",
      ver: "h3",
      st: 200,
      bytes: "460",
      ua: "Mozilla/5.0 TestBrowser",
      ref: "https://example.test/",
      url: "/api/export?q=hello world&b=aGVsbG8td29ybGQ=",
      b64: "hello-world",
      rid: "IPBLOCK-BURST4-1",
      rname: "Excessive burst rate",
      rcat: "IPBLOCK/ADAPTIVE/BURST",
      pol: "pol_100",
      reqid: "req0001",
      rdata: "5 message units per second",
      tlsfp: "3~aabbcc",
      atype: null,
    });
    expect(ev[1]).toMatchObject({
      ts: "2026-01-02T00:45:02",
      ds: "akamai.siem",
      action: "deny",
      outcome: "failure",
      ip: "198.51.100.77",
      cc: "SG",
      city: "SINGAPORE",
      asn: 64513,
      ver: "1.1",
      st: 403,
      ua: "sqlmap/1.8",
      rsel: "ARGS:id",
      tlsfp: "ddeeff",
      atype: "sqli",
    });
    expect(ev[2]).toMatchObject({ ds: "akamai.siem.unparsed", ts: null, message: "bad,row,short" });

    // KQL search + attackers + _bulk export nesting
    expect((await app.inject({ url: "/api/incidents/akamai/events/search", query: { q: "source.geo.country_iso_code:SG AND event.action:deny" } })).json().total).toBe(1);
    expect((await app.inject({ url: "/api/incidents/akamai/attackers" })).json().rows.map((a: any) => a.ip)).toEqual(["198.51.100.77"]);

    const ex = await app.inject({ url: "/api/incidents/akamai/events/export", query: { q: "akamai.request_id:req0001" } });
    expect(ex.statusCode).toBe(200);
    expect(JSON.parse(ex.body.trimEnd().split("\n")[1])).toMatchObject({
      source: { ip: "2001:db8::10", geo: { country_iso_code: "ID", city_name: "JAKARTA" }, as: { number: 64512 } },
      akamai: { policy_id: "pol_100", request_id: "req0001", tls_fingerprint: "3~aabbcc" },
    });

    await app.close();
  });
});
