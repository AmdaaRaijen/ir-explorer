import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { incidentDb, rows } from "../src/db.js";
import { idle } from "../src/import.js";
import { compileKql } from "../src/kql.js";
import { buildApp } from "../src/server.js";
import { mapVrlOutput, testVrlParser, validateVrlScript } from "../src/vrl.js";
import { useTmp } from "./helpers.js";

const t = useTmp();

const SAMPLE_FW_CSV = [
  "event_time,action,src_ip,dst_ip,dst_port,policy_name,url,ua",
  '2026-01-02T03:04:05Z,deny,198.51.100.55,192.0.2.10,443,Block-SQLi,"/api/search?q=1%27%20OR%201%3D1",sqlmap/1.8',
  '2026-01-02T03:04:09Z,allow,198.51.100.55,192.0.2.10,443,Allow-Web,/index.html,Mozilla/5.0',
  '2026-01-02T03:04:10Z,noise,192.0.2.1,192.0.2.2,80,Healthcheck,/health,kube-probe',
  "bad-ts,allow,192.0.2.9,192.0.2.10,80,Allow-Web,/ok,curl/8.0",
].join("\n") + "\n";

const FW_VRL = `
act = to_string(.csv.action) ?? ""
if act == "noise" {
  ._drop = true
} else {
  ."@timestamp" = .csv.event_time
  ."event.action" = .csv.action
  ."source.ip" = .csv.src_ip
  ."destination.ip" = .csv.dst_ip
  ."destination.port" = .csv.dst_port
  ."url.original" = .csv.url
  ."user_agent.original" = .csv.ua
  .policy_name = .csv.policy_name
}
`;

describe("Hybrid Custom VRL-WASM parser & extra.* KQL", () => {
  it("compiles extra.<key> KQL predicates safely with bound JSON path parameters", () => {
    const q1 = compileKql('extra.policy_name:"Block-SQLi" AND extra.risk:* AND extra.tag:*prod*');
    expect(q1.where).toContain(`json_extract_string("extra", ?)`);
    expect(q1.params).toEqual(['$."policy_name"', "Block-SQLi", '$."risk"', '$."tag"', "%prod%"]);
  });

  it("validates VRL scripts, reports compiler diagnostics, and runs batched preview via CompiledVrl", async () => {
    expect(validateVrlScript(FW_VRL)).toBeNull();
    expect(validateVrlScript(`.x = parse_regex(.message, "not-a-raw-regex")`)).toBeTruthy();

    const mapped = mapVrlOutput(
      { "@timestamp": "2026-01-02T03:04:05Z", source: { ip: "198.51.100.55" }, url: { original: "/a?b=hello%20world" }, custom_tag: "alpha", csv: { ignored: "1" } },
      "raw",
    );
    expect(mapped.fields["source.ip"]).toBe("198.51.100.55");
    expect(mapped.fields["url.decoded"]).toBe("/a?b=hello world");
    expect(mapped.extra).toEqual({ custom_tag: "alpha" });

    const res = await testVrlParser({
      framing: "csv",
      match_pattern: "^event_time,action,src_ip,",
      vrl_script: FW_VRL,
      sample_input: SAMPLE_FW_CSV,
    });
    expect(res.compileError).toBeNull();
    expect(res.matched).toBe(true);
    expect(res.kept).toBe(2);
    expect(res.dropped).toBe(1);
    expect(res.failed).toBe(1);
    expect(res.rows[0].fields["source.ip"]).toBe("198.51.100.55");
    expect(res.rows[0].extra).toEqual({ policy_name: "Block-SQLi" });
  });

  it("creates a custom VRL parser via API, auto-matches on import, stores extra JSON, detects attacks, and queries extra.*", async () => {
    const app = buildApp();
    // CRUD create
    const created = await app.inject({
      method: "POST",
      url: "/api/parsers",
      payload: {
        name: "Custom Edge Firewall CSV",
        dataset: "edgefw.traffic",
        framing: "csv",
        file_pattern: "\\.csv$",
        match_pattern: "^event_time,action,src_ip,",
        vrl_script: FW_VRL,
        sample_input: SAMPLE_FW_CSV,
      },
    });
    expect(created.statusCode).toBe(201);
    const parserId = created.json().id;
    expect((await app.inject({ url: "/api/parsers" })).json()).toHaveLength(1);

    // Import an acquisition containing the custom CSV
    const dir = path.join(t.dir, "fw-ev");
    const acq = path.join(dir, "FW01_custom");
    mkdirSync(acq, { recursive: true });
    writeFileSync(path.join(acq, "edge-traffic.csv"), SAMPLE_FW_CSV);

    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "VrlInc" } });
    const imp = await app.inject({ method: "POST", url: "/api/incidents/vrlinc/import", payload: { path: dir } });
    expect(imp.statusCode).toBe(202);
    await idle("vrlinc");

    const job = (await app.inject({ url: "/api/incidents/vrlinc/jobs" })).json()[0];
    expect(job.status).toBe("done");
    expect(job.log).toContain("[Custom Edge Firewall CSV] 2 events (4 records, 1 dropped, 1 unparsed)");

    const idx = (await app.inject({ url: "/api/incidents/vrlinc/events/indices" })).json();
    expect(idx.indices).toEqual([
      { name: "edgefw.traffic", count: 2 },
      { name: "edgefw.traffic.unparsed", count: 1 },
    ]);

    // KQL search over extra.<key> + attack detection + cross-log attacker propagation
    const hit = (
      await app.inject({
        url: "/api/incidents/vrlinc/events/search",
        query: { q: 'event.dataset:edgefw.traffic AND extra.policy_name:"Block-SQLi" AND source.ip:"198.51.100.55"' },
      })
    ).json();
    expect(hit.total).toBe(1);
    expect(hit.rows[0]["ir.attack.type"]).toBe("sqli");
    expect(hit.rows[0]["ir.attacker"]).toBe("true");

    // Discover fields & top values expose extra.<key> as first-class fields
    const fieldsRes = (await app.inject({ url: "/api/incidents/vrlinc/events/fields", query: { index: "edgefw.traffic*" } })).json();
    expect(fieldsRes.fields).toContainEqual({ name: "extra.policy_name", type: "text", count: 3, aliases: [] });
    const topRes = (await app.inject({ url: "/api/incidents/vrlinc/events/top", query: { field: "extra.policy_name" } })).json();
    expect(topRes.values).toEqual([
      { value: "Allow-Web", count: 2 },
      { value: "Block-SQLi", count: 1 },
    ]);

    const ev = await rows<any>(await incidentDb("vrlinc"), `SELECT line_no, "event.dataset" AS ds, "ir.attacker" AS att, extra FROM events ORDER BY line_no`);
    // line 2 kept (attacker), line 3 kept (propagated attacker), line 4 dropped, line 5 unparsed
    expect(ev.map((r) => [r.line_no, r.ds])).toEqual([
      [2, "edgefw.traffic"],
      [3, "edgefw.traffic"],
      [5, "edgefw.traffic.unparsed"],
    ]);
    expect(ev[1].att).toBe("true");

    // Delete parser
    expect((await app.inject({ method: "DELETE", url: `/api/parsers/${parserId}` })).statusCode).toBe(200);
    await app.close();
  });
});
