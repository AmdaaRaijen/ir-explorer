import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { incidentDb, rows } from "../src/db.js";
import { idle } from "../src/import.js";
import { buildApp } from "../src/server.js";
import { akamaiJsonFields, awsWafFields, cortexXqlFields, cortexXqlTimestamp, decodeAkamaiRuleList, isSiemJsonl, k8sAuditFields, siemDataset, siemFields, sniffJsonl } from "../src/siem.js";
import { useTmp } from "./helpers.js";

const t = useTmp();

const mkEvent = (over: Record<string, any> = {}) =>
  JSON.stringify({
    "@timestamp": "2026-01-02T04:39:56.248411101Z",
    ecs: { version: "8.11.0" },
    message: "Reconnaissance probe on sensitive/decoy path: /robots.txt",
    event: {
      kind: "alert",
      category: ["intrusion_detection", "web"],
      type: ["indicator"],
      action: "signal_detected",
      outcome: "success",
      module: "anti-agentic-shield",
      dataset: "anti_agentic.detection",
      severity: 25,
      risk_score: 15,
    },
    rule: { id: "AG-102", name: "decoy_or_recon_path_probe", category: "agentic_recon" },
    threat: { framework: "MITRE ATT&CK", tactic: { name: "Discovery" }, technique: { id: "T1083", name: "File and Directory Discovery" } },
    source: { ip: "192.0.2.10", port: 42474 },
    http: { request: { method: "GET" }, response: { status_code: 200 } },
    url: { path: "/robots.txt", original: "/robots.txt" },
    user_agent: { original: "ExampleBot/1.0" },
    observer: { vendor: "AntiAgenticResearch", product: "AntiAgenticShield", version: "1.0.0", type: "proxy" },
    labels: { deception_profile: "full", detection_level: "LOW", proxy_mode: "sidecar", session_state: "SUSPICIOUS" },
    anti_agentic: {
      level: "LOW",
      score_delta: 15,
      session_state: "SUSPICIOUS",
      deception_profile: "full",
      mode: "sidecar",
      triggers: ["AG-102", "AG-101"],
    },
    ...over,
  });

const SAMPLE_LINES = [
  // 1: LOW background probe (should NOT be marked attacker)
  mkEvent(),
  // 2: MEDIUM behavioral correlation with extra metadata
  mkEvent({
    "@timestamp": "2026-01-02T05:45:19.07043671Z",
    message: "Multi-tool orchestration detected across distinct automated HTTP executors from single IP",
    event: {
      kind: "alert",
      category: ["intrusion_detection", "web"],
      type: ["indicator"],
      action: "behavior_correlated",
      outcome: "success",
      module: "anti-agentic-shield",
      dataset: "anti_agentic.detection",
      severity: 50,
      risk_score: 35,
    },
    rule: { id: "AG-201", name: "agentic_multi_tool_orchestration", category: "agentic_behavior" },
    threat: { framework: "MITRE ATT&CK", tactic: { name: "Execution" }, technique: { id: "T1059", name: "Command and Scripting Interpreter" } },
    source: { ip: "198.51.100.42", port: 42016 },
    http: { request: { method: "GET", referrer: "https://example.test/app" }, response: { status_code: 200 } },
    url: { path: "/api/items", query: "q=hello%20world&b=ZmlsZTovLy9ldGMvcGFzc3dk", original: "/api/items?q=hello%20world&b=ZmlsZTovLy9ldGMvcGFzc3dk" },
    user_agent: { original: "curl/8.4.0" },
    anti_agentic: {
      level: "MEDIUM",
      actor_class: "SUSPECTED_AGENTIC",
      agentic_confidence: 35,
      offensive_score: 100,
      score_delta: 35,
      session_state: "SUSPICIOUS",
      deception_profile: "full",
      mode: "sidecar",
      triggers: ["AG-205", "AG-201"],
      extra: { distinct_executors: "2", distinct_uas: "4" },
    },
  }),
  // 3: CRITICAL honeytoken replay (403 on login -> must be tagged agentic_attack, not generic web_bruteforce)
  mkEvent({
    "@timestamp": "2026-01-02T05:46:00.321813432Z",
    message: "Planted honeytoken credential replayed by autonomous agent",
    event: {
      kind: "alert",
      category: ["intrusion_detection", "web"],
      type: ["indicator", "denied"],
      action: "honeytoken_replayed",
      outcome: "success",
      module: "anti-agentic-shield",
      dataset: "anti_agentic.detection",
      severity: 95,
      risk_score: 100,
    },
    rule: { id: "AG-401", name: "honeytoken_replay_detected", category: "deception_honeytoken" },
    threat: { framework: "MITRE ATT&CK", tactic: { name: "Credential Access" }, technique: { id: "T1078", name: "Valid Accounts" } },
    source: { ip: "198.51.100.42", port: 48316 },
    http: { request: { method: "POST" }, response: { status_code: 403, bytes: 553 } },
    url: { path: "/api/auth/login", original: "/api/auth/login" },
    user_agent: { original: "curl/8.4.0" },
    labels: { actor_class: "CONFIRMED_AGENTIC", canary_id: "honeytoken", deception_profile: "full", detection_level: "CRITICAL", proxy_mode: "sidecar", session_state: "CONTAINED" },
    anti_agentic: {
      level: "CRITICAL",
      actor_class: "CONFIRMED_AGENTIC",
      agentic_confidence: 100,
      offensive_score: 100,
      score_delta: 85,
      session_state: "CONTAINED",
      deception_profile: "full",
      mode: "sidecar",
      canary_id: "honeytoken",
      honeytoken: "tok_test_canary_0001",
      triggers: ["AG-201", "AG-401", "AG-402"],
    },
  }),
  // 4: malformed line -> kept as anti_agentic.detection.unparsed with raw message
  "{not valid json",
  // 5: invalid timestamp -> kept as anti_agentic.detection.unparsed
  mkEvent({ "@timestamp": "not-a-timestamp" }),
];

describe("Anti-Agentic Shield SIEM JSONL", () => {
  it("isSiemJsonl detects .jsonl, .jsonl.gz, rotated .jsonl.1, and rejects non-ECS files", async () => {
    const dir = path.join(t.dir, "sniff");
    mkdirSync(dir, { recursive: true });
    const a = path.join(dir, "siem-events.jsonl");
    const b = path.join(dir, "siem-events.jsonl.1.gz");
    const c = path.join(dir, "other.jsonl");
    const d = path.join(dir, "package.json");
    writeFileSync(a, SAMPLE_LINES[0] + "\n");
    writeFileSync(b, gzipSync(SAMPLE_LINES[0] + "\n"));
    writeFileSync(c, JSON.stringify({ hello: "world" }) + "\n");
    writeFileSync(d, SAMPLE_LINES[0] + "\n");

    expect(await isSiemJsonl(a)).toBe(true);
    expect(await isSiemJsonl(b)).toBe(true);
    expect(await isSiemJsonl(c)).toBe(false);
    expect(await isSiemJsonl(d)).toBe(false);
    expect(siemDataset("anti_agentic.detection")).toBe("anti_agentic.detection");
    expect(siemDataset("Bad/Name!")).toBe("bad_name_");
  });

  it("siemFields maps ECS + anti_agentic.* fields, URL decode, base64, and response bytes", () => {
    const f = siemFields(JSON.parse(SAMPLE_LINES[1]));
    expect(f).toMatchObject({
      "log.level": "MEDIUM",
      "event.kind": "alert",
      "event.module": "anti-agentic-shield",
      "event.action": "behavior_correlated",
      "event.outcome": "success",
      "event.severity": "50",
      "event.risk_score": "35",
      "rule.id": "AG-201",
      "rule.name": "agentic_multi_tool_orchestration",
      "rule.category": "agentic_behavior",
      "threat.tactic.name": "Execution",
      "threat.technique.id": "T1059",
      "threat.technique.name": "Command and Scripting Interpreter",
      "source.ip": "198.51.100.42",
      "source.port": "42016",
      "http.request.method": "GET",
      "http.request.referrer": "https://example.test/app",
      "http.response.status_code": "200",
      "url.path": "/api/items",
      "url.query": "q=hello%20world&b=ZmlsZTovLy9ldGMvcGFzc3dk",
      "url.decoded": "/api/items?q=hello world&b=ZmlsZTovLy9ldGMvcGFzc3dk",
      "ir.url.base64": "file:///etc/passwd",
      "user_agent.original": "curl/8.4.0",
      "service.name": "AntiAgenticShield",
      "anti_agentic.actor_class": "SUSPECTED_AGENTIC",
      "anti_agentic.agentic_confidence": "35",
      "anti_agentic.offensive_score": "100",
      "anti_agentic.score_delta": "35",
      "anti_agentic.session_state": "SUSPICIOUS",
      "anti_agentic.deception_profile": "full",
      "anti_agentic.mode": "sidecar",
      "anti_agentic.triggers": "AG-205,AG-201",
      "anti_agentic.extra": JSON.stringify({ distinct_executors: "2", distinct_uas: "4" }),
    });
    expect(siemFields(JSON.parse(SAMPLE_LINES[2]))["http.response.body.bytes"]).toBe("553");
  });

  it("imports from /var/log/anti-agentic-shield/ (before generic otherlog), tags attackers across logs, and supports KQL + _bulk export", async () => {
    const evDir = path.join(t.dir, "ev");
    const shieldDir = path.join(evDir, "WEB01_20260102T000000Z_var_log/var_log/var/log/anti-agentic-shield");
    const nginxDir = path.join(evDir, "WEB01_20260102T000000Z_var_log/var_log/var/log/nginx");
    mkdirSync(shieldDir, { recursive: true });
    mkdirSync(nginxDir, { recursive: true });
    writeFileSync(path.join(shieldDir, "siem-events.jsonl"), SAMPLE_LINES.join("\n") + "\n");
    // benign access log line from the same confirmed agentic IP -> should receive ir.attacker='true' via cross-log propagation
    writeFileSync(
      path.join(nginxDir, "access.log"),
      '198.51.100.42 - - [02/Jan/2026:05:45:00 +0000] "GET / HTTP/1.1" 200 120 "-" "Mozilla/5.0"\n',
    );

    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "Shield" } });
    const r = await app.inject({ method: "POST", url: "/api/incidents/shield/import", payload: { path: evDir } });
    expect(r.statusCode).toBe(202);
    await idle("shield");

    const job = (await app.inject({ url: "/api/incidents/shield/jobs" })).json()[0];
    expect(job.status).toBe("done");
    expect(job.log).toContain("/var/log/anti-agentic-shield/siem-events.jsonl 5 lines");

    const ev = await rows<any>(
      await incidentDb("shield"),
      `SELECT line_no, "event.dataset" AS ds, "log.level" AS lvl, "rule.id" AS rid, "rule.name" AS rname,
              "anti_agentic.actor_class" AS actor, "anti_agentic.agentic_confidence" AS ag, "anti_agentic.honeytoken" AS tok,
              "http.response.body.bytes" AS bytes, "ir.attack.type" AS atype, "ir.attack.rule" AS arule, "ir.attacker" AS attacker, message
       FROM events WHERE "event.dataset" LIKE 'anti_agentic.%' ORDER BY line_no`,
    );
    expect(ev.map((x) => x.line_no)).toEqual([1, 2, 3, 4, 5]);
    expect(ev[0]).toMatchObject({ ds: "anti_agentic.detection", lvl: "LOW", rid: "AG-102", atype: null, attacker: null });
    expect(ev[1]).toMatchObject({ ds: "anti_agentic.detection", lvl: "MEDIUM", rid: "AG-201", actor: "SUSPECTED_AGENTIC", ag: 35, attacker: "true" });
    expect(ev[2]).toMatchObject({
      ds: "anti_agentic.detection",
      lvl: "CRITICAL",
      rid: "AG-401",
      rname: "honeytoken_replay_detected",
      actor: "CONFIRMED_AGENTIC",
      ag: 100,
      tok: "tok_test_canary_0001",
      bytes: "553",
      atype: "agentic_attack",
      arule: "honeytoken_replay_detected",
      attacker: "true",
    });
    expect(ev[3]).toMatchObject({ ds: "anti_agentic.detection.unparsed", message: "{not valid json" });
    expect(ev[4]).toMatchObject({ ds: "anti_agentic.detection.unparsed" });

    // KQL queries including anti_agentic.level alias
    const q1 = (await app.inject({ url: "/api/incidents/shield/events/search", query: { q: "rule.id:AG-401 AND anti_agentic.level:CRITICAL" } })).json();
    expect(q1.total).toBe(1);
    expect(q1.rows[0]["anti_agentic.honeytoken"]).toBe("tok_test_canary_0001");
    expect((await app.inject({ url: "/api/incidents/shield/events/search", query: { q: "event.risk_score >= 70" } })).json().total).toBe(1);

    // Cross-log attacker propagation onto nginx.access; LOW-only IP (192.0.2.10) is NOT in attackers
    const nginxEv = (await app.inject({ url: "/api/incidents/shield/events/search", query: { index: "nginx.access", q: "attacker:true" } })).json();
    expect(nginxEv.total).toBe(1);
    const att = (await app.inject({ url: "/api/incidents/shield/attackers" })).json();
    expect(att.rows.map((a: any) => a.ip)).toEqual(["198.51.100.42"]);
    expect(att.rows[0].attacks).toContain("agentic_attack");

    // _bulk export nests rule / threat / anti_agentic cleanly
    const ex = await app.inject({ url: "/api/incidents/shield/events/export", query: { q: "rule.id:AG-401" } });
    expect(ex.statusCode).toBe(200);
    const doc = JSON.parse(ex.body.trimEnd().split("\n")[1]);
    expect(doc).toMatchObject({
      rule: { id: "AG-401", name: "honeytoken_replay_detected", category: "deception_honeytoken" },
      threat: { tactic: { name: "Credential Access" }, technique: { id: "T1078", name: "Valid Accounts" } },
      anti_agentic: { actor_class: "CONFIRMED_AGENTIC", honeytoken: "tok_test_canary_0001", agentic_confidence: 100 },
    });

    await app.close();
  });

  it("uploads a single .jsonl file directly and imports it with `as`", async () => {
    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "UpSiem" } });
    const body = Buffer.from(SAMPLE_LINES.slice(0, 3).join("\n") + "\n");
    const up = await app.inject({
      method: "PUT",
      url: "/api/incidents/upsiem/uploads?name=siem-events.jsonl",
      payload: body,
      headers: { "content-type": "application/octet-stream" },
    });
    expect(up.statusCode).toBe(201);
    await idle("upsiem");

    const { extractedPath } = up.json();
    const prev = await app.inject({ method: "POST", url: "/api/incidents/upsiem/import/preview", payload: { path: extractedPath } });
    expect(prev.statusCode).toBe(200);
    expect(prev.json().looseFiles).toEqual(["siem-events.jsonl"]);

    const imp = await app.inject({ method: "POST", url: "/api/incidents/upsiem/import", payload: { path: extractedPath, as: "SHIELD01_siem" } });
    expect(imp.statusCode).toBe(202);
    await idle("upsiem");

    const idx = (await app.inject({ url: "/api/incidents/upsiem/events/indices" })).json();
    expect(idx.indices).toEqual([{ name: "anti_agentic.detection", count: 3 }]);
    await app.close();
  });

  it("imports AWS WAF v2 (.log.gz) and Kubernetes/OpenShift audit (.ndjson.gz) logs with ECS + k8s fields", async () => {
    const dir = path.join(t.dir, "cloud");
    const wafDir = path.join(dir, "AWS_waf/waf");
    const ocpDir = path.join(dir, "OCP_audit");
    mkdirSync(wafDir, { recursive: true });
    mkdirSync(ocpDir, { recursive: true });

    const wafAllow = JSON.stringify({
      timestamp: 1767314688123,
      formatVersion: 1,
      webaclId: "arn:aws:wafv2:ap-southeast-3:123456789012:regional/webacl/DEMO-ACL/00000000-0000-0000-0000-000000000001",
      terminatingRuleId: "Default_Action",
      terminatingRuleType: "REGULAR",
      action: "ALLOW",
      httpSourceName: "ALB",
      httpSourceId: "123456789012-app/demo-alb/abcd",
      ruleGroupList: [],
      httpRequest: {
        clientIp: "192.0.2.20",
        country: "-",
        headers: [{ name: "Host", value: "assets.example.test" }, { name: "User-Agent", value: "Go-http-client/1.1" }],
        uri: "/health",
        args: "",
        httpVersion: "HTTP/1.1",
        httpMethod: "GET",
        host: "assets.example.test",
      },
    });
    const wafBlock = JSON.stringify({
      timestamp: 1767314690000,
      formatVersion: 1,
      webaclId: "arn:aws:wafv2:ap-southeast-3:123456789012:regional/webacl/DEMO-ACL/00000000-0000-0000-0000-000000000001",
      terminatingRuleId: "AWS-AWSManagedRulesAnonymousIpList",
      terminatingRuleType: "MANAGED_RULE_GROUP",
      action: "BLOCK",
      httpSourceName: "ALB",
      httpSourceId: "123456789012-app/demo-alb/abcd",
      ruleGroupList: [{ ruleGroupId: "AWS#AWSManagedRulesAnonymousIpList", terminatingRule: { ruleId: "HostingProviderIPList", action: "BLOCK" } }],
      responseCodeSent: 403,
      httpRequest: {
        clientIp: "198.51.100.88",
        country: "SG",
        headers: [{ name: "Host", value: "app.example.test" }, { name: "User-Agent", value: "sqlmap/1.8" }, { name: "Referer", value: "https://ref.example.test/" }],
        uri: "/.env",
        args: "a=1",
        httpVersion: "HTTP/1.1",
        httpMethod: "GET",
        host: "app.example.test",
      },
    });
    const wafFile = path.join(wafDir, "123456789012_waflogs_demo.log.gz");
    writeFileSync(wafFile, gzipSync([wafAllow, wafBlock, "corrupt line"].join("\n") + "\n"));
    expect(await sniffJsonl(wafFile)).toBe("aws_waf");
    expect(awsWafFields(JSON.parse(wafBlock))).toMatchObject({
      "event.action": "block",
      "event.outcome": "failure",
      "cloud.project.id": "123456789012",
      "source.ip": "198.51.100.88",
      "source.geo.country_iso_code": "SG",
      "rule.id": "AWS-AWSManagedRulesAnonymousIpList",
      "rule.name": "HostingProviderIPList",
      "http.response.status_code": "403",
      "user_agent.original": "sqlmap/1.8",
      "http.request.referrer": "https://ref.example.test/",
    });

    const k8sPodExec = JSON.stringify({
      kind: "Event",
      apiVersion: "audit.k8s.io/v1",
      level: "Metadata",
      auditID: "00000000-0000-0000-0000-000000000002",
      stage: "ResponseComplete",
      requestURI: "/api/v1/namespaces/default/pods/app-1/exec?command=sh",
      verb: "create",
      user: {
        username: "admin-demo",
        extra: { "authentication.kubernetes.io/node-name": ["node-01.example.test"] },
      },
      sourceIPs: ["203.0.113.55", "10.0.0.1"],
      userAgent: "kubectl/v1.30.0",
      objectRef: { resource: "pods", subresource: "exec", namespace: "default", name: "app-1" },
      responseStatus: { code: 101 },
      requestReceivedTimestamp: "2026-01-02T01:00:00.100000Z",
      stageTimestamp: "2026-01-02T01:00:00.200000Z",
      annotations: { "authorization.k8s.io/decision": "allow", "authorization.k8s.io/reason": "RBAC allowed" },
    });
    const oauthDeny = JSON.stringify({
      kind: "Event",
      apiVersion: "audit.k8s.io/v1",
      level: "Metadata",
      auditID: "00000000-0000-0000-0000-000000000003",
      stage: "ResponseComplete",
      requestURI: "/oauth/authorize?client_id=console",
      verb: "get",
      user: { username: "system:anonymous" },
      sourceIPs: ["203.0.113.55"],
      userAgent: "Mozilla/5.0",
      responseStatus: { code: 200 },
      stageTimestamp: "2026-01-02T01:01:00.000000Z",
      annotations: { "authentication.openshift.io/decision": "deny" },
    });
    const kubeFile = path.join(ocpDir, "OpenShift_audit_kube-apiserver_ns-default.ndjson.gz");
    const oauthFile = path.join(ocpDir, "OpenShift_audit_oauth-server_login.ndjson.gz");
    writeFileSync(kubeFile, gzipSync(k8sPodExec + "\n"));
    writeFileSync(oauthFile, gzipSync(oauthDeny + "\n"));
    expect(await sniffJsonl(kubeFile)).toBe("k8s_audit");
    expect(k8sAuditFields(JSON.parse(k8sPodExec), kubeFile)).toMatchObject({
      "service.name": "kube-apiserver",
      "event.action": "create",
      "event.outcome": "success",
      "user.name": "admin-demo",
      "source.ip": "203.0.113.55",
      "host.hostname": "node-01.example.test",
      "kubernetes.namespace": "default",
      "kubernetes.pod.name": "app-1",
      "kubernetes.resource": "pods/exec",
      "kubernetes.resource_name": "app-1",
      "error.message": "RBAC allowed",
    });

    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "CloudJsonl" } });
    await app.inject({ method: "POST", url: "/api/incidents/cloudjsonl/import", payload: { path: dir } });
    await idle("cloudjsonl");

    const idx = (await app.inject({ url: "/api/incidents/cloudjsonl/events/indices" })).json();
    expect(idx.indices).toEqual([
      { name: "aws.waf", count: 2 },
      { name: "aws.waf.unparsed", count: 1 },
      { name: "kubernetes.audit", count: 2 },
    ]);
    const execSearch = (await app.inject({ url: "/api/incidents/cloudjsonl/events/search", query: { q: 'kubernetes.resource:"pods/exec" AND user.name:admin-demo' } })).json();
    expect(execSearch.total).toBe(1);
    const oauthSearch = (await app.inject({ url: "/api/incidents/cloudjsonl/events/search", query: { q: "service.name:oauth-server AND event.outcome:failure" } })).json();
    expect(oauthSearch.total).toBe(1);
    const wafSearch = (await app.inject({ url: "/api/incidents/cloudjsonl/events/search", query: { q: "event.dataset:aws.waf AND event.action:block AND rule.name:HostingProviderIPList" } })).json();
    expect(wafSearch.total).toBe(1);
    await app.close();
  });

  it("imports raw Akamai SIEM JSONL (-ds.gz), decodes Base64 rules & URL-encoded headers, and skips __MACOSX metadata", async () => {
    const dir = path.join(t.dir, "akamai-raw");
    const logsDir = path.join(dir, "akamai-backup");
    const macDir = path.join(dir, "__MACOSX/akamai-backup");
    mkdirSync(logsDir, { recursive: true });
    mkdirSync(macDir, { recursive: true });

    const b64u = (s: string) => encodeURIComponent(Buffer.from(s, "utf8").toString("base64"));
    const akRec = JSON.stringify({
      type: "akamai_siem",
      format: "json",
      version: "1.0",
      attackData: {
        configId: "123456",
        policyId: "pol_demo_01",
        clientIP: "198.51.100.77",
        appliedAction: "deny",
        rules: `${b64u("IPBLOCK")};${b64u("942100")};`,
        ruleMessages: `${b64u("IP Blocked")};${b64u("SQL Injection Attack")};`,
        ruleTags: `${b64u("ASE/WEB_ATTACK/SQLI")};`,
        ruleData: `${b64u("1' OR '1'='1")};`,
        ruleSelectors: `${b64u("ARGS:id")};`,
        ruleActions: `${b64u("deny")};`,
      },
      httpMessage: {
        requestId: "req-demo-001",
        start: "1767314690",
        protocol: "HTTP/2.0",
        method: "GET",
        host: "app.example.test",
        port: "443",
        path: "/login",
        query: "id=1%27%20OR%20%271%27%3D%271",
        status: "403",
        bytes: "312",
        requestHeaders:
          "Cookie%3a%20bad=%ZZ%0d%0aUser-Agent%3a%20Mozilla%2f5.0%20TestBot%0d%0aReferer%3a%20https%3a%2f%2fref.example.test%2f%0d%0a",
      },
      geo: { country: "ID", city: "JAKARTA", asn: "64512" },
      identity: { tlsFingerprintV3: "fp_v3_demo" },
    });

    const dsFile = path.join(logsDir, "ak-0001-ds.gz");
    const macFile = path.join(macDir, "._ak-0001-ds.gz");
    writeFileSync(dsFile, gzipSync(akRec + "\n"));
    writeFileSync(macFile, Buffer.from([0x00, 0x05, 0x16, 0x07, 0x00, 0x02, 0x00, 0x00])); // AppleDouble magic

    expect(decodeAkamaiRuleList(`${b64u("IPBLOCK")};${b64u("942100")};`)).toBe("IPBLOCK | 942100");
    expect(await sniffJsonl(dsFile)).toBe("akamai_json");
    expect(await sniffJsonl(macFile)).toBeNull();
    expect(akamaiJsonFields(JSON.parse(akRec))).toMatchObject({
      "event.action": "deny",
      "event.outcome": "failure",
      "host.hostname": "app.example.test",
      "source.ip": "198.51.100.77",
      "source.geo.country_iso_code": "ID",
      "source.geo.city_name": "JAKARTA",
      "source.as.number": "64512",
      "http.version": "2.0",
      "http.response.status_code": "403",
      "user_agent.original": "Mozilla/5.0 TestBot",
      "http.request.referrer": "https://ref.example.test/",
      "rule.id": "IPBLOCK | 942100",
      "rule.name": "IP Blocked | SQL Injection Attack",
      "rule.category": "ASE/WEB_ATTACK/SQLI",
      "akamai.policy_id": "pol_demo_01",
      "akamai.request_id": "req-demo-001",
      "akamai.rule_data": "1' OR '1'='1",
      "akamai.rule_selectors": "ARGS:id",
      "akamai.tls_fingerprint": "fp_v3_demo",
    });

    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "AkamaiRaw" } });
    await app.inject({ method: "POST", url: "/api/incidents/akamairaw/import", payload: { path: dir, as: "EDGE01_akamai" } });
    await idle("akamairaw");

    const idx = (await app.inject({ url: "/api/incidents/akamairaw/events/indices" })).json();
    expect(idx.indices).toEqual([{ name: "akamai.siem", count: 1 }]);
    const hit = (
      await app.inject({
        url: "/api/incidents/akamairaw/events/search",
        query: { q: 'event.dataset:akamai.siem AND source.ip:"198.51.100.77" AND akamai.policy_id:pol_demo_01' },
      })
    ).json();
    expect(hit.total).toBe(1);
    expect(hit.rows[0]["rule.id"]).toBe("IPBLOCK | 942100");
    await app.close();
  });

  it("uploads and imports Palo Alto Cortex XDR XQL (.json.gz) into cortex.xdr with ECS + extra.* columns", async () => {
    const xqlRec = JSON.stringify({
      _time: "Dec 15 2026 17:50:00",
      agent_hostname: "MAIL01-TEST",
      actor_process_image_name: "perl",
      action_process_image_name: "sh",
      action_process_image_path: "/bin/sh",
      action_process_image_command_line: "sh -c id > /tmp/out.txt",
      _product: "XDR agent",
      _vendor: "PANW",
      insert_timestamp: "Dec 15 2026 17:52:02",
    });

    expect(cortexXqlTimestamp("Dec 15 2026 17:50:00")).toBe("2026-12-15T17:50:00.000Z");
    expect(cortexXqlFields(JSON.parse(xqlRec))).toMatchObject({
      "event.module": "PANW",
      "service.name": "XDR agent",
      "host.hostname": "MAIL01-TEST",
      "process.name": "sh",
      "event.action": "process_start",
    });

    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "CortexXql" } });
    const up = await app.inject({
      method: "PUT",
      url: "/api/incidents/cortexxql/uploads?name=XQL-QUERY-0001.json.gz",
      payload: gzipSync(xqlRec + "\n"),
      headers: { "content-type": "application/octet-stream" },
    });
    expect(up.statusCode).toBe(201);
    await idle("cortexxql");

    const imp = await app.inject({
      method: "POST",
      url: "/api/incidents/cortexxql/import",
      payload: { path: up.json().extractedPath, as: "XDR01_cortex_xdr" },
    });
    expect(imp.statusCode).toBe(202);
    await idle("cortexxql");

    const idx = (await app.inject({ url: "/api/incidents/cortexxql/events/indices" })).json();
    expect(idx.indices).toEqual([{ name: "cortex.xdr", count: 1 }]);
    const hit = (
      await app.inject({
        url: "/api/incidents/cortexxql/events/search",
        query: { q: 'event.dataset:cortex.xdr AND host.hostname:"MAIL01-TEST" AND extra.actor_process_image_name:perl AND extra.action_process_image_command_line:*tmp*' },
      })
    ).json();
    expect(hit.total).toBe(1);
    await app.close();
  });
});
