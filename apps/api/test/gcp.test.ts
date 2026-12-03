import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { incidentDb, rows } from "../src/db.js";
import { csvFields, gcpDataset, gcpFields, gcpRecordDataset } from "../src/gcp.js";
import { idle } from "../src/import.js";
import { buildApp } from "../src/server.js";
import { useTmp } from "./helpers.js";

const t = useTmp();

// synthetic export in the Logs Explorer CSV format: ' guards, a quoted header, a query with a newline and commas, a short row.
// Cells are written as raw CSV text; columns a row does not name are empty.
const HEAD = [`insertId`, `"'jsonPayload.@type"`, "jsonPayload.bytes_sent", "jsonPayload.connection.dest_ip", "jsonPayload.connection.dest_port",
  "jsonPayload.connection.protocol", "jsonPayload.connection.src_ip", "jsonPayload.connection.src_port", "jsonPayload.disposition",
  "jsonPayload.earlyBootReportEvent.policyEvaluationPassed", "jsonPayload.instance.vm_name", "jsonPayload.packets_sent", "jsonPayload.reporter",
  "jsonPayload.rule_details.direction", "jsonPayload.rule_details.reference", "jsonPayload.src_instance.vm_name", "logName",
  "protoPayload.authenticationInfo.principalEmail", "protoPayload.metadata.jobChange.job.jobStats.queryStats.outputRowCount",
  "protoPayload.metadata.jobChange.job.jobStats.queryStats.referencedTables", "protoPayload.metadata.jobChange.job.jobStatus.errorResult.code",
  "protoPayload.metadata.jobChange.job.jobStatus.errorResult.message", "protoPayload.metadata.jobInsertion.job.jobConfig.queryConfig.query",
  "protoPayload.methodName", "protoPayload.requestMetadata.callerIp", "protoPayload.requestMetadata.callerSuppliedUserAgent", "protoPayload.resourceName",
  "protoPayload.serviceName", "protoPayload.status.code", "resource.labels.instance_id", "resource.labels.project_id", "severity", "timestamp",
  "resource.type", "resource.labels.container_name", "resource.labels.namespace_name", "resource.labels.pod_name", "textPayload"];
const unq = (h: string) => h.replace(/^"'?|"$/g, "");
const row = (o: Record<string, string>) => HEAD.map((h) => o[unq(h)] ?? "").join(",");
// ingress-nginx default format; the URL hides file:///etc/hosts as base64
const INGRESS_LINE = `192.0.2.50 - - [01/Jan/2026:07:00:05 +0000] "GET /api/export/txt/ZmlsZTovLy9ldGMvaG9zdHM=?x=1 HTTP/1.1" 200 230 "-" "curl/8.4.0" 250 0.012 [demo-api-8080] [] 10.8.0.7:8080 230 0.012 200 0123abcd`;
const LOG = (id: string) => `'projects/demo-1/logs/${id}`;
const CSV = [
  HEAD.join(","),
  row({ insertId: "a1", logName: LOG("cloudaudit.googleapis.com%2Fdata_access"), "protoPayload.authenticationInfo.principalEmail": "'analyst@example.test",
    "protoPayload.methodName": "google.cloud.bigquery.v2.JobService.InsertJob", "protoPayload.serviceName": "bigquery.googleapis.com",
    "protoPayload.resourceName": "'projects/demo-1/jobs/job_1", "protoPayload.metadata.jobInsertion.job.jobConfig.queryConfig.query": `"SELECT a, b
FROM ""t"""`,
    "protoPayload.requestMetadata.callerIp": "192.0.2.7", "protoPayload.requestMetadata.callerSuppliedUserAgent": "'curl/8.4.0",
    "resource.labels.project_id": "'demo-1", severity: "INFO", timestamp: "'2026-01-01T07:00:00.123456789Z" }),
  row({ insertId: "a2", logName: LOG("cloudaudit.googleapis.com%2Fdata_access"), "protoPayload.methodName": "jobservice.jobcompleted",
    "protoPayload.metadata.jobChange.job.jobStats.queryStats.outputRowCount": "1500", "protoPayload.metadata.jobChange.job.jobStats.queryStats.referencedTables": `"[""'projects/demo-1/datasets/d/tables/t""]"`,
    "protoPayload.metadata.jobChange.job.jobStatus.errorResult.code": "11", "protoPayload.metadata.jobChange.job.jobStatus.errorResult.message": "Query exceeded limit",
    severity: "ERROR", timestamp: "'2026-01-01T07:00:01Z" }),
  row({ insertId: "'-a3", "jsonPayload.@type": "type.googleapis.com/x", logName: LOG("compute.googleapis.com%2Ffirewall"), "jsonPayload.connection.src_ip": "198.51.100.4",
    "jsonPayload.connection.src_port": "51515", "jsonPayload.connection.dest_ip": "10.0.0.5", "jsonPayload.connection.dest_port": "22", "jsonPayload.connection.protocol": "6",
    "jsonPayload.disposition": "DENIED", "jsonPayload.rule_details.direction": "INGRESS", "jsonPayload.rule_details.reference": "'network:vpc-1/firewall:deny-ssh",
    "jsonPayload.instance.vm_name": "'vm-db", timestamp: "'2026-01-01T07:00:02Z" }),
  row({ insertId: "a4", logName: LOG("compute.googleapis.com%2Fvpc_flows"), "jsonPayload.connection.src_ip": "10.0.0.5", "jsonPayload.connection.src_port": "40000",
    "jsonPayload.connection.dest_ip": "203.0.113.9", "jsonPayload.connection.dest_port": "53", "jsonPayload.connection.protocol": "17",
    "jsonPayload.bytes_sent": "4096", "jsonPayload.packets_sent": "8", "jsonPayload.reporter": "SRC", "jsonPayload.src_instance.vm_name": "'vm-db", timestamp: "'2026-01-01T07:00:03Z" }),
  row({ insertId: "a5", logName: LOG("compute.googleapis.com%2Fshielded_vm_integrity"), "jsonPayload.earlyBootReportEvent.policyEvaluationPassed": "false",
    "resource.labels.instance_id": "1234", severity: "ERROR", timestamp: "'2026-01-01T07:00:04Z" }),
  `a6,too,short`,
  row({ insertId: "a7", logName: LOG("stdout"), "resource.type": "k8s_container", "resource.labels.container_name": "controller",
    "resource.labels.namespace_name": "ingress-nginx", "resource.labels.pod_name": "'ingress-abc", timestamp: "'2026-01-01T07:00:05Z",
    textPayload: `"${INGRESS_LINE.replace(/"/g, '""')}"` }),
].join("\r\n") + "\r\n";

describe("GCP Cloud Logging CSV", () => {
  it("csvFields: quotes, doubled quotes, newlines and empty fields", () => {
    expect(csvFields(`a,"b,c","d""e",,"x\ny"`)).toEqual(["a", "b,c", 'd"e', "", "x\ny"]);
  });

  it("gcpDataset: audit logs together, else the log id", () => {
    expect(gcpDataset("projects/p/logs/cloudaudit.googleapis.com%2Fsystem_event")).toBe("gcp.audit");
    expect(gcpDataset("projects/p/logs/compute.googleapis.com%2Fvpc_flows")).toBe("gcp.vpc_flows");
    expect(gcpDataset("projects/p/logs/bigquerydatatransfer.googleapis.com%2Ftransfer_config")).toBe("gcp.transfer_config");
  });

  it("imports a CSV export inside an artifact folder: one event per record at its first line, ECS fields, short row unparsed", async () => {
    const dir = path.join(t.dir, "ev", "CLOUD01_gcp_logs");
    mkdirSync(dir, { recursive: true });
    writeFileSync(path.join(dir, "downloaded-logs-20260101-070000.csv"), CSV);
    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "G" } });
    const r = await app.inject({ method: "POST", url: "/api/incidents/g/import", payload: { path: path.join(t.dir, "ev") } });
    expect(r.statusCode).toBe(202);
    await idle("g");
    const job = (await app.inject({ url: "/api/incidents/g/jobs" })).json()[0];
    expect(job.status).toBe("done");
    expect(job.log).toContain("/_acq/CLOUD01_gcp_logs/downloaded-logs-20260101-070000.csv 7 records");
    const ev = await rows<any>(await incidentDb("g"),
      `SELECT line_no, strftime("@timestamp" AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%f') AS ts, "event.dataset" AS ds, "source.ip" AS ip, "source.port" AS sport,
         "destination.ip" AS dip, "destination.port" AS dport, "network.transport" AS proto, "network.direction" AS dir, "network.bytes" AS bytes,
         "network.packets" AS pkts, "rule.name" AS rule, "cloud.project.id" AS project, "cloud.instance.id" AS iid, "cloud.instance.name" AS vm,
         "user.name" AS usr, "user_agent.original" AS ua, "event.action" AS action, "event.outcome" AS outcome, "log.level" AS level,
         "service.name" AS svc, "gcp.audit.resource_name" AS res, "error.message" AS err, "gcp.bigquery.query" AS query,
         "gcp.bigquery.referenced_tables" AS tables, "gcp.bigquery.output_rows" AS out_rows, message FROM events ORDER BY line_no`);
    expect(ev.map((e) => e.line_no)).toEqual([2, 4, 5, 6, 7, 8, 9]);
    expect(ev[0]).toMatchObject({ ts: "2026-01-01T07:00:00.123456", ds: "gcp.audit", ip: "192.0.2.7", usr: "analyst@example.test", ua: "curl/8.4.0",
      action: "google.cloud.bigquery.v2.JobService.InsertJob", outcome: "success", level: "INFO", svc: "bigquery.googleapis.com",
      res: "projects/demo-1/jobs/job_1", project: "demo-1", query: 'SELECT a, b\nFROM "t"' });
    expect(JSON.parse(ev[0].message)["protoPayload.metadata.jobInsertion.job.jobConfig.queryConfig.query"]).toBe('SELECT a, b\nFROM "t"');
    expect(ev[1]).toMatchObject({ ds: "gcp.audit", action: "jobservice.jobcompleted", outcome: "failure", err: "Query exceeded limit", out_rows: "1500",
      tables: `["'projects/demo-1/datasets/d/tables/t"]`, level: "ERROR" });
    expect(ev[2]).toMatchObject({ ds: "gcp.firewall", ip: "198.51.100.4", sport: 51515, dip: "10.0.0.5", dport: 22, proto: "tcp", dir: "ingress",
      action: "denied", rule: "network:vpc-1/firewall:deny-ssh", vm: "vm-db", outcome: null, level: null, usr: null });
    expect(JSON.parse(ev[2].message)).toMatchObject({ insertId: "-a3", "jsonPayload.@type": "type.googleapis.com/x" });
    expect(ev[3]).toMatchObject({ ds: "gcp.vpc_flows", ip: "10.0.0.5", dip: "203.0.113.9", dport: 53, proto: "udp", bytes: "4096", pkts: "8", vm: "vm-db", action: null });
    expect(ev[4]).toMatchObject({ ds: "gcp.shielded_vm_integrity", action: "early_boot_report", outcome: "failure", iid: "1234", level: "ERROR" });
    expect(ev[5]).toMatchObject({ ds: "gcp.unparsed", ts: null, message: "a6,too,short" });
    expect(ev[6]).toMatchObject({ ds: "gcp.ingress.access", ip: "192.0.2.50", dip: "10.8.0.7", dport: 8080, svc: "demo-api-8080", message: INGRESS_LINE });
    expect((await rows<any>(await incidentDb("g"), `SELECT "url.path" AS p, "http.response.status_code" AS st, "ir.url.base64" AS b, "kubernetes.pod.name" AS pod
      FROM events WHERE line_no = 9`))[0]).toEqual({ p: "/api/export/txt/ZmlsZTovLy9ldGMvaG9zdHM=", st: 200, b: "file:///etc/hosts", pod: "ingress-abc" });
  });

  it("GKE container and Cloud SQL text payloads: ingress-nginx access lines, metadata server requests, postgres logins", () => {
    const k8s = { "resource.type": "k8s_container", "resource.labels.namespace_name": "kube-system", logName: "projects/p/logs/stderr" };
    const ing = { ...k8s, "resource.labels.container_name": "controller", textPayload: INGRESS_LINE };
    expect(gcpRecordDataset(ing)).toBe("gcp.ingress.access");
    expect(gcpFields(ing, "gcp.ingress.access")).toMatchObject({ "source.ip": "192.0.2.50", "user.name": undefined, "http.request.method": "GET",
      "url.path": "/api/export/txt/ZmlsZTovLy9ldGMvaG9zdHM=", "url.query": "x=1", "http.version": "HTTP/1.1", "http.response.status_code": "200",
      "http.response.body.bytes": "230", "http.request.referrer": undefined, "user_agent.original": "curl/8.4.0", "service.name": "demo-api-8080",
      "destination.ip": "10.8.0.7", "destination.port": "8080", "ir.url.base64": "file:///etc/hosts", "kubernetes.namespace": "kube-system" });
    // an escaped quote inside the user agent, no upstream (served by the ingress itself)
    const ua = `192.0.2.51 - bob [01/Jan/2026:07:00:06 +0000] "POST /login HTTP/2.0" 404 0 "https://x.test/" "a \\"b\\" c" 10 0.000 [] [] - - - - 99`;
    expect(gcpFields({ ...ing, textPayload: ua }, "gcp.ingress.access")).toMatchObject({ "user.name": "bob", "user_agent.original": 'a \\"b\\" c',
      "service.name": undefined, "destination.ip": undefined, "http.request.referrer": "https://x.test/" });
    expect(gcpRecordDataset({ ...k8s, "resource.labels.container_name": "app", textPayload: "plain app line" })).toBe("gcp.stderr");

    const md = { ...k8s, "resource.labels.container_name": "gke-metadata-server",
      textPayload: `[conn-id:1 rpc-id:2 remote-addr:10.8.0.7:47870 pod:demo/api-1] "/computeMetadata/v1/instance/service-accounts/default/token" HTTP/200, started at 2026-01-01` };
    expect(gcpRecordDataset(md)).toBe("gcp.gke_metadata");
    expect(gcpFields(md, "gcp.gke_metadata")).toMatchObject({ "source.ip": "10.8.0.7", "source.port": "47870",
      "url.path": "/computeMetadata/v1/instance/service-accounts/default/token", "http.response.status_code": "200" });
    expect(gcpFields({ ...md, textPayload: "[pod:demo/api-1] Fetched token for pod demo/api-1" }, "gcp.gke_metadata")["url.path"]).toBeUndefined();

    const pg = { "resource.type": "cloudsql_database", logName: "projects/p/logs/cloudsql.googleapis.com%2Fpostgres.log",
      textPayload: `2026-01-01 07:00:07.123 UTC [4242]: [1-1] db=appdb,user=dba FATAL:  pg_hba.conf rejects connection for host "10.8.0.7", user "dba", database "appdb", no encryption` };
    expect(gcpRecordDataset(pg)).toBe("gcp.cloudsql.postgres");
    expect(gcpFields(pg, "gcp.cloudsql.postgres")).toMatchObject({ "process.pid": "4242", "user.name": "dba", "log.level": "FATAL", "source.ip": "10.8.0.7",
      "event.action": "authentication", "event.outcome": "failure" });
    expect(gcpFields({ ...pg, textPayload: "2026-01-01 07:00:08 UTC [4243]: [2-1] db=appdb,user=app LOG:  connection authorized: user=app database=appdb" },
      "gcp.cloudsql.postgres")).toMatchObject({ "user.name": "app", "event.outcome": "success" });
  });
});
