import type { DuckDBConnection } from "@duckdb/node-api";
import type { LogRef } from "./access.js";
import { csvFields, csvRecords } from "./gcp.js";

export type SiemCsvKind = "sangfor" | "wazuh" | "sophos";

const MON: Record<string, string> = {
  jan: "01", feb: "02", mar: "03", apr: "04", may: "05", jun: "06",
  jul: "07", aug: "08", sep: "09", oct: "10", nov: "11", dec: "12",
};
const KIBANA_TS = /^([A-Za-z]{3})\s+(\d{1,2}),\s+(\d{4})\s+@\s+(\d{2}:\d{2}:\d{2}(?:\.\d+)?)$/;
const LOCAL_ISO = /^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2}(?:\.\d+)?)$/;
const cleanHead = (h: string[]) => h.map((c, i) => (i === 0 ? c.replace(/^\uFEFF/, "") : c).trim());
const pad2 = (s: string) => (s.length === 1 ? "0" + s : s);
const normTz = (tz: string) => (tz === "Z" ? "Z" : tz.includes(":") ? tz : `${tz.slice(0, 3)}:${tz.slice(3)}`);
const BATCH = 25_000;
const MAX_MSG = 16_384;

/** Parse Kibana/Grafana CSV timestamps (`Dec 26, 2026 @ 07:03:50.523` or `2026-12-26 07:09:15.675`) in the given timezone offset. */
export function parseKibanaTs(v: string | undefined, offset: string): string | undefined {
  if (!v) return undefined;
  const s = v.trim();
  const m = KIBANA_TS.exec(s);
  if (m) {
    const mon = MON[m[1].toLowerCase()];
    if (!mon) return undefined;
    return `${m[3]}-${mon}-${pad2(m[2])}T${m[4]}${normTz(offset)}`;
  }
  const lm = LOCAL_ISO.exec(s);
  if (lm) return `${lm[1]}T${lm[2]}${normTz(offset)}`;
  const t = Date.parse(s);
  return Number.isNaN(t) ? undefined : new Date(t).toISOString();
}

const parseLocalAsUtcMs = (v: string | undefined): number => {
  if (!v) return NaN;
  const s = v.trim();
  const km = KIBANA_TS.exec(s);
  if (km) {
    const mon = MON[km[1].toLowerCase()];
    return mon ? Date.parse(`${km[3]}-${mon}-${pad2(km[2])}T${km[4]}Z`) : NaN;
  }
  const lm = LOCAL_ISO.exec(s);
  if (lm) return Date.parse(`${lm[1]}T${lm[2]}Z`);
  return NaN;
};

const epochToIso = (v: unknown): string | undefined => {
  const n = typeof v === "number" ? v : typeof v === "string" && /^\d{10,13}$/.test(v.trim()) ? Number(v.trim()) : NaN;
  if (!Number.isFinite(n) || n <= 0) return undefined;
  const ms = n > 1e12 ? n : n * 1000;
  return new Date(ms).toISOString();
};

const winBasename = (p: string | undefined): string | undefined => {
  if (!p) return undefined;
  const s = p.replace(/\\\\/g, "\\").trim();
  const base = s.split(/[\\/]/).pop()?.trim();
  return base || undefined;
};

const unescWin = (s: string) => s.replace(/\\\\/g, "\\");
const nonEmpty = (v: unknown): string | undefined => {
  if (v === null || v === undefined) return undefined;
  const s = String(v).trim();
  return !s || s === "-" || s === "null" ? undefined : s;
};
const strArr = (v: unknown): string[] =>
  Array.isArray(v) ? v.map((x) => String(x ?? "").trim()).filter((x) => x && x !== "null") : [];
const intStr = (v: unknown): string | undefined => {
  const s = nonEmpty(v);
  return s && /^-?\d+$/.test(s) ? s : undefined;
};

/** Sniff Sangfor Cyber Command/Athena CSV, Wazuh Windows/Sysmon CSV, or Sophos Central EDR CSV from header + first data row. */
export async function sniffSiemCsv(file: string): Promise<SiemCsvKind | null> {
  if (!/\.csv(?:\.gz)?$/i.test(file)) return null;
  let head: string[] | null = null;
  for await (const [, rec] of csvRecords(file)) {
    if (!head) {
      head = cleanHead(csvFields(rec));
      if (head.includes("_index") && (head.includes("full_log") || head.includes("data.win.system.message"))) return "wazuh";
      const hasTs = head.includes("@timestamp") || head.includes("Time");
      if (!(hasTs && (head.includes("event.original") || head.includes("message")))) return null;
      continue;
    }
    const vals = csvFields(rec);
    const origIdx = head.indexOf("event.original");
    if (origIdx >= 0) {
      const orig = vals[origIdx] ?? "";
      if (orig.includes("custom_dataopen") || (orig.includes('"uuId"') && (orig.includes('"alertRuleId"') || orig.includes('"incidentSeverity"') || orig.includes('"threatClassDesc"')))) {
        return "sangfor";
      }
    }
    const msgIdx = head.indexOf("message");
    if (msgIdx >= 0) {
      const msg = (vals[msgIdx] ?? "").trim();
      if (msg.startsWith("{") && (msg.includes('"Event::') || (msg.includes('"endpoint_id"') && msg.includes('"dhost"')))) {
        return "sophos";
      }
    }
    return null;
  }
  return null;
}

const COLS: [string, string][] = [
  ["event.kind", "VARCHAR"], ["event.module", "VARCHAR"], ["event.action", "VARCHAR"], ["event.outcome", "VARCHAR"],
  ["event.severity", "INTEGER"], ["event.risk_score", "INTEGER"], ["log.level", "VARCHAR"],
  ["rule.id", "VARCHAR"], ["rule.name", "VARCHAR"], ["rule.category", "VARCHAR"],
  ["threat.tactic.name", "VARCHAR"], ["threat.technique.id", "VARCHAR"],
  ["host.hostname", "VARCHAR"], ["service.name", "VARCHAR"],
  ["source.ip", "VARCHAR"], ["source.port", "INTEGER"],
  ["destination.ip", "VARCHAR"], ["destination.port", "INTEGER"], ["network.transport", "VARCHAR"],
  ["url.original", "VARCHAR"], ["url.path", "VARCHAR"],
  ["user.name", "VARCHAR"], ["process.pid", "INTEGER"], ["process.name", "VARCHAR"], ["process.command_line", "VARCHAR"],
  ["device.id", "VARCHAR"], ["extra", "VARCHAR"],
];

interface SiemRow {
  lineNo: number;
  ts?: string;
  ds: string;
  message: string;
  fields: Record<string, string | undefined>;
  extra?: Record<string, string>;
}

async function createSiemWriter(c: DuckDBConnection, f: LogRef) {
  await c.run(`CREATE OR REPLACE TEMP TABLE stage_scsv(line_no INTEGER, ts VARCHAR, ds VARCHAR, message VARCHAR, ${COLS.map((_, i) => `c${i} VARCHAR`).join(", ")})`);
  const flushSql = `INSERT INTO events (id, host_id, acquisition_id, file_id, line_no, "@timestamp", "event.dataset", message, ${COLS.map(([k]) => `"${k}"`).join(", ")})
     SELECT left(sha1($1 || '|' || $2 || '|' || line_no), 32), $3, $1, $4, line_no, TRY_CAST(ts AS TIMESTAMPTZ), ds, message,
       ${COLS.map(([, t], i) => `TRY_CAST(c${i} AS ${t})`).join(", ")}
     FROM stage_scsv`;

  let app = await c.createAppender("stage_scsv");
  let pending = 0;
  let kept = 0;

  const flush = async (reopen: boolean) => {
    app.closeSync();
    if (pending > 0) {
      await c.run(flushSql, [f.acquisitionId, f.path, f.hostId, f.fileId]);
      await c.run(`DELETE FROM stage_scsv`);
      pending = 0;
    }
    if (reopen) app = await c.createAppender("stage_scsv");
  };

  return {
    async push(r: SiemRow) {
      app.appendInteger(r.lineNo);
      r.ts === undefined ? app.appendNull() : app.appendVarchar(r.ts);
      app.appendVarchar(r.ds);
      app.appendVarchar(r.message.length > MAX_MSG ? r.message.slice(0, MAX_MSG) : r.message);
      const extraJson = r.extra && Object.keys(r.extra).length ? JSON.stringify(r.extra) : undefined;
      for (const [k] of COLS) {
        const v = k === "extra" ? extraJson : r.fields[k];
        v === undefined ? app.appendNull() : app.appendVarchar(v);
      }
      app.endRow();
      kept++;
      if (++pending >= BATCH) await flush(true);
    },
    async finish() {
      await flush(false);
      return kept;
    },
    abort() {
      try { app.closeSync(); } catch { /* already closed */ }
    },
  };
}

/** Parse one Sangfor Cyber Command/Athena CSV row (`@timestamp`, `event.original` with JSON alert/incident). */
export function parseSangforRow(o: Record<string, string>, offset: string): Omit<SiemRow, "lineNo"> {
  const orig = o["event.original"] ?? "";
  const kibTs = parseKibanaTs(o["@timestamp"] || o.Time, offset);
  const jb = orig.indexOf("{");
  if (jb < 0) return { ts: kibTs, ds: "sangfor.alert.unparsed", message: orig, fields: {} };

  let j: Record<string, unknown>;
  try {
    j = JSON.parse(orig.slice(jb)) as Record<string, unknown>;
  } catch {
    return { ts: kibTs, ds: "sangfor.alert.unparsed", message: orig, fields: {} };
  }

  const uuid = nonEmpty(j.uuId);
  const isIncident = !!uuid?.startsWith("incident-");
  const firstIso = epochToIso(j.firstTime) ?? epochToIso(j.startTime);
  const lastIso = epochToIso(j.lastTime) ?? epochToIso(j.endTime);
  const ts = firstIso ?? kibTs;

  const name = nonEmpty(j.name);
  const desc = nonEmpty(j.description);
  const hostIp = nonEmpty(j.hostIp);
  const srcIps = strArr(j.srcIp);
  const dstIps = strArr(j.dstIp);
  const srcPorts = strArr(j.srcPort);
  const dstPorts = strArr(j.dstPort);
  const attck = strArr(j.attckTechnique);
  if (!attck.length && name) {
    const tm = name.match(/\bT\d{4}(?:\.\d{3})?\b/g);
    if (tm) attck.push(...new Set(tm));
  }
  const sev = intStr(j.severity) ?? intStr(j.incidentSeverity);
  const sevNum = sev ? Number(sev) : 0;
  const level = (isIncident ? sevNum >= 4 : sevNum >= 70) ? "high"
    : (isIncident ? sevNum >= 3 : sevNum >= 40) ? "medium"
    : sev ? "low" : undefined;

  const attackState = intStr(j.attackState);
  const outcome = attackState === "3" ? "success" : attackState === "0" ? "attempt" : undefined;
  const devUid = strArr(j.devUidDesc);
  const dataSrc = strArr(j.dataSource);
  const devSrc = strArr(j.devSourceName);
  const engines = strArr(j.engineName);
  const riskTags = strArr(j.riskTag);
  const xff = strArr(j.xForwardedFor);
  const traceIds = strArr(j.traceBackId);
  const alertIds = strArr(j.alertIds);
  const threatDefineName = strArr(j.threatDefineName);
  const url = nonEmpty(j.url);
  let urlPath: string | undefined;
  if (url) {
    try { urlPath = new URL(url).pathname; } catch { urlPath = url.split("?")[0]; }
  }

  const extra: Record<string, string> = {};
  const put = (k: string, v: string | undefined) => { if (v) extra[k] = v; };
  put("uuid", uuid);
  put("record_type", isIncident ? "incident" : "alert");
  put("host_ip", hostIp);
  put("host_asset_id", intStr(j.hostAssetId));
  put("branch_name", nonEmpty(j.branchName));
  put("threat_type", nonEmpty(j.threatTypeDesc) ?? nonEmpty(j.incidentThreatType));
  put("threat_subtype", nonEmpty(j.threatSubTypeDesc));
  put("risk_tags", riskTags.join(", ") || undefined);
  put("engine", engines.join(", ") || undefined);
  put("dev_source", devSrc.join(", ") || undefined);
  put("log_count", intStr(j.logCount));
  put("stage", intStr(j.stage));
  put("attack_state", attackState);
  put("gpt_result", intStr(j.gptResult));
  put("gpt_description", nonEmpty(j.gptResultDescription));
  put("file_md5", nonEmpty(j.fileMd5));
  put("domain", nonEmpty(j.domain));
  put("exploit_cve_id", nonEmpty(j.exploitCveId));
  put("first_time", firstIso);
  put("last_time", lastIso);
  put("ingest_time", kibTs);
  put("traceback_ids", traceIds.join(", ") || undefined);
  put("x_forwarded_for", xff.join(", ") || undefined);
  put("alert_ids", alertIds.join(", ") || undefined);
  put("threat_define", threatDefineName.join(", ") || undefined);
  put("incident_source", nonEmpty(j.incidentSource));
  if (srcIps.length > 1) put("src_ips", srcIps.join(", "));
  if (dstIps.length > 1) put("dst_ips", dstIps.join(", "));
  if (desc && desc !== name) put("description", desc.slice(0, 1000));

  const flow = srcIps[0] || dstIps[0] ? ` ${srcIps[0] ?? "?"}${srcPorts[0] ? ":" + srcPorts[0] : ""} -> ${dstIps[0] ?? "?"}${dstPorts[0] ? ":" + dstPorts[0] : ""}` : "";
  const gpt = extra.gpt_description ? ` [${extra.gpt_description}]` : "";
  const message = `[${name ?? uuid ?? "sangfor"}] host=${hostIp ?? "-"}${flow}${gpt}${desc && desc !== name ? " | " + desc : ""}`;

  return {
    ts,
    ds: "sangfor.alert",
    message,
    fields: {
      "event.kind": "alert",
      "event.module": "sangfor",
      "event.action": nonEmpty(j.threatSubTypeDesc) ?? nonEmpty(j.threatTypeDesc) ?? (isIncident ? "incident" : "alert"),
      "event.outcome": outcome,
      "event.severity": sev,
      "event.risk_score": intStr(j.confidence),
      "log.level": level,
      "rule.id": nonEmpty(j.alertRuleId) ?? uuid,
      "rule.name": name,
      "rule.category": nonEmpty(j.threatClassDesc) ?? nonEmpty(j.incidentThreatClass),
      "threat.tactic.name": nonEmpty(j.threatTypeDesc) ?? nonEmpty(j.incidentThreatType),
      "threat.technique.id": attck.join(", ") || undefined,
      "host.hostname": hostIp,
      "service.name": devUid[0] ?? dataSrc[0] ?? engines[0],
      "source.ip": srcIps[0],
      "source.port": intStr(srcPorts[0]),
      "destination.ip": dstIps[0],
      "destination.port": intStr(dstPorts[0]),
      "url.original": url,
      "url.path": urlPath,
      "process.name": nonEmpty(j.pname),
    },
    extra,
  };
}

const WIN_EVENT_ACTION: Record<string, string> = {
  "1": "process_create", "3": "network_connect", "7": "image_load", "8": "create_remote_thread",
  "10": "process_access", "11": "file_created", "12": "registry_event", "13": "registry_value_set",
  "15": "file_stream_created", "22": "dns_query", "23": "file_delete",
  "4624": "logon", "4625": "logon_failed", "4634": "logoff", "4648": "explicit_credential_logon",
  "4672": "special_privileges_assigned", "4688": "process_create", "4697": "service_installed",
  "4698": "scheduled_task_created", "4699": "scheduled_task_deleted", "4702": "scheduled_task_updated",
  "4720": "user_created", "4732": "group_member_added", "4801": "workstation_unlocked",
  "7036": "service_state_change", "7045": "service_installed",
};

const SYSMON_HEAD_MAP: Record<string, { id: string; action: string }> = {
  "process create": { id: "1", action: "process_create" },
  "network connection detected": { id: "3", action: "network_connect" },
  "image loaded": { id: "7", action: "image_load" },
  "createremotethread detected": { id: "8", action: "create_remote_thread" },
  "process accessed": { id: "10", action: "process_access" },
  "file created": { id: "11", action: "file_created" },
  "registry object added or deleted": { id: "12", action: "registry_event" },
  "registry value set": { id: "13", action: "registry_value_set" },
  "file stream created": { id: "15", action: "file_stream_created" },
  "pipe created": { id: "17", action: "pipe_created" },
  "pipe connected": { id: "18", action: "pipe_connected" },
  "dns query": { id: "22", action: "dns_query" },
  "file deleted": { id: "23", action: "file_delete" },
};

function parseHashes(hashes: string | undefined, extra: Record<string, string>) {
  if (!hashes) return;
  extra.hashes = hashes;
  for (const part of hashes.split(",")) {
    const eq = part.indexOf("=");
    if (eq < 0) continue;
    const k = part.slice(0, eq).trim().toLowerCase();
    const v = part.slice(eq + 1).trim();
    if ((k === "md5" || k === "sha256" || k === "sha1" || k === "imphash") && v) extra[k] = v;
  }
}

const camelToSnake = (s: string) => s.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();

/** Parse one Wazuh CSV row (supports `full_log` Windows/SCA JSON, `data.win.system.message` Sysmon/Security text, and `Time`/`data.win.system.systemTime`). */
export function parseWazuhRow(o: Record<string, string>, offset: string): Omit<SiemRow, "lineNo"> {
  const sysTimeCol = nonEmpty(o["data.win.system.systemTime"]);
  const agentName = nonEmpty(o["agent.name"]);
  const agentIp = nonEmpty(o["agent.ip"]);
  const kibTs = parseKibanaTs(o["@timestamp"] || o.Time, offset);
  const idx = nonEmpty(o._index);
  const fullLog = (o.full_log ?? "").trim();
  const sysMsgRaw = (o["data.win.system.message"] ?? "").trim().replace(/^"|"$/g, "");
  const extra: Record<string, string> = {};
  if (idx) extra.wazuh_index = idx;
  if (agentName) extra.agent_name = agentName;
  if (agentIp) extra.agent_ip = agentIp;

  // Case 1: full_log contains structured JSON (Windows Event JSON or Wazuh SCA JSON)
  if (fullLog.startsWith("{")) {
    try {
      const j = JSON.parse(fullLog) as Record<string, any>;
      const sys = j.win?.system as Record<string, unknown> | undefined;
      const ev = (j.win?.eventdata ?? {}) as Record<string, unknown>;
      if (sys) {
        const sysTime = nonEmpty(sys.systemTime) ?? sysTimeCol;
        const utcM = LOCAL_ISO.exec(nonEmpty(ev.utcTime) ?? "");
        const ts = sysTime ?? (utcM ? `${utcM[1]}T${utcM[2]}Z` : kibTs);
        const eventId = nonEmpty(sys.eventID);
        const channel = nonEmpty(sys.channel);
        const provider = nonEmpty(sys.providerName);
        const comp = nonEmpty(sys.computer);
        const sevVal = nonEmpty(sys.severityValue);
        const level = sevVal === "ERROR" || sevVal === "CRITICAL" ? "error"
          : sevVal === "WARNING" || sevVal === "AUDIT_FAILURE" ? "warn"
          : "info";
        const outcome = sevVal === "AUDIT_SUCCESS" ? "success" : sevVal === "AUDIT_FAILURE" ? "failure" : undefined;

        const img = nonEmpty(ev.image ?? ev.sourceImage) ? unescWin(String(ev.image ?? ev.sourceImage)) : undefined;
        const procNamePath = nonEmpty(ev.processName) ? unescWin(String(ev.processName)) : undefined;
        const cmdLine = nonEmpty(ev.commandLine) ? unescWin(String(ev.commandLine)) : undefined;
        const userRaw = nonEmpty(ev.user) ? unescWin(String(ev.user)) : undefined;
        const tgtUser = nonEmpty(ev.targetUserName);
        const subUser = nonEmpty(ev.subjectUserName);
        const user = userRaw ?? tgtUser ?? subUser;
        const pid = intStr(ev.processId ?? ev.sourceProcessId) ?? intStr(sys.processID);
        const srcIp = nonEmpty(ev.sourceIp ?? ev.ipAddress);
        const srcPort = intStr(ev.sourcePort ?? ev.ipPort);
        const dstIp = nonEmpty(ev.destinationIp);
        const dstPort = intStr(ev.destinationPort);

        if (eventId) extra.event_id = eventId;
        if (channel) extra.channel = channel;
        if (provider) extra.provider = provider;
        if (comp && agentName && comp !== agentName) extra.computer = comp;
        if (nonEmpty(sys.eventRecordID)) extra.event_record_id = String(sys.eventRecordID);
        if (sevVal) extra.severity_value = sevVal;

        for (const [k, v] of Object.entries(ev)) {
          const sv = nonEmpty(v);
          if (!sv) continue;
          const clean = unescWin(sv);
          if (k === "hashes") { parseHashes(clean, extra); continue; }
          const sk = camelToSnake(k);
          if (sk === "command_line" || sk === "utc_time") continue;
          extra[sk] = clean.length > 2000 ? clean.slice(0, 2000) : clean;
        }

        const rawMsg = nonEmpty(sys.message)?.replace(/^"|"$/g, "") ?? sysMsgRaw;
        const firstLine = rawMsg?.split(/\r?\n/)[0]?.trim() ?? "";
        const action = (eventId && WIN_EVENT_ACTION[eventId]) || firstLine.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, "").slice(0, 48) || "win_event";
        const message = rawMsg || fullLog;

        return {
          ts,
          ds: "wazuh.alert",
          message,
          fields: {
            "event.kind": "event",
            "event.module": provider ?? "wazuh",
            "event.action": action,
            "event.outcome": outcome,
            "log.level": level,
            "rule.id": eventId,
            "rule.name": nonEmpty(ev.ruleName),
            "host.hostname": agentName ?? comp,
            "service.name": channel,
            "source.ip": srcIp,
            "source.port": srcPort,
            "destination.ip": dstIp,
            "destination.port": dstPort,
            "network.transport": nonEmpty(ev.protocol)?.toLowerCase(),
            "user.name": user,
            "process.pid": pid,
            "process.name": winBasename(img ?? procNamePath),
            "process.command_line": cmdLine,
          },
          extra,
        };
      }
      // Non-Windows Wazuh JSON (e.g. SCA summary / policies)
      if (nonEmpty(j.policy_id)) extra.policy_id = String(j.policy_id);
      if (nonEmpty(j.scan_id)) extra.scan_id = String(j.scan_id);
      if (nonEmpty(j.name)) extra.policy_name = String(j.name);
      return {
        ts: sysTimeCol ?? kibTs,
        ds: "wazuh.alert",
        message: nonEmpty(j.name) ? `[sca/${j.type ?? "info"}] ${j.name} (${j.policy_id ?? ""})` : fullLog,
        fields: { "event.kind": "event", "event.module": "wazuh-sca", "event.action": nonEmpty(j.type) ?? "sca", "log.level": "info", "host.hostname": agentName },
        extra,
      };
    } catch { /* fall through to text parsing */ }
  }

  // Case 2: data.win.system.message structured Windows / Sysmon text
  if (sysMsgRaw) {
    const msgLines = sysMsgRaw.split(/\r?\n/);
    const head = msgLines[0]?.trim() ?? "";
    const fields: Record<string, string | undefined> = { "event.kind": "event", "event.module": "wazuh" };
    let ts = sysTimeCol ?? kibTs;

    // Sysmon text blocks ("Process Create:", "Network connection detected:", "CreateRemoteThread detected:", "File created:", etc.)
    const sysmonSpec = head.endsWith(":") ? SYSMON_HEAD_MAP[head.slice(0, -1).toLowerCase()] : undefined;
    if (sysmonSpec) {
      const kv = new Map<string, string>();
      for (let i = 1; i < msgLines.length; i++) {
        const cm = /^([A-Za-z0-9]+):\s*(.*)$/.exec(msgLines[i]);
        if (cm) kv.set(cm[1], cm[2].trim());
      }
      const utcM = LOCAL_ISO.exec(kv.get("UtcTime") ?? "");
      if (!sysTimeCol && utcM) ts = `${utcM[1]}T${utcM[2]}Z`;

      const img = kv.get("Image") ?? kv.get("SourceImage");
      const srcHost = nonEmpty(kv.get("SourceHostname"));
      fields["event.module"] = "Microsoft-Windows-Sysmon";
      fields["service.name"] = "Microsoft-Windows-Sysmon/Operational";
      fields["event.action"] = sysmonSpec.action;
      fields["log.level"] = sysmonSpec.id === "8" ? "warn" : "info";
      fields["rule.id"] = sysmonSpec.id;
      fields["rule.name"] = nonEmpty(kv.get("RuleName"));
      fields["host.hostname"] = agentName ?? srcHost;
      if (srcHost && agentName && srcHost !== agentName) extra.source_hostname = srcHost;
      fields["process.pid"] = intStr(kv.get("ProcessId") ?? kv.get("SourceProcessId"));
      fields["process.name"] = winBasename(img);
      fields["process.command_line"] = nonEmpty(kv.get("CommandLine"));
      fields["user.name"] = nonEmpty(kv.get("User") ?? kv.get("SourceUser"));
      fields["source.ip"] = nonEmpty(kv.get("SourceIp"));
      fields["source.port"] = intStr(kv.get("SourcePort"));
      fields["destination.ip"] = nonEmpty(kv.get("DestinationIp"));
      fields["destination.port"] = intStr(kv.get("DestinationPort"));
      fields["network.transport"] = nonEmpty(kv.get("Protocol"))?.toLowerCase();

      extra.event_id = sysmonSpec.id;
      for (const [k, v] of kv) {
        const sv = nonEmpty(v);
        if (!sv) continue;
        if (k === "Hashes") { parseHashes(sv, extra); continue; }
        if (k === "UtcTime" || k === "CommandLine") continue;
        extra[camelToSnake(k)] = sv;
      }
      return { ts, ds: "wazuh.alert", message: sysMsgRaw, fields, extra };
    }

    // Windows Security Logon / Failed Logon / Logoff text (4624 / 4625 / 4634)
    if (/^An account (?:was successfully logged on|failed to log on|was logged off)\./i.test(head)) {
      const isFail = /failed to log on/i.test(head);
      const isLogon = /logged on/i.test(head);
      fields["event.module"] = "Microsoft-Windows-Security-Auditing";
      fields["service.name"] = "Security";
      fields["rule.id"] = isFail ? "4625" : isLogon ? "4624" : "4634";
      fields["event.action"] = isFail ? "logon_failed" : isLogon ? "logon" : "logoff";
      fields["event.outcome"] = isFail ? "failure" : "success";
      fields["log.level"] = isFail ? "warn" : "info";
      extra.event_id = fields["rule.id"]!;

      let section = "";
      for (const l of msgLines) {
        const t = l.trim();
        if (/^(?:Subject|Logon Information|New Logon|Account For Which Logon Failed|Failure Information|Process Information|Network Information|Detailed Authentication Information):$/i.test(t)) {
          section = t.slice(0, -1).toLowerCase();
          continue;
        }
        const m = /^([^:]+):\s+(.*)$/.exec(t);
        if (!m) continue;
        const k = m[1].trim().toLowerCase();
        const v = nonEmpty(m[2]);
        if (!v) continue;
        if (section === "subject" && k === "account name") {
          extra.subject_user = v;
          if (v.endsWith("$")) fields["host.hostname"] = v.slice(0, -1);
        } else if (section === "subject" && k === "account domain") {
          extra.subject_domain = v;
        } else if ((section === "new logon" || section === "account for which logon failed" || (!isLogon && !isFail && section === "subject")) && k === "account name") {
          fields["user.name"] = v;
          extra.target_user = v;
        } else if ((section === "new logon" || section === "account for which logon failed") && k === "account domain") {
          extra.target_domain = v;
        } else if (k === "logon type") {
          extra.logon_type = v;
        } else if (k === "failure reason") {
          extra.failure_reason = v;
        } else if (k === "status" || k === "sub status") {
          extra[k.replace(" ", "_")] = v;
        } else if (k === "source network address") {
          fields["source.ip"] = v;
        } else if (k === "source port") {
          fields["source.port"] = intStr(v);
        } else if (k === "workstation name") {
          extra.workstation = v;
        } else if (k === "process name" || k === "caller process name") {
          fields["process.name"] = winBasename(v);
          extra.process_name = v;
        } else if (k === "authentication package") {
          extra.auth_package = v;
        }
      }
      if (!fields["user.name"] && extra.subject_user) fields["user.name"] = extra.subject_user;
      if (agentName) fields["host.hostname"] = agentName;
      return { ts, ds: "wazuh.alert", message: sysMsgRaw, fields, extra };
    }

    // Other Windows Application / System / WER / Schannel alerts
    const isErr = /Fault bucket|Faulting application|terminated unexpectedly|stopped unexpectedly|Unable to start|can not be initialized|Error/i.test(head);
    fields["log.level"] = isErr ? "error" : "info";
    fields["event.action"] = /Fault bucket|Faulting application/i.test(head) ? "app_crash"
      : /service terminated unexpectedly/i.test(head) ? "service_crash"
      : /shell stopped unexpectedly/i.test(head) ? "shell_restart"
      : /start type of the/i.test(head) ? "service_config_change"
      : /TLS .* connection request/i.test(head) ? "tls_connection"
      : "win_event";
    const appM = /(?:Faulting application name:\s*|P1:\s*)([^\s,]+)/i.exec(sysMsgRaw);
    if (appM) fields["process.name"] = appM[1].trim();
    const svcM = /^The (.+?) service terminated unexpectedly/i.exec(head);
    if (svcM) fields["service.name"] = svcM[1].trim();
    if (agentName) fields["host.hostname"] = agentName;
    return { ts, ds: "wazuh.alert", message: sysMsgRaw, fields, extra };
  }

  // Case 3: plain text full_log (e.g. rootcheck) or metadata-only row
  return {
    ts: sysTimeCol ?? kibTs,
    ds: "wazuh.alert",
    message: fullLog || `[${idx ?? "wazuh"}] (no message body in export)`,
    fields: {
      "event.kind": fullLog ? "event" : "alert",
      "event.module": fullLog.includes("rootcheck") ? "wazuh-rootcheck" : "wazuh",
      "event.action": fullLog.includes("rootcheck") ? "rootcheck" : "alert",
      "log.level": "info",
      "host.hostname": agentName,
    },
    extra,
  };
}

/** Learn Kibana/Grafana CSV timezone offset by comparing `@timestamp`/`Time` against embedded UTC timestamps. */
function learnKibanaOffset(rows: Record<string, string>[], fallback: string): string {
  for (const o of rows) {
    const localMs = parseLocalAsUtcMs(o["@timestamp"] || o.Time);
    if (Number.isNaN(localMs)) continue;

    let utcMs = NaN;
    const sysCol = nonEmpty(o["data.win.system.systemTime"]);
    if (sysCol) utcMs = Date.parse(sysCol);
    if (Number.isNaN(utcMs)) {
      const fl = (o.full_log ?? "").trim();
      if (fl.startsWith("{")) {
        const m = /"systemTime"\s*:\s*"([^"]+)"/.exec(fl);
        if (m) utcMs = Date.parse(m[1]);
      }
    }
    if (Number.isNaN(utcMs)) {
      const um = /UtcTime:\s*(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2}(?:\.\d+)?)/.exec(o["data.win.system.message"] ?? "");
      if (um) utcMs = Date.parse(`${um[1]}T${um[2]}Z`);
    }
    if (!Number.isNaN(utcMs)) {
      const diffMin = Math.round((localMs - utcMs) / 60000 / 15) * 15;
      if (Math.abs(diffMin) <= 14 * 60) {
        const sign = diffMin >= 0 ? "+" : "-";
        const abs = Math.abs(diffMin);
        return `${sign}${pad2(String(Math.floor(abs / 60)))}:${pad2(String(abs % 60))}`;
      }
    }
  }
  return fallback;
}

export async function ingestSangforCsv(c: DuckDBConnection, f: LogRef, offset: string): Promise<number> {
  const w = await createSiemWriter(c, f);
  let head: string[] | null = null;
  try {
    for await (const [lineNo, rec] of csvRecords(f.storedPath)) {
      const vals = csvFields(rec);
      if (!head) { head = cleanHead(vals); continue; }
      if (lineNo <= (f.skipLines ?? 0)) continue;
      const o: Record<string, string> = {};
      head.forEach((k, i) => { o[k] = vals[i] ?? ""; });
      await w.push({ lineNo, ...parseSangforRow(o, offset) });
    }
    return await w.finish();
  } catch (e) {
    w.abort();
    throw e;
  }
}

export async function ingestWazuhCsv(c: DuckDBConnection, f: LogRef, offset: string): Promise<number> {
  const w = await createSiemWriter(c, f);
  let head: string[] | null = null;
  const probe: { lineNo: number; o: Record<string, string> }[] = [];
  let tz: string | null = null;

  try {
    for await (const [lineNo, rec] of csvRecords(f.storedPath)) {
      const vals = csvFields(rec);
      if (!head) { head = cleanHead(vals); continue; }
      if (lineNo <= (f.skipLines ?? 0)) continue;
      const o: Record<string, string> = {};
      head.forEach((k, i) => { o[k] = vals[i] ?? ""; });
      if (tz === null) {
        probe.push({ lineNo, o });
        if (probe.length >= 200) {
          tz = learnKibanaOffset(probe.map((r) => r.o), offset);
          for (const r of probe) await w.push({ lineNo: r.lineNo, ...parseWazuhRow(r.o, tz) });
          probe.length = 0;
        }
      } else {
        await w.push({ lineNo, ...parseWazuhRow(o, tz) });
      }
    }
    if (probe.length) {
      tz = learnKibanaOffset(probe.map((r) => r.o), offset);
      for (const r of probe) await w.push({ lineNo: r.lineNo, ...parseWazuhRow(r.o, tz) });
    }
    return await w.finish();
  } catch (e) {
    w.abort();
    throw e;
  }
}

/** Parse one Sophos Central SIEM Kibana CSV row (`@timestamp`, `message` JSON). */
export function parseSophosRow(o: Record<string, string>, offset: string): Omit<SiemRow, "lineNo"> {
  const raw = (o.message ?? "").trim();
  const kibTs = parseKibanaTs(o["@timestamp"] || o.Time, offset);
  if (!raw.startsWith("{")) return { ts: kibTs, ds: "sophos.edr.unparsed", message: raw, fields: {} };

  let j: Record<string, any>;
  try {
    j = JSON.parse(raw) as Record<string, any>;
  } catch {
    return { ts: kibTs, ds: "sophos.edr.unparsed", message: raw, fields: {} };
  }

  const ts = nonEmpty(j.end) ?? nonEmpty(j.rt) ?? kibTs;
  const name = nonEmpty(j.name) ?? nonEmpty(j.description) ?? raw;
  const type = nonEmpty(j.type);
  const group = nonEmpty(j.group) ?? nonEmpty(j.category);
  const sev = nonEmpty(j.severity)?.toLowerCase();
  const threat = nonEmpty(j.threat);
  const dhost = nonEmpty(j.dhost);
  const srcIp = nonEmpty(j.source_info?.ip);
  const suserRaw = nonEmpty(j.suser);
  const user = suserRaw && suserRaw.toLowerCase() !== "n/a" ? suserRaw : undefined;

  const techMatches = (threat ?? name).match(/\bT\d{4}(?:\.\d{3})?\b/g);
  const technique = techMatches ? [...new Set(techMatches)].join(", ") : undefined;

  const remItems = Array.isArray(j.core_remedy_items?.items) ? (j.core_remedy_items.items as Record<string, any>[]) : [];
  const firstRem = remItems[0];
  let procPath = nonEmpty(firstRem?.processPath) ? unescWin(String(firstRem.processPath)) : undefined;
  if (!procPath) {
    const pm = /(?:Path:\s*"([^"]+)"|(?:at|in)\s+'([^']+)')/i.exec(name);
    if (pm) procPath = unescWin(pm[1] ?? pm[2]);
  }
  const descPid = /^\d+(?=:)/.exec(String(firstRem?.descriptor ?? ""))?.[0];

  const remRes = nonEmpty(firstRem?.result)?.toLowerCase();
  const outcome = remRes === "success" ? "success"
    : remRes && remRes !== "unknown" ? "failure"
    : type?.includes("Blocked") ? "blocked"
    : type?.includes("Failed") ? "failure"
    : type?.includes("Success") ? "success"
    : undefined;

  const isAlert = group === "MALWARE" || group === "RUNTIME_DETECTIONS" || sev === "high" || sev === "medium" || !!threat;

  const extra: Record<string, string> = {};
  const put = (k: string, v: string | undefined) => { if (v) extra[k] = v; };
  put("sophos_id", nonEmpty(j.id));
  put("endpoint_type", nonEmpty(j.endpoint_type));
  put("origin", nonEmpty(j.origin));
  put("threat", threat);
  put("app_sha256", nonEmpty(j.appSha256));
  put("process_path", procPath);
  put("remedy_result", remRes);
  put("remedy_type", nonEmpty(firstRem?.type));
  if (remItems.length > 1) put("remedy_count", String(remItems.length));
  put("threat_cleanable", j.threat_cleanable !== undefined ? String(j.threat_cleanable) : undefined);
  put("actionable", j.actionable !== undefined ? String(j.actionable) : undefined);
  put("duid", nonEmpty(j.duid));
  put("datastream", nonEmpty(j.datastream));
  put("rt", nonEmpty(j.rt));
  if (nonEmpty(j.description) && j.description !== name) put("description", String(j.description).slice(0, 1000));

  return {
    ts,
    ds: "sophos.edr",
    message: name,
    fields: {
      "event.kind": isAlert ? "alert" : "event",
      "event.module": "sophos",
      "event.action": type,
      "event.outcome": outcome,
      "log.level": sev,
      "rule.id": type,
      "rule.name": threat ?? nonEmpty(j.category) ?? type,
      "rule.category": group,
      "threat.technique.id": technique,
      "host.hostname": dhost,
      "service.name": nonEmpty(j.product) ?? nonEmpty(j.datastream) ?? "sophos",
      "source.ip": srcIp,
      "user.name": user,
      "process.pid": descPid,
      "process.name": winBasename(procPath),
      "device.id": nonEmpty(j.endpoint_id),
    },
    extra,
  };
}

export async function ingestSophosCsv(c: DuckDBConnection, f: LogRef, offset: string): Promise<number> {
  const w = await createSiemWriter(c, f);
  let head: string[] | null = null;
  try {
    for await (const [lineNo, rec] of csvRecords(f.storedPath)) {
      const vals = csvFields(rec);
      if (!head) { head = cleanHead(vals); continue; }
      if (lineNo <= (f.skipLines ?? 0)) continue;
      const o: Record<string, string> = {};
      head.forEach((k, i) => { o[k] = vals[i] ?? ""; });
      await w.push({ lineNo, ...parseSophosRow(o, offset) });
    }
    return await w.finish();
  } catch (e) {
    w.abort();
    throw e;
  }
}
