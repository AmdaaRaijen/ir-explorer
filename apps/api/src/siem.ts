import type { DuckDBConnection } from "@duckdb/node-api";
import { decodeLoggedUrl, urlBase64Parts } from "@ir/shared";
import { lines, type LogRef } from "./access.js";

const JSONL_FILE = /\.(?:jsonl|ndjson)(?:[-.]\d{1,8})?(?:\.gz)?$/i;
const JSONL_OR_LOG = /(?:\.(?:jsonl|ndjson|json|log)(?:[-.]\d{1,8})?|-ds)(?:\.gz)?$/i;
const MACOS_META = /(?:^|[\\/])__MACOSX(?:[\\/]|$)|(?:^|[\\/])\._/;
const ISO_TS = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})$/i;

const isRec = (v: unknown): v is Record<string, any> => !!v && typeof v === "object" && !Array.isArray(v);
const str = (v: unknown): string | undefined => (typeof v === "string" && v !== "" ? v : undefined);
const num = (v: unknown): string | undefined =>
  typeof v === "number" && Number.isFinite(v) ? String(Math.trunc(v)) : typeof v === "string" && /^-?\d+$/.test(v) ? v : undefined;
const pos = (v: unknown): string | undefined => {
  const n = num(v);
  return n !== undefined && Number(n) > 0 ? n : undefined;
};
const validIso = (v: unknown): string | undefined => {
  const s = str(v)?.trim();
  return s && ISO_TS.test(s) && !Number.isNaN(Date.parse(s)) ? s : undefined;
};

/** sanitize event.dataset to valid index-pattern chars (`a-z0-9._-`) */
export function siemDataset(raw: unknown, fallback = "siem.ecs"): string {
  if (typeof raw !== "string") return fallback;
  const s = raw.trim().toLowerCase().replace(/[^a-z0-9._-]+/g, "_").replace(/^[^a-z0-9]+/, "").slice(0, 80);
  return s || fallback;
}

const isEcsSiem = (o: unknown): o is Record<string, any> =>
  isRec(o) &&
  typeof o["@timestamp"] === "string" &&
  (isRec(o.anti_agentic) ||
    o.event?.module === "anti-agentic-shield" ||
    o.event?.dataset === "anti_agentic.detection" ||
    (isRec(o.ecs) && typeof o.ecs.version === "string" && typeof o.event?.dataset === "string"));

const isAwsWafRec = (o: unknown): o is Record<string, any> =>
  isRec(o) && typeof o.timestamp === "number" && typeof o.webaclId === "string" && isRec(o.httpRequest);

const isK8sAuditRec = (o: unknown): o is Record<string, any> =>
  isRec(o) && o.kind === "Event" && typeof o.apiVersion === "string" && o.apiVersion.startsWith("audit.k8s.io/");

const isAkamaiJsonRec = (o: unknown): o is Record<string, any> =>
  isRec(o) && o.type === "akamai_siem" && isRec(o.attackData) && isRec(o.httpMessage);

const isCortexXqlRec = (o: unknown): o is Record<string, any> =>
  isRec(o) &&
  (typeof o._time === "string" || typeof o._time === "number") &&
  (o._vendor === "PANW" ||
    typeof o._product === "string" ||
    typeof o.agent_hostname === "string" ||
    typeof o.action_process_image_name === "string" ||
    typeof o.actor_process_image_name === "string");

export type JsonlKind = "siem" | "aws_waf" | "k8s_audit" | "akamai_json" | "cortex_xql";

/** sniff the first non-empty line of a `.jsonl`/`.ndjson`/`.json`/`.log`/`-ds.gz` file to classify structured JSONL logs */
export async function sniffJsonl(file: string): Promise<JsonlKind | null> {
  if (MACOS_META.test(file) || !JSONL_OR_LOG.test(file)) return null;
  try {
    for await (const [, l] of lines(file)) {
      const s = l.trim();
      if (!s) continue;
      if (!s.startsWith("{")) return null;
      const o = JSON.parse(s);
      if (isEcsSiem(o)) return "siem";
      if (isAwsWafRec(o)) return "aws_waf";
      if (isK8sAuditRec(o)) return "k8s_audit";
      if (isAkamaiJsonRec(o)) return "akamai_json";
      if (isCortexXqlRec(o)) return "cortex_xql";
      return null;
    }
  } catch {
    return null;
  }
  return null;
}

/** ECS SIEM JSONL export (e.g. anti-agentic-shield `siem-events.jsonl`, rotated or .gz): detected from the first non-empty line */
export async function isSiemJsonl(file: string): Promise<boolean> {
  return JSONL_FILE.test(file) && (await sniffJsonl(file)) === "siem";
}

/** extract flat ECS + anti_agentic.* columns from one parsed ECS JSONL record */
export function siemFields(o: Record<string, any>): Record<string, string | undefined> {
  const ev = isRec(o.event) ? o.event : undefined;
  const rule = isRec(o.rule) ? o.rule : undefined;
  const threat = isRec(o.threat) ? o.threat : undefined;
  const src = isRec(o.source) ? o.source : undefined;
  const dst = isRec(o.destination) ? o.destination : undefined;
  const http = isRec(o.http) ? o.http : undefined;
  const url = isRec(o.url) ? o.url : undefined;
  const ua = isRec(o.user_agent) ? o.user_agent : undefined;
  const usr = isRec(o.user) ? o.user : undefined;
  const host = isRec(o.host) ? o.host : undefined;
  const obs = isRec(o.observer) ? o.observer : undefined;
  const labels = isRec(o.labels) ? o.labels : undefined;
  const aa = isRec(o.anti_agentic) ? o.anti_agentic : undefined;

  const rawPath = str(url?.path);
  const rawQuery = str(url?.query);
  const rawUrl = str(url?.original) ?? (rawPath ? (rawQuery ? `${rawPath}?${rawQuery}` : rawPath) : undefined);
  const qIdx = rawUrl?.indexOf("?") ?? -1;

  return {
    "log.level": str(aa?.level) ?? str(labels?.detection_level) ?? str(o.log?.level),
    "event.kind": str(ev?.kind),
    "event.module": str(ev?.module),
    "event.action": str(ev?.action),
    "event.outcome": str(ev?.outcome),
    "event.severity": num(ev?.severity),
    "event.risk_score": num(ev?.risk_score),
    "rule.id": str(rule?.id),
    "rule.name": str(rule?.name),
    "rule.category": str(rule?.category),
    "threat.tactic.name": str(threat?.tactic?.name),
    "threat.technique.id": str(threat?.technique?.id),
    "threat.technique.name": str(threat?.technique?.name),
    "source.ip": str(src?.ip),
    "source.port": pos(src?.port),
    "destination.ip": str(dst?.ip),
    "destination.port": pos(dst?.port),
    "http.request.method": str(http?.request?.method),
    "http.request.referrer": str(http?.request?.referrer),
    "http.version": str(http?.version),
    "http.response.status_code": pos(http?.response?.status_code),
    "http.response.body.bytes": num(http?.response?.body?.bytes) ?? num(http?.response?.bytes),
    "url.original": rawUrl,
    "url.path": rawPath ?? (rawUrl ? (qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl) : undefined),
    "url.query": rawQuery ?? (rawUrl && qIdx >= 0 ? rawUrl.slice(qIdx + 1) || undefined : undefined),
    "url.decoded": rawUrl ? decodeLoggedUrl(rawUrl) : undefined,
    "ir.url.base64": rawUrl ? (urlBase64Parts(rawUrl) ?? undefined) : undefined,
    "user_agent.original": str(ua?.original),
    "user.name": str(usr?.name),
    "host.hostname": str(host?.hostname) ?? str(host?.name),
    "service.name": str(o.service?.name) ?? str(obs?.product),
    "anti_agentic.actor_class": str(aa?.actor_class) ?? str(labels?.actor_class),
    "anti_agentic.agentic_confidence": num(aa?.agentic_confidence),
    "anti_agentic.offensive_score": num(aa?.offensive_score),
    "anti_agentic.score_delta": num(aa?.score_delta),
    "anti_agentic.session_state": str(aa?.session_state) ?? str(labels?.session_state),
    "anti_agentic.deception_profile": str(aa?.deception_profile) ?? str(labels?.deception_profile),
    "anti_agentic.mode": str(aa?.mode) ?? str(labels?.proxy_mode),
    "anti_agentic.canary_id": str(aa?.canary_id) ?? str(labels?.canary_id),
    "anti_agentic.honeytoken": str(aa?.honeytoken),
    "anti_agentic.triggers": Array.isArray(aa?.triggers) && aa.triggers.length ? aa.triggers.map(String).join(",") : undefined,
    "anti_agentic.extra": isRec(aa?.extra) && Object.keys(aa.extra).length ? JSON.stringify(aa.extra) : undefined,
  };
}

/** extract flat ECS fields from one AWS WAF v2 JSON log record */
export function awsWafFields(o: Record<string, any>): Record<string, string | undefined> {
  const req = isRec(o.httpRequest) ? o.httpRequest : undefined;
  const hdrs = Array.isArray(req?.headers) ? (req!.headers as { name?: string; value?: string }[]) : [];
  const hdr = (name: string) => {
    const want = name.toLowerCase();
    return str(hdrs.find((h) => typeof h?.name === "string" && h.name.toLowerCase() === want)?.value);
  };
  const uri = str(req?.uri);
  const args = str(req?.args);
  const urlOrig = uri ? (args ? `${uri}?${args}` : uri) : undefined;
  const action = str(o.action)?.toLowerCase();
  const subRule = Array.isArray(o.ruleGroupList)
    ? str((o.ruleGroupList as any[]).find((g) => isRec(g?.terminatingRule) && str(g.terminatingRule.ruleId))?.terminatingRule?.ruleId)
    : undefined;
  const country = str(req?.country);
  const acct = typeof o.webaclId === "string" ? /^arn:[^:]+:wafv2:[^:]*:(\d+):/.exec(o.webaclId)?.[1] : undefined;

  return {
    "event.kind": action && action !== "allow" ? "alert" : "event",
    "event.module": "aws.waf",
    "event.action": action,
    "event.outcome": action === "block" ? "failure" : action ? "success" : undefined,
    "service.name": str(o.httpSourceName) ?? "aws_waf",
    "cloud.project.id": acct,
    "cloud.instance.id": str(o.httpSourceId),
    "host.hostname": str(req?.host) ?? hdr("host"),
    "source.ip": str(req?.clientIp),
    "source.geo.country_iso_code": country && country !== "-" ? country : undefined,
    "http.request.method": str(req?.httpMethod),
    "http.version": str(req?.httpVersion)?.replace(/^HTTP\//i, ""),
    "http.response.status_code": pos(o.responseCodeSent),
    "http.request.referrer": hdr("referer") ?? hdr("referrer"),
    "user_agent.original": hdr("user-agent"),
    "url.original": urlOrig,
    "url.path": uri,
    "url.query": args,
    "url.decoded": urlOrig ? decodeLoggedUrl(urlOrig) : undefined,
    "ir.url.base64": urlOrig ? (urlBase64Parts(urlOrig) ?? undefined) : undefined,
    "rule.id": str(o.terminatingRuleId),
    "rule.name": subRule ?? str(o.terminatingRuleId),
    "rule.category": str(o.terminatingRuleType),
  };
}

/** infer OpenShift/Kubernetes audit component from file path or requestURI */
const k8sAuditService = (filePath: string, uri?: string) =>
  /oauth[-_]?server/i.test(filePath) || uri?.startsWith("/oauth/") ? "oauth-server"
  : /openshift[-_]?apiserver/i.test(filePath) ? "openshift-apiserver"
  : "kube-apiserver";

/** extract flat ECS + kubernetes.* fields from one Kubernetes/OpenShift audit.k8s.io/v1 Event record */
export function k8sAuditFields(o: Record<string, any>, filePath = ""): Record<string, string | undefined> {
  const usr = isRec(o.user) ? o.user : undefined;
  const extra = isRec(usr?.extra) ? usr!.extra : undefined;
  const ref = isRec(o.objectRef) ? o.objectRef : undefined;
  const st = isRec(o.responseStatus) ? o.responseStatus : undefined;
  const ann = isRec(o.annotations) ? o.annotations : undefined;
  const uri = str(o.requestURI);
  const qIdx = uri?.indexOf("?") ?? -1;
  const code = pos(st?.code);
  const codeN = code ? Number(code) : 0;
  const authz = str(ann?.["authorization.k8s.io/decision"])?.toLowerCase();
  const authn = str(ann?.["authentication.openshift.io/decision"])?.toLowerCase();
  const denied = authn === "deny" || authz === "forbid" || codeN >= 400;
  const allowed = authz === "allow" || (codeN > 0 && codeN < 400);
  const resource = str(ref?.resource);
  const sub = str(ref?.subresource);
  const resFull = resource ? (sub ? `${resource}/${sub}` : resource) : undefined;
  const firstExtra = (k: string) => (Array.isArray(extra?.[k]) ? str(extra![k][0]) : undefined);
  const ips = Array.isArray(o.sourceIPs) ? (o.sourceIPs as unknown[]).map(str).filter((x): x is string => !!x) : [];

  return {
    "log.level": str(o.level),
    "event.kind": "event",
    "event.module": "kubernetes",
    "event.action": str(o.verb),
    "event.outcome": denied ? "failure" : allowed ? "success" : undefined,
    "service.name": k8sAuditService(filePath, uri),
    "user.name": str(usr?.username),
    "source.ip": ips[0],
    "user_agent.original": str(o.userAgent),
    "http.response.status_code": code,
    "url.original": uri,
    "url.path": uri ? (qIdx >= 0 ? uri.slice(0, qIdx) : uri) : undefined,
    "url.query": uri && qIdx >= 0 ? uri.slice(qIdx + 1) || undefined : undefined,
    "url.decoded": uri ? decodeLoggedUrl(uri) : undefined,
    "ir.url.base64": uri ? (urlBase64Parts(uri) ?? undefined) : undefined,
    "host.hostname": firstExtra("authentication.kubernetes.io/node-name"),
    "kubernetes.namespace": str(ref?.namespace),
    "kubernetes.pod.name": resource === "pods" ? str(ref?.name) : firstExtra("authentication.kubernetes.io/pod-name"),
    "kubernetes.resource": resFull,
    "kubernetes.resource_name": str(ref?.name),
    "error.message": str(st?.message) ?? str(ann?.["authorization.k8s.io/reason"]),
  };
}

/** decode Akamai SIEM JSON's `;`-separated URL-encoded Base64 rule fields (e.g. `SVBCTE9DSw%3d%3d` -> `IPBLOCK`) */
export function decodeAkamaiRuleList(v: unknown): string | undefined {
  const s = str(v);
  if (!s) return undefined;
  const parts = s.split(";").map((part) => {
    const t = part.trim();
    if (!t) return "";
    let u = t;
    try { u = decodeURIComponent(t); } catch { /* keep raw */ }
    if (/^[A-Za-z0-9+/]+={0,2}$/.test(u) && u.length % 4 === 0) {
      const dec = Buffer.from(u, "base64").toString("utf8");
      if (dec && !/[\x00-\x08\x0e-\x1f\uFFFD]/.test(dec)) return dec;
    }
    return u;
  }).filter(Boolean);
  return parts.length ? parts.join(" | ") : undefined;
}

const akamaiJsonHeader = (raw: unknown, name: string): string | undefined => {
  const s = str(raw);
  if (!s) return undefined;
  const want = `${name.toLowerCase()}:`;
  for (const rawLn of s.split(/\r?\n|%0d%0a|%0a/i)) {
    let ln = rawLn;
    try { ln = decodeURIComponent(rawLn); } catch { /* keep raw */ }
    if (ln.toLowerCase().startsWith(want)) {
      const v = ln.slice(want.length).trim();
      return v || undefined;
    }
  }
  return undefined;
};

/** extract flat ECS + akamai.* fields from one raw Akamai SIEM JSON record (`ak-*-ds.gz`) */
export function akamaiJsonFields(o: Record<string, any>): Record<string, string | undefined> {
  const ad = isRec(o.attackData) ? o.attackData : undefined;
  const hm = isRec(o.httpMessage) ? o.httpMessage : undefined;
  const geo = isRec(o.geo) ? o.geo : undefined;
  const id = isRec(o.identity) ? o.identity : undefined;
  const path = str(hm?.path);
  const rawQuery = str(hm?.query);
  const query = rawQuery?.startsWith("?") ? rawQuery.slice(1) || undefined : rawQuery;
  const urlOrig = path ? (query ? `${path}?${query}` : path) : undefined;
  const action = str(ad?.appliedAction);
  const actLow = action?.toLowerCase();

  return {
    "event.kind": "alert",
    "event.module": str(o.type) ?? "akamai_siem",
    "event.action": action,
    "event.outcome": actLow === "deny" || actLow === "abort" || actLow === "block" ? "failure" : actLow ? "success" : undefined,
    "service.name": "akamai",
    "host.hostname": str(hm?.host),
    "source.ip": str(ad?.clientIP),
    "source.geo.country_iso_code": str(geo?.country),
    "source.geo.city_name": str(geo?.city),
    "source.as.number": pos(geo?.asn),
    "destination.port": pos(hm?.port),
    "http.request.method": str(hm?.method),
    "http.version": str(hm?.protocol)?.replace(/^HTTP\//i, ""),
    "http.response.status_code": pos(hm?.status),
    "http.response.body.bytes": num(hm?.bytes),
    "http.request.referrer": akamaiJsonHeader(hm?.requestHeaders, "referer") ?? akamaiJsonHeader(hm?.requestHeaders, "referrer"),
    "user_agent.original": akamaiJsonHeader(hm?.requestHeaders, "user-agent"),
    "url.original": urlOrig,
    "url.path": path,
    "url.query": query,
    "url.decoded": urlOrig ? decodeLoggedUrl(urlOrig) : undefined,
    "ir.url.base64": urlOrig ? (urlBase64Parts(urlOrig) ?? undefined) : undefined,
    "rule.id": decodeAkamaiRuleList(ad?.rules),
    "rule.name": decodeAkamaiRuleList(ad?.ruleMessages),
    "rule.category": decodeAkamaiRuleList(ad?.ruleTags),
    "akamai.policy_id": str(ad?.policyId),
    "akamai.request_id": str(hm?.requestId),
    "akamai.rule_data": decodeAkamaiRuleList(ad?.ruleData),
    "akamai.rule_selectors": decodeAkamaiRuleList(ad?.ruleSelectors),
    "akamai.tls_fingerprint": str(id?.tlsFingerprintV3) ?? str(id?.tlsFingerprintV2),
  };
}

const XQL_MON_TS = /^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{4}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?$/;

/** parse Cortex XDR / XSIAM XQL timestamp (`"Dec 15 2026 17:50:00"`, ISO-8601, or epoch s/ms) as UTC ISO */
export function cortexXqlTimestamp(v: unknown): string | undefined {
  if (typeof v === "number" && Number.isFinite(v)) {
    const ms = v >= 1e12 ? v : v >= 1e9 ? v * 1000 : NaN;
    return Number.isFinite(ms) ? new Date(ms).toISOString() : undefined;
  }
  const s = str(v)?.trim();
  if (!s) return undefined;
  if (/^\d{10,13}$/.test(s)) {
    const ms = Number(s) * (s.length >= 13 ? 1 : 1000);
    return Number.isFinite(ms) ? new Date(ms).toISOString() : undefined;
  }
  const iso = validIso(s);
  if (iso) return new Date(Date.parse(iso)).toISOString();
  if (XQL_MON_TS.test(s)) {
    const t = Date.parse(`${s} UTC`);
    return Number.isNaN(t) ? undefined : new Date(t).toISOString();
  }
  const m = /^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2}(?:\.\d+)?)$/.exec(s);
  if (m) {
    const t = Date.parse(`${m[1]}T${m[2]}Z`);
    return Number.isNaN(t) ? undefined : new Date(t).toISOString();
  }
  return undefined;
}

/** extract flat ECS columns + full `extra` JSON (for arbitrary XQL query columns) from one Cortex XDR XQL record */
export function cortexXqlFields(o: Record<string, any>): Record<string, string | undefined> {
  const firstStr = (...vals: unknown[]) => vals.map((v) => (Array.isArray(v) ? str(v[0]) : str(v))).find(Boolean);
  const urlOrig = firstStr(o.action_network_http_url, o.dst_url, o.url);
  const qIdx = urlOrig?.indexOf("?") ?? -1;
  const action = firstStr(o.event_sub_type, o.event_type) ?? (str(o.action_process_image_name) ? "process_start" : undefined);

  const extra: Record<string, string> = {};
  for (const [k, v] of Object.entries(o)) {
    if (v === null || v === undefined || v === "") continue;
    extra[k] = typeof v === "object" ? JSON.stringify(v) : String(v);
  }

  return {
    "log.level": firstStr(o.severity, o.alert_severity),
    "event.kind": o.alert_name || o.bioc_name ? "alert" : "event",
    "event.module": firstStr(o._vendor, "cortex_xdr"),
    "event.action": action,
    "service.name": firstStr(o._product, "cortex_xdr"),
    "host.hostname": firstStr(o.agent_hostname, o.host_metadata_hostname, o.endpoint_name),
    "process.name": firstStr(o.action_process_image_name, o.actor_process_image_name),
    "process.pid": pos(o.action_process_os_pid) ?? pos(o.actor_process_os_pid),
    "user.name": firstStr(o.action_process_username, o.actor_process_username, o.os_actor_effective_username, o.auth_domain_user),
    "source.ip": firstStr(o.action_remote_ip, o.action_external_ip, o.actor_remote_ip, o.src_ip),
    "source.port": pos(o.action_remote_port) ?? pos(o.src_port),
    "destination.ip": firstStr(o.action_local_ip, o.dst_ip, o.agent_ip_addresses),
    "destination.port": pos(o.action_local_port) ?? pos(o.dst_port),
    "rule.name": firstStr(o.alert_name, o.bioc_name),
    "url.original": urlOrig,
    "url.path": urlOrig ? (qIdx >= 0 ? urlOrig.slice(0, qIdx) : urlOrig) : undefined,
    "url.query": urlOrig && qIdx >= 0 ? urlOrig.slice(qIdx + 1) || undefined : undefined,
    "url.decoded": urlOrig ? decodeLoggedUrl(urlOrig) : undefined,
    "ir.url.base64": urlOrig ? (urlBase64Parts(urlOrig) ?? undefined) : undefined,
    extra: Object.keys(extra).length ? JSON.stringify(extra) : undefined,
  };
}

const COLS: [string, string][] = [
  ["log.level", "VARCHAR"], ["event.kind", "VARCHAR"], ["event.module", "VARCHAR"], ["event.action", "VARCHAR"],
  ["event.outcome", "VARCHAR"], ["event.severity", "INTEGER"], ["event.risk_score", "INTEGER"],
  ["rule.id", "VARCHAR"], ["rule.name", "VARCHAR"], ["rule.category", "VARCHAR"],
  ["threat.tactic.name", "VARCHAR"], ["threat.technique.id", "VARCHAR"], ["threat.technique.name", "VARCHAR"],
  ["source.ip", "VARCHAR"], ["source.port", "INTEGER"], ["source.geo.country_iso_code", "VARCHAR"],
  ["source.geo.city_name", "VARCHAR"], ["source.as.number", "INTEGER"],
  ["destination.ip", "VARCHAR"], ["destination.port", "INTEGER"],
  ["http.request.method", "VARCHAR"], ["http.request.referrer", "VARCHAR"], ["http.version", "VARCHAR"],
  ["http.response.status_code", "INTEGER"], ["http.response.body.bytes", "BIGINT"],
  ["url.original", "VARCHAR"], ["url.path", "VARCHAR"], ["url.query", "VARCHAR"], ["url.decoded", "VARCHAR"], ["ir.url.base64", "VARCHAR"],
  ["user_agent.original", "VARCHAR"], ["user.name", "VARCHAR"], ["host.hostname", "VARCHAR"], ["service.name", "VARCHAR"],
  ["cloud.project.id", "VARCHAR"], ["cloud.instance.id", "VARCHAR"], ["error.message", "VARCHAR"],
  ["kubernetes.namespace", "VARCHAR"], ["kubernetes.pod.name", "VARCHAR"], ["kubernetes.resource", "VARCHAR"], ["kubernetes.resource_name", "VARCHAR"],
  ["akamai.policy_id", "VARCHAR"], ["akamai.request_id", "VARCHAR"], ["akamai.rule_data", "VARCHAR"],
  ["akamai.rule_selectors", "VARCHAR"], ["akamai.tls_fingerprint", "VARCHAR"],
  ["anti_agentic.actor_class", "VARCHAR"], ["anti_agentic.agentic_confidence", "INTEGER"], ["anti_agentic.offensive_score", "INTEGER"],
  ["anti_agentic.score_delta", "INTEGER"], ["anti_agentic.session_state", "VARCHAR"], ["anti_agentic.deception_profile", "VARCHAR"],
  ["anti_agentic.mode", "VARCHAR"], ["anti_agentic.canary_id", "VARCHAR"], ["anti_agentic.honeytoken", "VARCHAR"],
  ["anti_agentic.triggers", "VARCHAR"], ["anti_agentic.extra", "VARCHAR"], ["extra", "VARCHAR"],
];

/**
 * Ingest a structured JSONL log (`siem` ECS / anti-agentic-shield, `aws_waf` AWS WAF v2, `k8s_audit` Kubernetes/OpenShift audit.k8s.io/v1,
 * or `akamai_json` raw Akamai SIEM JSON). Keeps exact 1-based line_no; malformed lines are kept as `<dataset>.unparsed`.
 */
export async function ingestJsonlLog(c: DuckDBConnection, f: LogRef, kind: JsonlKind): Promise<number> {
  await c.run(`CREATE OR REPLACE TEMP TABLE stage_siem(line_no INTEGER, ts VARCHAR, ds VARCHAR, message VARCHAR, ${COLS.map((_, i) => `c${i} VARCHAR`).join(", ")})`);
  const app = await c.createAppender("stage_siem");
  let n = 0;
  let lastDs =
    kind === "aws_waf" ? "aws.waf"
    : kind === "k8s_audit" ? "kubernetes.audit"
    : kind === "akamai_json" ? "akamai.siem"
    : kind === "cortex_xql" ? "cortex.xdr"
    : /anti[-_]?agentic|siem-events/i.test(f.path) ? "anti_agentic.detection" : "siem.ecs";
  try {
    for await (const [no, raw] of lines(f.storedPath)) {
      n = no;
      if (no <= (f.skipLines ?? 0)) continue;
      let o: unknown = null;
      try { o = JSON.parse(raw); } catch { /* kept as .unparsed */ }
      let row: (string | undefined)[] | null = null;
      if (kind === "siem") {
        const ts = isRec(o) ? validIso(o["@timestamp"]) : undefined;
        if (isRec(o) && ts) {
          const ds = siemDataset(o.event?.dataset, isRec(o.anti_agentic) ? "anti_agentic.detection" : lastDs);
          lastDs = ds;
          const e = siemFields(o);
          row = [ts, ds, str(o.message) ?? raw, ...COLS.map(([k]) => e[k])];
        }
      } else if (kind === "aws_waf") {
        if (isAwsWafRec(o) && Number.isFinite(o.timestamp)) {
          const ms = o.timestamp >= 1e12 ? o.timestamp : o.timestamp * 1000;
          const ts = new Date(ms).toISOString();
          const e = awsWafFields(o);
          row = [ts, "aws.waf", raw, ...COLS.map(([k]) => e[k])];
        }
      } else if (kind === "k8s_audit") {
        const ts = isRec(o) ? (validIso(o.stageTimestamp) ?? validIso(o.requestReceivedTimestamp)) : undefined;
        if (isK8sAuditRec(o) && ts) {
          const e = k8sAuditFields(o, f.path);
          row = [ts, "kubernetes.audit", raw, ...COLS.map(([k]) => e[k])];
        }
      } else if (kind === "akamai_json") {
        const start = isAkamaiJsonRec(o) ? num(o.httpMessage.start) : undefined;
        if (isAkamaiJsonRec(o) && start && /^\d{10,13}$/.test(start)) {
          const ms = Number(start) * (start.length >= 13 ? 1 : 1000);
          const e = akamaiJsonFields(o);
          row = [new Date(ms).toISOString(), "akamai.siem", raw, ...COLS.map(([k]) => e[k])];
        }
      } else if (kind === "cortex_xql") {
        const ts = isCortexXqlRec(o) ? (cortexXqlTimestamp(o._time) ?? cortexXqlTimestamp(o.insert_timestamp)) : undefined;
        if (isCortexXqlRec(o) && ts) {
          const e = cortexXqlFields(o);
          row = [ts, "cortex.xdr", raw, ...COLS.map(([k]) => e[k])];
        }
      }
      if (!row) row = [undefined, `${lastDs}.unparsed`, raw];
      app.appendInteger(no);
      for (let i = 0; i < 3 + COLS.length; i++) row[i] === undefined ? app.appendNull() : app.appendVarchar(row[i]!);
      app.endRow();
    }
  } finally {
    app.closeSync();
  }
  await c.run(
    `INSERT INTO events (id, host_id, acquisition_id, file_id, line_no, "@timestamp", "event.dataset", message, ${COLS.map(([k]) => `"${k}"`).join(", ")})
     SELECT left(sha1($1 || '|' || $2 || '|' || line_no), 32), $3, $1, $4, line_no, TRY_CAST(ts AS TIMESTAMPTZ),
       CASE WHEN ts IS NOT NULL AND TRY_CAST(ts AS TIMESTAMPTZ) IS NULL THEN ds || '.unparsed' ELSE ds END,
       message, ${COLS.map(([, t], i) => `TRY_CAST(c${i} AS ${t})`).join(", ")}
     FROM stage_siem`,
    [f.acquisitionId, f.path, f.hostId, f.fileId],
  );
  return n;
}

export const ingestSiemJsonl = (c: DuckDBConnection, f: LogRef) => ingestJsonlLog(c, f, "siem");
