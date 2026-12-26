// Kibana-style index patterns over event.dataset, and the Discover columns that fit them (pure; the api has the SQL side)

/** same rule as the api: comma-separated patterns over event.dataset, `*` = any run of characters, "" / "*" = everything */
export function matchIndex(index: string, dataset: string): boolean {
  const pats = index.split(",").map((s) => s.trim()).filter(Boolean);
  if (!pats.length || pats.includes("*")) return true;
  return pats.some((p) => new RegExp(`^${p.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*")}$`).test(dataset));
}

/** patterns to offer in the index picker: everything, each dataset family (x and x.unparsed), and each source (apache.*, system.*) */
export function indexSuggestions(datasets: string[]): string[] {
  const fam = [...new Set(datasets.map((d) => d.replace(/\.unparsed$/, "")))];
  const src = [...new Set(fam.map((d) => d.split(".")[0]))];
  return ["*", ...src.filter((s) => fam.filter((d) => d.startsWith(s + ".")).length > 1).map((s) => `${s}.*`), ...fam.map((d) => `${d}*`)];
}

const WEB = ["source.ip", "http.request.method", "http.response.status_code", "http.response.body.bytes", "ir.attack.type", "ir.code.symbol", "url.decoded"];
const SYSTEM = ["host.hostname", "process.name", "event.action", "event.outcome", "user.name", "source.ip", "message"];
/** table columns when the user has not picked any: by dataset family when the index holds one family, else dataset + message */
const DEFAULT_COLS: [RegExp, string[]][] = [
  [/^gcp\.ingress\.access$/, ["source.ip", "http.request.method", "http.response.status_code", "http.response.body.bytes", "url.decoded", "ir.url.base64"]],
  [/\.access$/, WEB],
  [/^mysql\./, ["log.level", "event.action", "user.name", "source.ip", "message"]],
  [/^postgresql\./, ["log.level", "service.name", "user.name", "source.ip", "event.action", "event.outcome", "message"]],
  [/^oracle\.listener$/, ["event.action", "event.outcome", "service.name", "source.ip", "source.port", "user.name", "process.name", "rule.id"]],
  [/^oracle\.audit$/, ["host.hostname", "service.name", "user.name", "extra.client_user", "extra.privilege", "event.outcome", "event.action"]],
  [/^oracle\.alert$/, ["log.level", "event.action", "rule.id", "source.ip", "message"]],
  [/^oracle\.sql_export$/, ["event.action", "user.name", "rule.id", "message"]],
  [/\.error$/, ["log.level", "source.ip", "ir.code.symbol", "message"]],
  [/^(?:laravel|codeigniter)\.log$/, ["log.level", "ir.code.symbol", "message"]],
  [/^java\.logback$/, ["log.level", "process.name", "event.action", "source.ip", "http.request.method", "url.path", "user.name", "event.outcome", "message"]],
  [/^app\.log$/, ["service.name", "event.action", "event.outcome", "user.name", "message"]],
  [/^system\.package$/, ["event.action", "package.name", "package.version", "package.architecture"]],
  [/^system\./, SYSTEM],
  [/^other\./, ["event.dataset", "log.level", "process.name", "message"]],
  [/^gcp\.audit$/, ["event.action", "user.name", "source.ip", "event.outcome", "gcp.audit.resource_name", "gcp.bigquery.query"]],
  [/^gcp\.firewall$/, ["event.action", "network.direction", "source.ip", "source.port", "destination.ip", "destination.port", "network.transport", "rule.name"]],
  [/^gcp\.vpc_flows$/, ["source.ip", "source.port", "destination.ip", "destination.port", "network.transport", "network.bytes", "cloud.instance.name"]],
  [/^gcp\.gke_metadata$/, ["kubernetes.pod.name", "source.ip", "url.path", "http.response.status_code", "message"]],
  [/^gcp\.cloudsql\./, ["log.level", "event.action", "event.outcome", "user.name", "source.ip", "message"]],
  [/^gcp\./, ["log.level", "event.action", "event.outcome", "cloud.instance.id", "message"]],
  [/^akamai\./, ["event.action", "source.ip", "source.geo.country_iso_code", "host.hostname", "http.request.method", "http.response.status_code", "rule.category", "url.decoded"]],
  [/^dynatrace\./, ["log.level", "service.name", "source.ip", "device.id", "http.request.method", "http.response.status_code", "url.path", "message"]],
  [/^cortex\./, ["host.hostname", "process.name", "user.name", "extra.actor_process_image_name", "extra.action_process_image_command_line", "message"]],
  [/^sangfor\./, ["log.level", "host.hostname", "rule.name", "rule.category", "threat.technique.id", "source.ip", "destination.ip", "destination.port", "extra.gpt_description"]],
  [/^wazuh\./, ["log.level", "host.hostname", "service.name", "rule.id", "event.action", "user.name", "process.name", "process.command_line", "source.ip"]],
  [/^sophos\./, ["log.level", "host.hostname", "source.ip", "rule.category", "rule.name", "threat.technique.id", "process.name", "event.outcome", "message"]],
  [/^aws\.waf/, ["event.action", "source.ip", "source.geo.country_iso_code", "host.hostname", "http.request.method", "rule.id", "rule.name", "url.decoded"]],
  [/^kubernetes\.audit/, ["service.name", "event.action", "event.outcome", "http.response.status_code", "user.name", "source.ip", "kubernetes.namespace", "kubernetes.resource", "kubernetes.resource_name", "url.path"]],
  [/^anti_agentic\./, ["log.level", "rule.id", "anti_agentic.actor_class", "source.ip", "http.request.method", "url.path", "anti_agentic.session_state", "message"]],
  [/^siem\./, ["log.level", "rule.id", "rule.name", "source.ip", "event.action", "message"]],
  [/^auditd\./, ["event.action", "process.name", "process.command_line", "user.name", "source.ip", "event.outcome", "message"]],
];
export function defaultCols(index: string, datasets: string[]): string[] {
  const fam = [...new Set(datasets.filter((d) => matchIndex(index, d)).map((d) => d.replace(/\.unparsed$/, "")))];
  const hit = (d: string) => DEFAULT_COLS.find(([re]) => re.test(d))?.[1];
  const picks = fam.map(hit);
  // one family, or several that share defaults (system.auth + system.syslog)
  if (picks.length && picks[0] && picks.every((p) => p === picks[0])) return picks[0];
  return ["event.dataset", "message"];
}
