export const TZS: [string, string][] = [["", "UTC"], ["+07:00", "WIB +07:00"], ["+08:00", "WITA +08:00"], ["+09:00", "WIT +09:00"]];
export const tzName = (tz: string) => TZS.find(([v]) => v === tz)?.[1] ?? `UTC${tz}`;

/** "+07:00" -> minutes, 0 for anything else (UTC) */
export function tzMinutes(tz: string): number {
  const m = /^([+-])(\d{2}):?(\d{2})$/.exec(tz.trim());
  return m ? (m[1] === "-" ? -1 : 1) * (Number(m[2]) * 60 + Number(m[3])) : 0;
}

/** ISO instant -> "YYYY-MM-DD HH:mm:ss" shifted by the tz offset */
export function fmtTime(iso: string | number | null | undefined, tz: string): string {
  if (typeof iso !== "string") return "-";
  const t = Date.parse(iso);
  return Number.isNaN(t) ? iso : new Date(t + tzMinutes(tz) * 60_000).toISOString().slice(0, 19).replace("T", " ");
}

/** inverse of fmtTime: "YYYY-MM-DD HH:mm[:ss]" read in the given tz -> ISO instant, undefined if it does not parse */
export function parseLocal(text: string, tz: string): string | undefined {
  const m = /^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2})(?::(\d{2}))?$/.exec(text.trim());
  if (!m) return undefined;
  const t = Date.parse(`${m[1]}T${m[2]}:${m[3] ?? "00"}Z`);
  return Number.isNaN(t) ? undefined : new Date(t - tzMinutes(tz) * 60_000).toISOString();
}

const esc = (v: string) => v.replace(/\\/g, "\\\\").replace(/"/g, '\\"');

const termOf = (field: string, value: string, negate: boolean) => `${negate ? "NOT " : ""}${field}:"${esc(value)}"`;
const existsOf = (field: string, negate: boolean) => `${negate ? "NOT " : ""}${field}:*`;

function appendRaw(q: string, term: string): string {
  if (!q.trim()) return term;
  return `${/\bor\b/i.test(q) ? `(${q})` : q} AND ${term}`;
}

function toggleRaw(q: string, term: string, other: string): string {
  const parts = q.split(" AND ");
  if (parts.includes(term)) return parts.filter((p) => p !== term).join(" AND ");
  // filter for and filter out of the same target would match nothing: the new one replaces the other
  return appendRaw(parts.filter((p) => p !== other).join(" AND "), term);
}

/** AND a `field:"value"` (or NOT field:"value") term onto an existing query */
export const addTerm = (q: string, field: string, value: string, negate: boolean): string =>
  appendRaw(q, termOf(field, value, negate));

/** [NOT] field:"value" as an AND term of q: added when absent, removed when present (as one AND part, so the rest of q is kept as typed) */
export const hasTerm = (q: string, field: string, value: string, negate = false) =>
  q.split(" AND ").includes(termOf(field, value, negate));
export const toggleTerm = (q: string, field: string, value: string, negate = false): string =>
  toggleRaw(q, termOf(field, value, negate), termOf(field, value, !negate));

/** [NOT] field:* (field exists / does not exist) as an AND term of q */
export const hasExists = (q: string, field: string, negate = false) =>
  q.split(" AND ").includes(existsOf(field, negate));
export const toggleExists = (q: string, field: string, negate = false): string =>
  toggleRaw(q, existsOf(field, negate), existsOf(field, !negate));

/** fixed widths for narrow columns; others share the rest */
export const COL_WIDTH: Record<string, number> = {
  "source.ip": 180, "http.request.method": 72, "http.response.status_code": 64, "http.response.body.bytes": 84, "ir.code.symbol": 250,
  "ir.attack.type": 130, "ir.attack.rule": 150, "ir.attacker": 90,
  "event.dataset": 130, "log.level": 80, "process.name": 110, "process.pid": 70, "event.action": 120, "event.outcome": 100, "user.name": 110,
  "host.hostname": 120, "ir.code.method": 80, "http.version": 60, "log.origin.file.line": 70,
  "rule.id": 84, "rule.name": 210, "rule.category": 150,
  "event.kind": 72, "event.module": 150, "event.severity": 72, "event.risk_score": 76,
  "threat.tactic.name": 140, "threat.technique.id": 92,
  "anti_agentic.actor_class": 165, "anti_agentic.session_state": 110,
  "anti_agentic.agentic_confidence": 80, "anti_agentic.offensive_score": 80, "anti_agentic.score_delta": 72,
  "anti_agentic.deception_profile": 100, "anti_agentic.mode": 76,
  "source.geo.country_iso_code": 64, "source.geo.city_name": 120, "source.as.number": 84,
  "akamai.policy_id": 120, "akamai.request_id": 100, "akamai.tls_fingerprint": 160,
  "kubernetes.namespace": 110, "kubernetes.resource": 140, "kubernetes.resource_name": 180,
};
/** internal columns: hidden from the sidebar, shown under "Internal" in the expanded row */
export const isInternal = (name: string) => ["id", "host_id", "acquisition_id", "file_id", "line_no", "ir.vhost_id", "ir.code.file_id", "ir.code.line", "ir.code.path", "ir.code.mtime"].includes(name);

/** class for an HTTP status; the number is always printed next to it, colour is only a hint */
export const statusClass = (s: unknown) => (typeof s === "number" && s >= 200 && s < 600 ? `st-${Math.floor(s / 100)}` : "");
