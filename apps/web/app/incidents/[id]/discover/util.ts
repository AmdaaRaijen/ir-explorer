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

/** AND a `field:"value"` (or NOT field:"value") term onto an existing query */
export function addTerm(q: string, field: string, value: string, negate: boolean): string {
  const term = `${negate ? "NOT " : ""}${field}:"${esc(value)}"`;
  if (!q.trim()) return term;
  return `${/\bor\b/i.test(q) ? `(${q})` : q} AND ${term}`;
}

export const COMMON_FIELDS = [
  "source.ip", "http.request.method", "http.response.status_code", "url.path", "url.decoded",
  "user_agent.original", "http.request.referrer", "event.dataset", "ir.code.symbol", "ir.code.method",
];
/** internal columns: hidden from the sidebar, shown under "Internal" in the expanded row */
export const isInternal = (name: string) => ["id", "host_id", "acquisition_id", "file_id", "line_no", "ir.vhost_id", "ir.code.file_id", "ir.code.line", "ir.code.path", "ir.code.mtime"].includes(name);

/** class for an HTTP status; the number is always printed next to it, colour is only a hint */
export const statusClass = (s: unknown) => (typeof s === "number" && s >= 200 && s < 600 ? `st-${Math.floor(s / 100)}` : "");
