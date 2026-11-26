/** "+07:00" -> minutes, null for anything else (UTC) */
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

export const tzLabel = (tz: string) => (tz.trim() ? `UTC${tz.trim()}` : "UTC");

const esc = (v: string) => v.replace(/\\/g, "\\\\").replace(/"/g, '\\"');

/** AND a `field:"value"` (or NOT field:"value") term onto an existing query */
export function addTerm(q: string, field: string, value: string, negate: boolean): string {
  const term = `${negate ? "NOT " : ""}${field}:"${esc(value)}"`;
  if (!q.trim()) return term;
  return `${/\bor\b/i.test(q) ? `(${q})` : q} AND ${term}`;
}

export interface ApiError { error: string; position: number | null }

export async function getJson<T>(url: string, signal?: AbortSignal): Promise<{ ok: true; data: T } | { ok: false; err: ApiError }> {
  const r = await fetch(url, { signal });
  const body = await r.json().catch(() => ({ error: `HTTP ${r.status}` }));
  return r.ok ? { ok: true, data: body as T } : { ok: false, err: { error: body.error ?? `HTTP ${r.status}`, position: body.position ?? null } };
}
