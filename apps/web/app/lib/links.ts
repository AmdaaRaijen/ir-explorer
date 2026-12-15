/** Source page URL for a file path (+ optional line). Path segments are encoded one by one so "/" stays a separator. */
export function sourceUrl(incident: string, hostId: string, filePath: string, line?: number | null) {
  const p = filePath.split("/").filter(Boolean).map(encodeURIComponent).join("/");
  return `/incidents/${incident}/source/${hostId}${p ? "/" + p : ""}${line ? `#L${line}` : ""}`;
}

export const discoverUrl = (incident: string, q: string) => `/incidents/${incident}/discover?${new URLSearchParams({ q, all: "1" })}`;

export function savedQueryUrl(incident: string, sq: { q?: string; index?: string; cols?: string | null; host?: string; from?: string; to?: string; all?: boolean; sort?: string }) {
  const p = new URLSearchParams();
  if (sq.q) p.set("q", sq.q);
  if (sq.index) p.set("index", sq.index);
  if (sq.cols) p.set("cols", sq.cols);
  if (sq.host) p.set("host", sq.host);
  if (sq.all) p.set("all", "1");
  else {
    if (sq.from) p.set("from", sq.from);
    if (sq.to) p.set("to", sq.to);
  }
  if (sq.sort === "asc") p.set("sort", "asc");
  const qs = p.toString();
  return `/incidents/${incident}/discover${qs ? `?${qs}` : ""}`;
}
