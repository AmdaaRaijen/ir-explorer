/** Source page URL for a file path (+ optional line). Path segments are encoded one by one so "/" stays a separator. */
export function sourceUrl(incident: string, hostId: string, filePath: string, line?: number | null) {
  const p = filePath.split("/").filter(Boolean).map(encodeURIComponent).join("/");
  return `/incidents/${incident}/source/${hostId}${p ? "/" + p : ""}${line ? `#L${line}` : ""}`;
}

export const discoverUrl = (incident: string, q: string) => `/incidents/${incident}/discover?${new URLSearchParams({ q, all: "1" })}`;
