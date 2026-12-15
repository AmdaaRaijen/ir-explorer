export interface ApiError { error: string; position: number | null; down?: boolean }
export type ApiResult<T> = { ok: true; data: T } | { ok: false; err: ApiError };

/** HTTP json helper; defaults to GET without body and POST with body. `down` marks an unreachable API. */
export async function api<T>(url: string, opts?: { signal?: AbortSignal; body?: unknown; method?: string }): Promise<ApiResult<T>> {
  let r: Response;
  const method = opts?.method ?? (opts?.body === undefined ? "GET" : "POST");
  try {
    r = await fetch(url, opts?.body === undefined ? { method, signal: opts?.signal } : {
      method, headers: { "content-type": "application/json" }, body: JSON.stringify(opts.body), signal: opts?.signal,
    });
  } catch (e) {
    if ((e as Error).name === "AbortError") throw e;
    return { ok: false, err: { error: "Cannot reach the API", position: null, down: true } };
  }
  const body = await r.json().catch(() => null);
  if (r.ok) return { ok: true, data: body as T };
  if (body?.error) return { ok: false, err: { error: body.error, position: body.position ?? null } };
  return { ok: false, err: { error: r.status >= 500 ? "Cannot reach the API" : `HTTP ${r.status}`, position: null, down: r.status >= 500 } };
}

export const getJson = api;

export async function copyText(s: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(s);
    return true;
  } catch {
    return false;
  }
}
