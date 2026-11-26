export interface ApiError { error: string; position: number | null; down?: boolean }
export type ApiResult<T> = { ok: true; data: T } | { ok: false; err: ApiError };

/** GET/POST json; `down` marks "the api is not reachable" (network error, or the proxy answered 5xx without a json body) */
export async function api<T>(url: string, opts?: { signal?: AbortSignal; body?: unknown }): Promise<ApiResult<T>> {
  let r: Response;
  try {
    r = await fetch(url, opts?.body === undefined ? { signal: opts?.signal } : {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(opts.body), signal: opts?.signal,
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
