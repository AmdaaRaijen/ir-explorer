// Agent runs stream long-lived NDJSON responses (multi-turn LLM + DuckDB tool calls).
// They must not go through the generic /api rewrite, which enforces a 30s proxyTimeout and drops long turns.
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(req: Request, ctx: { params: Promise<{ id: string }> }) {
  const { id } = await ctx.params;
  const target = `${process.env.API_URL ?? "http://localhost:4000"}/api/incidents/${encodeURIComponent(id)}/agent/run`;
  let up: Response;
  try {
    up = await fetch(target, {
      method: "POST",
      headers: { "content-type": req.headers.get("content-type") ?? "application/json" },
      body: await req.text(),
      signal: req.signal,
    });
  } catch (e) {
    if ((e as Error).name === "AbortError") return new Response(null, { status: 499 });
    return Response.json({ error: "Cannot reach the API" }, { status: 502 });
  }
  return new Response(up.body, {
    status: up.status,
    headers: {
      "content-type": up.headers.get("content-type") ?? "application/x-ndjson; charset=utf-8",
      "cache-control": "no-cache",
      "x-accel-buffering": "no",
    },
  });
}
