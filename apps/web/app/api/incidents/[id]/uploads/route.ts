// Archive uploads are streamed straight through to the API. They must not go through the generic /api rewrite:
// Next buffers the body of rewritten requests (default cap 10 MB, `proxyClientMaxBodySize`) and has no backpressure,
// which truncates large uploads and would hold a multi-GB upload in memory. A route handler streams with backpressure.
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function PUT(req: Request, ctx: { params: Promise<{ id: string }> }) {
  const { id } = await ctx.params;
  const url = new URL(req.url);
  const target = `${process.env.API_URL ?? "http://localhost:4000"}/api/incidents/${encodeURIComponent(id)}/uploads${url.search}`;
  const headers: Record<string, string> = { "content-type": "application/octet-stream" };
  const len = req.headers.get("content-length");
  if (len) headers["content-length"] = len;
  let up: Response;
  try {
    up = await fetch(target, { method: "PUT", headers, body: req.body, duplex: "half" } as RequestInit & { duplex: "half" });
  } catch {
    return Response.json({ error: "Cannot reach the API" }, { status: 502 });
  }
  return new Response(up.body, { status: up.status, headers: { "content-type": up.headers.get("content-type") ?? "application/json" } });
}
