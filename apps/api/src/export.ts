/** our own row fields that are not ECS: kept under ir.* so nothing in the export clashes with an ECS field */
const INTERNAL: Record<string, string> = { host_id: "ir.host_id", acquisition_id: "ir.acquisition_id", file_id: "ir.file_id", line_no: "ir.line_no" };

/** an event row (flat, dotted ECS names) -> a nested ECS document; NULLs are left out, `id` becomes the bulk _id */
export function ecsDoc(row: Record<string, unknown>, extra: Record<string, unknown> = {}): Record<string, unknown> {
  const doc: Record<string, any> = {};
  for (const [k0, v] of Object.entries({ ...row, ...extra })) {
    if (v === null || v === undefined || k0 === "id") continue;
    const k = INTERNAL[k0] ?? k0;
    if (k === "@timestamp") { doc[k] = v; continue; }
    const parts = k.split(".");
    let o = doc;
    for (const p of parts.slice(0, -1)) o = o[p] ??= {};
    o[parts[parts.length - 1]] = v;
  }
  return doc;
}

/** Elasticsearch index names: lowercase, no leading - _ +, no \ / * ? " < > | , # : or space */
export const validIndex = (s: string) => /^[a-z0-9][a-z0-9._-]{0,99}$/.test(s);

/** two NDJSON lines of a _bulk body: the action (index, with our deterministic event id) and the document */
export const bulkPair = (index: string, row: Record<string, unknown>, extra: Record<string, unknown>) =>
  `${JSON.stringify({ index: { _index: index, _id: row.id } })}\n${JSON.stringify(ecsDoc(row, extra))}\n`;
