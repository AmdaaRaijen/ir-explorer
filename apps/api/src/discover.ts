import type { ContextResult, FieldsResult, HistogramResult, SavedQuery, SearchResult, TopResult } from "@ir/shared";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { randomUUID } from "node:crypto";
import { Readable } from "node:stream";
import { QueryAborted, catalogDb, incidentCache, incidentDb, rows } from "./db.js";
import { bulkPair, validIndex } from "./export.js";
import { ALIASES, FIELDS, KqlError, compileKql, parseIso, resolveField, unknownFieldMessage } from "./kql.js";

class Bad extends Error {
  position?: number;
}

type Q = Record<string, string | undefined>;
type Req = FastifyRequest<{ Params: { id: string; eventId?: string }; Querystring: Q }>;

// shortcut: no indexes on events; every query is a scan. Fine for ~1M rows, add indexes/zonemaps when benchmarks say so.
const COLS = Object.keys(FIELDS);
const qc = (n: string) => `"${n}"`;
const sel = (n: string) =>
  FIELDS[n] === "timestamp" ? `strftime("@timestamp" AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ') AS "@timestamp"`
  : FIELDS[n] === "bigint" ? `CAST(${qc(n)} AS DOUBLE) AS ${qc(n)}`
  : qc(n);
const SELECT_ALL = COLS.map(sel).join(", ");

const num = (v: string | undefined, def: number, min: number, max: number) => {
  if (v === undefined) return def;
  if (!/^\d+$/.test(v)) throw new Bad("expected an integer");
  return Math.min(max, Math.max(min, Number(v)));
};

/**
 * Kibana-style index pattern over event.dataset: comma-separated, `*` = any run of characters, "" or "*" = everything.
 * Returns LIKE patterns (with \ escaping), or null for everything.
 */
export function indexPatterns(index: string | undefined): string[] | null {
  const pats = (index ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  if (!pats.length || pats.includes("*")) return null;
  if (pats.length > 10 || pats.some((p) => !/^[a-z0-9*][a-z0-9._*-]{0,99}$/.test(p))) throw new Bad("index must be comma-separated dataset patterns like apache.access*, system.*");
  return pats.map((p) => p.replace(/[\\%_]/g, (c) => "\\" + c).replace(/\*/g, "%"));
}

/** q + from + to + host + index -> WHERE fragment with ? placeholders */
function filter(q: Q) {
  const k = compileKql(q.q ?? "");
  const parts = [k.where];
  const params = [...k.params];
  const idx = indexPatterns(q.index);
  if (idx) {
    parts.push(`(${idx.map(() => `"event.dataset" LIKE ? ESCAPE '\\'`).join(" OR ")})`);
    params.push(...idx);
  }
  for (const [key, op] of [["from", ">="], ["to", "<="]] as const) {
    if (q[key] === undefined || q[key] === "") continue;
    const iso = parseIso(q[key]!);
    if (!iso) throw new Bad(`${key} must be an ISO date`);
    parts.push(`"@timestamp" ${op} CAST(? AS TIMESTAMPTZ)`);
    params.push(iso);
  }
  if (q.host) {
    parts.push(`host_id = ?`);
    params.push(q.host);
  }
  return { where: parts.join(" AND "), params };
}

const count = async (db: Awaited<ReturnType<typeof incidentDb>>, where: string, params: unknown[], signal?: AbortSignal) =>
  Number((await rows(db, `SELECT count(*) AS n FROM events WHERE ${where}`, params as any[], signal))[0].n);

/** aborts if the HTTP client disconnects before the reply finishes, so DuckDB interrupts abandoned queries */
function reqSignal(reply: FastifyReply): AbortSignal {
  const ac = new AbortController();
  reply.raw.once("close", () => { if (!reply.raw.writableEnded) ac.abort(); });
  return ac.signal;
}

const S = 1e3, M = 60 * S, H = 60 * M, D = 24 * H;
export const STEPS: [string, number][] = [
  ["1s", S], ["2s", 2 * S], ["5s", 5 * S], ["10s", 10 * S], ["30s", 30 * S], ["1m", M], ["2m", 2 * M], ["5m", 5 * M], ["15m", 15 * M], ["30m", 30 * M],
  ["1h", H], ["3h", 3 * H], ["6h", 6 * H], ["12h", 12 * H], ["1d", D], ["2d", 2 * D], ["7d", 7 * D], ["30d", 30 * D], ["60d", 60 * D], ["120d", 120 * D], ["365d", 365 * D],
];

/** smallest step that gives at most 100 buckets over [lo, hi] (epoch ms); the last step is the fallback for absurd ranges */
export const pickStep = (lo: number, hi: number) =>
  STEPS.find(([, ms]) => Math.floor(hi / ms) - Math.floor(lo / ms) + 1 <= 100) ?? STEPS[STEPS.length - 1];

/** add the (virtual) `ir.code.path` and `ir.code.mtime` of the resolved file, so the UI can link to the Source page without another request per row */
async function attachCodePath(inc: Awaited<ReturnType<typeof incidentDb>>, list: Record<string, any>[]) {
  const ids = [...new Set(list.map((r) => r["ir.code.file_id"]).filter((x): x is string => !!x))];
  if (!ids.length) return;
  const files = new Map((await rows<{ id: string; path: string; mtime: string | null }>(inc,
    `SELECT id, path, strftime(mtime AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ') AS mtime FROM files WHERE id IN (${ids.map(() => "?").join(", ")})`, ids)).map((r) => [r.id, r]));
  for (const r of list) {
    const f = r["ir.code.file_id"] && files.get(r["ir.code.file_id"]);
    if (!f) continue;
    r["ir.code.path"] = f.path;
    r["ir.code.mtime"] = f.mtime; // the code is what was acquired; a newer mtime means it changed after the request
  }
}

const SAVED_SEL = `id, incident_id, name, q, index_pattern AS "index", cols, host, time_from AS "from", time_to AS "to", all_time AS "all", sort, strftime(created_at AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ') AS created_at`;

const toSavedQuery = (r: Record<string, any>): SavedQuery => ({
  id: String(r.id),
  incident_id: r.incident_id ?? null,
  name: String(r.name),
  q: String(r.q ?? ""),
  index: String(r.index ?? ""),
  cols: r.cols ?? null,
  host: String(r.host ?? ""),
  from: String(r.from ?? ""),
  to: String(r.to ?? ""),
  all: Boolean(r.all),
  sort: r.sort === "asc" ? "asc" : "desc",
  created_at: String(r.created_at),
});

function parseSavedQuery(raw: unknown, incidentId: string) {
  const b = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  const name = typeof b.name === "string" ? b.name.trim() : "";
  if (!name || name.length > 120) throw new Bad("name must be 1-120 characters");
  const isGlobal = b.global === true;
  if (b.q !== undefined && typeof b.q !== "string") throw new Bad("q must be a string");
  const q = b.q ?? "";
  if (q.length > 4000) throw new Bad("query is too long");
  compileKql(q);
  if (b.index !== undefined && typeof b.index !== "string") throw new Bad("index must be a string");
  const rawIdx = (b.index ?? "").trim();
  const index = rawIdx === "*" ? "" : rawIdx;
  indexPatterns(index);
  if (b.cols !== undefined && b.cols !== null && typeof b.cols !== "string") throw new Bad("cols must be a string or null");
  const cols = b.cols ? b.cols : null;
  if (cols && cols.length > 2000) throw new Bad("cols is too long");
  if (b.host !== undefined && typeof b.host !== "string") throw new Bad("host must be a string");
  // host IDs belong to a single incident, so global queries never carry one
  const host = isGlobal ? "" : (b.host ?? "").trim();
  if (host.length > 128) throw new Bad("invalid host");
  const all = b.all === true;
  let from = "";
  let to = "";
  if (!all) {
    for (const key of ["from", "to"] as const) {
      if (b[key] === undefined || b[key] === "") continue;
      if (typeof b[key] !== "string") throw new Bad(`${key} must be an ISO date`);
      const iso = parseIso(b[key]);
      if (!iso) throw new Bad(`${key} must be an ISO date`);
      if (key === "from") from = iso; else to = iso;
    }
  }
  const sort = b.sort === undefined || b.sort === "desc" ? "desc" : b.sort === "asc" ? "asc" : null;
  if (!sort) throw new Bad("sort must be asc or desc");
  return { incident_id: isGlobal ? null : incidentId, name, q, index, cols, host, from, to, all, sort };
}

export function registerDiscover(app: FastifyInstance) {
  app.register(async (s) => {
    s.setErrorHandler((err: Error, _req, reply) => {
      if (err instanceof QueryAborted) { if (!reply.sent && !reply.raw.destroyed) reply.code(499).send(); return; }
      if (err instanceof KqlError || err instanceof Bad) return reply.code(400).send({ error: err.message, position: (err as Bad).position ?? null });
      return reply.send(err);
    });
    // 404 for unknown incidents before incidentDb() could create a directory for an arbitrary id
    s.addHook("preHandler", async (req, reply) => {
      const id = (req as Req).params.id;
      if (!(await rows(await catalogDb(), `SELECT 1 FROM incidents WHERE id = $1`, [id])).length) return reply.code(404).send({ error: "not found" });
    });
    const P = "/api/incidents/:id/events";
    const db = (req: Req) => incidentDb(req.params.id);

    // every field, with how many events of the index have a value in it (the sidebar shows only the filled ones, like a Kibana data view)
    s.get(`${P}/fields`, async (req: Req): Promise<FieldsResult> => {
      const f = filter({ index: req.query.index });
      return incidentCache(req.params.id, `fields:${req.query.index ?? ""}`, async () => {
        const inc = await db(req);
        const [c] = await rows(inc, `SELECT ${COLS.map((n, i) => `count(${qc(n)}) AS c${i}`).join(", ")} FROM events WHERE ${f.where}`, f.params as any[]);
        const fields: FieldsResult["fields"] = COLS.map((name, i) => ({
          name, type: FIELDS[name], count: Number(c[`c${i}`]),
          aliases: Object.entries(ALIASES).filter(([, a]) => a === name).map(([a]) => a),
        }));
        const extraIdx = COLS.indexOf("extra");
        if (extraIdx >= 0 && Number(c[`c${extraIdx}`]) > 0) {
          const exKeys = await rows<{ k: string; cnt: number }>(
            inc,
            `SELECT k, count(*) AS cnt FROM (SELECT unnest(json_keys("extra")) AS k FROM events WHERE ${f.where} AND "extra" IS NOT NULL) WHERE k IS NOT NULL GROUP BY 1 ORDER BY 1 LIMIT 200`,
            f.params as any[],
          );
          for (const ek of exKeys) {
            if (/^[A-Za-z0-9_.-]{1,64}$/.test(ek.k)) {
              fields.push({ name: `extra.${ek.k}`, type: "text", count: Number(ek.cnt), aliases: [] });
            }
          }
        }
        return { fields };
      });
    });

    // the "indices" to pick from: every event.dataset with its count
    s.get(`${P}/indices`, async (req: Req) =>
      incidentCache(req.params.id, "indices", async () => ({
        indices: (await rows(await db(req), `SELECT "event.dataset" AS name, count(*) AS count FROM events WHERE "event.dataset" IS NOT NULL GROUP BY 1 ORDER BY 1`))
          .map((r) => ({ name: r.name as string, count: Number(r.count) })),
      })));

    // of the index and host: the default range and the presets count back from the latest event the analyst is looking at
    s.get(`${P}/range`, async (req: Req) => {
      const f = filter({ index: req.query.index, host: req.query.host });
      return incidentCache(req.params.id, `range:${req.query.index ?? ""}\0${req.query.host ?? ""}`, async () => {
        const [r] = await rows(await db(req), `SELECT strftime(min("@timestamp") AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ') AS min, strftime(max("@timestamp") AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ') AS max FROM events WHERE ${f.where}`, f.params as any[]);
        return r;
      });
    });

    // Elasticsearch _bulk body (NDJSON, nested ECS) of the events matching q/from/to/host, streamed; send it with
    // curl -H 'Content-Type: application/x-ndjson' --data-binary @file <es>/_bulk. A download, not a push: the target and its auth are the analyst's.
    s.get(`${P}/export`, async (req: Req, reply) => {
      const f = filter(req.query);
      const index = req.query.es_index ?? `ir-${req.params.id}`; // the Elasticsearch index; `index` is the dataset pattern, as everywhere
      if (!validIndex(index)) throw new Bad("es_index must match [a-z0-9][a-z0-9._-]{0,99}");
      const hosts = new Map((await rows<{ id: string; hostname: string }>(await catalogDb(), `SELECT id, hostname FROM hosts WHERE incident_id = $1`, [req.params.id])).map((h) => [h.id, h.hostname]));
      const c = await (await db(req)).connect();
      const res = await c.stream(
        `SELECT e.*, fl.path AS "log.file.path" FROM (SELECT ${SELECT_ALL} FROM events WHERE ${f.where}) e LEFT JOIN files fl ON fl.id = e.file_id`, f.params as any[],
      ).catch((e) => { c.closeSync(); throw e; });
      async function* body() {
        try {
          for await (const chunk of res.yieldRowObjectJson()) yield chunk.map((r) => bulkPair(index, r, { "host.name": hosts.get(String(r.host_id)) ?? null })).join("");
        } finally {
          c.closeSync();
        }
      }
      return reply
        .header("content-type", "application/x-ndjson")
        .header("content-disposition", `attachment; filename="${index}.ndjson"`)
        .send(Readable.from(body()));
    });

    s.get(`${P}/search`, async (req: Req, reply): Promise<SearchResult> => {
      const q = req.query;
      const limit = num(q.limit, 100, 1, 500);
      const f = filter(q);
      let where = f.where;
      const params = [...f.params];
      if (q.sort !== undefined && q.sort !== "asc" && q.sort !== "desc") throw new Bad("sort must be asc or desc");
      const asc = q.sort === "asc";
      if (q.after) {
        let cur: { t: string | null; id: string };
        try {
          cur = JSON.parse(Buffer.from(q.after, "base64url").toString());
          if (typeof cur.id !== "string" || (cur.t !== null && !parseIso(String(cur.t)))) throw 0;
        } catch {
          throw new Bad("bad after cursor");
        }
        // order is "@timestamp" DESC|ASC NULLS LAST, id ASC
        if (cur.t === null) {
          where += ` AND "@timestamp" IS NULL AND id > ?`;
          params.push(cur.id);
        } else {
          where += ` AND ("@timestamp" ${asc ? ">" : "<"} CAST(? AS TIMESTAMPTZ) OR ("@timestamp" = CAST(? AS TIMESTAMPTZ) AND id > ?) OR "@timestamp" IS NULL)`;
          params.push(cur.t, cur.t, cur.id);
        }
      }
      const sig = reqSignal(reply);
      const inc = await db(req);
      const dir = asc ? "ASC" : "DESC";
      // late materialization: sort only (@timestamp, id, rowid) across the table, then fetch the 62 columns for the winning rows
      const [got, total] = await Promise.all([
        rows<Record<string, any>>(
          inc,
          `SELECT ${SELECT_ALL} FROM events WHERE rowid IN (SELECT rowid FROM events WHERE ${where} ORDER BY "@timestamp" ${dir} NULLS LAST, id LIMIT ${limit + 1}) ORDER BY "@timestamp" ${dir} NULLS LAST, id`,
          params as any[], sig),
        // shortcut: total is only computed for the first page (a second full scan per page is wasteful); the client keeps it
        q.after ? Promise.resolve(null) : count(inc, f.where, f.params, sig),
      ]);
      const page = got.slice(0, limit);
      await attachCodePath(inc, page);
      const last = page[page.length - 1];
      return {
        rows: page,
        total,
        next: got.length > limit ? Buffer.from(JSON.stringify({ t: last["@timestamp"], id: last.id })).toString("base64url") : null,
      };
    });

    s.get(`${P}/histogram`, async (req: Req, reply): Promise<HistogramResult> => {
      const f = filter(req.query);
      const sig = reqSignal(reply);
      const inc = await db(req);
      const [b] = await rows(inc,
        `SELECT CAST(epoch_ms(min("@timestamp")) AS DOUBLE) AS lo, CAST(epoch_ms(max("@timestamp")) AS DOUBLE) AS hi, count(*) FILTER (WHERE "@timestamp" IS NULL) AS missing FROM events WHERE ${f.where}`,
        f.params as any[], sig);
      const missing = Number(b.missing);
      if (b.lo === null) return { interval: null, intervalMs: null, buckets: [], missing };
      const from = req.query.from ? Date.parse(parseIso(req.query.from)!) : b.lo;
      const to = req.query.to ? Date.parse(parseIso(req.query.to)!) : b.hi;
      const lo = Math.min(from, b.lo), hi = Math.max(to, b.hi);
      const [interval, step] = pickStep(lo, hi);
      const got = await rows(inc,
        `SELECT CAST(floor(CAST(epoch_ms("@timestamp") AS DOUBLE) / ${step}) AS DOUBLE) AS k, count(*) AS c FROM events WHERE ${f.where} AND "@timestamp" IS NOT NULL GROUP BY 1`,
        f.params as any[], sig);
      const byK = new Map(got.map((r) => [Number(r.k), Number(r.c)]));
      const buckets = [];
      for (let k = Math.floor(lo / step); k <= Math.floor(hi / step); k++) buckets.push({ t: new Date(k * step).toISOString(), count: byK.get(k) ?? 0 });
      return { interval, intervalMs: step, buckets, missing };
    });

    s.get(`${P}/top`, async (req: Req, reply): Promise<TopResult> => {
      const rawField = req.query.field ?? "";
      const extraKey = /^extra\.([A-Za-z0-9_.-]{1,64})$/.exec(rawField)?.[1];
      const field = extraKey ? rawField : resolveField(rawField);
      if (!field) throw new Bad(unknownFieldMessage(rawField));
      const f = filter(req.query);
      const sig = reqSignal(reply);
      const inc = await db(req);
      const [vals, total] = await Promise.all([
        extraKey
          ? rows(
              inc,
              `SELECT json_extract_string("extra", ?) AS value, count(*) AS count FROM events WHERE ${f.where} AND json_extract_string("extra", ?) IS NOT NULL GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 10`,
              [`$."${extraKey}"`, ...f.params, `$."${extraKey}"`] as any[], sig,
            )
          : rows(
              inc,
              `SELECT CAST(${qc(field)} AS VARCHAR) AS value, count(*) AS count FROM events WHERE ${f.where} AND ${qc(field)} IS NOT NULL GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 10`,
              f.params as any[], sig,
            ),
        count(inc, f.where, f.params, sig),
      ]);
      return { field, total, values: vals.map((v) => ({ value: v.value, count: Number(v.count) })) };
    });

    // optional ?file=<file_id>&line=<line_no> (Discover rows carry both): still the same id, but DuckDB skips row groups by their
    // min/max instead of scanning every id (random hashes, no index): ~450 ms -> a few ms on 15M events
    const byId = (req: Req) => {
      const { file, line } = req.query;
      return file && line !== undefined
        ? { where: `id = ? AND file_id = ? AND line_no = ?`, params: [req.params.eventId!, file, num(line, 0, 0, 2 ** 31 - 1)] }
        : { where: `id = ?`, params: [req.params.eventId!] };
    };

    s.get(`${P}/:eventId`, async (req: Req, reply) => {
      const inc = await db(req);
      const w = byId(req);
      const [e] = await rows<Record<string, any>>(inc, `SELECT ${SELECT_ALL} FROM events WHERE ${w.where}`, w.params);
      if (!e) return reply.code(404).send({ error: "not found" });
      const [file] = await rows(inc, `SELECT id, path, acquisition_id FROM files WHERE id = ?`, [e.file_id]);
      const [host] = await rows(await catalogDb(), `SELECT id, hostname FROM hosts WHERE id = ?`, [e.host_id]);
      await attachCodePath(inc, [e]);
      return { ...e, host: host ?? null, file: file ?? null };
    });

    s.get(`${P}/:eventId/context`, async (req: Req, reply): Promise<ContextResult | void> => {
      const before = num(req.query.before, 20, 0, 200);
      const after = num(req.query.after, 20, 0, 200);
      const inc = await db(req);
      const w = byId(req);
      const [e] = await rows(inc, `SELECT file_id, line_no FROM events WHERE ${w.where}`, w.params);
      if (!e) return reply.code(404).send({ error: "not found" });
      const ctx = await rows(inc,
        `SELECT id, line_no, message, "event.dataset" FROM events WHERE file_id = ? AND line_no BETWEEN ? AND ? ORDER BY line_no`,
        [e.file_id, e.line_no - before, e.line_no + after]);
      return { line_no: e.line_no, rows: ctx as ContextResult["rows"] };
    });

    const QBASE = "/api/incidents/:id/queries";

    s.get<{ Params: { id: string } }>(QBASE, async (req) => {
      const list = await rows(await catalogDb(),
        `SELECT ${SAVED_SEL} FROM saved_queries WHERE incident_id = $1 OR incident_id IS NULL ORDER BY incident_id IS NULL ASC, created_at DESC`,
        [req.params.id]);
      return list.map(toSavedQuery);
    });

    s.post<{ Params: { id: string } }>(QBASE, async (req, reply) => {
      const v = parseSavedQuery(req.body, req.params.id);
      const id = randomUUID();
      const cat = await catalogDb();
      await rows(cat,
        `INSERT INTO saved_queries(id, incident_id, name, q, index_pattern, cols, host, time_from, time_to, all_time, sort)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
        [id, v.incident_id, v.name, v.q, v.index, v.cols, v.host, v.from, v.to, v.all, v.sort]);
      const [saved] = await rows(cat, `SELECT ${SAVED_SEL} FROM saved_queries WHERE id = $1`, [id]);
      return reply.code(201).send(toSavedQuery(saved));
    });

    s.put<{ Params: { id: string; queryId: string } }>(`${QBASE}/:queryId`, async (req, reply) => {
      const cat = await catalogDb();
      const have = await rows(cat, `SELECT 1 FROM saved_queries WHERE id = $1 AND (incident_id = $2 OR incident_id IS NULL)`, [req.params.queryId, req.params.id]);
      if (!have.length) return reply.code(404).send({ error: "not found" });
      const v = parseSavedQuery(req.body, req.params.id);
      await rows(cat,
        `UPDATE saved_queries SET incident_id = $1, name = $2, q = $3, index_pattern = $4, cols = $5, host = $6, time_from = $7, time_to = $8, all_time = $9, sort = $10 WHERE id = $11`,
        [v.incident_id, v.name, v.q, v.index, v.cols, v.host, v.from, v.to, v.all, v.sort, req.params.queryId]);
      const [saved] = await rows(cat, `SELECT ${SAVED_SEL} FROM saved_queries WHERE id = $1`, [req.params.queryId]);
      return toSavedQuery(saved);
    });

    s.delete<{ Params: { id: string; queryId: string } }>(`${QBASE}/:queryId`, async (req, reply) => {
      const cat = await catalogDb();
      const have = await rows(cat, `SELECT 1 FROM saved_queries WHERE id = $1 AND (incident_id = $2 OR incident_id IS NULL)`, [req.params.queryId, req.params.id]);
      if (!have.length) return reply.code(404).send({ error: "not found" });
      await rows(cat, `DELETE FROM saved_queries WHERE id = $1`, [req.params.queryId]);
      return { ok: true };
    });
  });
}
