import Fastify, { type FastifyReply, type FastifyRequest } from "fastify";
import { createHash, randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { realpath, stat } from "node:fs/promises";
import path from "node:path";
import { registerAgent } from "./agent.js";
import { catalogDb, closeDbs, incidentCache, incidentDb, rows } from "./db.js";
import { registerDiscover } from "./discover.js";
import { registerMcp } from "./mcp.js";
import { registerParsers } from "./parsers.js";
import { configuredRoots, inImportRoots } from "./roots.js";
import { enqueueImport, enqueueResolve, parseArtifactName, previewArtifacts } from "./import.js";
import { registerSource } from "./source.js";
import { registerUploads } from "./uploads.js";

const lstatDir = (p: string) => stat(p).then((s) => s.isDirectory(), () => false);

const SLUG = /^[a-z0-9][a-z0-9-]{0,62}$/;
const slugify = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 63);

export function buildApp() {
  const app = Fastify();
  app.addHook("onClose", closeDbs);

  registerDiscover(app);
  registerSource(app);
  registerUploads(app);
  registerMcp(app);
  registerAgent(app);
  registerParsers(app);
  app.get("/api/health", async () => ({ ok: true }));

  // the acquisition script, always as a download (never rendered), with its hash so people can verify the copy they carry to the server
  app.get("/api/acquisition/script", async (_req, reply) => {
    const text = await readFile(path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../scripts/acquire/ir-acquire.sh"));
    return reply
      .header("content-type", "application/x-sh")
      .header("content-disposition", 'attachment; filename="ir-acquire.sh"')
      .header("x-content-type-options", "nosniff")
      .header("x-script-sha256", createHash("sha256").update(text).digest("hex"))
      .send(text);
  });

  app.post<{ Body: { name?: string; id?: string; notes?: string } }>("/api/incidents", async (req, reply) => {
    const { name, notes } = req.body ?? {};
    if (!name?.trim()) return reply.code(400).send({ error: "name required" });
    const id = req.body.id ?? slugify(name);
    if (!SLUG.test(id)) return reply.code(400).send({ error: "id must match [a-z0-9-]{1,63}" });
    const cat = await catalogDb();
    if ((await rows(cat, `SELECT 1 FROM incidents WHERE id = $1`, [id])).length) return reply.code(409).send({ error: "incident exists" });
    await rows(cat, `INSERT INTO incidents(id, name, notes) VALUES ($1, $2, $3)`, [id, name.trim(), notes ?? null]);
    await incidentDb(id); // creates data/incidents/<id>/incident.duckdb
    return reply.code(201).send((await rows(cat, `SELECT * FROM incidents WHERE id = $1`, [id]))[0]);
  });

  app.get("/api/incidents", async () => {
    const cat = await catalogDb();
    const list = await rows(cat, `SELECT i.*, (SELECT count(*) FROM hosts h WHERE h.incident_id = i.id) AS hosts FROM incidents i ORDER BY created_at DESC`);
    return Promise.all(list.map(async (i) => ({
      ...i, hosts: Number(i.hosts),
      events: await incidentCache(i.id, "event-count", async () => Number((await rows(await incidentDb(i.id), `SELECT count(*) AS n FROM events`))[0].n)),
    })));
  });

  app.get<{ Params: { id: string } }>("/api/incidents/:id", async (req, reply) => {
    const cat = await catalogDb();
    const inc = (await rows(cat, `SELECT * FROM incidents WHERE id = $1`, [req.params.id]))[0];
    if (!inc) return reply.code(404).send({ error: "not found" });
    const [hosts, acquisitions, stats] = await Promise.all([
      rows(cat, `SELECT * FROM hosts WHERE incident_id = $1 ORDER BY hostname`, [inc.id]),
      rows(cat, `SELECT a.* FROM acquisitions a JOIN hosts h ON h.id = a.host_id WHERE h.incident_id = $1 ORDER BY a.source_path`, [inc.id]),
      incidentCache(inc.id, "detail-stats", async () => {
        const inst = await incidentDb(inc.id);
        const [evRows, fileRows, vhRows, fcRows] = await Promise.all([
          rows(inst, `SELECT host_id AS k, count(*) AS n, count(*) FILTER (WHERE "event.dataset" LIKE '%.access') AS a FROM events GROUP BY 1`),
          rows(inst, `SELECT acquisition_id AS k, count(*) AS n FROM files GROUP BY 1`),
          rows(inst, `SELECT host_id AS k, count(*) AS n FROM vhosts GROUP BY 1`),
          rows(inst, `SELECT host_id AS k, count(*) FILTER (WHERE stored_path IS NOT NULL) AS c, count(*) FILTER (WHERE stored_path IS NULL) AS l FROM files WHERE type = 'f' GROUP BY 1`),
        ]);
        return {
          events: new Map(evRows.map((r) => [r.k, Number(r.n)])),
          access: new Map(evRows.map((r) => [r.k, Number(r.a)])),
          files: new Map(fileRows.map((r) => [r.k, Number(r.n)])),
          vh: new Map(vhRows.map((r) => [r.k, Number(r.n)])),
          fc: new Map(fcRows.map((r) => [r.k, { c: Number(r.c), l: Number(r.l) }])),
        };
      }),
    ]);
    return {
      ...inc,
      // cheap per-host numbers for the acquisition checklist
      health: Object.fromEntries(hosts.map((h) => [h.id, { access_events: stats.access.get(h.id) ?? 0, vhosts: stats.vh.get(h.id) ?? 0, files_with_content: stats.fc.get(h.id)?.c ?? 0, files_listing_only: stats.fc.get(h.id)?.l ?? 0 }])),
      hosts: hosts.map((h) => ({ ...h, acquisitions: acquisitions.filter((a) => a.host_id === h.id).length, events: stats.events.get(h.id) ?? 0 })),
      acquisitions: acquisitions.map((a) => ({ ...a, files: stats.files.get(a.id) ?? 0 })),
    };
  });

  // where Server path imports may come from, so the web can tell people how to set it up (no auth in v1: these are not secret)
  app.get("/api/import-roots", async () => ({ roots: configuredRoots(), docker: existsSync("/.dockerenv") }));

  type ImportReq = { Params: { id: string }; Body: { path?: string; exclude?: string[]; as?: string } };
  /** shared checks for preview and import; sends the error itself and returns null when rejected */
  async function checkImport(req: FastifyRequest<ImportReq>, reply: FastifyReply) {
    const cat = await catalogDb();
    if (!(await rows(cat, `SELECT 1 FROM incidents WHERE id = $1`, [req.params.id])).length) return void reply.code(404).send({ error: "not found" });
    const p = req.body?.path;
    if (!p || !path.isAbsolute(p)) return void reply.code(400).send({ error: "absolute path required" });
    const exclude = req.body.exclude ?? [];
    // plain folder names only: no separators, no "." / ".."
    if (!Array.isArray(exclude) || exclude.some((n) => typeof n !== "string" || !n || n === "." || n === ".." || /[\\/]/.test(n)))
      return void reply.code(400).send({ error: "exclude must be plain folder names" });
    const as = req.body.as;
    if (as !== undefined && (typeof as !== "string" || as.length > 120 || !/^[\w.-]+$/.test(as) || as.includes("..") || !parseArtifactName(as)))
      return void reply.code(400).send({ error: "as must be an artifact name: <HOST>_<kind> or <HOST>_<YYYYMMDDTHHMMSSZ>_<kind>, HOST without _" });
    const real = await realpath(p).catch(() => null);
    if (!real || !(await lstatDir(real))) return void reply.code(400).send({ error: "path does not exist or is not a directory" });
    if (!(await inImportRoots(real))) return void reply.code(400).send({ error: "path is outside IR_IMPORT_ROOTS" });
    return { cat, real, exclude, as };
  }

  app.post<ImportReq>("/api/incidents/:id/import/preview", async (req, reply) => {
    const ok = await checkImport(req, reply);
    if (ok) return previewArtifacts(ok.real);
  });

  app.post<ImportReq>("/api/incidents/:id/import", async (req, reply) => {
    const ok = await checkImport(req, reply);
    if (!ok) return;
    const jobId = randomUUID();
    await rows(ok.cat, `INSERT INTO jobs(id, incident_id, kind, status) VALUES ($1, $2, 'import', 'queued')`, [jobId, req.params.id]);
    void enqueueImport(req.params.id, jobId, ok.real, ok.exclude, ok.as);
    return reply.code(202).send({ id: jobId });
  });

  app.post<{ Params: { id: string } }>("/api/incidents/:id/resolve", async (req, reply) => {
    const cat = await catalogDb();
    if (!(await rows(cat, `SELECT 1 FROM incidents WHERE id = $1`, [req.params.id])).length) return reply.code(404).send({ error: "not found" });
    const jobId = randomUUID();
    await rows(cat, `INSERT INTO jobs(id, incident_id, kind, status) VALUES ($1, $2, 'resolve', 'queued')`, [jobId, req.params.id]);
    void enqueueResolve(req.params.id, jobId);
    return reply.code(202).send({ id: jobId });
  });

  app.get<{ Params: { id: string }; Querystring: { q?: string; page?: string; limit?: string } }>("/api/incidents/:id/attackers", async (req, reply) => {
    if (!(await rows(await catalogDb(), `SELECT 1 FROM incidents WHERE id = $1`, [req.params.id])).length) return reply.code(404).send({ error: "not found" });
    const parsePosInt = (v: string | undefined, def: number, max: number) => {
      if (v === undefined || v === "") return def;
      if (!/^\d+$/.test(v)) return null;
      return Math.min(max, Math.max(1, Number(v)));
    };
    const page = parsePosInt(req.query.page, 1, 100_000);
    const limit = parsePosInt(req.query.limit, 10, 100);
    if (page === null || limit === null) return reply.code(400).send({ error: "page and limit must be positive integers" });
    const q = (req.query.q ?? "").trim();
    const inst = await incidentDb(req.params.id);
    const totalAll = Number((await rows(inst, `SELECT count(*) AS n FROM attackers`))[0].n);
    const where = q ? `WHERE ip ILIKE $1 ESCAPE '\\'` : "";
    const params: any[] = q ? [`%${q.replace(/[\\%_]/g, (m) => "\\" + m)}%`] : [];
    const total = q ? Number((await rows(inst, `SELECT count(*) AS n FROM attackers ${where}`, params))[0].n) : totalAll;
    const offset = (page - 1) * limit;
    const list = await rows<Record<string, any>>(inst,
      `SELECT ip, attacks, rules, CAST(attack_events AS DOUBLE) AS attack_events, CAST(total_events AS DOUBLE) AS total_events,
              strftime(first_seen AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ') AS first_seen,
              strftime(last_seen AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ') AS last_seen
       FROM attackers ${where} ORDER BY attack_events DESC, total_events DESC, ip LIMIT ${limit} OFFSET ${offset}`, params);
    return {
      rows: list.map((r) => ({
        ip: String(r.ip),
        attacks: JSON.parse(String(r.attacks || "[]")) as string[],
        rules: JSON.parse(String(r.rules || "[]")) as string[],
        attack_events: Number(r.attack_events),
        total_events: Number(r.total_events),
        first_seen: r.first_seen ?? null,
        last_seen: r.last_seen ?? null,
      })),
      total,
      total_all: totalAll,
      page,
      limit,
    };
  });

  app.get<{ Params: { id: string } }>("/api/incidents/:id/jobs", async (req) =>
    rows(await catalogDb(), `SELECT * FROM jobs WHERE incident_id = $1 ORDER BY created_at DESC`, [req.params.id]));

  return app;
}
