import Fastify, { type FastifyReply, type FastifyRequest } from "fastify";
import { randomUUID } from "node:crypto";
import { realpath, stat } from "node:fs/promises";
import path from "node:path";
import { catalogDb, closeDbs, incidentDb, rows } from "./db.js";
import { registerDiscover } from "./discover.js";
import { enqueueImport, previewArtifacts } from "./import.js";

const REPO_FIXTURES = path.resolve(import.meta.dirname, "../../../fixtures");

/** no auth in v1: only dirs under IR_IMPORT_ROOTS (comma-separated, default: repo fixtures/) may be imported */
async function inImportRoots(real: string) {
  const roots = process.env.IR_IMPORT_ROOTS ? process.env.IR_IMPORT_ROOTS.split(",").map((r) => r.trim()).filter(path.isAbsolute) : [REPO_FIXTURES];
  for (const r of roots) {
    const rr = await realpath(r).catch(() => null);
    if (!rr) continue;
    const rel = path.relative(rr, real);
    if (rel !== ".." && !rel.startsWith(".." + path.sep) && !path.isAbsolute(rel)) return true;
  }
  return false;
}

const lstatDir = (p: string) => stat(p).then((s) => s.isDirectory(), () => false);

const SLUG = /^[a-z0-9][a-z0-9-]{0,62}$/;
const slugify = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 63);

export function buildApp() {
  const app = Fastify();
  app.addHook("onClose", closeDbs);

  registerDiscover(app);
  app.get("/api/health", async () => ({ ok: true }));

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

  app.get("/api/incidents", async () => rows(await catalogDb(), `SELECT * FROM incidents ORDER BY created_at DESC`));

  app.get<{ Params: { id: string } }>("/api/incidents/:id", async (req, reply) => {
    const cat = await catalogDb();
    const inc = (await rows(cat, `SELECT * FROM incidents WHERE id = $1`, [req.params.id]))[0];
    if (!inc) return reply.code(404).send({ error: "not found" });
    const hosts = await rows(cat, `SELECT * FROM hosts WHERE incident_id = $1 ORDER BY hostname`, [inc.id]);
    const acquisitions = await rows(cat, `SELECT a.* FROM acquisitions a JOIN hosts h ON h.id = a.host_id WHERE h.incident_id = $1 ORDER BY a.source_path`, [inc.id]);
    return { ...inc, hosts, acquisitions };
  });

  type ImportReq = { Params: { id: string }; Body: { path?: string; exclude?: string[] } };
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
    const real = await realpath(p).catch(() => null);
    if (!real || !(await lstatDir(real))) return void reply.code(400).send({ error: "path does not exist or is not a directory" });
    if (!(await inImportRoots(real))) return void reply.code(400).send({ error: "path is outside IR_IMPORT_ROOTS" });
    return { cat, real, exclude };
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
    void enqueueImport(req.params.id, jobId, ok.real, ok.exclude);
    return reply.code(202).send({ id: jobId });
  });

  app.get<{ Params: { id: string } }>("/api/incidents/:id/jobs", async (req) =>
    rows(await catalogDb(), `SELECT * FROM jobs WHERE incident_id = $1 ORDER BY created_at DESC`, [req.params.id]));

  return app;
}
