import type { FastifyInstance } from "fastify";
import { createHash, randomUUID } from "node:crypto";
import { createReadStream, createWriteStream } from "node:fs";
import { chmod, copyFile, mkdir, open, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import { createGunzip } from "node:zlib";
import { catalogDb, dataDir, rows } from "./db.js";
import { enqueue, jobUpdater } from "./import.js";
import { extractTar, type TarStats } from "./tar.js";
import { extractZip } from "./zip.js";

const maxBytes = () => Math.floor(Number(process.env.IR_UPLOAD_MAX_GB ?? 50) * 1024 ** 3);
const uploadDir = (incident: string, uploadId: string) => path.join(dataDir(), "uploads", incident, uploadId);

/** a plain file name: no directories, only [A-Za-z0-9._-] */
export const sanitizeName = (n: string) => path.basename(n.replace(/\\/g, "/")).replace(/[^\w.\-]/g, "_").replace(/^\.+/, "_");

// archives are extracted; a single .csv or .json/.jsonl/.ndjson log export is uploaded on its own and copied into extracted/ as is
const SINGLE = /\.(?:csv|jsonl|ndjson|json)(?:\.gz)?$/i;
const ALLOWED = /\.(?:tar\.gz|tgz|tar|zip|csv|jsonl|ndjson|json|csv\.gz|jsonl\.gz|ndjson\.gz|json\.gz)$/i;

async function isGzip(file: string) {
  const fh = await open(file, "r");
  try {
    const b = Buffer.alloc(2);
    await fh.read(b, 0, 2, 0);
    return b[0] === 0x1f && b[1] === 0x8b;
  } finally {
    await fh.close();
  }
}

/** extract job: <upload>/<name> -> <upload>/extracted, with the archive sha256 in the job log */
export async function runExtract(incidentId: string, jobId: string, uploadId: string) {
  const { log, upd } = jobUpdater(jobId);
  const dir = uploadDir(incidentId, uploadId);
  try {
    await upd("running", 5);
    const meta = JSON.parse(await readFile(path.join(dir, "upload.json"), "utf8")) as { name: string; size: number; sha256: string };
    log(`archive ${meta.name} (${meta.size} bytes) sha256 ${meta.sha256}`);
    const file = path.join(dir, meta.name);
    const dest = path.join(dir, "extracted");
    await rm(dest, { recursive: true, force: true });
    let st: TarStats;
    if (SINGLE.test(meta.name)) {
      await mkdir(dest);
      await copyFile(file, path.join(dest, meta.name));
      await chmod(path.join(dest, meta.name), 0o444);
      st = { files: 1, dirs: 0, bytes: meta.size, skipped: { unsafe: 0, symlinks: 0, hardlinks: 0, special: 0 }, unsafeExamples: [] };
    } else if (/\.zip$/i.test(meta.name)) st = await extractZip(file, dest, { maxBytes: maxBytes() });
    else {
      const src = (await isGzip(file)) ? createReadStream(file).pipe(createGunzip()) : createReadStream(file);
      st = await extractTar(src as AsyncIterable<Buffer>, dest, { maxBytes: maxBytes() });
    }
    log(`extracted ${st.files} files and ${st.dirs} directories (${st.bytes} bytes) to ${dest}`);
    const k = st.skipped;
    if (k.symlinks + k.hardlinks + k.special + k.unsafe > 0) {
      log(`skipped: ${k.symlinks} symlinks, ${k.hardlinks} hardlinks, ${k.special} devices/fifos, ${k.unsafe} unsafe paths (absolute, containing .. or repeated)`);
      if (st.unsafeExamples.length) log(`unsafe examples: ${st.unsafeExamples.join(" | ")}`);
    }
    if (k.unreadable) log(`skipped: ${k.unreadable} zip entries that are encrypted or use another compression method than deflate; extract those yourself`);
    await upd("done", 100);
  } catch (e) {
    await rm(path.join(dir, "extracted"), { recursive: true, force: true }).catch(() => {});
    await upd("failed", 0, String((e as Error).message ?? e));
  }
}

export function registerUploads(app: FastifyInstance) {
  // the body is a raw stream (never buffered in memory): the handler pipes req.raw to disk
  app.addContentTypeParser("application/octet-stream", (_req, payload, done) => done(null, payload));

  app.put<{ Params: { id: string }; Querystring: { name?: string } }>(
    "/api/incidents/:id/uploads",
    { bodyLimit: Number.MAX_SAFE_INTEGER },
    async (req, reply) => {
      const cat = await catalogDb();
      if (!(await rows(cat, `SELECT 1 FROM incidents WHERE id = $1`, [req.params.id])).length) return reply.code(404).send({ error: "not found" });
      const name = sanitizeName(req.query.name ?? "");
      if (!name || !ALLOWED.test(name)) return reply.code(400).send({ error: "only .tar.gz, .tgz, .tar and .zip archives, or a single .csv/.json/.jsonl/.ndjson log export, can be uploaded" });
      const limit = maxBytes();
      const declared = Number(req.headers["content-length"] ?? 0);
      if (declared > limit) return reply.code(413).send({ error: `upload exceeds the limit of ${limit} bytes (IR_UPLOAD_MAX_GB)` });

      const uploadId = randomUUID();
      const dir = uploadDir(req.params.id, uploadId);
      await mkdir(dir, { recursive: true });
      const file = path.join(dir, name);
      const hash = createHash("sha256");
      let size = 0;
      const counter = new Transform({
        transform(chunk: Buffer, _enc, cb) {
          size += chunk.length;
          if (size > limit) return cb(new Error("too large"));
          hash.update(chunk);
          cb(null, chunk);
        },
      });
      try {
        await pipeline(req.raw, counter, createWriteStream(file, { flags: "wx" }));
      } catch (e) {
        await rm(dir, { recursive: true, force: true });
        if ((e as Error).message === "too large") return reply.code(413).send({ error: `upload exceeds the limit of ${limit} bytes (IR_UPLOAD_MAX_GB)` });
        return reply.code(400).send({ error: `upload failed: ${(e as Error).message}` });
      }
      if (size === 0) {
        await rm(dir, { recursive: true, force: true });
        return reply.code(400).send({ error: "empty upload" });
      }
      const sha256 = hash.digest("hex");
      await writeFile(path.join(dir, "upload.json"), JSON.stringify({ name, size, sha256 }));
      await chmod(file, 0o444).catch(() => {}); // the archive is evidence: keep it as received
      const jobId = randomUUID();
      await rows(cat, `INSERT INTO jobs(id, incident_id, kind, status) VALUES ($1, $2, 'extract', 'queued')`, [jobId, req.params.id]);
      void enqueue(req.params.id, () => runExtract(req.params.id, jobId, uploadId));
      return reply.code(201).send({ uploadId, jobId, name, size, sha256, extractedPath: path.join(dir, "extracted") });
    },
  );
}

