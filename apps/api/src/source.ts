import { bytesToText } from "@ir/shared";
import type { FastifyInstance, FastifyRequest } from "fastify";
import { createReadStream } from "node:fs";
import path from "node:path";
import { catalogDb, incidentCache, incidentDb, rows } from "./db.js";
import { evidencePath, readEvidence } from "./roots.js";

class Bad extends Error {}

const MAX_TEXT = 5 * 1024 * 1024;
const MAX_TREE = 2000;
type Req = FastifyRequest<{ Params: { id: string; hostId?: string; fileId?: string }; Querystring: Record<string, string | undefined> }>;

/** the path part of a tree request: absolute, no NUL; it is only ever a SQL parameter, never a filesystem path */
function treePath(p: string | undefined) {
  const s = p ?? "/";
  if (!s.startsWith("/") || s.includes("\0")) throw new Bad("path must be absolute");
  return s.length > 1 ? s.replace(/\/+$/, "") || "/" : s;
}

/** path relative to the app: after the docroot of a known vhost, else after /var/www/<x>/<app>/, else the base name */
export function appRelative(p: string, docroots: string[]): string {
  const root = docroots.filter((d) => p.startsWith(d + "/")).sort((a, b) => b.length - a.length)[0];
  if (root) return p.slice(root.length + 1);
  const m = /^\/var\/www\/[^/]+\/[^/]+\/(.+)$/.exec(p);
  return m ? m[1] : path.posix.basename(p);
}

const decodeText = (b: Buffer) => {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(b);
  } catch {
    return bytesToText(b);
  }
};

/** NUL in the first 8 KB, or mostly undecodable bytes */
function looksBinary(b: Buffer) {
  const head = b.subarray(0, 8192);
  if (head.includes(0)) return true;
  const s = new TextDecoder("utf-8").decode(head);
  return s.length > 0 && (s.match(/�/g)?.length ?? 0) / s.length > 0.1;
}

export function registerSource(app: FastifyInstance) {
  app.register(async (s) => {
    s.setErrorHandler((err: Error, _req, reply) => (err instanceof Bad ? reply.code(400).send({ error: err.message }) : reply.send(err)));
    s.addHook("preHandler", async (req, reply) => {
      if (!(await rows(await catalogDb(), `SELECT 1 FROM incidents WHERE id = $1`, [(req as Req).params.id])).length) return reply.code(404).send({ error: "not found" });
    });
    const P = "/api/incidents/:id";
    const db = (req: Req) => incidentDb(req.params.id);
    const fileRow = async (req: Req) => (await rows<Record<string, any>>(await db(req), `SELECT * FROM files WHERE id = $1`, [req.params.fileId]))[0];

    // direct children of a directory; directories that only exist implicitly (no row of their own) are synthesised from the paths below them
    s.get(`${P}/hosts/:hostId/tree`, async (req: Req) => {
      const dir = treePath(req.query.path);
      const prefix = dir === "/" ? "/" : dir + "/";
      const got = await rows<Record<string, any>>(await db(req),
        // dedupe (window) only the direct entries; a window over every descendant made "/" scan-and-sort the whole host
        `WITH x AS (SELECT substr(path, $3) AS rest, * FROM files WHERE host_id = $1 AND starts_with(path, $2) AND length(path) >= $3),
         own AS (
           SELECT rest AS name, id, type, CAST(size AS DOUBLE) AS size, mode, owner, "group", link_target,
                  strftime(mtime AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ') AS mtime, strftime(atime AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ') AS atime,
                  strftime(ctime AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ') AS ctime, stored_path IS NOT NULL AS has_content
           FROM x WHERE strpos(rest, '/') = 0 AND rest <> ''
           QUALIFY row_number() OVER (PARTITION BY rest ORDER BY (stored_path IS NOT NULL) DESC, acquisition_id) = 1),
         sub AS (SELECT split_part(rest, '/', 1) AS name, count(DISTINCT split_part(rest, '/', 2)) AS child_count FROM x WHERE strpos(rest, '/') > 0 AND split_part(rest, '/', 1) <> '' GROUP BY 1),
         g AS (SELECT COALESCE(own.name, sub.name) AS name, own.* EXCLUDE (name), COALESCE(sub.child_count, 0) AS child_count FROM own FULL JOIN sub ON own.name = sub.name)
         SELECT *, COALESCE(type, 'd') AS type2 FROM g ORDER BY (COALESCE(type, 'd') = 'd' OR child_count > 0) DESC, name LIMIT ${MAX_TREE + 1}`,
        [req.params.hostId, prefix, prefix.length + 1]);
      const entries = got.slice(0, MAX_TREE).map((r) => ({
        name: r.name, path: prefix + r.name, id: r.id, type: r.type ?? "d", size: r.size === null ? null : Number(r.size),
        mode: r.mode, owner: r.owner, group: r.group, link_target: r.link_target, mtime: r.mtime, atime: r.atime, ctime: r.ctime,
        has_content: !!r.has_content, child_count: Number(r.child_count),
      }));
      return { path: dir, entries, truncated: got.length > MAX_TREE };
    });

    s.get(`${P}/files/by-path`, async (req: Req) => {
      const { host, path: p } = req.query;
      if (!host || !p) throw new Bad("host and path are required");
      return { files: await rows(await db(req), `SELECT id, acquisition_id, type, CAST(size AS DOUBLE) AS size, stored_path IS NOT NULL AS has_content FROM files WHERE host_id = $1 AND path = $2 ORDER BY (stored_path IS NOT NULL) DESC, acquisition_id`, [host, p]) };
    });

    s.get(`${P}/files/:fileId`, async (req: Req, reply) => {
      const f = await fileRow(req);
      if (!f) return reply.code(404).send({ error: "not found" });
      const [host] = await rows(await catalogDb(), `SELECT id, hostname FROM hosts WHERE id = $1`, [f.host_id]);
      const meta = {
        id: f.id, host_id: f.host_id, host: host ?? null, acquisition_id: f.acquisition_id, path: f.path, type: f.type, size: f.size === null ? null : Number(f.size),
        mode: f.mode, owner: f.owner, group: f.group, link_target: f.link_target, mtime: f.mtime, atime: f.atime, ctime: f.ctime, sha256: f.sha256, has_content: !!f.stored_path,
      };
      if (f.type !== "f" || !f.stored_path) return { ...meta, content: null, binary: false, truncated: false, reason: f.type !== "f" ? "not a regular file" : "listing only" };
      const buf = await readEvidence(f.stored_path, MAX_TEXT + 1);
      if (!buf) return { ...meta, content: null, binary: false, truncated: false, reason: "content not readable (missing on disk or outside the import roots)" };
      const truncated = buf.length > MAX_TEXT;
      const body = truncated ? buf.subarray(0, MAX_TEXT) : buf;
      if (looksBinary(body)) return { ...meta, content: null, binary: true, truncated, reason: "binary" };
      return { ...meta, content: decodeText(body), binary: false, truncated, reason: null };
    });

    // evidence is only ever a download: never text/html, never inline
    s.get(`${P}/files/:fileId/raw`, async (req: Req, reply) => {
      const f = await fileRow(req);
      const real = f && f.type === "f" ? await evidencePath(f.stored_path) : null;
      if (!real) return reply.code(404).send({ error: "content not available" });
      const name = path.posix.basename(f!.path).replace(/[^\w.\-]/g, "_") || "file";
      return reply
        .header("content-type", "application/octet-stream")
        .header("content-disposition", `attachment; filename="${name}"`)
        .header("x-content-type-options", "nosniff")
        .send(createReadStream(real));
    });

    s.get(`${P}/files/:fileId/requests`, async (req: Req, reply) => {
      const f = await fileRow(req);
      if (!f) return reply.code(404).send({ error: "not found" });
      const inc = await db(req);
      // the same path can exist in several acquisitions; events point at whichever row the resolver preferred
      const ids = (await rows<{ id: string }>(inc, `SELECT id FROM files WHERE host_id = $1 AND path = $2`, [f.host_id, f.path])).map((r) => r.id);
      const marks = ids.map((_, i) => `$${i + 1}`).join(", ");
      const where = `"ir.code.file_id" IN (${marks})`;
      const iso = (c: string) => `strftime(${c}("@timestamp") AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ')`;
      const [t] = await rows(inc, `SELECT count(*) AS n, ${iso("min")} AS first_seen, ${iso("max")} AS last_seen FROM events WHERE ${where}`, ids);
      const ips = await rows(inc, `SELECT "source.ip" AS value, count(*) AS count FROM events WHERE ${where} AND "source.ip" IS NOT NULL GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 10`, ids);
      const st = await rows(inc, `SELECT "http.response.status_code" AS status, count(*) AS count FROM events WHERE ${where} GROUP BY 1 ORDER BY 2 DESC, 1`, ids);
      return {
        total: Number(t.n), first_seen: t.first_seen, last_seen: t.last_seen,
        top_ips: ips.map((r) => ({ value: r.value, count: Number(r.count) })),
        statuses: st.map((r) => ({ status: r.status, count: Number(r.count) })),
        kql: ids.map((i) => `ir.code.file_id:"${i}"`).join(" OR "),
      };
    });

    s.get(`${P}/files/:fileId/similar`, async (req: Req, reply) => {
      const f = await fileRow(req);
      if (!f) return reply.code(404).send({ error: "not found" });
      const inc = await db(req);
      const docroots = (await rows<{ document_root: string | null }>(inc, `SELECT document_root FROM vhosts WHERE host_id = $1`, [f.host_id])).map((r) => r.document_root).filter((d): d is string => !!d);
      const suffix = appRelative(f.path, docroots);
      const files = await rows(inc,
        `WITH c AS (
           SELECT id, path, CAST(size AS DOUBLE) AS size, sha256, stored_path IS NOT NULL AS has_content,
                  row_number() OVER (PARTITION BY path ORDER BY (stored_path IS NOT NULL) DESC, acquisition_id) AS rn
           FROM files WHERE host_id = $1 AND type = 'f' AND path <> $2 AND ends_with(path, $3)),
         m AS (SELECT *, CASE WHEN sha256 IS NOT NULL AND sha256 = $4 THEN 'sha256' WHEN size IS NOT NULL AND size = $5 THEN 'size' ELSE 'suffix' END AS match FROM c WHERE rn = 1)
         SELECT id, path, size, has_content, match FROM m ORDER BY CASE match WHEN 'sha256' THEN 0 WHEN 'size' THEN 1 ELSE 2 END, path LIMIT 20`,
        [f.host_id, f.path, "/" + suffix, f.sha256, f.size === null ? null : Number(f.size)]);
      return { suffix, files };
    });

    s.get(`${P}/vhosts`, async (req: Req) =>
      incidentCache(req.params.id, "vhosts", async () => {
        const [list, hostRows] = await Promise.all([
          rows<Record<string, any>>(await db(req),
            `WITH cf AS (
               SELECT f.host_id, f.path, f.id
               FROM files f
               JOIN (SELECT DISTINCT host_id, conf_file FROM vhosts WHERE conf_file IS NOT NULL) vc
                 ON f.host_id = vc.host_id AND f.path = vc.conf_file
               QUALIFY row_number() OVER (PARTITION BY f.host_id, f.path ORDER BY (f.stored_path IS NOT NULL) DESC, f.id) = 1
             )
             SELECT v.*, cf.id AS conf_file_id
             FROM vhosts v
             LEFT JOIN cf ON cf.host_id = v.host_id AND cf.path = v.conf_file
             ORDER BY v.host_id, v.is_default, v.conf_file, v.conf_line`),
          rows<{ id: string; hostname: string }>(await catalogDb(), `SELECT id, hostname FROM hosts WHERE incident_id = $1`, [req.params.id]),
        ]);
        const hosts = new Map(hostRows.map((h) => [h.id, h.hostname]));
        return list.map((v) => ({
          id: v.id, host_id: v.host_id, hostname: hosts.get(v.host_id) ?? null, server_name: v.server_name, server_aliases: JSON.parse(v.server_aliases ?? "[]"),
          document_root: v.document_root, access_logs: JSON.parse(v.access_logs ?? "[]"), error_log: v.error_log, conf_file: v.conf_file, conf_line: v.conf_line,
          conf_file_id: v.conf_file_id, is_default: v.is_default,
        }));
      }));
  });
}
