import { open, realpath } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { dataDir } from "./db.js";

const REPO_FIXTURES = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../fixtures");

/** no auth in v1: only dirs under IR_IMPORT_ROOTS (comma-separated, default: repo fixtures/) may be imported or read */
export const configuredRoots = () =>
  process.env.IR_IMPORT_ROOTS ? process.env.IR_IMPORT_ROOTS.split(",").map((r) => r.trim()).filter(path.isAbsolute) : [REPO_FIXTURES];

export async function inImportRoots(real: string) {
  const roots = [...configuredRoots(), path.join(dataDir(), "uploads")]; // uploaded archives are always importable
  for (const r of roots) {
    const rr = await realpath(r).catch(() => null);
    if (!rr) continue;
    const rel = path.relative(rr, real);
    if (rel !== ".." && !rel.startsWith(".." + path.sep) && !path.isAbsolute(rel)) return true;
  }
  return false;
}

/**
 * The only way evidence content is read: `storedPath` must come from the files table (never from a request),
 * and its realpath must be inside an import root. Returns the real path, or null (missing, or outside the roots).
 */
export async function evidencePath(storedPath: string | null | undefined): Promise<string | null> {
  if (!storedPath) return null;
  const real = await realpath(storedPath).catch(() => null);
  return real && (await inImportRoots(real)) ? real : null;
}

export async function readEvidence(storedPath: string | null | undefined, maxBytes: number): Promise<Buffer | null> {
  const real = await evidencePath(storedPath);
  if (!real) return null;
  const fh = await open(real, "r");
  try {
    const buf = Buffer.alloc(maxBytes);
    const { bytesRead } = await fh.read(buf, 0, maxBytes, 0);
    return buf.subarray(0, bytesRead);
  } finally {
    await fh.close();
  }
}
