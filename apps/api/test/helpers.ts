import { chmodSync, lstatSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach } from "vitest";
import { closeDbs } from "../src/db.js";

export const FIXTURE = path.resolve(import.meta.dirname, "../../../fixtures/sample-incident");

/** extracted uploads are read-only on purpose: make them writable again so the temp dir can go */
function forceRemove(dir: string) {
  const walk = (p: string) => {
    try {
      if (!lstatSync(p).isDirectory()) return;
      chmodSync(p, 0o755);
      for (const n of readdirSync(p)) walk(path.join(p, n));
    } catch { /* already gone */ }
  };
  if (process.platform !== "win32") walk(dir); // read-only directories only exist on POSIX
  rmSync(dir, { recursive: true, force: true });
}

/** each test gets its own IR_DATA_DIR and scratch dir */
export function useTmp() {
  const t = { dir: "" };
  beforeEach(() => {
    t.dir = mkdtempSync(path.join(os.tmpdir(), "ir-test-"));
    process.env.IR_DATA_DIR = path.join(t.dir, "data");
    process.env.IR_IMPORT_ROOTS = [FIXTURE, t.dir].join(",");
  });
  afterEach(async () => {
    await closeDbs();
    forceRemove(t.dir);
  });
  return t;
}
