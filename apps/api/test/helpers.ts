import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach } from "vitest";
import { closeDbs } from "../src/db.js";

export const FIXTURE = path.resolve(import.meta.dirname, "../../../fixtures/sample-incident");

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
    rmSync(t.dir, { recursive: true, force: true });
  });
  return t;
}
