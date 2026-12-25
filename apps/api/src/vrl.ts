import type { DuckDBConnection } from "@duckdb/node-api";
import type { CustomParser, ParserFraming, ParserTestResult, ParserTestRow } from "@ir/shared";
import { decodeLoggedUrl, urlBase64Parts } from "@ir/shared";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { lines, type LogRef } from "./access.js";
import { catalogDb, rows as dbRows } from "./db.js";
import { csvFields, csvRecords } from "./gcp.js";
import { siemDataset } from "./siem.js";

interface VrlWasmMod {
  validate_vrl(program: string): string;
  CompiledVrl: new (program: string) => {
    eval_one(inputJson: string): string;
    eval_batch(inputsNdjson: string): string;
    free(): void;
  };
}

let cachedMod: VrlWasmMod | null = null;
function loadVrlWasm(): VrlWasmMod {
  if (!cachedMod) {
    const req = createRequire(import.meta.url);
    const pkgPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../packages/vrl-wasm/pkg/ir_vrl_wasm.js");
    cachedMod = req(pkgPath) as VrlWasmMod;
  }
  return cachedMod;
}

/** Validate a VRL script using the compiled Rust VRL engine. Returns null when valid, or the formatted diagnostic. */
export function validateVrlScript(script: string): string | null {
  const err = loadVrlWasm().validate_vrl(script);
  return err ? err : null;
}

export const WRITABLE_ECS_COLS: [string, string][] = [
  ["source.ip", "VARCHAR"], ["source.port", "INTEGER"],
  ["source.geo.country_iso_code", "VARCHAR"], ["source.geo.city_name", "VARCHAR"], ["source.as.number", "INTEGER"],
  ["destination.ip", "VARCHAR"], ["destination.port", "INTEGER"],
  ["network.transport", "VARCHAR"], ["network.direction", "VARCHAR"], ["network.bytes", "BIGINT"], ["network.packets", "BIGINT"],
  ["http.request.method", "VARCHAR"], ["http.version", "VARCHAR"], ["http.response.status_code", "INTEGER"],
  ["http.response.body.bytes", "BIGINT"], ["http.request.referrer", "VARCHAR"],
  ["url.original", "VARCHAR"], ["url.path", "VARCHAR"], ["url.query", "VARCHAR"], ["url.decoded", "VARCHAR"], ["ir.url.base64", "VARCHAR"],
  ["user_agent.original", "VARCHAR"], ["user.name", "VARCHAR"], ["host.hostname", "VARCHAR"],
  ["log.level", "VARCHAR"], ["process.pid", "INTEGER"], ["process.name", "VARCHAR"], ["process.command_line", "VARCHAR"],
  ["service.name", "VARCHAR"], ["event.kind", "VARCHAR"], ["event.module", "VARCHAR"],
  ["event.action", "VARCHAR"], ["event.outcome", "VARCHAR"], ["event.severity", "INTEGER"], ["event.risk_score", "INTEGER"],
  ["rule.id", "VARCHAR"], ["rule.name", "VARCHAR"], ["rule.category", "VARCHAR"],
  ["threat.tactic.name", "VARCHAR"], ["threat.technique.id", "VARCHAR"], ["threat.technique.name", "VARCHAR"],
  ["error.message", "VARCHAR"], ["cloud.project.id", "VARCHAR"], ["cloud.instance.id", "VARCHAR"], ["cloud.instance.name", "VARCHAR"],
  ["kubernetes.namespace", "VARCHAR"], ["kubernetes.pod.name", "VARCHAR"], ["kubernetes.container.name", "VARCHAR"],
  ["kubernetes.resource", "VARCHAR"], ["kubernetes.resource_name", "VARCHAR"],
  ["trace.id", "VARCHAR"], ["device.id", "VARCHAR"],
  ["akamai.policy_id", "VARCHAR"], ["akamai.request_id", "VARCHAR"], ["akamai.rule_data", "VARCHAR"],
  ["akamai.rule_selectors", "VARCHAR"], ["akamai.tls_fingerprint", "VARCHAR"],
];
const ECS_COL_SET = new Set(WRITABLE_ECS_COLS.map(([k]) => k));
const IGNORED_ROOT_KEYS = new Set(["@timestamp", "timestamp", "message", "event.dataset", "id", "host_id", "acquisition_id", "file_id", "line_no", "extra", "csv", "json", "file", "_drop"]);

const safeText = (s: string) => (s.includes("\0") ? s.replace(/\0/g, "\\x00") : s);
const cleanHead = (h: string[]) => h.map((c, i) => (i === 0 ? c.replace(/^\uFEFF/, "") : c).trim());

function toIsoTimestamp(v: unknown): string | null {
  if (typeof v === "number" && Number.isFinite(v)) {
    const ms = v >= 1e12 ? v : v >= 1e9 ? v * 1000 : NaN;
    return Number.isFinite(ms) ? new Date(ms).toISOString() : null;
  }
  if (typeof v !== "string") return null;
  const s = v.trim();
  if (!s) return null;
  if (/^\d{10,13}$/.test(s)) {
    const ms = Number(s) * (s.length >= 13 ? 1 : 1000);
    return Number.isFinite(ms) ? new Date(ms).toISOString() : null;
  }
  // ISO-8601 (with space or T; bare UTC assumed when zone omitted)
  const m = /^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2}(?:\.\d+)?)(Z|[+-]\d{2}:?\d{2})?$/i.exec(s);
  if (m) {
    const iso = `${m[1]}T${m[2]}${m[3] ?? "Z"}`;
    const t = Date.parse(iso);
    return Number.isNaN(t) ? null : new Date(t).toISOString();
  }
  const t = Date.parse(s);
  return Number.isNaN(t) ? null : new Date(t).toISOString();
}

function flatten(obj: Record<string, unknown>, prefix: string, out: Record<string, string>, depth: number) {
  if (depth > 5) return;
  for (const [k, v] of Object.entries(obj)) {
    if (v === null || v === undefined || v === "") continue;
    const key = prefix ? `${prefix}.${k}` : k;
    if (!prefix && IGNORED_ROOT_KEYS.has(k)) continue;
    if (typeof v === "object" && !Array.isArray(v)) {
      flatten(v as Record<string, unknown>, key, out, depth + 1);
    } else if (Array.isArray(v)) {
      if (!v.length) continue;
      out[key] = v.every((x) => typeof x !== "object" || x === null) ? v.map(String).join(",") : JSON.stringify(v);
    } else {
      out[key] = String(v);
    }
  }
}

export interface MappedEvent {
  dropped?: boolean;
  timestamp: string | null;
  message: string;
  fields: Record<string, string>;
  extra: Record<string, string>;
}

/** Map a VRL output JSON object into typed ECS columns + overflow `extra` map. */
export function mapVrlOutput(val: unknown, rawMessage: string): MappedEvent {
  if (!val || typeof val !== "object" || Array.isArray(val)) {
    return { timestamp: null, message: safeText(rawMessage), fields: {}, extra: {} };
  }
  const rec = val as Record<string, unknown>;
  if (rec._drop === true) {
    return { dropped: true, timestamp: null, message: "", fields: {}, extra: {} };
  }
  const ts = toIsoTimestamp(rec["@timestamp"] ?? rec.timestamp);
  const msg = safeText(typeof rec.message === "string" && rec.message !== "" ? rec.message : rawMessage);

  const flat: Record<string, string> = {};
  flatten(rec, "", flat, 0);

  const fields: Record<string, string> = {};
  const extra: Record<string, string> = {};
  for (const [k, v] of Object.entries(flat)) {
    if (ECS_COL_SET.has(k)) fields[k] = safeText(v);
    else if (k !== "event.dataset") extra[k] = safeText(v);
  }

  // auto-populate url.path / url.query / url.decoded / ir.url.base64 when url.original or url.path is set
  const rawUrl = fields["url.original"] ?? (fields["url.path"] ? (fields["url.query"] ? `${fields["url.path"]}?${fields["url.query"]}` : fields["url.path"]) : undefined);
  if (rawUrl) {
    if (!fields["url.original"]) fields["url.original"] = rawUrl;
    if (!fields["url.path"]) {
      const q = rawUrl.indexOf("?");
      fields["url.path"] = q >= 0 ? rawUrl.slice(0, q) : rawUrl;
      if (!fields["url.query"] && q >= 0 && rawUrl.slice(q + 1)) fields["url.query"] = rawUrl.slice(q + 1);
    }
    if (!fields["url.decoded"]) fields["url.decoded"] = decodeLoggedUrl(rawUrl);
    if (!fields["ir.url.base64"]) {
      const b64 = urlBase64Parts(rawUrl);
      if (b64) fields["ir.url.base64"] = b64;
    }
  }
  return { timestamp: ts, message: msg, fields, extra };
}

interface FramedRecord {
  lineNo: number;
  raw: string;
  input: Record<string, unknown>;
}

async function* frameLinesStream(
  src: AsyncIterable<[number, string]>,
  framing: ParserFraming,
  multilineStart: string,
  fileLabel: string,
): AsyncGenerator<FramedRecord> {
  if (framing === "lines" || framing === "jsonl") {
    for await (const [no, raw] of src) {
      if (!raw.trim()) continue;
      if (framing === "jsonl") {
        let parsed: unknown = null;
        try { parsed = JSON.parse(raw); } catch { /* VRL sees json: null */ }
        yield { lineNo: no, raw, input: { message: raw, file: fileLabel, json: parsed } };
      } else {
        yield { lineNo: no, raw, input: { message: raw, file: fileLabel } };
      }
    }
    return;
  }

  if (framing === "multiline") {
    let re: RegExp | null = null;
    try { if (multilineStart) re = new RegExp(multilineStart); } catch { /* fallback to lines */ }
    let startNo = 0;
    let buf: string[] = [];
    for await (const [no, l] of src) {
      if (!buf.length) {
        if (!l.trim()) continue;
        startNo = no;
        buf.push(l);
      } else if (!re || re.test(l)) {
        const joined = buf.join("\n");
        yield { lineNo: startNo, raw: joined, input: { message: joined, file: fileLabel } };
        startNo = no;
        buf = l.trim() ? [l] : [];
      } else {
        buf.push(l);
      }
    }
    if (buf.length) {
      const joined = buf.join("\n");
      yield { lineNo: startNo, raw: joined, input: { message: joined, file: fileLabel } };
    }
    return;
  }

  // framing === "csv" (RFC 4180 multiline records)
  let head: string[] | null = null;
  let start = 0, buf: string[] = [], quotes = 0;
  const emit = (no: number, rec: string): FramedRecord | null => {
    const vals = csvFields(rec);
    if (!head) { head = cleanHead(vals); return null; }
    const csvObj: Record<string, string> = {};
    head.forEach((k, i) => { if (k && vals[i] !== undefined) csvObj[k] = vals[i]; });
    return { lineNo: no, raw: rec, input: { file: fileLabel, csv: csvObj } };
  };
  for await (const [no, l] of src) {
    if (!buf.length) {
      if (!l.trim()) continue;
      start = no;
    }
    buf.push(l);
    quotes += l.split('"').length - 1;
    if (quotes % 2 === 0) {
      const item = emit(start, buf.join("\n"));
      buf = []; quotes = 0;
      if (item) yield item;
    }
  }
  if (buf.length) {
    const item = emit(start, buf.join("\n"));
    if (item) yield item;
  }
}

async function* textToLines(text: string): AsyncGenerator<[number, string]> {
  const arr = text.split(/\r?\n/);
  for (let i = 0; i < arr.length; i++) {
    if (i === arr.length - 1 && arr[i] === "") break;
    yield [i + 1, arr[i]];
  }
}

const safeRegex = (pat: string, flags = ""): RegExp | null => {
  if (!pat.trim()) return null;
  try { return new RegExp(pat, flags); } catch { return null; }
};

/** Test a candidate file path + first non-empty line against an ordered list of enabled custom parsers. */
export async function matchCustomParser(filePath: string, storedPath: string, parsers: CustomParser[]): Promise<CustomParser | null> {
  if (!parsers.length) return null;
  // pre-filter by file_pattern first before opening the file
  const eligible = parsers.filter((p) => {
    if (!p.enabled) return false;
    if (!p.file_pattern.trim() && !p.match_pattern.trim()) return false;
    const fp = safeRegex(p.file_pattern, "i");
    if (p.file_pattern.trim() && (!fp || !fp.test(filePath))) return false;
    return true;
  });
  if (!eligible.length) return null;

  let firstLine = "";
  try {
    for await (const [, l] of lines(storedPath)) {
      const s = l.replace(/^\uFEFF/, "").trim();
      if (s) { firstLine = s; break; }
    }
  } catch {
    return null;
  }
  if (!firstLine) return null;

  for (const p of eligible) {
    if (!p.match_pattern.trim()) return p;
    const mp = safeRegex(p.match_pattern);
    if (mp && mp.test(firstLine)) return p;
  }
  return null;
}

/** Load enabled custom parsers from catalog.duckdb, sorted by priority ASC, name ASC. */
export async function loadEnabledParsers(): Promise<CustomParser[]> {
  const cat = await catalogDb();
  const list = await dbRows<Record<string, any>>(
    cat,
    `SELECT * FROM custom_parsers WHERE enabled = true ORDER BY priority ASC, name ASC`,
  );
  return list.map(rowToParser);
}

export function rowToParser(r: Record<string, any>): CustomParser {
  const f = String(r.framing ?? "lines");
  const framing: ParserFraming = f === "jsonl" || f === "csv" || f === "multiline" ? f : "lines";
  return {
    id: String(r.id),
    name: String(r.name),
    dataset: String(r.dataset),
    enabled: Boolean(r.enabled),
    priority: Number(r.priority ?? 100),
    framing,
    multiline_start: String(r.multiline_start ?? ""),
    file_pattern: String(r.file_pattern ?? ""),
    match_pattern: String(r.match_pattern ?? ""),
    skip_pattern: String(r.skip_pattern ?? ""),
    vrl_script: String(r.vrl_script ?? ""),
    default_cols: String(r.default_cols ?? ""),
    sample_input: String(r.sample_input ?? ""),
    created_at: String(r.created_at ?? ""),
    updated_at: String(r.updated_at ?? ""),
  };
}

/** Run a VRL parser script interactively against sample text (capped to `maxRows` preview rows). */
export async function testVrlParser(opts: {
  framing: ParserFraming;
  multiline_start?: string;
  match_pattern?: string;
  skip_pattern?: string;
  vrl_script: string;
  sample_input: string;
  maxRows?: number;
}): Promise<ParserTestResult> {
  const t0 = Date.now();
  const mod = loadVrlWasm();
  const compileError = validateVrlScript(opts.vrl_script);
  if (compileError) {
    return { compileError, matched: null, rows: [], kept: 0, dropped: 0, failed: 0, durationMs: Date.now() - t0 };
  }

  let matched: boolean | null = null;
  if (opts.match_pattern?.trim()) {
    const first = opts.sample_input.split(/\r?\n/).map((l) => l.replace(/^\uFEFF/, "").trim()).find(Boolean) ?? "";
    const mp = safeRegex(opts.match_pattern);
    matched = mp ? mp.test(first) : false;
  }

  const skipRe = safeRegex(opts.skip_pattern ?? "");
  const maxRows = opts.maxRows ?? 50;
  const compiled = new mod.CompiledVrl(opts.vrl_script);
  const framed: FramedRecord[] = [];
  let dropped = 0;

  try {
    for await (const rec of frameLinesStream(textToLines(opts.sample_input), opts.framing, opts.multiline_start ?? "", "sample")) {
      if (skipRe && skipRe.test(rec.raw)) { dropped++; continue; }
      framed.push(rec);
      if (framed.length >= maxRows) break;
    }
    if (!framed.length) {
      return { compileError: null, matched, rows: [], kept: 0, dropped, failed: 0, durationMs: Date.now() - t0 };
    }
    const ndjson = framed.map((r) => JSON.stringify(r.input)).join("\n");
    const outLines = compiled.eval_batch(ndjson).split("\n");

    const rows: ParserTestRow[] = [];
    let kept = 0, failed = 0;
    for (let i = 0; i < framed.length; i++) {
      const f = framed[i];
      let res: { ok: boolean; v?: unknown; e?: string } = { ok: false, e: "missing VRL output" };
      try { res = JSON.parse(outLines[i] ?? ""); } catch { /* bad json */ }
      if (!res.ok) {
        failed++;
        rows.push({ line_no: f.lineNo, ok: false, error: res.e ?? "VRL runtime error", timestamp: null, fields: {}, extra: {}, message: safeText(f.raw) });
        continue;
      }
      const mapped = mapVrlOutput(res.v, f.raw);
      if (mapped.dropped) {
        dropped++;
        rows.push({ line_no: f.lineNo, ok: true, dropped: true, timestamp: null, fields: {}, extra: {}, message: "" });
        continue;
      }
      if (!mapped.timestamp) {
        failed++;
        rows.push({ line_no: f.lineNo, ok: false, error: "missing or invalid @timestamp", timestamp: null, fields: mapped.fields, extra: mapped.extra, message: mapped.message });
        continue;
      }
      kept++;
      rows.push({ line_no: f.lineNo, ok: true, timestamp: mapped.timestamp, fields: mapped.fields, extra: mapped.extra, message: mapped.message });
    }
    return { compileError: null, matched, rows, kept, dropped, failed, durationMs: Date.now() - t0 };
  } finally {
    compiled.free();
  }
}

const WASM_BATCH = 2_000;
const WASM_BATCH_BYTES = 2 * 1024 * 1024;
const DB_FLUSH = 5_000;

/**
 * Ingest a log file using a compiled Custom VRL-WASM parser in batched WASM calls + chunked DuckDB inserts.
 * Keeps exact 1-based line_no; rows failing VRL or missing `@timestamp` are stored as `<dataset>.unparsed`.
 */
export async function ingestCustomVrl(
  c: DuckDBConnection,
  f: LogRef,
  parser: CustomParser,
): Promise<{ lines: number; kept: number; dropped: number; unparsed: number }> {
  const ds = siemDataset(parser.dataset, "custom.log");
  const mod = loadVrlWasm();
  const compiled = new mod.CompiledVrl(parser.vrl_script);
  const skipRe = safeRegex(parser.skip_pattern);

  const stageDdl = `CREATE OR REPLACE TEMP TABLE stage_vrl(line_no INTEGER, ts VARCHAR, ds VARCHAR, message VARCHAR, extra VARCHAR, ${WRITABLE_ECS_COLS.map((_, i) => `c${i} VARCHAR`).join(", ")})`;
  await c.run(stageDdl);
  const flushSql = `INSERT INTO events (id, host_id, acquisition_id, file_id, line_no, "@timestamp", "event.dataset", message, "extra", ${WRITABLE_ECS_COLS.map(([k]) => `"${k}"`).join(", ")})
     SELECT left(sha1($1 || '|' || $2 || '|' || line_no), 32), $3, $1, $4, line_no, TRY_CAST(ts AS TIMESTAMPTZ),
       CASE WHEN ts IS NOT NULL AND TRY_CAST(ts AS TIMESTAMPTZ) IS NULL THEN ds || '.unparsed' ELSE ds END,
       message, extra, ${WRITABLE_ECS_COLS.map(([, t], i) => `TRY_CAST(c${i} AS ${t})`).join(", ")}
     FROM stage_vrl`;

  let app = await c.createAppender("stage_vrl");
  let pendingDb = 0;
  let total = 0, kept = 0, dropped = 0, unparsed = 0;

  const flushDb = async () => {
    app.closeSync();
    if (pendingDb > 0) {
      await c.run(flushSql, [f.acquisitionId, f.path, f.hostId, f.fileId]);
      await c.run(stageDdl);
      pendingDb = 0;
    }
  };

  const runBatch = async (batch: FramedRecord[]) => {
    if (!batch.length) return;
    const ndjson = batch.map((r) => JSON.stringify(r.input)).join("\n");
    const outLines = compiled.eval_batch(ndjson).split("\n");
    for (let i = 0; i < batch.length; i++) {
      const rec = batch[i];
      let res: { ok: boolean; v?: unknown; e?: string } = { ok: false };
      try { res = JSON.parse(outLines[i] ?? ""); } catch { /* unparsed */ }

      let ts: string | undefined;
      let rowDs = `${ds}.unparsed`;
      let msg = safeText(rec.raw);
      let extraJson: string | undefined;
      let fields: Record<string, string> = {};

      if (res.ok) {
        const mapped = mapVrlOutput(res.v, rec.raw);
        if (mapped.dropped) { dropped++; continue; }
        msg = mapped.message;
        fields = mapped.fields;
        if (Object.keys(mapped.extra).length) extraJson = JSON.stringify(mapped.extra);
        if (mapped.timestamp) {
          ts = mapped.timestamp;
          rowDs = ds;
          kept++;
        } else {
          unparsed++;
        }
      } else {
        unparsed++;
      }

      app.appendInteger(rec.lineNo);
      ts === undefined ? app.appendNull() : app.appendVarchar(ts);
      app.appendVarchar(rowDs);
      app.appendVarchar(msg);
      extraJson === undefined ? app.appendNull() : app.appendVarchar(extraJson);
      for (const [k] of WRITABLE_ECS_COLS) {
        const v = fields[k];
        v === undefined ? app.appendNull() : app.appendVarchar(v);
      }
      app.endRow();
      pendingDb++;
      if (pendingDb >= DB_FLUSH) {
        await flushDb();
        app = await c.createAppender("stage_vrl");
      }
    }
  };

  try {
    const fileLabel = path.basename(f.path);
    const stream = parser.framing === "csv"
      ? (async function* () {
          let head: string[] | null = null;
          for await (const [no, rec] of csvRecords(f.storedPath)) {
            const vals = csvFields(rec);
            if (!head) { head = cleanHead(vals); continue; }
            const csvObj: Record<string, string> = {};
            head.forEach((k, i) => { if (k && vals[i] !== undefined) csvObj[k] = vals[i]; });
            yield { lineNo: no, raw: rec, input: { file: fileLabel, csv: csvObj } } as FramedRecord;
          }
        })()
      : frameLinesStream(lines(f.storedPath), parser.framing, parser.multiline_start, fileLabel);

    let batch: FramedRecord[] = [];
    let batchBytes = 0;
    for await (const rec of stream) {
      total++;
      if (rec.lineNo <= (f.skipLines ?? 0)) continue;
      if (skipRe && skipRe.test(rec.raw)) { dropped++; continue; }
      batch.push(rec);
      batchBytes += rec.raw.length;
      if (batch.length >= WASM_BATCH || batchBytes >= WASM_BATCH_BYTES) {
        await runBatch(batch);
        batch = [];
        batchBytes = 0;
        // yield so Fastify health/job polling stays responsive during large WASM imports
        await new Promise<void>((r) => setImmediate(r));
      }
    }
    await runBatch(batch);
    await flushDb();
  } catch (e) {
    try { app.closeSync(); } catch { /* already closed */ }
    throw e;
  } finally {
    compiled.free();
  }
  return { lines: total, kept, dropped, unparsed };
}
