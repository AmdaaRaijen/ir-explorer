import type { FieldType } from "@ir/shared";

/** Whitelist of queryable fields = the events columns (checked against the DDL in test). Field names are never taken from user text. */
export const FIELDS: Record<string, FieldType> = {
  id: "text", host_id: "text", acquisition_id: "text", file_id: "text", line_no: "int",
  "@timestamp": "timestamp", "event.dataset": "text", message: "text", "source.ip": "text",
  "http.request.method": "text", "url.path": "text", "url.query": "text", "url.original": "text", "url.decoded": "text",
  "http.version": "text", "http.response.status_code": "int", "http.response.body.bytes": "bigint",
  "http.request.referrer": "text", "user_agent.original": "text", "user.name": "text",
  "ir.vhost_id": "text", "ir.code.file_id": "text", "ir.code.line": "int", "ir.code.symbol": "text", "ir.code.method": "text",
  "log.level": "text", "process.pid": "int", "log.origin.file.name": "text", "log.origin.file.line": "int",
  "host.hostname": "text", "process.name": "text", "process.command_line": "text", "event.action": "text", "event.outcome": "text",
  "package.name": "text", "package.version": "text", "package.architecture": "text",
  "source.port": "int", "destination.ip": "text", "destination.port": "int", "network.transport": "text", "network.direction": "text", "network.bytes": "bigint", "network.packets": "bigint", "rule.name": "text", "cloud.project.id": "text", "cloud.instance.id": "text", "cloud.instance.name": "text", "service.name": "text", "error.message": "text", "gcp.audit.resource_name": "text", "gcp.bigquery.query": "text", "gcp.bigquery.referenced_tables": "text", "gcp.bigquery.destination_table": "text", "gcp.bigquery.output_rows": "bigint", "gcp.bigquery.processed_bytes": "bigint",
  "kubernetes.namespace": "text", "kubernetes.pod.name": "text", "kubernetes.container.name": "text", "ir.url.base64": "text",
  "ir.attack.type": "text", "ir.attack.rule": "text", "ir.attacker": "text",
  "event.kind": "text", "event.module": "text", "event.severity": "int", "event.risk_score": "int",
  "rule.id": "text", "rule.category": "text", "threat.tactic.name": "text", "threat.technique.id": "text", "threat.technique.name": "text",
  "anti_agentic.actor_class": "text", "anti_agentic.agentic_confidence": "int", "anti_agentic.offensive_score": "int", "anti_agentic.score_delta": "int",
  "anti_agentic.session_state": "text", "anti_agentic.deception_profile": "text", "anti_agentic.mode": "text",
  "anti_agentic.canary_id": "text", "anti_agentic.honeytoken": "text", "anti_agentic.triggers": "text", "anti_agentic.extra": "text",
  "source.geo.country_iso_code": "text", "source.geo.city_name": "text", "source.as.number": "int",
  "akamai.policy_id": "text", "akamai.request_id": "text", "akamai.rule_data": "text", "akamai.rule_selectors": "text", "akamai.tls_fingerprint": "text",
  "kubernetes.resource": "text", "kubernetes.resource_name": "text",
  "trace.id": "text", "device.id": "text", "extra": "text",
};

export const ALIASES: Record<string, string> = {
  ip: "source.ip", status: "http.response.status_code", method: "http.request.method",
  ua: "user_agent.original", url: "url.decoded", path: "url.path",
  code: "ir.code.symbol", "code.method": "ir.code.method",
  attack: "ir.attack.type", "attack.rule": "ir.attack.rule", attacker: "ir.attacker",
  "anti_agentic.level": "log.level", cmd: "process.command_line", proctitle: "process.command_line",
};

export class KqlError extends Error {
  constructor(message: string, public position: number) {
    super(message);
  }
}

/** resolve a user-supplied field name (alias or real) to a whitelisted column, or undefined */
export function resolveField(name: string): string | undefined {
  const n = Object.hasOwn(ALIASES, name.toLowerCase()) ? ALIASES[name.toLowerCase()] : name;
  return Object.hasOwn(FIELDS, n) ? n : undefined;
}

/** Suggest the closest valid KQL fields when a user or LLM passes an unknown field name. */
export function suggestFields(raw: string, limit = 5): string[] {
  const needle = raw.trim().toLowerCase();
  if (!needle) return [];
  const tokens = needle.split(/[._-]+/).filter(Boolean);
  const prefix = tokens[0] ? `${tokens[0]}.` : "";
  const scored: { field: string; score: number }[] = [];
  for (const field of Object.keys(FIELDS)) {
    const fl = field.toLowerCase();
    const ftoks = fl.split(/[._-]+/).filter(Boolean);
    let score = 0;
    if (needle.endsWith(fl) || fl.endsWith(needle)) score += 4;
    if (prefix && fl.startsWith(prefix)) score += 1;
    for (const t of tokens) {
      if (ftoks.includes(t)) score += 3;
      else if (t.length >= 3 && fl.includes(t)) score += 1;
    }
    if (score > 0) scored.push({ field, score });
  }
  scored.sort((a, b) => b.score - a.score || a.field.length - b.field.length || a.field.localeCompare(b.field));
  return scored.slice(0, limit).map((x) => x.field);
}

export function unknownFieldMessage(raw: string): string {
  const hints = suggestFields(raw);
  return hints.length ? `unknown field "${raw}" (did you mean: ${hints.join(", ")}?)` : `unknown field "${raw}"`;
}

/** ISO date or date-time; no zone means UTC. Returns an ISO string or undefined. */
export function parseIso(v: string): string | undefined {
  const m = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?)?(Z|[+-]\d{2}:?\d{2})?$/.exec(v.trim());
  if (!m) return undefined;
  const s = v.trim().replace(" ", "T");
  const t = Date.parse(m[1] || !s.includes("T") ? s : s + "Z");
  return Number.isNaN(t) ? undefined : new Date(t).toISOString();
}

interface Tok { k: "(" | ")" | ":" | "op" | "word" | "str"; v: string; pos: number }

const MAX_LEN = 2000;
const MAX_DEPTH = 40;

function lex(src: string): Tok[] {
  const out: Tok[] = [];
  let i = 0;
  let valueMode = false; // right after ':' or a comparison, a word may contain ':' '<' '>'
  let group = 0; // paren depth inside a field group `field:( ... )`: every word there is a value (so ::1 or http://x stay one word)
  while (i < src.length) {
    const c = src[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === "(") { if (group || out[out.length - 1]?.k === ":") group++; out.push({ k: c, v: c, pos: i++ }); valueMode = false; continue; }
    if (c === ")") { if (group) group--; out.push({ k: c, v: c, pos: i++ }); valueMode = false; continue; }
    if (c === '"') {
      const start = i++;
      let s = "";
      while (i < src.length && src[i] !== '"') {
        if (src[i] === "\\" && (src[i + 1] === '"' || src[i + 1] === "\\")) { s += src[i + 1]; i += 2; } else s += src[i++];
      }
      if (i >= src.length) throw new KqlError("unterminated quote", start);
      i++;
      out.push({ k: "str", v: s, pos: start });
      valueMode = false;
      continue;
    }
    if (!valueMode && !group) {
      if (c === ":") { out.push({ k: ":", v: ":", pos: i++ }); valueMode = true; continue; }
      const op = /^(>=|<=|>|<)/.exec(src.slice(i, i + 2));
      if (op) { out.push({ k: "op", v: op[1], pos: i }); i += op[1].length; valueMode = true; continue; }
    }
    let j = i;
    while (j < src.length && !/[\s()"]/.test(src[j]) && (valueMode || group || !/[:<>]/.test(src[j]))) j++;
    out.push({ k: "word", v: src.slice(i, j), pos: i });
    i = j;
    valueMode = false;
  }
  return out;
}

type Node =
  | { t: "and" | "or"; l: Node; r: Node }
  | { t: "not"; x: Node }
  | { t: "field"; field: Tok; op: Tok; value: Tok }
  | { t: "bare"; value: Tok };

function parse(toks: Tok[]): Node | null {
  let i = 0;
  let depth = 0;
  // inside `field:( ... )`: values combined with and/or/not and parens, each one a field:value term
  let group: { field: Tok; op: Tok } | null = null;
  const peek = () => toks[i];
  const isKw = (t: Tok | undefined, kw: string) => t?.k === "word" && t.v.toLowerCase() === kw && toks[i + 1]?.k !== ":" && toks[i + 1]?.k !== "op";

  const or = (): Node => {
    let l = and();
    while (isKw(peek(), "or")) { i++; l = { t: "or", l, r: and() }; }
    return l;
  };
  const and = (): Node => {
    let l = not();
    for (;;) {
      const t = peek();
      if (isKw(t, "and")) i++;
      else if (!t || t.k === ")" || isKw(t, "or")) break;
      l = { t: "and", l, r: not() };
    }
    return l;
  };
  const not = (): Node => {
    if (isKw(peek(), "not")) { i++; return { t: "not", x: not() }; }
    return primary();
  };
  const primary = (): Node => {
    const t = toks[i++];
    if (!t) throw new KqlError("unexpected end of query", toks.length ? toks[toks.length - 1].pos + toks[toks.length - 1].v.length : 0);
    if (t.k === "(") {
      if (++depth > MAX_DEPTH) throw new KqlError("nesting too deep", t.pos);
      const e = or();
      if (peek()?.k !== ")") throw new KqlError("missing )", peek()?.pos ?? toks[toks.length - 1].pos + toks[toks.length - 1].v.length);
      i++;
      depth--;
      return e;
    }
    if (group && (t.k === "str" || t.k === "word")) {
      if (t.k === "word" && ["and", "or", "not"].includes(t.v.toLowerCase())) throw new KqlError(`unexpected ${t.v.toUpperCase()}`, t.pos);
      return { t: "field", field: group.field, op: group.op, value: t };
    }
    if (t.k === "str") return { t: "bare", value: t };
    if (t.k === "word") {
      const op = peek();
      if (["and", "or", "not"].includes(t.v.toLowerCase()) && op?.k !== ":" && op?.k !== "op") throw new KqlError(`unexpected ${t.v.toUpperCase()}`, t.pos);
      if (op && (op.k === ":" || op.k === "op")) {
        i++;
        if (op.k === ":" && peek()?.k === "(") {
          group = { field: t, op };
          const e = primary();
          group = null;
          return e;
        }
        const value = toks[i++];
        if (!value || (value.k !== "word" && value.k !== "str")) throw new KqlError(`expected a value after "${op.v}"`, value?.pos ?? op.pos + 1);
        return { t: "field", field: t, op, value };
      }
      return { t: "bare", value: t };
    }
    throw new KqlError(`unexpected "${t.v}"`, t.pos);
  };

  if (!toks.length) return null;
  const root = or();
  if (i < toks.length) throw new KqlError(`unexpected "${toks[i].v}"`, toks[i].pos);
  return root;
}

const likeEscape = (v: string) => v.replace(/[\\%_]/g, (m) => "\\" + m);
// unquoted values: * is a wildcard; quoted values are literal
const likePattern = (t: Tok) => (t.k === "str" ? likeEscape(t.v) : likeEscape(t.v).replace(/\*/g, "%"));
const LIKE = "ILIKE ? ESCAPE '\\'";

export function compileKql(src: string): { where: string; params: unknown[] } {
  if (src.length > MAX_LEN) throw new KqlError(`query too long (max ${MAX_LEN})`, MAX_LEN);
  const ast = parse(lex(src));
  if (!ast) return { where: "TRUE", params: [] };
  const params: unknown[] = [];

  const gen = (n: Node): string => {
    switch (n.t) {
      case "and": return `(${gen(n.l)} AND ${gen(n.r)})`;
      case "or": return `(${gen(n.l)} OR ${gen(n.r)})`;
      case "not": return `(NOT ${gen(n.x)})`;
      case "bare":
        params.push(`%${likePattern(n.value)}%`);
        return `COALESCE(message ${LIKE}, false)`;
      case "field": return term(n);
    }
  };

  // COALESCE(.., false): NULL columns never match, so NOT field:x also returns rows where the field is missing
  const term = (n: Extract<Node, { t: "field" }>): string => {
    const extraKey = /^extra\.([A-Za-z0-9_.-]{1,64})$/.exec(n.field.v)?.[1];
    const v = n.value;
    const bad = (m: string) => new KqlError(m, v.pos);
    if (extraKey) {
      if (n.op.k !== ":") throw bad(`${n.op.v} needs a numeric or timestamp field, ${n.field.v} is text`);
      const jsonPath = `$."${extraKey}"`;
      if (v.k === "word" && v.v === "*") {
        params.push(jsonPath);
        return `(json_extract_string("extra", ?) IS NOT NULL)`;
      }
      const wild = v.k === "word" && v.v.includes("*");
      if (wild) {
        params.push(jsonPath, likePattern(v));
        return `COALESCE(json_extract_string("extra", ?) ${LIKE}, false)`;
      }
      params.push(jsonPath, v.v);
      return `COALESCE(lower(json_extract_string("extra", ?)) = lower(?), false)`;
    }
    const name = resolveField(n.field.v);
    if (!name) throw new KqlError(unknownFieldMessage(n.field.v), n.field.pos);
    const type = FIELDS[name];
    const col = `"${name}"`;

    if (n.op.k === ":") {
      if (v.k === "word" && v.v === "*") return `(${col} IS NOT NULL)`;
      const wild = v.k === "word" && v.v.includes("*");
      if (type === "text") {
        if (wild) { params.push(likePattern(v)); return `COALESCE(${col} ${LIKE}, false)`; }
        params.push(v.v);
        return `COALESCE(lower(${col}) = lower(?), false)`;
      }
      if (type === "timestamp") throw bad("use a comparison (>=, <=, >, <) or :* on a timestamp field");
      if (wild || !/^-?\d+$/.test(v.v)) throw bad(`${name} needs a number`);
      params.push(v.v);
      return `COALESCE(${col} = CAST(? AS BIGINT), false)`;
    }
    if (type === "text") throw bad(`${n.op.v} needs a numeric or timestamp field, ${name} is text`);
    if (type === "timestamp") {
      const iso = parseIso(v.v);
      if (!iso) throw bad("expected an ISO date, e.g. 2026-01-01T00:00:00Z");
      params.push(iso);
      return `COALESCE(${col} ${n.op.v} CAST(? AS TIMESTAMPTZ), false)`;
    }
    if (!/^-?\d+$/.test(v.v)) throw bad(`${name} needs a number`);
    params.push(v.v);
    return `COALESCE(${col} ${n.op.v} CAST(? AS BIGINT), false)`;
  };

  return { where: gen(ast), params };
}
