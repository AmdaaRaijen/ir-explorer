// Zero-dependency Mermaid parser and layered SVG layout engine for IR Explorer (flowcharts + sequence diagrams).

export type FlowDir = "TD" | "TB" | "BT" | "LR" | "RL";
export type NodeShape = "rect" | "round" | "stadium" | "diamond" | "circle" | "cylinder" | "subroutine";
export type EdgeStyle = "solid" | "dashed" | "thick";

export interface FlowNode {
  id: string;
  label: string;
  lines: string[];
  shape: NodeShape;
  order: number;
  x: number;
  y: number;
  w: number;
  h: number;
  layer: number;
  isEntry: boolean;
}

export interface FlowEdge {
  from: string;
  to: string;
  label?: string;
  style: EdgeStyle;
  arrow: boolean;
  path: string;
  labelX?: number;
  labelY?: number;
}

export interface FlowSubgraph {
  id: string;
  title: string;
  nodes: string[];
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface FlowchartLayout {
  kind: "flowchart";
  dir: FlowDir;
  width: number;
  height: number;
  nodes: FlowNode[];
  edges: FlowEdge[];
  subgraphs: FlowSubgraph[];
}

export interface SeqParticipant {
  id: string;
  label: string;
  x: number;
  w: number;
}

export interface SeqMessage {
  from: string;
  to: string;
  text: string;
  dashed: boolean;
  y: number;
  x1: number;
  x2: number;
}

export interface SequenceLayout {
  kind: "sequence";
  width: number;
  height: number;
  participants: SeqParticipant[];
  messages: SeqMessage[];
  lifelineTop: number;
  lifelineBottom: number;
}

export type MermaidLayout = FlowchartLayout | SequenceLayout;

/** Decode escaped quotes/backslashes, convert <br> tags to newlines, strip remaining HTML tags, and wrap long lines. */
function formatLabel(raw: string, maxChars = 34): { label: string; lines: string[] } {
  const clean = raw
    .trim()
    .replace(/^"(.*)"$/s, "$1")
    .replace(/\\"/g, '"')
    .replace(/\\\\/g, "\\")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/\\n/g, "\n")
    .replace(/<[^>]+>/g, "");

  const lines: string[] = [];
  for (const seg of clean.split("\n")) {
    const t = seg.trim();
    if (!t) continue;
    if (t.length <= maxChars) {
      lines.push(t);
      continue;
    }
    let cur = "";
    for (const word of t.split(/\s+/)) {
      if (!cur) {
        if (word.length > maxChars) {
          for (let i = 0; i < word.length; i += maxChars) lines.push(word.slice(i, i + maxChars));
        } else {
          cur = word;
        }
      } else if (cur.length + 1 + word.length <= maxChars) {
        cur += " " + word;
      } else {
        lines.push(cur);
        if (word.length > maxChars) {
          for (let i = 0; i < word.length; i += maxChars) lines.push(word.slice(i, i + maxChars));
          cur = "";
        } else {
          cur = word;
        }
      }
    }
    if (cur) lines.push(cur);
  }
  const finalLines = lines.length ? lines : [clean || " "];
  return { label: clean, lines: finalLines };
}

/** Join physical lines that have unclosed double quotes or unclosed brackets, and split by `;` outside quotes. */
function tokenizeStatements(body: string): string[] {
  const joined: string[] = [];
  let buf = "";
  let inQuote = false;

  for (const rawLine of body.replace(/\r\n/g, "\n").split("\n")) {
    const stripped = rawLine.replace(/%%.*$/, "");
    if (!stripped.trim() && !inQuote) continue;
    buf = buf ? `${buf}\n${stripped}` : stripped;
    for (let i = 0; i < stripped.length; i++) {
      if (stripped[i] === "\\" && inQuote) { i++; continue; }
      if (stripped[i] === '"') inQuote = !inQuote;
    }
    if (!inQuote) {
      joined.push(buf.trim());
      buf = "";
    }
  }
  if (buf.trim()) joined.push(buf.trim());

  const out: string[] = [];
  for (const line of joined) {
    let cur = "";
    let q = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === "\\" && q && i + 1 < line.length) { cur += ch + line[++i]; continue; }
      if (ch === '"') q = !q;
      if (ch === ";" && !q) {
        if (cur.trim()) out.push(cur.trim());
        cur = "";
      } else {
        cur += ch;
      }
    }
    if (cur.trim()) out.push(cur.trim());
  }
  return out;
}

interface ParsedNodeRef {
  id: string;
  label?: string;
  shape?: NodeShape;
}

const SHAPE_PAIRS: [string, string, NodeShape][] = [
  ["([", "])", "stadium"],
  ["[(", ")]", "cylinder"],
  ["[[", "]]", "subroutine"],
  ["((", "))", "circle"],
  ["[", "]", "rect"],
  ["(", ")", "round"],
  ["{", "}", "diamond"],
];

/** Parse a single node token like `A["Label"]`, `B(Text)`, `C{Check}`, or bare `D`. */
function parseNodeToken(raw: string): ParsedNodeRef | null {
  const s = raw.trim().replace(/:::[\w-]+$/, "").trim();
  if (!s) return null;
  const idM = /^([A-Za-z0-9_.-]+)(.*)$/s.exec(s);
  if (!idM) return null;
  const id = idM[1];
  const rest = idM[2].trim();
  if (!rest) return { id };
  for (const [open, close, shape] of SHAPE_PAIRS) {
    if (rest.startsWith(open) && rest.endsWith(close) && rest.length >= open.length + close.length) {
      const inner = rest.slice(open.length, rest.length - close.length);
      return { id, label: inner, shape };
    }
  }
  return { id };
}

interface RawEdgeToken {
  style: EdgeStyle;
  arrow: boolean;
  label?: string;
  start: number;
  end: number;
}

/** Find all Mermaid edge connectors in a statement while ignoring text inside quotes and node shape brackets. */
function findEdgesInStatement(stmt: string): RawEdgeToken[] {
  const edges: RawEdgeToken[] = [];
  let inQuote = false;
  let sq = 0;
  let par = 0;
  let cur = 0;

  const tryMatchEdge = (pos: number): RawEdgeToken | null => {
    const sub = stmt.slice(pos);
    // Pattern 1: -->|label| or -.->|label| or ==>|label| or ---|label|
    let m = /^(-\.->|==+>|--+>|<--+>|-\.-|==+|---+)(?:\|([^|]*)\|)?/.exec(sub);
    if (m) {
      const op = m[1];
      const style: EdgeStyle = op.includes(".") ? "dashed" : op.startsWith("=") ? "thick" : "solid";
      const arrow = op.includes(">");
      return { style, arrow, label: m[2]?.trim() || undefined, start: pos, end: pos + m[0].length };
    }
    // Pattern 2: -- text --> or -. text .-> or == text ==> or -- text ---
    m = /^(--\s+([^-\n]+?)\s+--+>|-\.\s+([^\n]+?)\s+\.->|==\s+([^=\n]+?)\s+==+>|(--)\s+([^-\n]+?)\s+---+)/.exec(sub);
    if (m) {
      const full = m[0];
      const style: EdgeStyle = full.startsWith("-.") ? "dashed" : full.startsWith("=") ? "thick" : "solid";
      const arrow = full.includes(">");
      const label = (m[2] ?? m[3] ?? m[4] ?? m[6] ?? "").trim().replace(/^"(.*)"$/, "$1");
      return { style, arrow, label: label || undefined, start: pos, end: pos + full.length };
    }
    return null;
  };

  for (let i = 0; i < stmt.length; i++) {
    const ch = stmt[i];
    if (ch === "\\" && inQuote) { i++; continue; }
    if (ch === '"') { inQuote = !inQuote; continue; }
    if (inQuote) continue;
    if (ch === "[") { sq++; continue; }
    if (ch === "]" && sq > 0) { sq--; continue; }
    if (ch === "(") { par++; continue; }
    if (ch === ")" && par > 0) { par--; continue; }
    if (ch === "{") { cur++; continue; }
    if (ch === "}" && cur > 0) { cur--; continue; }
    if (sq === 0 && par === 0 && cur === 0 && (ch === "-" || ch === "=" || ch === "<")) {
      const hit = tryMatchEdge(i);
      if (hit) {
        edges.push(hit);
        i = hit.end - 1;
      }
    }
  }
  return edges;
}

/** Split `A & B` outside quotes/brackets into individual node refs. */
function splitAmpersand(seg: string): string[] {
  const parts: string[] = [];
  let cur = "";
  let inQuote = false;
  let depth = 0;
  for (let i = 0; i < seg.length; i++) {
    const ch = seg[i];
    if (ch === "\\" && inQuote && i + 1 < seg.length) { cur += ch + seg[++i]; continue; }
    if (ch === '"') inQuote = !inQuote;
    if (!inQuote) {
      if (ch === "[" || ch === "(" || ch === "{") depth++;
      else if ((ch === "]" || ch === ")" || ch === "}") && depth > 0) depth--;
      else if (ch === "&" && depth === 0) {
        if (cur.trim()) parts.push(cur.trim());
        cur = "";
        continue;
      }
    }
    cur += ch;
  }
  if (cur.trim()) parts.push(cur.trim());
  return parts;
}

function parseFlowchart(dir: FlowDir, body: string): FlowchartLayout | null {
  const stmts = tokenizeStatements(body);
  const nodeMap = new Map<string, { id: string; label: string; lines: string[]; shape: NodeShape; order: number }>();
  const rawEdges: { from: string; to: string; label?: string; style: EdgeStyle; arrow: boolean }[] = [];
  const subgraphs: { id: string; title: string; nodes: Set<string> }[] = [];
  const sgStack: { id: string; title: string; nodes: Set<string> }[] = [];

  const upsert = (ref: ParsedNodeRef) => {
    const existing = nodeMap.get(ref.id);
    if (!existing) {
      const fmt = formatLabel(ref.label ?? ref.id);
      nodeMap.set(ref.id, { id: ref.id, label: fmt.label, lines: fmt.lines, shape: ref.shape ?? "rect", order: nodeMap.size });
    } else if (ref.label !== undefined) {
      const fmt = formatLabel(ref.label);
      existing.label = fmt.label;
      existing.lines = fmt.lines;
      if (ref.shape) existing.shape = ref.shape;
    }
    for (const sg of sgStack) sg.nodes.add(ref.id);
  };

  for (const stmt of stmts) {
    if (/^(?:classDef|class|style|linkStyle|click|direction)\b/i.test(stmt)) continue;
    if (/^end$/i.test(stmt)) { sgStack.pop(); continue; }
    const sgM = /^subgraph\s+(.+)$/i.exec(stmt);
    if (sgM) {
      const rest = sgM[1].trim();
      const idTitle = /^([A-Za-z0-9_.-]+)\s*\[(.*)\]$/.exec(rest);
      const id = idTitle ? idTitle[1] : `sg_${subgraphs.length + 1}`;
      const title = (idTitle ? idTitle[2] : rest).trim().replace(/^"(.*)"$/, "$1");
      const sg = { id, title, nodes: new Set<string>() };
      subgraphs.push(sg);
      sgStack.push(sg);
      continue;
    }

    const found = findEdgesInStatement(stmt);
    if (!found.length) {
      for (const part of splitAmpersand(stmt)) {
        const ref = parseNodeToken(part);
        if (ref) upsert(ref);
      }
      continue;
    }

    const segments: string[] = [];
    let pos = 0;
    for (const e of found) {
      segments.push(stmt.slice(pos, e.start));
      pos = e.end;
    }
    segments.push(stmt.slice(pos));

    const groups = segments.map((seg) => splitAmpersand(seg).map(parseNodeToken).filter((r): r is ParsedNodeRef => !!r));
    for (const g of groups) for (const r of g) upsert(r);
    for (let i = 0; i < found.length; i++) {
      const e = found[i];
      for (const a of groups[i]) {
        for (const b of groups[i + 1]) {
          rawEdges.push({ from: a.id, to: b.id, label: e.label, style: e.style, arrow: e.arrow });
        }
      }
    }
  }

  if (!nodeMap.size) return null;

  // Measure nodes
  const nodes = new Map<string, FlowNode>();
  for (const n of nodeMap.values()) {
    const maxLen = Math.max(...n.lines.map((l) => l.length), 4);
    const padX = n.shape === "diamond" ? 44 : n.shape === "circle" ? 32 : 28;
    const padY = n.shape === "diamond" ? 28 : n.shape === "cylinder" ? 28 : 20;
    const w = Math.min(276, Math.max(116, Math.round(maxLen * 7.1 + padX)));
    const h = Math.max(42, n.lines.length * 17 + padY);
    nodes.set(n.id, { ...n, x: 0, y: 0, w, h, layer: 0, isEntry: false });
  }

  // Adjacency + cycle-safe longest-path layer assignment
  const outAdj = new Map<string, string[]>();
  const inDeg = new Map<string, number>();
  for (const id of nodes.keys()) { outAdj.set(id, []); inDeg.set(id, 0); }
  for (const e of rawEdges) {
    if (e.from === e.to) continue;
    outAdj.get(e.from)!.push(e.to);
    inDeg.set(e.to, (inDeg.get(e.to) ?? 0) + 1);
  }
  for (const [id, d] of inDeg) if (d === 0) nodes.get(id)!.isEntry = true;

  // Break cycles via DFS to get a clean DAG for ranking
  const dagOut = new Map<string, string[]>();
  const dagIn = new Map<string, string[]>();
  for (const id of nodes.keys()) { dagOut.set(id, []); dagIn.set(id, []); }
  const color = new Map<string, 0 | 1 | 2>();
  const dfs = (u: string) => {
    color.set(u, 1);
    for (const v of outAdj.get(u) ?? []) {
      const c = color.get(v) ?? 0;
      if (c === 1) continue; // back-edge skipped for ranking
      dagOut.get(u)!.push(v);
      dagIn.get(v)!.push(u);
      if (c === 0) dfs(v);
    }
    color.set(u, 2);
  };
  const orderedIds = [...nodes.values()].sort((a, b) => Number(b.isEntry) - Number(a.isEntry) || a.order - b.order).map((n) => n.id);
  for (const id of orderedIds) if ((color.get(id) ?? 0) === 0) dfs(id);

  // Kahn topological longest-path ranking
  const remIn = new Map<string, number>();
  const q: string[] = [];
  for (const id of orderedIds) {
    const d = dagIn.get(id)!.length;
    remIn.set(id, d);
    if (d === 0) q.push(id);
  }
  const rank = new Map<string, number>();
  for (const id of orderedIds) rank.set(id, 0);
  while (q.length) {
    const u = q.shift()!;
    const ru = rank.get(u)!;
    for (const v of dagOut.get(u)!) {
      if (ru + 1 > rank.get(v)!) rank.set(v, ru + 1);
      const next = remIn.get(v)! - 1;
      remIn.set(v, next);
      if (next === 0) q.push(v);
    }
  }
  // Pull standalone entry nodes closer to their shallowest child (e.g. A2 --> C where C is at layer 2 -> A2 moves to layer 1)
  for (const id of orderedIds) {
    const outs = dagOut.get(id)!;
    if (dagIn.get(id)!.length === 0 && outs.length > 0) {
      const minChild = Math.min(...outs.map((v) => rank.get(v)!));
      if (minChild > 1) rank.set(id, minChild - 1);
    }
  }
  for (const [id, r] of rank) nodes.get(id)!.layer = r;

  // Group into layers + barycenter crossing minimization
  const maxLayer = Math.max(...rank.values(), 0);
  const layers: FlowNode[][] = Array.from({ length: maxLayer + 1 }, () => []);
  for (const n of nodes.values()) layers[n.layer].push(n);
  for (const l of layers) l.sort((a, b) => a.order - b.order);

  const posInLayer = new Map<string, number>();
  const refreshPos = () => { for (const l of layers) l.forEach((n, idx) => posInLayer.set(n.id, idx)); };
  refreshPos();
  for (let sweep = 0; sweep < 4; sweep++) {
    for (let li = 1; li < layers.length; li++) {
      layers[li].sort((a, b) => {
        const ba = avgPos(dagIn.get(a.id)!, posInLayer, a.order);
        const bb = avgPos(dagIn.get(b.id)!, posInLayer, b.order);
        return ba - bb || a.order - b.order;
      });
      refreshPos();
    }
    for (let li = layers.length - 2; li >= 0; li--) {
      layers[li].sort((a, b) => {
        const ba = avgPos(dagOut.get(a.id)!, posInLayer, a.order);
        const bb = avgPos(dagOut.get(b.id)!, posInLayer, b.order);
        return ba - bb || a.order - b.order;
      });
      refreshPos();
    }
  }

  // Assign x, y coordinates
  const isHoriz = dir === "LR" || dir === "RL";
  const reverse = dir === "BT" || dir === "RL";
  const orderedLayers = reverse ? [...layers].reverse() : layers;
  const PAD = 28;
  const GAP_CROSS = isHoriz ? 26 : 30;
  const GAP_MAIN = isHoriz ? 68 : 54;

  let width = 0;
  let height = 0;

  if (!isHoriz) {
    const rowWidths = orderedLayers.map((l) => l.reduce((s, n) => s + n.w, 0) + Math.max(0, l.length - 1) * GAP_CROSS);
    const maxW = Math.max(...rowWidths, 200);
    let y = PAD;
    orderedLayers.forEach((l, li) => {
      const rowH = Math.max(...l.map((n) => n.h), 42);
      let x = PAD + (maxW - rowWidths[li]) / 2;
      for (const n of l) {
        n.x = Math.round(x);
        n.y = Math.round(y + (rowH - n.h) / 2);
        x += n.w + GAP_CROSS;
      }
      y += rowH + GAP_MAIN;
    });
    width = Math.round(maxW + PAD * 2);
    height = Math.round(y - GAP_MAIN + PAD);
  } else {
    const colHeights = orderedLayers.map((l) => l.reduce((s, n) => s + n.h, 0) + Math.max(0, l.length - 1) * GAP_CROSS);
    const maxH = Math.max(...colHeights, 160);
    let x = PAD;
    orderedLayers.forEach((l, li) => {
      const colW = Math.max(...l.map((n) => n.w), 120);
      let y = PAD + (maxH - colHeights[li]) / 2;
      for (const n of l) {
        n.x = Math.round(x + (colW - n.w) / 2);
        n.y = Math.round(y);
        y += n.h + GAP_CROSS;
      }
      x += colW + GAP_MAIN;
    });
    width = Math.round(x - GAP_MAIN + PAD);
    height = Math.round(maxH + PAD * 2);
  }

  // Compute subgraph bounding boxes
  const sgOut: FlowSubgraph[] = [];
  for (const sg of subgraphs) {
    const members = [...sg.nodes].map((id) => nodes.get(id)).filter((n): n is FlowNode => !!n);
    if (!members.length) continue;
    const minX = Math.min(...members.map((n) => n.x)) - 14;
    const minY = Math.min(...members.map((n) => n.y)) - 30;
    const maxX = Math.max(...members.map((n) => n.x + n.w)) + 14;
    const maxY = Math.max(...members.map((n) => n.y + n.h)) + 14;
    sgOut.push({ id: sg.id, title: sg.title, nodes: [...sg.nodes], x: minX, y: minY, w: maxX - minX, h: maxY - minY });
  }
  // Shift everything right/down if any subgraph box went negative
  const minAllX = Math.min(0, ...sgOut.map((s) => s.x - 10));
  const minAllY = Math.min(0, ...sgOut.map((s) => s.y - 10));
  if (minAllX < 0 || minAllY < 0) {
    const dx = Math.max(0, -minAllX);
    const dy = Math.max(0, -minAllY);
    for (const n of nodes.values()) { n.x += dx; n.y += dy; }
    for (const s of sgOut) { s.x += dx; s.y += dy; }
    width += dx * 2;
    height += dy * 2;
  }

  // Route edges smoothly with cubic Bézier curves
  const allNodes = [...nodes.values()];
  const edges: FlowEdge[] = [];
  for (const e of rawEdges) {
    const a = nodes.get(e.from);
    const b = nodes.get(e.to);
    if (!a || !b) continue;
    const routed = routeEdge(a, b, isHoriz, allNodes);
    edges.push({
      from: e.from,
      to: e.to,
      label: e.label,
      style: e.style,
      arrow: e.arrow,
      ...routed,
    });
  }

  return { kind: "flowchart", dir, width, height, nodes: allNodes, edges, subgraphs: sgOut };
}

function avgPos(ids: string[], pos: Map<string, number>, fallback: number): number {
  if (!ids.length) return fallback;
  let sum = 0;
  for (const id of ids) sum += pos.get(id) ?? fallback;
  return sum / ids.length;
}

function routeEdge(a: FlowNode, b: FlowNode, isHoriz: boolean, allNodes: FlowNode[]): { path: string; labelX: number; labelY: number } {
  if (a.id === b.id) {
    const sx = a.x + a.w;
    const sy = a.y + a.h * 0.3;
    const ty = a.y + a.h * 0.7;
    return {
      path: `M ${sx} ${sy} C ${sx + 38} ${sy - 14}, ${sx + 38} ${ty + 14}, ${sx} ${ty}`,
      labelX: sx + 34,
      labelY: (sy + ty) / 2,
    };
  }

  if (!isHoriz) {
    const down = b.y >= a.y + a.h - 4;
    const sameRow = Math.abs(a.y - b.y) < Math.max(a.h, b.h) * 0.6;
    if (sameRow) {
      const goRight = b.x >= a.x;
      const sx = goRight ? a.x + a.w : a.x;
      const sy = a.y + a.h / 2;
      const tx = goRight ? b.x : b.x + b.w;
      const ty = b.y + b.h / 2;
      const mx = (sx + tx) / 2;
      return { path: `M ${sx} ${sy} C ${mx} ${sy}, ${mx} ${ty}, ${tx} ${ty}`, labelX: mx, labelY: sy - 10 };
    }
    const sx = a.x + a.w / 2;
    const sy = down ? a.y + a.h : a.y;
    const tx = b.x + b.w / 2;
    const ty = down ? b.y : b.y + b.h;
    const dy = ty - sy;
    // Detect if any intermediate node sits directly on the vertical line between a and b; curve gently around it
    const minY = Math.min(sy, ty) + 4;
    const maxY = Math.max(sy, ty) - 4;
    const midX = (sx + tx) / 2;
    const blocker = allNodes.find((n) => n.id !== a.id && n.id !== b.id && n.y < maxY && n.y + n.h > minY && n.x - 6 < midX && n.x + n.w + 6 > midX);
    if (blocker) {
      const goLeft = midX < blocker.x + blocker.w / 2;
      const bendX = goLeft ? blocker.x - 24 : blocker.x + blocker.w + 24;
      return {
        path: `M ${sx} ${sy} C ${bendX} ${sy + dy * 0.25}, ${bendX} ${ty - dy * 0.25}, ${tx} ${ty}`,
        labelX: (sx + tx) * 0.125 + bendX * 0.75,
        labelY: (sy + ty) / 2,
      };
    }
    const c1y = sy + dy * 0.48;
    const c2y = ty - dy * 0.48;
    return {
      path: `M ${sx} ${sy} C ${sx} ${c1y}, ${tx} ${c2y}, ${tx} ${ty}`,
      labelX: (sx + tx) / 2,
      labelY: (sy + ty) / 2,
    };
  } else {
    const right = b.x >= a.x + a.w - 4;
    const sx = right ? a.x + a.w : a.x;
    const sy = a.y + a.h / 2;
    const tx = right ? b.x : b.x + b.w;
    const ty = b.y + b.h / 2;
    const dx = tx - sx;
    const c1x = sx + dx * 0.48;
    const c2x = tx - dx * 0.48;
    return {
      path: `M ${sx} ${sy} C ${c1x} ${sy}, ${c2x} ${ty}, ${tx} ${ty}`,
      labelX: (sx + tx) / 2,
      labelY: (sy + ty) / 2 - 8,
    };
  }
}

function parseSequence(body: string): SequenceLayout | null {
  const pMap = new Map<string, string>();
  const msgs: { from: string; to: string; text: string; dashed: boolean }[] = [];

  for (const rawLine of body.replace(/\r\n/g, "\n").split("\n")) {
    const line = rawLine.replace(/%%.*$/, "").trim();
    if (!line) continue;
    const pm = /^(?:participant|actor)\s+([A-Za-z0-9_.-]+)(?:\s+as\s+(.+))?$/i.exec(line);
    if (pm) {
      pMap.set(pm[1], (pm[2] ?? pm[1]).trim());
      continue;
    }
    const mm = /^([A-Za-z0-9_.-]+?)\s*(-->>|-->|->>|->)\s*([A-Za-z0-9_.-]+)\s*:\s*(.*)$/.exec(line);
    if (mm) {
      const from = mm[1];
      const dashed = mm[2].startsWith("--");
      const to = mm[3];
      const text = mm[4].trim();
      if (!pMap.has(from)) pMap.set(from, from);
      if (!pMap.has(to)) pMap.set(to, to);
      msgs.push({ from, to, text, dashed });
    }
  }
  if (!pMap.size || !msgs.length) return null;

  const PAD = 24;
  const GAP = 160;
  const participants: SeqParticipant[] = [];
  let x = PAD;
  for (const [id, label] of pMap) {
    const w = Math.max(100, Math.min(200, label.length * 7.5 + 28));
    participants.push({ id, label, x, w });
    x += Math.max(w + 40, GAP);
  }
  const cx = new Map(participants.map((p) => [p.id, p.x + p.w / 2]));
  const lifelineTop = 58;
  const messages: SeqMessage[] = msgs.map((m, i) => ({
    ...m,
    y: lifelineTop + 34 + i * 44,
    x1: cx.get(m.from)!,
    x2: cx.get(m.to)!,
  }));
  const lifelineBottom = lifelineTop + 34 + msgs.length * 44 + 16;
  const last = participants[participants.length - 1];
  return { kind: "sequence", width: Math.round(last.x + last.w + PAD), height: lifelineBottom + 20, participants, messages, lifelineTop, lifelineBottom };
}

/** Parse and lay out a Mermaid `flowchart` / `graph` / `sequenceDiagram` block; returns null if unsupported or empty. */
export function parseMermaid(src: string): MermaidLayout | null {
  const clean = src.replace(/^\uFEFF/, "").trim();
  if (!clean) return null;
  const lines = clean.replace(/\r\n/g, "\n").split("\n");
  let firstIdx = 0;
  while (firstIdx < lines.length && (!lines[firstIdx].trim() || lines[firstIdx].trim().startsWith("%%"))) firstIdx++;
  if (firstIdx >= lines.length) return null;

  const header = lines[firstIdx].trim();
  const body = lines.slice(firstIdx + 1).join("\n");

  const fm = /^(?:flowchart|graph)(?:\s+(TD|TB|BT|LR|RL))?\b/i.exec(header);
  if (fm) {
    const dir = (fm[1]?.toUpperCase() as FlowDir | undefined) ?? "TD";
    return parseFlowchart(dir, body);
  }
  if (/^sequenceDiagram\b/i.test(header)) {
    return parseSequence(body);
  }
  return null;
}
