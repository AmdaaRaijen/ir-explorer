"use client";
import Link from "next/link";
import { Fragment, type ReactNode } from "react";
import { CopyButton } from "./Bits";
import MermaidBlock from "./MermaidBlock";

export interface MdHeading {
  id: string;
  level: number;
  text: string;
}

const slugify = (s: string) =>
  s.toLowerCase().replace(/[`*_~[\]()]/g, "").replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "section";

/** Extract h1-h3 headings (ignoring fenced code blocks) with deterministic unique IDs matching <Markdown />. */
export function extractHeadings(content: string): MdHeading[] {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  const out: MdHeading[] = [];
  const seen = new Map<string, number>();
  let inFence = false;
  for (const line of lines) {
    if (/^```/.test(line.trim())) { inFence = !inFence; continue; }
    if (inFence) continue;
    const m = /^(#{1,3})\s+(.+)$/.exec(line);
    if (!m) continue;
    const text = m[2].trim().replace(/\*\*([^*]+)\*\*/g, "$1").replace(/`([^`]+)`/g, "$1");
    const base = slugify(text);
    const n = seen.get(base) ?? 0;
    seen.set(base, n + 1);
    out.push({ id: n === 0 ? base : `${base}-${n}`, level: m[1].length, text });
  }
  return out;
}

function withAgent(href: string, incidentId?: string, keepAgent = false) {
  if (!incidentId || !keepAgent) return href;
  const prefix = `/incidents/${incidentId}/discover`;
  if (href !== prefix && !href.startsWith(`${prefix}?`)) return href;
  const [path, qs] = href.split("?");
  const p = new URLSearchParams(qs ?? "");
  if (!p.has("agent")) p.set("agent", "1");
  return `${path}?${p.toString()}`;
}

const INTERNAL_HREF = /^\/incidents\/[a-z0-9-]+(?:\/[^\s]*)?$/i;

function autoLabel(href: string): string {
  const m = /^\/incidents\/[a-z0-9-]+\/(discover|events|source|reports)(?:\/([^?#]*))?/i.exec(href);
  if (!m) return href;
  const sec = m[1].toLowerCase();
  if (sec === "discover") return "Open in Discover ↗";
  if (sec === "events" && m[2]) return `Event ${m[2].slice(0, 12)} ↗`;
  if (sec === "source" && m[2]) {
    const seg = m[2].split("/").filter(Boolean).pop() ?? m[2];
    try { return `${decodeURIComponent(seg)} ↗`; } catch { return `${seg} ↗`; }
  }
  return href;
}

/** Safe inline Markdown parser: only allows internal /incidents/... links so attacker text in logs can never inject XSS or phishing URLs. */
function inline(text: string, incidentId?: string, keepAgent = false): ReactNode[] {
  const out: ReactNode[] = [];
  // Match explicit [label](href), backticks, and bare /incidents/... paths BEFORE *italics* so `*` inside KQL query strings is never mangled.
  const re = /(`[^`\n]+`|\[([^\]\n]+)\]\(((?:[^()\s\n]|\([^()\s\n]*\))+)\)|(?<![A-Za-z0-9_/])(\/incidents\/[a-z0-9-]+\/(?:discover|events|source|reports)(?:[^\s<>`"'()[\]]|\([^\s<>`"'()[\]]*\))*)|\*\*[^*\n]+\*\*|\*[^*\n]+\*)/gi;
  let last = 0;
  let m: RegExpExecArray | null;
  let k = 0;
  while ((m = re.exec(text)) !== null) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const tok = m[0];
    if (tok.startsWith("`")) {
      const inner = tok.slice(1, -1).trim();
      if (INTERNAL_HREF.test(inner) && /^\/incidents\/[a-z0-9-]+\/(?:discover|events|source|reports)/i.test(inner)) {
        out.push(<Link key={k++} href={withAgent(inner, incidentId, keepAgent)} title={inner}>{autoLabel(inner)}</Link>);
      } else {
        out.push(<code key={k++}>{tok.slice(1, -1)}</code>);
      }
    } else if (m[2] !== undefined && m[3] !== undefined) {
      const label = m[2];
      const href = m[3].trim();
      if (INTERNAL_HREF.test(href)) {
        out.push(<Link key={k++} href={withAgent(href, incidentId, keepAgent)}>{label}</Link>);
      } else {
        out.push(<span key={k++}>{label} ({href})</span>);
      }
    } else if (m[4] !== undefined) {
      let bare = m[4];
      let trail = "";
      while (bare.length > 1 && /[.,;:!?]$/.test(bare)) { trail = bare.slice(-1) + trail; bare = bare.slice(0, -1); }
      out.push(<Link key={k++} href={withAgent(bare, incidentId, keepAgent)} title={bare}>{autoLabel(bare)}</Link>);
      if (trail) out.push(trail);
    } else if (tok.startsWith("**")) {
      out.push(<strong key={k++}>{inline(tok.slice(2, -2), incidentId, keepAgent)}</strong>);
    } else if (tok.startsWith("*")) {
      out.push(<em key={k++}>{inline(tok.slice(1, -1), incidentId, keepAgent)}</em>);
    }
    last = m.index + tok.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

const splitRow = (line: string) => line.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map((c) => c.trim());
const isTableSep = (line: string) => /^\|?(?:\s*:?-{3,}:?\s*\|)+\s*:?-{3,}:?\s*\|?$/.test(line.trim());

export default function Markdown({ content, incidentId, keepAgent = false }: { content: string; incidentId?: string; keepAgent?: boolean }) {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  const blocks: ReactNode[] = [];
  const seenIds = new Map<string, number>();
  let i = 0;
  let k = 0;

  const headingId = (raw: string) => {
    const clean = raw.replace(/\*\*([^*]+)\*\*/g, "$1").replace(/`([^`]+)`/g, "$1");
    const base = slugify(clean);
    const n = seenIds.get(base) ?? 0;
    seenIds.set(base, n + 1);
    return n === 0 ? base : `${base}-${n}`;
  };

  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) { i++; continue; }

    // fenced code block (including mermaid diagrams)
    const fence = /^```([a-zA-Z0-9_-]*)\s*$/.exec(line.trim());
    if (fence) {
      const lang = fence[1].toLowerCase();
      const buf: string[] = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith("```")) { buf.push(lines[i]); i++; }
      if (i < lines.length) i++;
      const code = buf.join("\n");
      if (lang === "mermaid") {
        blocks.push(<MermaidBlock key={k++} code={code} />);
        continue;
      }
      blocks.push(
        <div key={k++} className="md-code">
          <div className="md-code-h">
            <span>{lang || "code"}</span>
            <CopyButton text={code} label="copy" />
          </div>
          <pre className="raw">{code}</pre>
        </div>,
      );
      continue;
    }

    // horizontal rule
    if (/^\s*(?:---+|___+|\*\*\*+)\s*$/.test(line)) {
      blocks.push(<hr key={k++} className="md-hr" />);
      i++;
      continue;
    }

    // headings
    const hm = /^(#{1,4})\s+(.+)$/.exec(line);
    if (hm) {
      const lvl = hm[1].length;
      const raw = hm[2].trim();
      const id = lvl <= 3 ? headingId(raw) : undefined;
      const body = inline(raw, incidentId, keepAgent);
      if (lvl === 1) blocks.push(<h1 key={k++} id={id} className="md-h1">{body}</h1>);
      else if (lvl === 2) blocks.push(<h2 key={k++} id={id} className="md-h2">{body}</h2>);
      else if (lvl === 3) blocks.push(<h3 key={k++} id={id} className="md-h3">{body}</h3>);
      else blocks.push(<h4 key={k++} className="md-h4">{body}</h4>);
      i++;
      continue;
    }

    // pipe table
    if (line.includes("|") && i + 1 < lines.length && isTableSep(lines[i + 1])) {
      const head = splitRow(line);
      i += 2;
      const bodyRows: string[][] = [];
      while (i < lines.length && lines[i].trim() && lines[i].includes("|")) {
        bodyRows.push(splitRow(lines[i]));
        i++;
      }
      blocks.push(
        <div key={k++} className="md-twrap">
          <table className="t md-t">
            <thead><tr>{head.map((c, j) => <th key={j}>{inline(c, incidentId, keepAgent)}</th>)}</tr></thead>
            <tbody>
              {bodyRows.map((r, ri) => (
                <tr key={ri}>{head.map((_, j) => <td key={j}>{inline(r[j] ?? "", incidentId, keepAgent)}</td>)}</tr>
              ))}
            </tbody>
          </table>
        </div>,
      );
      continue;
    }

    // blockquote
    if (/^\s*>\s?/.test(line)) {
      const qLines: string[] = [];
      while (i < lines.length && /^\s*>\s?/.test(lines[i])) {
        qLines.push(lines[i].replace(/^\s*>\s?/, ""));
        i++;
      }
      blocks.push(<blockquote key={k++} className="md-quote">{qLines.map((l, j) => <Fragment key={j}>{j > 0 && <br />}{inline(l, incidentId, keepAgent)}</Fragment>)}</blockquote>);
      continue;
    }

    // unordered list
    if (/^\s*[-*]\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*[-*]\s+/, ""));
        i++;
      }
      blocks.push(<ul key={k++} className="md-list">{items.map((it, j) => <li key={j}>{inline(it, incidentId, keepAgent)}</li>)}</ul>);
      continue;
    }

    // ordered list
    if (/^\s*\d+\.\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*\d+\.\s+/, ""));
        i++;
      }
      blocks.push(<ol key={k++} className="md-list">{items.map((it, j) => <li key={j}>{inline(it, incidentId, keepAgent)}</li>)}</ol>);
      continue;
    }

    // paragraph
    const pLines: string[] = [];
    while (
      i < lines.length &&
      lines[i].trim() &&
      !/^```/.test(lines[i].trim()) &&
      !/^#{1,4}\s/.test(lines[i]) &&
      !/^\s*[-*]\s+/.test(lines[i]) &&
      !/^\s*\d+\.\s+/.test(lines[i]) &&
      !/^\s*>\s?/.test(lines[i]) &&
      !(lines[i].includes("|") && i + 1 < lines.length && isTableSep(lines[i + 1]))
    ) {
      pLines.push(lines[i]);
      i++;
    }
    blocks.push(<p key={k++} className="md-p">{pLines.map((l, j) => <Fragment key={j}>{j > 0 && <br />}{inline(l, incidentId, keepAgent)}</Fragment>)}</p>);
  }

  return <div className="md">{blocks}</div>;
}
