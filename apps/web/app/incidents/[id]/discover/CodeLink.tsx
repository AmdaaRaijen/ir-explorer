"use client";
import type { EventRow } from "@ir/shared";
import Link from "next/link";
import { Badge } from "../../../components/Bits";
import { sourceUrl } from "../../../lib/links";

const KIND = { exact: "ok", route: "info", guess: "muted", missing: "warn" } as const;

/**
 * Where the resolver says this request went: `Basename.php:85` or `Class::method`, with the resolution method as a badge.
 * "missing" is amber AND spelled out, so colour is never the only signal. Links to the Source page at the line.
 */
export default function CodeLink({ row, incident }: { row: EventRow; incident: string }) {
  const method = row["ir.code.method"] as keyof typeof KIND | null;
  if (!method) return <span className="muted">-</span>;
  const symbol = row["ir.code.symbol"] as string | null;
  const line = row["ir.code.line"] as number | null;
  const path = row["ir.code.path"] as string | null;
  const mtime = row["ir.code.mtime"] as string | null;
  const ts = row["@timestamp"] as string | null;
  // the acquired code is the state at acquisition time, not at request time
  const changed = !!mtime && !!ts && Date.parse(mtime) > Date.parse(ts);
  const label = symbol?.includes("::") ? symbol : `${symbol ?? ""}${line ? `:${line}` : ""}`;
  const title = [path, line ? `line ${line}` : null, mtime ? `(modified ${mtime})` : null].filter(Boolean).join(" ");
  return (
    <span className="codecell" title={title || undefined}>
      <Badge kind={KIND[method]}>{method}</Badge>
      {changed && <span title={`File modified ${mtime}, after this request: the code shown may differ from the code that ran`}><Badge kind="warn">changed after</Badge></span>}
      {path ? <Link href={sourceUrl(incident, String(row.host_id), path, line)} onClick={(e) => e.stopPropagation()}>{label}</Link> : <span className="lbl">{label}</span>}
    </span>
  );
}
