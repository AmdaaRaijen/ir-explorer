"use client";
import type { ContextResult, EventRow } from "@ir/shared";
import { base64Decode, hexDecode, urlDecode } from "@ir/shared";
import { useEffect, useRef, useState } from "react";
import { CopyButton, Skeleton } from "../../../components/Bits";
import Icon from "../../../components/Icon";
import { api } from "../../../lib/api";
import CodeLink from "./CodeLink";
import { fmtTime, hasTerm, isInternal, toggleTerm, tzName } from "./util";

type Detail = EventRow & { host: { hostname: string } | null; file: { path: string } | null };
type Tab = "Fields" | "Context" | "Raw" | "Decode";
/** Discover's table columns and query, so a field can be toggled as a column or as a filter (absent on the permalink page) */
export type DetailActions = { cols: string[]; toggleCol: (field: string) => void; q: string; setQ: (q: string) => void };
const TABS: Tab[] = ["Fields", "Context", "Raw", "Decode"];

// Every value below comes from a log and is hostile: it is only ever rendered as React text nodes (never as HTML).

function KV({ k, v, tz, act }: { k: string; v: string | number; tz: string; act?: DetailActions }) {
  const s = String(v);
  // @timestamp is always the first column, and an exact instant is no useful filter
  const col = act && k !== "@timestamp" && act.cols.includes(k);
  const filt = act && k !== "@timestamp" && hasTerm(act.q, k, s);
  const excl = act && k !== "@timestamp" && hasTerm(act.q, k, s, true);
  return (
    <div className="kvrow">
      <span className="acts">
        {act && k !== "@timestamp" && <>
          <button type="button" className="btn sm icon ghost" aria-pressed={filt} title={filt ? "Remove this filter" : `Filter for ${k}: this value`}
            aria-label={`${filt ? "Remove filter" : "Filter for"} ${k}`} onClick={() => act.setQ(toggleTerm(act.q, k, s))}><Icon name="filter" size={12} /></button>
          <button type="button" className="btn sm icon ghost" aria-pressed={excl} title={excl ? "Remove this exclusion" : `Filter out ${k}: this value`}
            aria-label={`${excl ? "Remove exclusion" : "Filter out"} ${k}`} onClick={() => act.setQ(toggleTerm(act.q, k, s, true))}><Icon name="minus" size={12} /></button>
          <button type="button" className="btn sm icon ghost" aria-pressed={col} title={col ? "Remove column" : "Show as column"}
            aria-label={`${col ? "Remove" : "Add"} column ${k}`} onClick={() => act.toggleCol(k)}><Icon name="columns" size={12} /></button>
        </>}
      </span>
      <div className="k">{k}</div>
      <div className="v">{k === "@timestamp" ? `${s}  (${fmtTime(s, tz)} ${tzName(tz)})` : s}</div>
      <span className="cp"><CopyButton text={s} /></span>
    </div>
  );
}

function DecodeTools({ detail }: { detail: Detail }) {
  const [text, setText] = useState("");
  const [out, setOut] = useState<{ ok: boolean; s: string } | null>(null);
  const run = (fn: (s: string) => string) => {
    try {
      setOut({ ok: true, s: fn(text) });
    } catch (e) {
      setOut({ ok: false, s: (e as Error).message });
    }
  };
  const fields = Object.entries(detail).filter(([k, v]) => typeof v === "string" && v !== "" && k !== "id" && !k.endsWith("_id"));
  return (
    <div>
      <div className="row" style={{ marginBottom: 6 }}>
        <select className="select" value="" aria-label="Load a field value" onChange={(e) => setText(String(detail[e.target.value] ?? ""))}>
          <option value="">Load a field value...</option>
          {fields.map(([k]) => <option key={k} value={k}>{k}</option>)}
        </select>
        {/* mouse down would clear the selection before click reads it */}
        <button className="btn" onMouseDown={(e) => e.preventDefault()} onClick={() => setText(window.getSelection()?.toString() ?? "")}>Use selected text</button>
      </div>
      <textarea className="input mono" value={text} onChange={(e) => setText(e.target.value)} rows={3} style={{ width: "100%" }} placeholder="Text to decode" aria-label="Text to decode" />
      <div className="row" style={{ margin: "6px 0" }}>
        <button className="btn" onClick={() => run(urlDecode)}>URL decode</button>
        <button className="btn" onClick={() => run(base64Decode)}>Base64 decode</button>
        <button className="btn" onClick={() => run(hexDecode)}>Hex decode</button>
        {out?.ok && <CopyButton text={out.s} label="copy result" />}
      </div>
      {out && (out.ok ? <pre className="raw">{out.s}</pre> : <div className="err-text" role="alert">Error: {out.s}</div>)}
    </div>
  );
}

export default function EventDetail({ incident, id, tz, act, at }: {
  incident: string; id: string; tz: string; act?: DetailActions;
  /** the row's file_id + line_no when known (Discover): lets the api find the event without scanning every id */
  at?: { file: string; line: number };
}) {
  const [d, setD] = useState<Detail | null>(null);
  const [ctx, setCtx] = useState<ContextResult | null>(null);
  const [err, setErr] = useState("");
  const [tab, setTab] = useState<Tab>("Fields");
  const box = useRef<HTMLDivElement>(null);
  const cur = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const base = `/api/incidents/${incident}/events/${id}`;
    const hint = at ? `file=${encodeURIComponent(at.file)}&line=${at.line}` : "";
    api<Detail>(`${base}?${hint}`).then((r) => (r.ok ? setD(r.data) : setErr(r.err.error)));
    api<ContextResult>(`${base}/context?before=20&after=20&${hint}`).then((r) => r.ok && setCtx(r.data));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [incident, id]);

  useEffect(() => {
    if (tab === "Context" && box.current && cur.current) box.current.scrollTop = cur.current.offsetTop - box.current.clientHeight / 2;
  }, [tab, ctx]);

  if (err) return <div className="detail err-text">{err}</div>;
  if (!d) return <div className="detail"><Skeleton rows={4} /></div>;
  const main: [string, string | number][] = [];
  for (const [k, v] of Object.entries(d)) {
    if (v === null || isInternal(k) || k === "message" || k === "host" || k === "file") continue;
    if (k === "extra" && typeof v === "string") {
      try {
        const obj = JSON.parse(v);
        if (obj && typeof obj === "object" && !Array.isArray(obj)) {
          for (const [ek, ev] of Object.entries(obj)) {
            if (ev !== null && ev !== undefined && ev !== "") main.push([`extra.${ek}`, String(ev)]);
          }
          continue;
        }
      } catch { /* fall back to raw extra */ }
    }
    main.push([k, v as string | number]);
  }
  const internal = Object.entries(d).filter(([k, v]) => v !== null && isInternal(k));

  return (
    <div className="detail" onClick={(e) => e.stopPropagation()}>
      <div className="where">
        <Icon name="server" /><b className="mono" style={{ color: "var(--text)" }}>{d.host?.hostname ?? "?"}</b>
        <Icon name="file" /><span className="mono">{d.file?.path ?? "?"}</span>
        <span>line <span className="mono" style={{ color: "var(--text)" }}>{d.line_no}</span></span>
        <span className="spacer" />
        <a className="btn sm ghost" href={`/incidents/${incident}/events/${id}${tz ? `?tz=${encodeURIComponent(tz)}` : ""}`} target="_blank" rel="noopener"><Icon name="link" size={12} />Permalink</a>
      </div>
      <div className="dtabs" role="tablist">
        {TABS.map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} onClick={() => setTab(t)}>{t}</button>
        ))}
      </div>

      {tab === "Fields" && (
        <>
          <div className="kv">
            {d["ir.code.method"] && <div className="kvrow"><span /><div className="k">resolved to</div><div className="v"><CodeLink row={d} incident={incident} /></div><span /></div>}
            {main.map(([k, v]) => <KV key={k} k={k} v={v as string | number} tz={tz} act={act} />)}</div>
          <details style={{ marginTop: 8 }}>
            <summary>Internal ({internal.length})</summary>
            <div className="kv" style={{ marginTop: 4 }}>{internal.map(([k, v]) => <KV key={k} k={k} v={v as string | number} tz={tz} />)}</div>
          </details>
        </>
      )}

      {tab === "Context" && (
        !ctx ? <Skeleton rows={5} /> : (
          <div className="ctx" ref={box} style={{ position: "relative" }}>
            {ctx.rows.map((r) => (
              <div key={r.id} ref={r.id === id ? cur : undefined} className={`ln${r.id === id ? " cur" : ""}`} aria-current={r.id === id ? "true" : undefined}>
                <span className="no">L{r.line_no}</span>
                <span className="tx">{r.message}</span>
              </div>
            ))}
          </div>
        )
      )}

      {tab === "Raw" && (
        <>
          <div style={{ marginBottom: 4 }}><CopyButton text={String(d.message ?? "")} label="copy line" /></div>
          <pre className="raw">{String(d.message ?? "")}</pre>
        </>
      )}

      {tab === "Decode" && <DecodeTools detail={d} />}
    </div>
  );
}
