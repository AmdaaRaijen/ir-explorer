"use client";
import type { ContextResult, EventRow } from "@ir/shared";
import { base64Decode, hexDecode, urlDecode } from "@ir/shared";
import { useEffect, useState } from "react";
import { fmtTime, getJson } from "./util";

type Detail = EventRow & { host: { hostname: string } | null; file: { path: string } | null };

// Every value below comes from a log and is hostile: it is only ever rendered as React text nodes (never as HTML).

function DecodeTools({ detail }: { detail: Detail }) {
  const [text, setText] = useState("");
  const [out, setOut] = useState("");
  const run = (fn: (s: string) => string) => {
    try {
      setOut(fn(text));
    } catch (e) {
      setOut(`error: ${(e as Error).message}`);
    }
  };
  const fields = Object.entries(detail).filter(([k, v]) => typeof v === "string" && v !== "" && k !== "id");
  return (
    <div style={{ marginTop: 8 }}>
      <b>Decode</b>{" "}
      <select value="" onChange={(e) => setText(String(detail[e.target.value] ?? ""))}>
        <option value="">load a field value...</option>
        {fields.map(([k]) => <option key={k} value={k}>{k}</option>)}
      </select>{" "}
      {/* mouse down would clear the selection before click reads it */}
      <button onMouseDown={(e) => e.preventDefault()} onClick={() => setText(window.getSelection()?.toString() ?? "")}>use selected text</button>
      <div>
        <textarea value={text} onChange={(e) => setText(e.target.value)} rows={2} style={{ width: "100%", fontFamily: "monospace" }} placeholder="text to decode" />
      </div>
      <button onClick={() => run(urlDecode)}>URL decode</button>{" "}
      <button onClick={() => run(base64Decode)}>Base64 decode</button>{" "}
      <button onClick={() => run(hexDecode)}>Hex decode</button>
      {out !== "" && <pre style={{ background: "#f4f4f4", padding: 6, whiteSpace: "pre-wrap", wordBreak: "break-all" }}>{out}</pre>}
    </div>
  );
}

export default function EventDetail({ incident, id, tz }: { incident: string; id: string; tz: string }) {
  const [d, setD] = useState<Detail | null>(null);
  const [ctx, setCtx] = useState<ContextResult | null>(null);
  const [err, setErr] = useState("");

  useEffect(() => {
    const base = `/api/incidents/${incident}/events/${id}`;
    getJson<Detail>(base).then((r) => (r.ok ? setD(r.data) : setErr(r.err.error)));
    getJson<ContextResult>(`${base}/context?before=20&after=20`).then((r) => r.ok && setCtx(r.data));
  }, [incident, id]);

  if (err) return <div style={{ color: "crimson" }}>{err}</div>;
  if (!d) return <div>Loading...</div>;
  const cell = { padding: "1px 8px 1px 0", verticalAlign: "top" } as const;
  return (
    <div style={{ padding: 8, background: "#fafafa", borderTop: "1px solid #ddd" }}>
      <div>
        <b>{d.host?.hostname ?? "?"}</b> : {d.file?.path ?? "?"} : line {d.line_no}
      </div>
      <table style={{ fontSize: 13 }}>
        <tbody>
          {Object.entries(d).filter(([k, v]) => v !== null && k !== "host" && k !== "file").map(([k, v]) => (
            <tr key={k}>
              <td style={{ ...cell, color: "#555" }}>{k}</td>
              <td style={{ ...cell, fontFamily: "monospace", wordBreak: "break-all" }}>{k === "@timestamp" ? `${String(v)} (${fmtTime(String(v), tz)})` : String(v)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <b>Raw message</b>
      <pre style={{ whiteSpace: "pre-wrap", wordBreak: "break-all", margin: "2px 0 8px" }}>{String(d.message)}</pre>
      <b>Context</b>
      <div style={{ fontFamily: "monospace", fontSize: 12, maxHeight: 300, overflow: "auto", border: "1px solid #ddd" }}>
        {ctx?.rows.map((r) => (
          <div key={r.id} style={{ whiteSpace: "pre-wrap", wordBreak: "break-all", background: r.id === id ? "#ffe9a8" : undefined }}>
            <span style={{ color: "#888", display: "inline-block", width: 60 }}>L{r.line_no}</span>
            {r.message}
          </div>
        ))}
      </div>
      <DecodeTools detail={d} />
    </div>
  );
}
