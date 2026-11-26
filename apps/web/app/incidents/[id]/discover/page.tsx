"use client";
import type { EventRow, FieldsResult, HistogramResult, SearchResult, TopResult } from "@ir/shared";
import type { Host } from "@ir/shared";
import Link from "next/link";
import { useParams, usePathname, useRouter, useSearchParams } from "next/navigation";
import { Fragment, Suspense, useCallback, useEffect, useState } from "react";
import EventDetail from "./Detail";
import Histogram from "./Histogram";
import { addTerm, fmtTime, getJson, tzLabel, type ApiError } from "./util";

const DAY = 86_400_000;

function Discover() {
  const { id } = useParams<{ id: string }>();
  const sp = useSearchParams();
  const router = useRouter();
  const pathname = usePathname();
  const q = sp.get("q") ?? "";
  const from = sp.get("from") ?? "";
  const to = sp.get("to") ?? "";
  const host = sp.get("host") ?? "";
  const tz = sp.get("tz") ?? "";

  // all view state lives in the URL
  const setParams = useCallback((patch: Record<string, string>) => {
    const p = new URLSearchParams(sp.toString());
    for (const [k, v] of Object.entries(patch)) (v ? p.set(k, v) : p.delete(k));
    router.replace(`${pathname}?${p}`);
  }, [sp, router, pathname]);

  const [draft, setDraft] = useState(q);
  const [fromD, setFromD] = useState(from);
  const [toD, setToD] = useState(to);
  const [tzD, setTzD] = useState(tz);
  useEffect(() => setDraft(q), [q]);
  useEffect(() => setFromD(from), [from]);
  useEffect(() => setToD(to), [to]);
  useEffect(() => setTzD(tz), [tz]);

  const [fields, setFields] = useState<FieldsResult["fields"]>([]);
  const [hosts, setHosts] = useState<Host[]>([]);
  const [rows, setRows] = useState<EventRow[]>([]);
  const [total, setTotal] = useState<number | null>(null);
  const [next, setNext] = useState<string | null>(null);
  const [hist, setHist] = useState<HistogramResult | null>(null);
  const [err, setErr] = useState<ApiError | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [top, setTop] = useState<TopResult | null>(null);

  const base = `/api/incidents/${id}/events`;
  const qs = (extra: Record<string, string> = {}) => new URLSearchParams({ q, from, to, host, ...extra }).toString();

  useEffect(() => {
    getJson<FieldsResult>(`${base}/fields`).then((r) => r.ok && setFields(r.data.fields.filter((f) => f.name !== "@timestamp")));
    fetch(`/api/incidents/${id}`).then((r) => r.json()).then((d) => setHosts(d.hosts ?? [])).catch(() => {});
  }, [id, base]);

  useEffect(() => {
    const ac = new AbortController();
    setOpen(null);
    setTop(null);
    (async () => {
      const [s, h] = await Promise.all([
        getJson<SearchResult>(`${base}/search?${qs()}`, ac.signal),
        getJson<HistogramResult>(`${base}/histogram?${qs()}`, ac.signal),
      ]);
      if (!s.ok) { setErr(s.err); setRows([]); setTotal(null); setNext(null); setHist(null); return; }
      setErr(null);
      setRows(s.data.rows);
      setTotal(s.data.total);
      setNext(s.data.next);
      setHist(h.ok ? h.data : null);
    })().catch(() => {});
    return () => ac.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id, q, from, to, host]);

  async function loadMore() {
    if (!next) return;
    const r = await getJson<SearchResult>(`${base}/search?${qs({ after: next })}`);
    if (r.ok) { setRows((x) => [...x, ...r.data.rows]); setNext(r.data.next); }
  }

  async function preset(days: number | null) {
    if (days === null) return setParams({ from: "", to: "" });
    const r = await getJson<{ max: string | null }>(`${base}/range`);
    if (!r.ok || !r.data.max) return;
    const max = Date.parse(r.data.max);
    setParams({ from: new Date(max - days * DAY).toISOString(), to: new Date(max).toISOString() });
  }

  async function showTop(field: string) {
    const r = await getJson<TopResult>(`${base}/top?${qs({ field })}`);
    setTop(r.ok ? r.data : null);
  }

  const cell = { padding: "2px 6px", whiteSpace: "nowrap" } as const;
  const caret = err && err.position !== null ? `${q}\n${" ".repeat(Math.min(err.position, q.length))}^ ${err.error}` : null;

  return (
    <main>
      <p><Link href={`/incidents/${id}`}>&larr; Incident</Link></p>
      <h1 style={{ margin: "0 0 8px" }}>Discover</h1>

      <form onSubmit={(e) => { e.preventDefault(); setParams({ q: draft }); }}>
        <input value={draft} onChange={(e) => setDraft(e.target.value)} placeholder='KQL, e.g. status >= 400 AND ip:192.0.2.* AND NOT method:get'
          style={{ width: "70%", fontFamily: "monospace" }} spellCheck={false} />{" "}
        <button>Search</button>
      </form>
      {err && <pre style={{ color: "crimson", margin: "4px 0" }}>{caret ?? err.error}</pre>}

      <div style={{ margin: "6px 0" }}>
        <button onClick={() => preset(null)}>Whole incident</button>{" "}
        <button onClick={() => preset(1)}>24h before latest</button>{" "}
        <button onClick={() => preset(7)}>7d before latest</button>{" "}
        from <input value={fromD} onChange={(e) => setFromD(e.target.value)} onBlur={() => fromD !== from && setParams({ from: fromD })}
          onKeyDown={(e) => e.key === "Enter" && setParams({ from: fromD })} placeholder="2026-01-01T00:00:00Z" size={22} />{" "}
        to <input value={toD} onChange={(e) => setToD(e.target.value)} onBlur={() => toD !== to && setParams({ to: toD })}
          onKeyDown={(e) => e.key === "Enter" && setParams({ to: toD })} placeholder="2026-01-02T00:00:00Z" size={22} />{" "}
        host <select value={host} onChange={(e) => setParams({ host: e.target.value })}>
          <option value="">all</option>
          {hosts.map((h) => <option key={h.id} value={h.id}>{h.hostname}</option>)}
        </select>{" "}
        tz <input value={tzD} onChange={(e) => setTzD(e.target.value)} onBlur={() => tzD !== tz && setParams({ tz: tzD })}
          onKeyDown={(e) => e.key === "Enter" && setParams({ tz: tzD })} placeholder="+07:00" size={7} />
      </div>

      <Histogram data={hist} tz={tz} onRange={(f, t) => setParams({ from: f, to: t })} />

      <div style={{ display: "flex", gap: 12, alignItems: "flex-start" }}>
        <aside style={{ width: 230, flexShrink: 0, fontSize: 13 }}>
          <b>Fields</b>
          {fields.map((f) => (
            <div key={f.name}>
              <a href="#" onClick={(e) => { e.preventDefault(); showTop(f.name); }} title={f.type}>{f.name}</a>
              {top?.field === f.name && (
                <div style={{ marginLeft: 8 }}>
                  {top.values.map((v) => (
                    <div key={v.value} style={{ display: "flex", gap: 4 }}>
                      <button title="include" onClick={() => setParams({ q: addTerm(q, f.name, v.value, false) })}>+</button>
                      <button title="exclude" onClick={() => setParams({ q: addTerm(q, f.name, v.value, true) })}>-</button>
                      <span style={{ wordBreak: "break-all" }}>{v.value.length > 60 ? v.value.slice(0, 60) + "..." : v.value}</span>
                      <small style={{ color: "#666" }}>{v.count}</small>
                    </div>
                  ))}
                  {top.values.length === 0 && <small>no values</small>}
                </div>
              )}
            </div>
          ))}
        </aside>

        <section style={{ flex: 1, minWidth: 0 }}>
          <div>{total === null ? "" : `${total} events`} <small>(times in {tzLabel(tz)})</small></div>
          <table style={{ borderCollapse: "collapse", width: "100%", fontSize: 13 }}>
            <thead>
              <tr style={{ textAlign: "left", borderBottom: "1px solid #aaa" }}>
                <th style={cell}>Time</th><th style={cell}>source.ip</th><th style={cell}>method</th><th style={cell}>status</th><th style={cell}>bytes</th><th style={cell}>url.decoded</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => {
                const rid = String(r.id);
                return (
                  <Fragment key={rid}>
                    <tr onClick={() => setOpen(open === rid ? null : rid)} style={{ cursor: "pointer", borderBottom: "1px solid #eee", background: open === rid ? "#eef4ff" : undefined }}>
                      <td style={cell}>{fmtTime(r["@timestamp"], tz)}</td>
                      <td style={cell}>{r["source.ip"]}</td>
                      <td style={cell}>{r["http.request.method"]}</td>
                      <td style={cell}>{r["http.response.status_code"]}</td>
                      <td style={cell}>{r["http.response.body.bytes"]}</td>
                      <td style={{ ...cell, maxWidth: 0, width: "100%", overflow: "hidden", textOverflow: "ellipsis", fontFamily: "monospace" }} title={String(r["url.decoded"] ?? r.message ?? "")}>
                        {r["url.decoded"] ?? <i>{String(r.message ?? "").slice(0, 200)}</i>}
                      </td>
                    </tr>
                    {open === rid && (
                      <tr><td colSpan={6} style={{ padding: 0 }}><EventDetail incident={id} id={rid} tz={tz} /></td></tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
          {next && <p><button onClick={loadMore}>Load more</button></p>}
        </section>
      </div>
    </main>
  );
}

export default function Page() {
  return <Suspense fallback={<p>Loading...</p>}><Discover /></Suspense>;
}
