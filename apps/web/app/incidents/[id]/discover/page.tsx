"use client";
import type { EventRow, FieldsResult, HistogramResult, Host, SearchResult, TopResult } from "@ir/shared";
import { useParams, usePathname, useRouter, useSearchParams } from "next/navigation";
import { Fragment, Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiDown, Skeleton } from "../../../components/Bits";
import { api, type ApiError } from "../../../lib/api";
import CodeLink from "./CodeLink";
import EventDetail from "./Detail";
import Histogram from "./Histogram";
import { COMMON_FIELDS, TZS, addTerm, fmtTime, isInternal, parseLocal, statusClass, tzName } from "./util";

const DAY = 86_400_000;
const PRESETS = [["24h", "Last 24h", 1], ["7d", "Last 7d", 7], ["30d", "Last 30d", 30]] as const;
const HINT = "status >= 400 AND ip:203.0.113.* AND NOT method:get";

function Discover() {
  const { id } = useParams<{ id: string }>();
  const sp = useSearchParams();
  const router = useRouter();
  const pathname = usePathname();
  const q = sp.get("q") ?? "";
  const from = sp.get("from") ?? "";
  const to = sp.get("to") ?? "";
  const all = sp.get("all") === "1"; // explicit "All data"; without it an empty range defaults to the last 30 days
  const host = sp.get("host") ?? "";
  const tz = sp.get("tz") ?? "";
  const logScale = sp.get("log") === "1";
  const asc = sp.get("sort") === "asc"; // default newest first

  // all view state lives in the URL
  const setParams = useCallback((patch: Record<string, string>) => {
    const p = new URLSearchParams(sp.toString());
    for (const [k, v] of Object.entries(patch)) (v ? p.set(k, v) : p.delete(k));
    router.replace(`${pathname}?${p}`);
  }, [sp, router, pathname]);

  const [draft, setDraft] = useState(q);
  const [fromD, setFromD] = useState("");
  const [toD, setToD] = useState("");
  useEffect(() => setDraft(q), [q]);
  useEffect(() => { setFromD(from ? fmtTime(from, tz) : ""); setToD(to ? fmtTime(to, tz) : ""); }, [from, to, tz]);

  const [fields, setFields] = useState<FieldsResult["fields"]>([]);
  const [hosts, setHosts] = useState<Host[]>([]);
  const [rows, setRows] = useState<EventRow[]>([]);
  const [total, setTotal] = useState<number | null>(null);
  const [next, setNext] = useState<string | null>(null);
  const [hist, setHist] = useState<HistogramResult | null>(null);
  const [err, setErr] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(true);
  const [open, setOpen] = useState<string | null>(null);
  const [topField, setTopField] = useState<string | null>(null);
  const [top, setTop] = useState<TopResult | null>(null);
  const [fieldFilter, setFieldFilter] = useState("");
  const [latest, setLatest] = useState<number | null>(null);
  const [boot, setBoot] = useState(false); // false until the default range is resolved, so we never fire an unbounded query by accident
  const [tick, setTick] = useState(0);
  const qRef = useRef<HTMLInputElement>(null);
  const rowRefs = useRef(new Map<string, HTMLTableRowElement>());

  const base = `/api/incidents/${id}/events`;
  const qs = (extra: Record<string, string> = {}) => new URLSearchParams({ q, from, to, host, ...extra }).toString();

  useEffect(() => {
    api<FieldsResult>(`${base}/fields`).then((r) => r.ok && setFields(r.data.fields));
    api<{ hosts: Host[] }>(`/api/incidents/${id}`).then((r) => r.ok && setHosts(r.data.hosts));
    api<{ max: string | null }>(`${base}/range`).then((r) => {
      const max = r.ok && r.data.max ? Date.parse(r.data.max) : null;
      setLatest(max);
      if (max !== null && !from && !to && !all) setParams({ from: new Date(max - 30 * DAY).toISOString(), to: new Date(max).toISOString() });
      setBoot(true);
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id]);

  useEffect(() => {
    if (!boot) return;
    const ac = new AbortController();
    setOpen(null);
    setTopField(null);
    setTop(null);
    setLoading(true);
    (async () => {
      const [s, h] = await Promise.all([
        api<SearchResult>(`${base}/search?${qs({ sort: asc ? "asc" : "desc" })}`, { signal: ac.signal }),
        api<HistogramResult>(`${base}/histogram?${qs()}`, { signal: ac.signal }),
      ]);
      setLoading(false);
      if (!s.ok) { setErr(s.err); setRows([]); setTotal(null); setNext(null); setHist(null); return; }
      setErr(null);
      setRows(s.data.rows);
      setTotal(s.data.total);
      setNext(s.data.next);
      setHist(h.ok ? h.data : null);
    })().catch(() => {});
    return () => ac.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id, q, from, to, host, asc, boot, tick]);

  // keyboard: "/" focuses the query bar, Esc collapses the open row and returns focus to it
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement;
      const typing = t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.tagName === "SELECT" || t.isContentEditable;
      if (e.key === "/" && !typing && !e.ctrlKey && !e.metaKey && !e.altKey) { e.preventDefault(); qRef.current?.focus(); qRef.current?.select(); }
      else if (e.key === "Escape" && open) { const o = open; setOpen(null); rowRefs.current.get(o)?.focus(); }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [open]);

  async function loadMore() {
    if (!next) return;
    const r = await api<SearchResult>(`${base}/search?${qs({ after: next, sort: asc ? "asc" : "desc" })}`);
    if (r.ok) { setRows((x) => [...x, ...r.data.rows]); setNext(r.data.next); }
  }

  const preset = (days: number) => latest !== null && setParams({ all: "", from: new Date(latest - days * DAY).toISOString(), to: new Date(latest).toISOString() });
  const activePreset = all ? "all"
    : latest !== null && from && to && Math.abs(Date.parse(to) - latest) < 2000
      ? PRESETS.find(([, , d]) => Math.abs(Date.parse(to) - Date.parse(from) - d * DAY) < 2000)?.[0] ?? "custom"
      : "custom";

  const commitRange = (key: "from" | "to", text: string) => {
    const iso = parseLocal(text, tz);
    const cur = key === "from" ? from : to;
    if (iso && iso !== cur) setParams({ [key]: iso, all: "" });
    else { setFromD(from ? fmtTime(from, tz) : ""); setToD(to ? fmtTime(to, tz) : ""); }
  };

  async function toggleTop(field: string) {
    if (topField === field) { setTopField(null); return; }
    setTopField(field);
    setTop(null);
    const r = await api<TopResult>(`${base}/top?${qs({ field })}`);
    setTop(r.ok ? r.data : null);
  }

  const { common, other } = useMemo(() => {
    const f = fieldFilter.trim().toLowerCase();
    const visible = fields.filter((x) => x.name !== "@timestamp" && !isInternal(x.name) && x.name.toLowerCase().includes(f));
    return {
      common: COMMON_FIELDS.flatMap((n) => visible.filter((x) => x.name === n)),
      other: visible.filter((x) => !COMMON_FIELDS.includes(x.name)).sort((a, b) => a.name.localeCompare(b.name)),
    };
  }, [fields, fieldFilter]);

  const caret = err && err.position !== null ? `${q}\n${" ".repeat(Math.min(err.position, q.length))}^ ${err.error}` : null;
  const down = !!err?.down;

  // a render function, not a component: a component defined here would remount (and lose focus) on every render
  const fieldRow = (f: FieldsResult["fields"][number]) => (
    <div key={f.name}>
      <button className="field" aria-expanded={topField === f.name} onClick={() => toggleTop(f.name)} title={f.type}>{f.name}</button>
      {topField === f.name && (
        <div className="vals">
          {!top || top.field !== f.name ? <Skeleton rows={3} /> : top.values.length === 0 ? <small>no values</small> : top.values.map((v) => (
            <div key={v.value} className="val">
              <button className="btn sm" title="Include" aria-label={`Include ${v.value}`} onClick={() => setParams({ q: addTerm(q, f.name, v.value, false) })}>+</button>
              <button className="btn sm" title="Exclude" aria-label={`Exclude ${v.value}`} onClick={() => setParams({ q: addTerm(q, f.name, v.value, true) })}>-</button>
              <span className="v" title={v.value}>{v.value.length > 80 ? v.value.slice(0, 80) + "..." : v.value}</span>
              <span className="c">{v.count.toLocaleString("en-US")}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );

  return (
    <main>
      <form onSubmit={(e) => { e.preventDefault(); setParams({ q: draft }); }} className="qbar" role="search">
        <input ref={qRef} className="input" value={draft} onChange={(e) => setDraft(e.target.value)} spellCheck={false} autoComplete="off"
          placeholder="Search events (KQL)" aria-label="Query" />
        <button className="btn primary">Search</button>
      </form>
      <div className="hint">e.g. <code>{HINT}</code> &middot; press <kbd>/</kbd> to focus</div>
      {err && !down && <div className="qerr" role="alert">{caret ?? err.error}</div>}
      {down && <ApiDown onRetry={() => setTick((n) => n + 1)} />}

      <div className="toolbar">
        {PRESETS.map(([key, label, days]) => (
          <button key={key} className={`btn${activePreset === key ? " active" : ""}`} aria-pressed={activePreset === key} onClick={() => preset(days)} disabled={latest === null}>{label}</button>
        ))}
        <button className={`btn${all ? " active" : ""}`} aria-pressed={all} onClick={() => setParams({ all: "1", from: "", to: "" })}>All data</button>
        {all || (!from && !to) ? (
          <span className="muted">Range: all data</span>
        ) : (
          <>
            <label>From <input className="input dt-in" value={fromD} onChange={(e) => setFromD(e.target.value)} onBlur={() => commitRange("from", fromD)} onKeyDown={(e) => e.key === "Enter" && commitRange("from", fromD)} aria-label="From" /></label>
            <label>To <input className="input dt-in" value={toD} onChange={(e) => setToD(e.target.value)} onBlur={() => commitRange("to", toD)} onKeyDown={(e) => e.key === "Enter" && commitRange("to", toD)} aria-label="To" /></label>
          </>
        )}
        <span className="spacer" />
        <label>Host <select className="select" value={host} onChange={(e) => setParams({ host: e.target.value })}>
          <option value="">All</option>
          {hosts.map((h) => <option key={h.id} value={h.id}>{h.hostname}</option>)}
        </select></label>
        <label>Time zone <select className="select" value={tz} onChange={(e) => setParams({ tz: e.target.value })}>
          {TZS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          {!TZS.some(([v]) => v === tz) && <option value={tz}>{tzName(tz)}</option>}
        </select></label>
        <button className={`btn${logScale ? " active" : ""}`} aria-pressed={logScale} onClick={() => setParams({ log: logScale ? "" : "1" })}>Log scale</button>
        <a className="btn" href={`${base}/export?${qs()}`} download title="Elasticsearch _bulk body (NDJSON, ECS) of the events matching this query, range and host">Export _bulk</a>
      </div>

      <Histogram data={hist} tz={tz} log={logScale} loading={loading} onRange={(f, t) => setParams({ from: f, to: t, all: "" })} />

      <div className="layout">
        <aside className="side" aria-label="Fields">
          <input className="input" style={{ width: "100%" }} value={fieldFilter} onChange={(e) => setFieldFilter(e.target.value)} placeholder="Filter fields" aria-label="Filter fields" />
          <h3>Common</h3>
          {common.map(fieldRow)}
          {other.length > 0 && <h3>Other</h3>}
          {other.map(fieldRow)}
          {common.length + other.length === 0 && <small>No matching fields</small>}
        </aside>

        <section style={{ minWidth: 0 }} aria-busy={loading}>
          <div className="summary">
            <span>{total === null ? (loading ? "Loading..." : "") : `${total.toLocaleString("en-US")} events`}{rows.length > 0 && total !== null ? ` (showing ${rows.length.toLocaleString("en-US")})` : ""}</span>
            <span>Times in {tzName(tz)}</span>
          </div>
          <table className="dt" style={{ opacity: loading && rows.length ? 0.6 : 1 }}>
            <colgroup><col style={{ width: 160 }} /><col style={{ width: 140 }} /><col style={{ width: 72 }} /><col style={{ width: 64 }} /><col style={{ width: 84 }} /><col style={{ width: 250 }} /><col /></colgroup>
            <thead>
              <tr>
                <th aria-sort={asc ? "ascending" : "descending"}>
                  <button className="th-sort" onClick={() => setParams({ sort: asc ? "" : "asc" })} title={asc ? "Oldest first (click for newest first)" : "Newest first (click for oldest first)"}>
                    Time ({tzName(tz)}) {asc ? "↑" : "↓"}
                  </button>
                </th><th>source.ip</th><th>method</th><th className="right">status</th><th className="right">bytes</th><th>code</th><th>url.decoded / message</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => {
                const rid = String(r.id);
                const url = r["url.decoded"];
                const unparsed = String(r["event.dataset"] ?? "").endsWith(".unparsed");
                const bytes = r["http.response.body.bytes"];
                return (
                  <Fragment key={rid}>
                    <tr className="ev" tabIndex={0} aria-expanded={open === rid} ref={(el) => { if (el) rowRefs.current.set(rid, el); else rowRefs.current.delete(rid); }}
                      onClick={() => setOpen(open === rid ? null : rid)}
                      onKeyDown={(e) => { if (e.key === "Enter" && e.target === e.currentTarget) setOpen(open === rid ? null : rid); }}>
                      <td>{fmtTime(r["@timestamp"], tz)}</td>
                      <td>{r["source.ip"]}</td>
                      <td>{r["http.request.method"]}</td>
                      <td className={`right ${statusClass(r["http.response.status_code"])}`}>{r["http.response.status_code"]}</td>
                      <td className="right">{typeof bytes === "number" ? bytes.toLocaleString("en-US") : ""}</td>
                      <td><CodeLink row={r} incident={id} /></td>
                      <td title={typeof url === "string" ? url : String(r.message ?? "")}>
                        {/* not a request (error logs, unparsed lines): the raw line is the useful part */}
                        {typeof url === "string" ? url : <><span className="noreq">{unparsed ? "(unparsed) " : `[${r["log.level"] ?? r["event.dataset"]}] `}</span>{String(r.message ?? "")}</>}
                      </td>
                    </tr>
                    {open === rid && <tr><td colSpan={7} style={{ padding: 0 }}><EventDetail incident={id} id={rid} tz={tz} /></td></tr>}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
          {loading && rows.length === 0 && <Skeleton rows={10} />}
          {!loading && !err && rows.length === 0 && (
            <div className="empty">No events match<br /><code>{q || "(empty query)"}</code><br /><small>in the selected time range and host. Try All data.</small></div>
          )}
          {next && <p><button className="btn" onClick={loadMore}>Load more</button></p>}
        </section>
      </div>
    </main>
  );
}

export default function Page() {
  return <Suspense fallback={<Skeleton />}><Discover /></Suspense>;
}
