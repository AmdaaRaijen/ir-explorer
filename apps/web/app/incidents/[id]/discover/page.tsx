"use client";
import type { AgentModeKind, EventRow, FieldsResult, HistogramResult, Host, IndicesResult, SavedQuery, SearchResult, TopResult } from "@ir/shared";
import { useParams, usePathname, useRouter, useSearchParams } from "next/navigation";
import { Fragment, Suspense, useCallback, useEffect, useMemo, useRef, useState, type CSSProperties } from "react";
import { ApiDown, Badge, Skeleton } from "../../../components/Bits";
import Icon from "../../../components/Icon";
import { api, type ApiError } from "../../../lib/api";
import CodeLink from "./CodeLink";
import EventDetail from "./Detail";
import Histogram from "./Histogram";
import AgentPanel from "./AgentPanel";
import SavedQueries from "./SavedQueries";
import { defaultCols, indexSuggestions, matchIndex } from "@ir/shared";
import { COL_WIDTH, TZS, addTerm, fmtTime, hasExists, hasTerm, isInternal, parseLocal, statusClass, toggleExists, toggleTerm, tzName } from "./util";

const DAY = 86_400_000;
const PRESETS = [["24h", "Last 24h", 1], ["7d", "Last 7d", 7], ["30d", "Last 30d", 30]] as const;
const HINT = "status >= 400 AND ip:(203.0.113.5 OR 198.51.100.*) AND NOT method:get";
type Field = FieldsResult["fields"][number];

function Discover() {
  const { id } = useParams<{ id: string }>();
  const sp = useSearchParams();
  const router = useRouter();
  const pathname = usePathname();
  const q = sp.get("q") ?? "";
  const index = sp.get("index") ?? ""; // Kibana-style pattern over event.dataset; "" = all
  const colsParam = sp.get("cols"); // null = the defaults for this index
  const from = sp.get("from") ?? "";
  const to = sp.get("to") ?? "";
  const all = sp.get("all") === "1"; // explicit "All data"; without it an empty range defaults to the last 30 days
  const host = sp.get("host") ?? "";
  const tz = sp.get("tz") ?? "";
  const logScale = sp.get("log") === "1";
  const asc = sp.get("sort") === "asc"; // default newest first
  const agentMode = sp.get("agent") === "1";
  const rawAgentMode = sp.get("mode");
  const initialAgentMode: AgentModeKind | undefined = rawAgentMode === "summary" || rawAgentMode === "ip" || rawAgentMode === "full" || rawAgentMode === "chat" ? rawAgentMode : undefined;
  const initialAgentIp = sp.get("ip") ?? undefined;
  const initialAgentView = sp.get("tab") === "mcp" ? "mcp" : undefined;
  const initialAgentRunId = sp.get("run") ?? undefined;

  // all view state lives in the URL. router.replace is async: until a replace lands, `sp` is the old URL, so two quick changes
  // (All data, then Search) would each start from it and the second would drop the first. Build on the last requested URL instead.
  const pending = useRef<string | null>(null);
  useEffect(() => {
    if (pending.current === sp.toString()) {
      pending.current = null;
      setBoot(true);
    }
  }, [sp]);
  const setParams = useCallback((patch: Record<string, string>) => {
    const p = new URLSearchParams(pending.current ?? sp.toString());
    for (const [k, v] of Object.entries(patch)) (v ? p.set(k, v) : p.delete(k));
    const next = p.toString();
    if (next === sp.toString()) { pending.current = null; setBoot(true); return; }
    pending.current = next;
    router.replace(`${pathname}?${next}`);
  }, [sp, router, pathname]);

  const [draft, setDraft] = useState(q);
  const [indexDraft, setIndexDraft] = useState(index);
  const [idxOpen, setIdxOpen] = useState(false);
  const [idxFilter, setIdxFilter] = useState(false);
  const [idxHi, setIdxHi] = useState(-1);
  const idxWrapRef = useRef<HTMLDivElement>(null);
  const idxRef = useRef<HTMLInputElement>(null);
  const [fromD, setFromD] = useState("");
  const [toD, setToD] = useState("");
  useEffect(() => setDraft(q), [q]);
  useEffect(() => setIndexDraft(index), [index]);
  useEffect(() => { setFromD(from ? fmtTime(from, tz) : ""); setToD(to ? fmtTime(to, tz) : ""); }, [from, to, tz]);
  useEffect(() => {
    if (!idxOpen) return;
    const onDown = (e: PointerEvent) => {
      if (!(e.target instanceof Node && idxWrapRef.current?.contains(e.target))) {
        setIdxOpen(false);
        setIdxFilter(false);
        setIdxHi(-1);
      }
    };
    window.addEventListener("pointerdown", onDown, true);
    return () => window.removeEventListener("pointerdown", onDown, true);
  }, [idxOpen]);

  const [fields, setFields] = useState<Field[]>([]);
  const [indices, setIndices] = useState<IndicesResult["indices"]>([]);
  const [hosts, setHosts] = useState<Host[]>([]);
  const [savedQueries, setSavedQueries] = useState<SavedQuery[]>([]);
  const [rows, setRows] = useState<EventRow[]>([]);
  const [total, setTotal] = useState<number | null>(null);
  const [next, setNext] = useState<string | null>(null);
  const [hist, setHist] = useState<HistogramResult | null>(null);
  const [menu, setMenu] = useState<{ x: number; y: number; field: string; value: string | null } | null>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!menu) return;
    menuRef.current?.querySelector("button")?.focus();
    const close = (e: Event) => { if (!(e.target instanceof Node && menuRef.current?.contains(e.target))) setMenu(null); };
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") setMenu(null); };
    const evs = ["pointerdown", "scroll", "resize"] as const;
    for (const ev of evs) window.addEventListener(ev, close, true);
    window.addEventListener("keydown", esc);
    return () => { for (const ev of evs) window.removeEventListener(ev, close, true); window.removeEventListener("keydown", esc); };
  }, [menu]);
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
  const qs = (extra: Record<string, string> = {}) => new URLSearchParams({ q, index, from, to, host, ...extra }).toString();

  const loadSaved = useCallback(() => {
    api<SavedQuery[]>(`/api/incidents/${id}/queries`).then((r) => r.ok && setSavedQueries(r.data));
  }, [id]);

  useEffect(() => {
    api<IndicesResult>(`${base}/indices`).then((r) => r.ok && setIndices(r.data.indices));
    api<{ hosts: Host[] }>(`/api/incidents/${id}`).then((r) => r.ok && setHosts(r.data.hosts));
    loadSaved();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id]);

  // latest event of the index + host: no range yet -> last 30 days; a preset ("Last 7d") follows it when the index or host changes;
  // a custom range and All data stay as they are
  useEffect(() => {
    const days = !from && !to && !all ? 30 : PRESETS.find(([k]) => k === activePreset)?.[2];
    api<{ max: string | null }>(`${base}/range?${new URLSearchParams({ index, host })}`).then((r) => {
      const max = r.ok && r.data.max ? Date.parse(r.data.max) : null;
      setLatest(max);
      // only when the user has not changed anything meanwhile (pending): the default must not overwrite their click
      const applyDefault = max !== null && !!days && pending.current === null;
      if (applyDefault) setParams({ from: new Date(max - days * DAY).toISOString(), to: new Date(max).toISOString() });
      else setBoot(true); // wait for router.replace to commit the default range before firing search/histogram
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id, index, host]);

  // the fields of the index (with how many events have each), like a Kibana data view
  useEffect(() => {
    api<FieldsResult>(`${base}/fields?${new URLSearchParams({ index })}`).then((r) => r.ok && setFields(r.data.fields));
  }, [base, index]);

  useEffect(() => {
    if (!boot) return;
    const ac = new AbortController();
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
      // an open event stays open while it is still in the results (e.g. after filtering for one of its own values)
      setOpen((o) => (o && s.data.rows.some((r) => String(r.id) === o) ? o : null));
      setTotal(s.data.total);
      setNext(s.data.next);
      setHist(h.ok ? h.data : null);
    })().catch(() => {});
    return () => ac.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id, q, index, from, to, host, asc, boot, tick]);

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
  // a new index starts from its own default columns
  const indexPatch = (v: string): Record<string, string> => { const n = v.trim() === "*" ? "" : v.trim(); return n !== index ? { index: n, cols: "" } : {}; };
  const commitIndex = (v: string) => { const p = indexPatch(v); if (Object.keys(p).length) setParams(p); };
  const pickIndex = (pattern: string) => {
    const val = pattern === "*" ? "" : pattern;
    setIndexDraft(val);
    setIdxOpen(false);
    setIdxFilter(false);
    setIdxHi(-1);
    commitIndex(val);
  };

  const applySaved = (sq: SavedQuery) => {
    const patch: Record<string, string> = {
      q: sq.q,
      index: sq.index,
      cols: sq.cols ?? "",
      sort: sq.sort === "asc" ? "asc" : "",
    };
    // global queries carry no host; keep the analyst's current host filter when opening one
    if (sq.incident_id !== null) patch.host = sq.host;
    if (sq.all) { patch.all = "1"; patch.from = ""; patch.to = ""; }
    else if (sq.from || sq.to) { patch.all = ""; patch.from = sq.from; patch.to = sq.to; }
    setDraft(sq.q);
    setIndexDraft(sq.index);
    setParams(patch);
  };

  async function toggleTop(field: string) {
    if (topField === field) { setTopField(null); return; }
    setTopField(field);
    setTop(null);
    const r = await api<TopResult>(`${base}/top?${qs({ field })}`);
    setTop(r.ok ? r.data : null);
  }

  const datasets = useMemo(() => indices.map((i) => i.name), [indices]);
  const idxAll = useMemo(
    () => indexSuggestions(datasets).map((pattern) => ({
      pattern,
      count: indices.filter((i) => matchIndex(pattern, i.name)).reduce((n, i) => n + i.count, 0),
    })),
    [datasets, indices],
  );
  const idxOptions = useMemo(() => {
    const needle = idxFilter ? indexDraft.trim().toLowerCase() : "";
    return needle ? idxAll.filter((o) => o.pattern.toLowerCase().includes(needle)) : idxAll;
  }, [idxAll, idxFilter, indexDraft]);
  const matched = indices.filter((i) => matchIndex(index, i.name));
  // "-" = the user removed every column (an empty param means "defaults")
  const cols = colsParam ? colsParam.split(",").filter((c) => c && c !== "-") : defaultCols(index, datasets);
  const setCols = (c: string[]) => setParams({ cols: c.length ? c.join(",") : "-" });
  const toggleCol = (name: string) => setCols(cols.includes(name) ? cols.filter((c) => c !== name) : [...cols, name]);
  /** put column `name` right before (or after) column `target` */
  const moveCol = (name: string, target: string, after: boolean) => {
    if (name === target) return;
    const rest = cols.filter((c) => c !== name);
    rest.splice(rest.indexOf(target) + (after ? 1 : 0), 0, name);
    setCols(rest);
  };
  // drag & drop of the selected fields in the sidebar: which one is dragged, and where it would land
  const [dragCol, setDragCol] = useState<string | null>(null);
  const [dropAt, setDropAt] = useState<{ name: string; after: boolean } | null>(null);
  const typeOf = useMemo(() => new Map(fields.map((f) => [f.name, f.type])), [fields]);

  // column widths the analyst dragged, per field, kept in this browser
  const [colW, setColW] = useState<Record<string, number>>({});
  useEffect(() => { try { setColW(JSON.parse(localStorage.getItem("ir-colw") ?? "{}")); } catch { /* bad value: defaults */ } }, []);
  const saveColW = (w: Record<string, number>) => { setColW(w); localStorage.setItem("ir-colw", JSON.stringify(w)); };
  const widthOf = (c: string): number | undefined => colW[c] ?? COL_WIDTH[c];
  // the last column without a width (message, url.decoded, ...) takes the rest of the table; else the last column
  const flex = [...cols].reverse().find((c) => widthOf(c) === undefined) ?? cols[cols.length - 1];
  const thRefs = useRef(new Map<string, HTMLTableCellElement>());
  // drag the right edge of column i; on the flex column that edge belongs to its right neighbour, which shrinks as the flex one grows
  const startResize = (e: React.PointerEvent, i: number) => {
    e.preventDefault();
    const target = cols[i] === flex ? cols[i + 1] : cols[i];
    const sign = cols[i] === flex ? -1 : 1;
    const start = thRefs.current.get(target)?.getBoundingClientRect().width ?? 200;
    // a column grows only out of the flex column's space, which keeps at least 120px
    const max = start + Math.max(0, (thRefs.current.get(flex)?.getBoundingClientRect().width ?? 0) - 120);
    const x0 = e.clientX;
    let w = colW;
    const move = (m: PointerEvent) => { w = { ...colW, [target]: Math.round(Math.min(max, Math.max(60, start + sign * (m.clientX - x0)))) }; setColW(w); };
    const up = () => { window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up); saveColW(w); };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", up);
  };
  const resetWidth = (i: number) => { const target = cols[i] === flex ? cols[i + 1] : cols[i]; const { [target]: _, ...rest } = colW; saveColW(rest); };

  const { selected, available, empty } = useMemo(() => {
    const f = fieldFilter.trim().toLowerCase();
    const visible = fields.filter((x) => x.name !== "@timestamp" && !isInternal(x.name) && x.name.toLowerCase().includes(f));
    return {
      selected: cols.flatMap((c) => visible.filter((x) => x.name === c)),
      available: visible.filter((x) => !cols.includes(x.name) && x.count > 0).sort((a, b) => a.name.localeCompare(b.name)),
      empty: visible.filter((x) => !cols.includes(x.name) && x.count === 0),
    };
  }, [fields, fieldFilter, cols]);

  const caret = err && err.position !== null ? `${q}\n${" ".repeat(Math.min(err.position, q.length))}^ ${err.error}` : null;
  const down = !!err?.down;

  // render functions, not components: a component defined here would remount (and lose focus) on every render
  const fieldRow = (f: Field, sel = false) => {
    const on = cols.includes(f.name);
    const drop = sel && dragCol && dragCol !== f.name && dropAt?.name === f.name ? (dropAt.after ? " drop-after" : " drop-before") : "";
    // only the selected fields (= table columns) can be dragged to reorder
    const dnd = sel ? {
      draggable: true,
      onDragStart: (e: React.DragEvent) => { e.dataTransfer.effectAllowed = "move"; e.dataTransfer.setData("text/plain", f.name); setDragCol(f.name); },
      onDragOver: (e: React.DragEvent) => {
        if (!dragCol) return;
        e.preventDefault();
        const r = e.currentTarget.getBoundingClientRect();
        const after = e.clientY > r.top + r.height / 2;
        if (dropAt?.name !== f.name || dropAt.after !== after) setDropAt({ name: f.name, after });
      },
      onDrop: (e: React.DragEvent) => { e.preventDefault(); if (dragCol && dropAt) moveCol(dragCol, dropAt.name, dropAt.after); setDragCol(null); setDropAt(null); },
      onDragEnd: () => { setDragCol(null); setDropAt(null); },
      title: "Drag to reorder the columns",
    } : {};
    return (
      <div key={f.name}>
        <div className={`fieldrow${dragCol === f.name ? " dragging" : ""}${drop}`} {...dnd}>
          <span className={`ty${f.type === "int" || f.type === "bigint" ? " num" : f.type === "timestamp" ? " time" : ""}`} title={f.type} aria-hidden>{f.type === "timestamp" ? <Icon name="clock" size={11} /> : f.type === "text" ? "t" : "#"}</span>
          <button className="field" aria-expanded={topField === f.name} onClick={() => toggleTop(f.name)} title={`${f.type}, ${f.count.toLocaleString("en-US")} events with a value`}>{f.name}</button>
          <button className="btn sm icon colbtn" aria-pressed={on} aria-label={`${on ? "Remove" : "Add"} column ${f.name}`} title={on ? "Remove column" : "Add column"} onClick={() => toggleCol(f.name)}><Icon name={on ? "x" : "plus"} size={12} /></button>
        </div>
        {topField === f.name && (
          <div className="vals">
            <div className="ex">
              {([false, true] as const).map((neg) => {
                const on = hasExists(q, f.name, neg);
                return (
                  <button key={String(neg)} type="button" className={`btn sm${on ? " active" : " ghost"}`} aria-pressed={on}
                    title={neg ? `NOT ${f.name}:*` : `${f.name}:*`}
                    onClick={() => setParams({ q: toggleExists(q, f.name, neg) })}>
                    <Icon name={neg ? "minus" : "filter"} size={11} />{neg ? "Not exists" : "Exists"}
                  </button>
                );
              })}
            </div>
            {!top || top.field !== f.name ? <Skeleton rows={3} /> : top.values.length === 0 ? <small>no values</small> : (
              <>
                <div className="total">Top {top.values.length} of {top.total.toLocaleString("en-US")} events</div>
                {top.values.map((v) => (
                  <div key={v.value} className="val" style={{ "--p": `${top.total ? (v.count / top.total) * 100 : 0}%` } as CSSProperties}>
                    <span className="v" title={v.value}>{v.value.length > 80 ? v.value.slice(0, 80) + "..." : v.value}</span>
                    <span className="c">{v.count.toLocaleString("en-US")}</span>
                    <button className="btn sm icon" title="Include" aria-label={`Include ${v.value}`} onClick={() => setParams({ q: addTerm(q, f.name, v.value, false) })}><Icon name="plus" size={12} /></button>
                    <button className="btn sm icon" title="Exclude" aria-label={`Exclude ${v.value}`} onClick={() => setParams({ q: addTerm(q, f.name, v.value, true) })}><Icon name="minus" size={12} /></button>
                  </div>
                ))}
              </>
            )}
          </div>
        )}
      </div>
    );
  };

  const cellVal = (name: string, r: EventRow): string | number | null | undefined => {
    if (!name.startsWith("extra.")) return r[name];
    const raw = r.extra;
    if (typeof raw !== "string" || !raw) return null;
    try {
      const obj = JSON.parse(raw) as Record<string, unknown>;
      const v = obj?.[name.slice(6)];
      return v === null || v === undefined ? null : typeof v === "string" || typeof v === "number" ? v : JSON.stringify(v);
    } catch {
      return null;
    }
  };

  // right-click on a cell: filter for/out its value (when present) and field exists / does not exist. Selected text keeps the browser menu (copy).
  const cellMenu = (e: React.MouseEvent, r: EventRow) => {
    const td = (e.target as HTMLElement).closest("td");
    const field = td && td.cellIndex > 0 ? cols[td.cellIndex - 1] : undefined;
    if (!field || window.getSelection()?.toString()) return;
    const v = cellVal(field, r);
    const empty = v === null || v === undefined || v === "";
    e.preventDefault();
    setMenu({ x: e.clientX, y: e.clientY, field, value: empty ? null : String(v) });
  };

  // every value is from a log and hostile: React text nodes only
  const cell = (name: string, r: EventRow) => {
    const v = cellVal(name, r);
    if (name === "ir.code.symbol") return <td key={name}><CodeLink row={r} incident={id} /></td>;
    if (v === null || v === undefined || v === "") return <td key={name} className="muted">-</td>;
    if (name === "ir.attack.type") return <td key={name} title={String(r["ir.attack.rule"] ?? v)}><Badge kind="err">{String(v)}</Badge></td>;
    if (name === "ir.attacker") return <td key={name}><Badge kind="warn">attacker</Badge></td>;
    if (name === "source.ip" && r["ir.attacker"] === "true") {
      return <td key={name} title={`${String(v)} (noted attacker IP)`}><span className="codecell"><span className="lbl">{String(v)}</span><Badge kind="err">attacker</Badge></span></td>;
    }
    if (name === "http.response.status_code") return <td key={name} className="right"><span className={`chip ${statusClass(v)}`}>{String(v)}</span></td>;
    const t = typeOf.get(name);
    if (t === "bigint") return <td key={name} className="right">{Number(v).toLocaleString("en-US")}</td>;
    if (t === "int") return <td key={name} className="right">{String(v)}</td>;
    return <td key={name} title={String(v)}><div className="clamp">{String(v)}</div></td>;
  };

  return (
    <main className="discover-main" data-agent={agentMode ? "1" : undefined}>
      <div className="qrow">
        <form onSubmit={(e) => { e.preventDefault(); setIdxOpen(false); setIdxFilter(false); setIdxHi(-1); setParams({ ...indexPatch(indexDraft), q: draft }); }} className="qbar" role="search">
          <div ref={idxWrapRef} className="idx-wrap">
            <input ref={idxRef} className="input mono idx-in" value={indexDraft}
              onFocus={() => { setIdxOpen(true); setIdxFilter(false); setIdxHi(-1); }}
              onClick={() => { setIdxOpen(true); setIdxFilter(false); }}
              onChange={(e) => { setIndexDraft(e.target.value); setIdxOpen(true); setIdxFilter(true); setIdxHi(-1); }}
              onBlur={(e) => {
                if (e.relatedTarget instanceof Node && idxWrapRef.current?.contains(e.relatedTarget)) return;
                setIdxOpen(false);
                setIdxFilter(false);
                setIdxHi(-1);
                commitIndex(indexDraft);
              }}
              onKeyDown={(e) => {
                if (e.key === "ArrowDown" && idxOptions.length) {
                  e.preventDefault();
                  setIdxOpen(true);
                  setIdxHi((i) => (i + 1) % idxOptions.length);
                } else if (e.key === "ArrowUp" && idxOptions.length) {
                  e.preventDefault();
                  setIdxOpen(true);
                  setIdxHi((i) => (i <= 0 ? idxOptions.length - 1 : i - 1));
                } else if (e.key === "Enter" && idxOpen && idxHi >= 0 && idxOptions[idxHi]) {
                  e.preventDefault();
                  pickIndex(idxOptions[idxHi].pattern);
                } else if (e.key === "Escape" && idxOpen) {
                  e.preventDefault();
                  e.stopPropagation();
                  setIdxOpen(false);
                  setIdxFilter(false);
                  setIdxHi(-1);
                }
              }}
              role="combobox" aria-expanded={idxOpen} aria-controls="ir-idx-menu" aria-autocomplete="list"
              spellCheck={false} autoComplete="off" placeholder="* (all)" aria-label="Index pattern"
              title="Index pattern over event.dataset, like a Kibana data view: apache.access*, system.*, a,b" />
            <button type="button" className="idx-btn" aria-label="Show index list" aria-expanded={idxOpen} tabIndex={-1}
              onMouseDown={(e) => e.preventDefault()}
              onClick={() => { setIdxOpen((o) => !o); setIdxFilter(false); setIdxHi(-1); idxRef.current?.focus(); }}>
              <Icon name="chevronDown" size={12} />
            </button>
            {idxOpen && (
              <div id="ir-idx-menu" className="idx-menu" role="listbox" aria-label="Index patterns">
                {idxOptions.length === 0 ? <div className="idx-empty">Custom pattern — press Enter</div> : idxOptions.map((o, i) => {
                  const active = (o.pattern === "*" && index === "") || o.pattern === index;
                  return (
                    <button key={o.pattern} type="button" role="option" aria-selected={active}
                      className={`idx-opt${active ? " active" : ""}${idxHi === i ? " hi" : ""}`}
                      onMouseDown={(e) => e.preventDefault()}
                      onMouseEnter={() => setIdxHi(i)}
                      onClick={() => pickIndex(o.pattern)}>
                      <span className="mono">{o.pattern === "*" ? "* (all)" : o.pattern}</span>
                      <span className="c">{o.count.toLocaleString("en-US")}</span>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
          <span className="lead" aria-hidden><Icon name="search" /></span>
          <input ref={qRef} className="input q-in" value={draft} onChange={(e) => setDraft(e.target.value)} spellCheck={false} autoComplete="off"
            placeholder="Search events (KQL)" aria-label="Query" />
          <button className="btn primary">Search</button>
        </form>
        <SavedQueries
          incidentId={id}
          hosts={hosts}
          items={savedQueries}
          setItems={setSavedQueries}
          current={{
            q: draft,
            index: indexDraft.trim() === "*" ? "" : indexDraft.trim(),
            cols: colsParam,
            host,
            from,
            to,
            all,
            sort: asc ? "asc" : "desc",
          }}
          onApply={applySaved}
        />
        <button type="button" className={`btn agent-toggle${agentMode ? " active" : ""}`} aria-pressed={agentMode}
          onClick={() => setParams({ agent: agentMode ? "" : "1" })} title="Toggle AI Agent investigation mode">
          <Icon name="sparkles" size={14} />AI Agent
        </button>
      </div>
      {agentMode && (
        <AgentPanel
          incidentId={id}
          savedQueries={savedQueries}
          initialMode={initialAgentMode}
          initialIp={initialAgentIp}
          initialView={initialAgentView}
          initialRunId={initialAgentRunId}
          onSavedRefresh={loadSaved}
          onApplySaved={applySaved}
          onClose={() => setParams({ agent: "", mode: "", ip: "", tab: "", run: "" })}
        />
      )}
      <div className="hint">
        index <code>{index || "*"}</code>:{" "}
        {matched.length === 0 ? "no dataset matches" : (
          <span title={matched.map((i) => i.name).join("\n")}>
            {matched.slice(0, 3).map((i) => i.name).join(", ")}{matched.length > 3 && `, +${matched.length - 3} more`}
          </span>
        )} &middot; e.g. <code>{HINT}</code> &middot; press <kbd>/</kbd> to focus
      </div>
      {err && !down && <div className="qerr" role="alert">{caret ?? err.error}</div>}
      {down && <ApiDown onRetry={() => setTick((n) => n + 1)} />}

      <div className="toolbar">
        <Icon name="clock" className="ico muted" />
        <div className="seg" role="group" aria-label="Time range">
          {PRESETS.map(([key, label, days]) => (
            <button key={key} className={`btn${activePreset === key ? " active" : ""}`} aria-pressed={activePreset === key} onClick={() => preset(days)} disabled={latest === null}>{label}</button>
          ))}
          <button className={`btn${all ? " active" : ""}`} aria-pressed={all} onClick={() => setParams({ all: "1", from: "", to: "" })}>All data</button>
        </div>
        {all || (!from && !to) ? (
          <span className="muted">Range: all data</span>
        ) : (
          <>
            <label>From <input className="input dt-in" value={fromD} onChange={(e) => setFromD(e.target.value)} onBlur={() => commitRange("from", fromD)} onKeyDown={(e) => e.key === "Enter" && commitRange("from", fromD)} aria-label="From" /></label>
            <label>To <input className="input dt-in" value={toD} onChange={(e) => setToD(e.target.value)} onBlur={() => commitRange("to", toD)} onKeyDown={(e) => e.key === "Enter" && commitRange("to", toD)} aria-label="To" /></label>
          </>
        )}
        <span className="spacer" />
        <label><Icon name="server" /><select className="select" value={host} onChange={(e) => setParams({ host: e.target.value })} aria-label="Host">
          <option value="">All hosts</option>
          {hosts.map((h) => <option key={h.id} value={h.id}>{h.hostname}</option>)}
        </select></label>
        <label><Icon name="globe" /><select className="select" value={tz} onChange={(e) => setParams({ tz: e.target.value })} aria-label="Time zone">
          {TZS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          {!TZS.some(([v]) => v === tz) && <option value={tz}>{tzName(tz)}</option>}
        </select></label>
        <span className="sep" aria-hidden />
        <button className={`btn ghost${logScale ? " active" : ""}`} aria-pressed={logScale} onClick={() => setParams({ log: logScale ? "" : "1" })}><Icon name="chart" />Log scale</button>
        <a className="btn ghost" href={`${base}/export?${qs()}`} download title="Elasticsearch _bulk body (NDJSON, ECS) of the events matching this index, query, range and host"><Icon name="download" />Export _bulk</a>
      </div>

      <Histogram data={hist} tz={tz} log={logScale} loading={loading} onRange={(f, t) => setParams({ from: f, to: t, all: "" })} />

      <div className="layout">
        <aside className="side" aria-label="Fields">
          <input className="input" value={fieldFilter} onChange={(e) => setFieldFilter(e.target.value)} placeholder="Filter fields" aria-label="Filter fields" />
          <h3>Selected fields <span className="n">{selected.length}</span><span className="spacer" />{colsParam && <button className="btn sm ghost" onClick={() => setParams({ cols: "" })} title="Back to the default columns of this index">Reset</button>}</h3>
          {selected.map((f) => fieldRow(f, true))}
          {selected.length === 0 && <small>None: the table shows only the time</small>}
          <h3>Available fields <span className="n">{available.length}</span></h3>
          {available.map((f) => fieldRow(f))}
          {available.length === 0 && <small>No matching fields</small>}
          {empty.length > 0 && (
            <details style={{ marginTop: 8 }}>
              <summary className="muted">Empty in this index ({empty.length})</summary>
              {empty.map((f) => fieldRow(f))}
            </details>
          )}
        </aside>

        <section style={{ minWidth: 0 }} aria-busy={loading}>
          <div className="summary">
            <span>{total === null ? (loading ? "Loading..." : "") : <><span className="total">{total.toLocaleString("en-US")}</span> events</>}{rows.length > 0 && total !== null ? ` (showing ${rows.length.toLocaleString("en-US")})` : ""}</span>
            <span>Times in {tzName(tz)}</span>
          </div>
          <table className="dt" style={{ opacity: loading && rows.length ? 0.6 : 1 }}>
            <colgroup>
              <col style={{ width: 190 }} />
              {cols.map((c) => <col key={c} style={c === flex ? undefined : { width: widthOf(c) ?? 200 }} />)}
            </colgroup>
            <thead>
              <tr>
                <th aria-sort={asc ? "ascending" : "descending"}>
                  <button className="th-sort" onClick={() => setParams({ sort: asc ? "" : "asc" })} title={asc ? "Oldest first (click for newest first)" : "Newest first (click for oldest first)"}>
                    Time ({tzName(tz)}) <Icon name={asc ? "arrowUp" : "arrowDown"} size={12} />
                  </button>
                </th>
                {cols.map((c, i) => (
                  <th key={c} ref={(el) => { if (el) thRefs.current.set(c, el); else thRefs.current.delete(c); }} className={typeOf.get(c) === "int" || typeOf.get(c) === "bigint" ? "right" : undefined}>
                    <span className="th-col">{c}
                      {i > 0 && <button className="th-x" aria-label={`Move column ${c} left`} title="Move left" onClick={() => moveCol(c, cols[i - 1], false)}><Icon name="chevronLeft" size={12} /></button>}
                      {i < cols.length - 1 && <button className="th-x" aria-label={`Move column ${c} right`} title="Move right" onClick={() => moveCol(c, cols[i + 1], true)}><Icon name="chevronRight" size={12} /></button>}
                      <button className="th-x" aria-label={`Remove column ${c}`} title="Remove column" onClick={() => toggleCol(c)}><Icon name="x" size={12} /></button></span>
                    {i < cols.length - 1 && <span className="th-resize" role="separator" aria-orientation="vertical" title="Drag to resize, double-click to reset" onPointerDown={(e) => startResize(e, i)} onDoubleClick={() => resetWidth(i)} />}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => {
                const rid = String(r.id);
                return (
                  <Fragment key={rid}>
                    <tr className="ev" tabIndex={0} aria-expanded={open === rid} ref={(el) => { if (el) rowRefs.current.set(rid, el); else rowRefs.current.delete(rid); }}
                      onClick={() => setOpen(open === rid ? null : rid)} onContextMenu={(e) => cellMenu(e, r)}
                      onKeyDown={(e) => { if (e.key === "Enter" && e.target === e.currentTarget) setOpen(open === rid ? null : rid); }}>
                      <td className="ts">{fmtTime(r["@timestamp"], tz)}</td>
                      {cols.map((c) => cell(c, r))}
                    </tr>
                    {open === rid && <tr><td colSpan={cols.length + 1} style={{ padding: 0 }}><EventDetail incident={id} id={rid} tz={tz} at={{ file: String(r.file_id), line: Number(r.line_no) }} act={{ cols, toggleCol, q, setQ: (v) => setParams({ q: v }) }} /></td></tr>}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
          {loading && rows.length === 0 && <Skeleton rows={10} />}
          {!loading && !err && rows.length === 0 && (
            <div className="empty">
              <Icon name="search" size={24} />
              No events match <code>{q || "(empty query)"}</code><br />
              <small>in index <code>{index || "*"}</code>, the selected time range and host.</small>
              {!all && <div style={{ marginTop: 10 }}><button className="btn" onClick={() => setParams({ all: "1", from: "", to: "" })}>Search all data</button></div>}
            </div>
          )}
          {next && <p style={{ textAlign: "center" }}><button className="btn" onClick={loadMore}>Load more</button></p>}
          {menu && (
            <div ref={menuRef} className="ctxmenu" role="menu" aria-label={`${menu.field} filter`}
              style={{ left: Math.min(menu.x, window.innerWidth - 260), top: Math.min(menu.y, window.innerHeight - (menu.value !== null ? 168 : 104)) }}>
              <div className="h" title={menu.value !== null ? `${menu.field}: ${menu.value}` : `${menu.field} (empty)`}>
                {menu.value !== null ? `${menu.field}: ${menu.value}` : `${menu.field} (empty)`}
              </div>
              {menu.value !== null && (
                <>
                  {[false, true].map((neg) => {
                    const on = hasTerm(q, menu.field, menu.value!, neg);
                    return (
                      <button key={`v-${neg}`} type="button" role="menuitem" className="btn sm ghost" onClick={() => { setParams({ q: toggleTerm(q, menu.field, menu.value!, neg) }); setMenu(null); }}>
                        <Icon name={neg ? "minus" : "filter"} size={12} />{neg ? (on ? "Remove exclusion" : "Filter out value") : (on ? "Remove filter" : "Filter for value")}
                      </button>
                    );
                  })}
                  <div className="sep" role="separator" />
                </>
              )}
              {[false, true].map((neg) => {
                const on = hasExists(q, menu.field, neg);
                return (
                  <button key={`e-${neg}`} type="button" role="menuitem" className="btn sm ghost" onClick={() => { setParams({ q: toggleExists(q, menu.field, neg) }); setMenu(null); }}>
                    <Icon name={neg ? "minus" : "filter"} size={12} />{neg ? (on ? "Remove not-exists filter" : "Field does not exist") : (on ? "Remove exists filter" : "Field exists")}
                  </button>
                );
              })}
            </div>
          )}
        </section>
      </div>
    </main>
  );
}

export default function Page() {
  return <Suspense fallback={<Skeleton />}><Discover /></Suspense>;
}
