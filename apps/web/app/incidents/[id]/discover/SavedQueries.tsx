"use client";
import type { Host, SavedQuery } from "@ir/shared";
import { useEffect, useMemo, useRef, useState } from "react";
import Icon from "../../../components/Icon";
import { api } from "../../../lib/api";

export interface DiscoverState {
  q: string;
  index: string;
  cols: string | null;
  host: string;
  from: string;
  to: string;
  all: boolean;
  sort: "asc" | "desc";
}

interface Props {
  incidentId: string;
  hosts: Host[];
  current: DiscoverState;
  onApply: (sq: SavedQuery) => void;
}

export default function SavedQueries({ incidentId, hosts, current, onApply }: Props) {
  const [items, setItems] = useState<SavedQuery[]>([]);
  const [open, setOpen] = useState<"save" | "list" | null>(null);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [isGlobal, setIsGlobal] = useState(false);
  const [includeTime, setIncludeTime] = useState(true);
  const [filter, setFilter] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const wrapRef = useRef<HTMLDivElement>(null);

  const base = `/api/incidents/${incidentId}/queries`;
  const active = useMemo(() => items.find((i) => i.id === activeId) ?? null, [items, activeId]);
  const hostName = useMemo(() => new Map(hosts.map((h) => [h.id, h.hostname])), [hosts]);

  useEffect(() => {
    let stop = false;
    setActiveId(null);
    api<SavedQuery[]>(base).then((r) => { if (!stop && r.ok) setItems(r.data); });
    return () => { stop = true; };
  }, [base]);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: PointerEvent) => { if (!(e.target instanceof Node && wrapRef.current?.contains(e.target))) setOpen(null); };
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") { e.stopPropagation(); setOpen(null); } };
    window.addEventListener("pointerdown", onDown, true);
    window.addEventListener("keydown", onKey, true);
    return () => { window.removeEventListener("pointerdown", onDown, true); window.removeEventListener("keydown", onKey, true); };
  }, [open]);

  function openSave() {
    if (open === "save") { setOpen(null); return; }
    setErr(null);
    if (active) {
      setName(active.name);
      setIsGlobal(active.incident_id === null);
      setIncludeTime(active.all || !!(active.from || active.to));
    } else {
      setName("");
      setIsGlobal(false);
      setIncludeTime(true);
    }
    setOpen("save");
  }

  function openList() {
    if (open === "list") { setOpen(null); return; }
    setErr(null);
    setFilter("");
    setOpen("list");
  }

  async function persist(updateId: string | null) {
    const trimmed = name.trim();
    if (!trimmed) { setErr("Name is required"); return; }
    setBusy(true);
    setErr(null);
    const body = {
      name: trimmed,
      global: isGlobal,
      q: current.q,
      index: current.index,
      cols: current.cols,
      host: isGlobal ? "" : current.host,
      from: includeTime && !current.all ? current.from : "",
      to: includeTime && !current.all ? current.to : "",
      all: includeTime ? current.all : false,
      sort: current.sort,
    };
    const r = updateId
      ? await api<SavedQuery>(`${base}/${updateId}`, { method: "PUT", body })
      : await api<SavedQuery>(base, { body });
    setBusy(false);
    if (!r.ok) { setErr(r.err.error); return; }
    setItems((prev) => [r.data, ...prev.filter((x) => x.id !== r.data.id)]);
    setActiveId(r.data.id);
    setOpen(null);
  }

  async function remove(sq: SavedQuery) {
    setErr(null);
    const r = await api<{ ok: boolean }>(`${base}/${sq.id}`, { method: "DELETE" });
    if (!r.ok) { setErr(r.err.error); return; }
    setItems((prev) => prev.filter((x) => x.id !== sq.id));
    if (activeId === sq.id) setActiveId(null);
  }

  const filtered = useMemo(() => {
    const f = filter.trim().toLowerCase();
    return f ? items.filter((i) => i.name.toLowerCase().includes(f) || i.q.toLowerCase().includes(f) || i.index.toLowerCase().includes(f)) : items;
  }, [items, filter]);

  const incidentItems = filtered.filter((i) => i.incident_id !== null);
  const globalItems = filtered.filter((i) => i.incident_id === null);

  const summaryParts = ["query", "index", "columns", "sort"];
  if (!isGlobal && current.host) summaryParts.push("host");
  if (includeTime) summaryParts.push(current.all ? "all data" : "time range");

  const renderGroup = (title: string, list: SavedQuery[]) => list.length > 0 && (
    <div>
      <div className="sq-grp">{title}</div>
      {list.map((sq) => {
        const meta: string[] = [];
        if (sq.index) meta.push(sq.index);
        if (sq.host) meta.push(hostName.get(sq.host) ?? sq.host);
        if (sq.all) meta.push("all data");
        else if (sq.from || sq.to) meta.push("time range");
        if (sq.sort === "asc") meta.push("oldest first");
        return (
          <div key={sq.id} className={`sq-item${sq.id === activeId ? " active" : ""}`}>
            <button type="button" className="sq-load" onClick={() => { setActiveId(sq.id); onApply(sq); setOpen(null); }}>
              <div className="sq-top">
                <span className="sq-name">{sq.name}</span>
                {meta.length > 0 && <span className="sq-meta">{meta.join(" · ")}</span>}
              </div>
              <div className="sq-q" title={sq.q || "(all events)"}>{sq.q || "(all events)"}</div>
            </button>
            <button type="button" className="btn sm icon ghost sq-del" aria-label={`Delete ${sq.name}`} title="Delete saved query" onClick={() => void remove(sq)}>
              <Icon name="trash" size={13} />
            </button>
          </div>
        );
      })}
    </div>
  );

  return (
    <div className="sq-wrap" ref={wrapRef}>
      <button type="button" className={`btn${open === "save" ? " active" : ""}`} aria-expanded={open === "save"} onClick={openSave} title="Save current Discover query">
        <Icon name="bookmark" size={14} />Save
      </button>
      <button type="button" className={`btn${open === "list" ? " active" : ""}`} aria-expanded={open === "list"} onClick={openList} title="Open a saved query">
        Saved{items.length > 0 && <span className="sq-cnt">{items.length}</span>}
        <Icon name="chevronDown" size={12} />
      </button>

      {open === "save" && (
        <form className="pop" onSubmit={(e) => { e.preventDefault(); void persist(active ? active.id : null); }}>
          <div className="pop-h">{active ? "Save or update query" : "Save query"}</div>
          <label className="pop-lbl">
            Name
            <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Webshell POST requests" maxLength={120} autoFocus required />
          </label>
          <div className="pop-lbl">
            Scope
            <div className="seg" role="group" aria-label="Saved query scope">
              <button type="button" className={`btn sm${!isGlobal ? " active" : ""}`} aria-pressed={!isGlobal} onClick={() => { setIsGlobal(false); setIncludeTime(true); }}>This incident</button>
              <button type="button" className={`btn sm${isGlobal ? " active" : ""}`} aria-pressed={isGlobal} onClick={() => { setIsGlobal(true); setIncludeTime(false); }}>Global</button>
            </div>
          </div>
          <label className="pop-chk">
            <input type="checkbox" checked={includeTime} onChange={(e) => setIncludeTime(e.target.checked)} />
            Include time range
          </label>
          <small className="pop-sub">Saves {summaryParts.join(", ")}.</small>
          {err && <div className="err-text" role="alert" style={{ fontSize: 12 }}>{err}</div>}
          <div className="row" style={{ marginTop: 4 }}>
            <button type="submit" className="btn primary sm" disabled={busy}>{active ? "Update" : "Save"}</button>
            {active && <button type="button" className="btn sm" disabled={busy} onClick={() => void persist(null)}>Save as new</button>}
            <span className="spacer" />
            <button type="button" className="btn ghost sm" onClick={() => setOpen(null)}>Cancel</button>
          </div>
        </form>
      )}

      {open === "list" && (
        <div className="pop wide" role="dialog" aria-label="Saved queries">
          {items.length > 0 && (
            <input className="input" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter saved queries..." aria-label="Filter saved queries" autoFocus />
          )}
          {err && <div className="err-text" role="alert" style={{ fontSize: 12, marginTop: 6 }}>{err}</div>}
          <div className="sq-list">
            {items.length === 0 ? (
              <div className="sq-empty">
                No saved queries yet.
                <div><button type="button" className="btn sm" style={{ marginTop: 6 }} onClick={openSave}>Save current query</button></div>
              </div>
            ) : filtered.length === 0 ? (
              <div className="sq-empty">No saved queries match &ldquo;{filter.trim()}&rdquo;.</div>
            ) : (
              <>
                {renderGroup("This incident", incidentItems)}
                {renderGroup("Global", globalItems)}
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
