"use client";
import type { AgentModeKind, AgentRunRecord, SavedQuery } from "@ir/shared";
import Link from "next/link";
import { useParams, usePathname, useRouter, useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiDown, Badge, CopyButton, Skeleton } from "../../../components/Bits";
import HandoffBox from "../../../components/HandoffBox";
import Icon from "../../../components/Icon";
import Markdown, { extractHeadings } from "../../../components/Markdown";
import { api } from "../../../lib/api";
import { savedQueryUrl } from "../../../lib/links";

const MODE_LABELS: Record<AgentModeKind, string> = {
  summary: "Attack Summary",
  ip: "Investigate IP",
  full: "Full IR Report",
  chat: "Ask Agent",
};

interface LocalDoc {
  title: string;
  markdown: string;
}

function ReportsReader() {
  const { id } = useParams<{ id: string }>();
  const sp = useSearchParams();
  const router = useRouter();
  const pathname = usePathname();
  const runParam = sp.get("run");

  const [runs, setRuns] = useState<AgentRunRecord[]>([]);
  const [savedQueries, setSavedQueries] = useState<SavedQuery[]>([]);
  const [loading, setLoading] = useState(true);
  const [down, setDown] = useState(false);
  const [filter, setFilter] = useState("");
  const [modeFilter, setModeFilter] = useState<AgentModeKind | "all">("all");
  const [rawView, setRawView] = useState(false);
  const [localDoc, setLocalDoc] = useState<LocalDoc | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const load = useCallback(async () => {
    setLoading(true);
    const [r, q] = await Promise.all([
      api<AgentRunRecord[]>(`/api/incidents/${id}/agent/runs`),
      api<SavedQuery[]>(`/api/incidents/${id}/queries`),
    ]);
    setLoading(false);
    setDown(!r.ok && !!r.err.down);
    if (r.ok) setRuns(r.data);
    if (q.ok) setSavedQueries(q.data);
  }, [id]);

  useEffect(() => { void load(); }, [load]);

  const selectRun = (runId: string) => {
    setLocalDoc(null);
    router.replace(`${pathname}?${new URLSearchParams({ run: runId }).toString()}`);
  };

  const activeRun = useMemo(() => {
    if (localDoc) return null;
    if (runParam) return runs.find((r) => r.id === runParam) ?? runs[0] ?? null;
    return runs[0] ?? null;
  }, [runs, runParam, localDoc]);

  const savedById = useMemo(() => new Map(savedQueries.map((s) => [s.id, s])), [savedQueries]);
  const activeSaved = useMemo(
    () => (activeRun ? activeRun.saved_query_ids.map((sid) => savedById.get(sid)).filter((x): x is SavedQuery => !!x) : []),
    [activeRun, savedById],
  );

  const filteredRuns = useMemo(() => {
    const f = filter.trim().toLowerCase();
    return runs.filter((r) => {
      if (modeFilter !== "all" && r.mode !== modeFilter) return false;
      if (!f) return true;
      return r.title.toLowerCase().includes(f) || r.prompt.toLowerCase().includes(f) || r.markdown.toLowerCase().includes(f);
    });
  }, [runs, filter, modeFilter]);

  const currentMd = localDoc ? localDoc.markdown : activeRun?.markdown ?? "";
  const currentTitle = localDoc ? localDoc.title : activeRun?.title ?? "";
  const headings = useMemo(() => extractHeadings(currentMd), [currentMd]);

  async function deleteRun(run: AgentRunRecord) {
    const r = await api<{ ok: boolean }>(`/api/incidents/${id}/agent/runs/${run.id}`, { method: "DELETE" });
    if (!r.ok) return;
    setRuns((prev) => {
      const next = prev.filter((x) => x.id !== run.id);
      if (activeRun?.id === run.id) {
        if (next[0]) router.replace(`${pathname}?${new URLSearchParams({ run: next[0].id }).toString()}`);
        else router.replace(pathname);
      }
      return next;
    });
  }

  function downloadMd() {
    if (!currentMd) return;
    const slug = (activeRun ? `${id}-${activeRun.mode}` : currentTitle.replace(/\.md$/i, "")) || `${id}-report`;
    const blob = new Blob([currentMd], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${slug}.md`;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function openLocalFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setLocalDoc({ title: file.name, markdown: text });
    setRawView(false);
    e.target.value = "";
  }

  return (
    <main className="reports-page">
      <div className="pagehead no-print">
        <h1><Icon name="sparkles" size={18} className="ico" style={{ color: "var(--accent)", marginRight: 6 }} />AI Reports &amp; Markdown Reader</h1>
        <span className="sub">{runs.length} saved {runs.length === 1 ? "report" : "reports"}</span>
        <span className="spacer" />
        <input ref={fileRef} type="file" accept=".md,.markdown,.txt" onChange={openLocalFile} style={{ display: "none" }} />
        <button type="button" className="btn" onClick={() => fileRef.current?.click()} title="Preview any local Markdown (.md) file in the reader">
          <Icon name="file" size={14} />Open .md file
        </button>
        <Link className="btn primary" href={`/incidents/${id}/discover?agent=1`}>
          <Icon name="sparkles" size={14} />Run AI Agent
        </Link>
      </div>

      {down && <ApiDown onRetry={load} />}

      <div className={`rep-layout${headings.length > 1 && !rawView ? " has-toc" : ""}`}>
        <aside className="rep-side no-print" aria-label="AI reports list">
          <input className="input" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter reports..." aria-label="Filter reports" />
          <div className="rep-modes" role="group" aria-label="Filter by mode">
            {(["all", "full", "ip", "summary", "chat"] as const).map((m) => (
              <button key={m} type="button" className={`btn sm${modeFilter === m ? " active" : " ghost"}`} onClick={() => setModeFilter(m)}>
                {m === "all" ? "All" : m}
              </button>
            ))}
          </div>

          {loading ? <Skeleton rows={5} /> : filteredRuns.length === 0 ? (
            <div className="sq-empty">
              {runs.length === 0 ? "No AI reports yet." : "No reports match the filter."}
            </div>
          ) : (
            <div className="rep-list">
              {filteredRuns.map((r) => (
                <button key={r.id} type="button" className={`rep-item${!localDoc && activeRun?.id === r.id ? " active" : ""}`} onClick={() => selectRun(r.id)}>
                  <div className="rep-item-top">
                    <span className="row" style={{ gap: 4 }}>
                      <Badge kind="info">{r.mode}</Badge>
                      {r.status === "interrupted" && <Badge kind="warn">interrupted</Badge>}
                    </span>
                    <span className="mono">{r.created_at.slice(0, 16).replace("T", " ")}</span>
                  </div>
                  <div className="rep-item-title">{r.title}</div>
                  <div className="rep-item-meta">
                    {r.steps.length} tool calls{r.saved_query_ids.length > 0 ? ` · ${r.saved_query_ids.length} saved searches` : ""}
                  </div>
                </button>
              ))}
            </div>
          )}
        </aside>

        <article className="rep-main">
          {loading ? <Skeleton rows={12} /> : !activeRun && !localDoc ? (
            <div className="panel empty">
              <Icon name="sparkles" size={28} />
              <strong>No AI reports yet for this incident</strong>
              <br />
              <small>Run an Attack Summary, IP Investigation, or Full IR Report from Discover AI Agent Mode — or open any local <code>.md</code> file to read it here.</small>
              <div className="row" style={{ justifyContent: "center", marginTop: 14 }}>
                <Link className="btn primary" href={`/incidents/${id}/discover?agent=1&mode=full`}><Icon name="sparkles" size={14} />Generate Full IR Report</Link>
                <Link className="btn" href={`/incidents/${id}/discover?agent=1&mode=summary`}>Attack Summary</Link>
                <button type="button" className="btn" onClick={() => fileRef.current?.click()}><Icon name="file" size={14} />Open .md file</button>
              </div>
            </div>
          ) : (
            <div className="rep-doc">
              <header className="rep-doc-h">
                <div className="row" style={{ gap: 8 }}>
                  {localDoc ? <Badge kind="muted">Local Markdown</Badge> : <Badge kind="info">{MODE_LABELS[activeRun!.mode]}</Badge>}
                  {activeRun?.status === "interrupted" && <Badge kind="warn">Interrupted</Badge>}
                  {activeRun?.status === "completed" && activeRun.exhausted && <Badge kind="warn">Turn limit reached</Badge>}
                  <strong style={{ fontSize: 15 }}>{currentTitle}</strong>
                  {activeRun && <small className="mono">{activeRun.created_at.slice(0, 19).replace("T", " ")} UTC</small>}
                </div>
                <div className="row no-print" style={{ gap: 6 }}>
                  {activeRun?.status === "interrupted" && activeRun.resumable && (
                    <Link className="btn sm primary" href={`/incidents/${id}/discover?agent=1&run=${encodeURIComponent(activeRun.id)}`}>
                      <Icon name="refresh" size={12} />Resume in AI Agent
                    </Link>
                  )}
                  <div className="seg" role="group" aria-label="Markdown view mode">
                    <button type="button" className={`btn sm${!rawView ? " active" : ""}`} onClick={() => setRawView(false)}>Reader</button>
                    <button type="button" className={`btn sm${rawView ? " active" : ""}`} onClick={() => setRawView(true)}>Raw .md</button>
                  </div>
                  <CopyButton text={currentMd} label="copy md" />
                  <button type="button" className="btn sm" onClick={downloadMd}><Icon name="download" size={12} />Download</button>
                  <button type="button" className="btn sm" onClick={() => window.print()}>Print / PDF</button>
                  {activeRun && (
                    <button type="button" className="btn sm ghost" aria-label="Delete report" title="Delete report" onClick={() => void deleteRun(activeRun)}>
                      <Icon name="trash" size={13} />
                    </button>
                  )}
                </div>
              </header>

              {activeRun?.status === "completed" && activeRun.exhausted && (
                <div className="agent-limit-tip no-print">
                  <div className="row" style={{ gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                    <Badge kind="warn">Turn limit reached</Badge>
                    <strong style={{ fontSize: 13 }}>Batas step investigasi tercapai — gunakan MCP untuk analisa yang lebih mendalam</strong>
                    <span className="spacer" />
                    <Link className="btn sm primary" href={`/mcp-guide?incident=${encodeURIComponent(id)}`}>
                      <Icon name="terminal" size={12} />Tutorial Penggunaan MCP
                    </Link>
                    {activeRun.resumable && (
                      <Link className="btn sm" href={`/incidents/${id}/discover?agent=1&run=${encodeURIComponent(activeRun.id)}`}>
                        <Icon name="refresh" size={12} />Continue (+8 steps)
                      </Link>
                    )}
                  </div>
                  <small style={{ display: "block", marginTop: 4 }}>
                    Hubungkan Claude Desktop, Cursor, Windsurf, atau Claude Code ke endpoint MCP IR Explorer agar bisa melakukan investigasi lanjutan tanpa batas step dan tetap memanfaatkan laporan sebelumnya lewat <code>list_agent_runs</code> / <code>read_agent_run</code>.
                  </small>
                </div>
              )}

              {activeSaved.length > 0 && (
                <div className="rep-saved no-print">
                  <small><Icon name="bookmark" size={12} /> Saved searches ({activeSaved.length}):</small>
                  {activeSaved.map((sq) => (
                    <Link key={sq.id} className="btn sm" href={savedQueryUrl(id, sq)} title={sq.q || "(all events)"}>
                      <Icon name="search" size={11} />{sq.name}
                    </Link>
                  ))}
                </div>
              )}

              {activeRun && (
                <HandoffBox
                  incidentId={id}
                  run={activeRun}
                  allRuns={runs}
                  onUpdated={(updated) => setRuns((prev) => prev.map((x) => (x.id === updated.id ? updated : x)))}
                  onSelectRun={selectRun}
                />
              )}

              {activeRun && activeRun.steps.length > 0 && (
                <details className="agent-trace no-print">
                  <summary>Investigation trace ({activeRun.steps.length} tool calls)</summary>
                  <div className="agent-steps" style={{ marginTop: 6 }}>
                    {activeRun.steps.map((s, idx) => (
                      <span key={idx} className={`agent-step${s.ok ? "" : " err"}`} title={JSON.stringify(s.args)}>
                        <code>{s.tool}</code> {s.summary}
                      </span>
                    ))}
                  </div>
                </details>
              )}

              <div className="rep-prose">
                {rawView ? <pre className="raw">{currentMd}</pre> : <Markdown content={currentMd} incidentId={id} />}
              </div>
            </div>
          )}
        </article>

        {headings.length > 1 && !rawView && (
          <nav className="rep-toc no-print" aria-label="Table of contents">
            <h3>Contents</h3>
            {headings.map((h) => (
              <a key={h.id} href={`#${h.id}`} className={`toc-l${h.level}`}>{h.text}</a>
            ))}
          </nav>
        )}
      </div>
    </main>
  );
}

export default function Page() {
  return <Suspense fallback={<Skeleton />}><ReportsReader /></Suspense>;
}
