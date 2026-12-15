"use client";
import type { AgentConfigPublic, AgentRunRecord, AttackersResult, IncidentDetail, Job } from "@ir/shared";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useCallback, useEffect, useRef, useState } from "react";
import { ApiDown, Badge, Skeleton } from "../../components/Bits";
import Icon from "../../components/Icon";
import { api } from "../../lib/api";
import { sourceUrl } from "../../lib/links";
import Acquisition from "./Acquisition";
import ImportPanel from "./ImportPanel";

interface VhostRow { id: string; host_id: string; hostname: string | null; server_name: string; server_aliases: string[]; document_root: string | null; access_logs: string[]; conf_file: string; conf_line: number; is_default: boolean }

const statusKind = (s: string) => (s === "done" ? "ok" : s === "failed" ? "err" : s === "running" ? "info" : "warn");
const num = (n: number) => n.toLocaleString("en-US");

export default function IncidentPage() {
  const { id } = useParams<{ id: string }>();
  const [inc, setInc] = useState<IncidentDetail | null>(null);
  const [jobs, setJobs] = useState<Job[]>([]);
  const [vhosts, setVhosts] = useState<VhostRow[]>([]);
  const [attackers, setAttackers] = useState<AttackersResult>({ rows: [], total: 0, total_all: 0, page: 1, limit: 10 });
  const [aiCfg, setAiCfg] = useState<AgentConfigPublic | null>(null);
  const [aiRuns, setAiRuns] = useState<AgentRunRecord[]>([]);
  const [attackerQ, setAttackerQ] = useState("");
  const [attackerPage, setAttackerPage] = useState(1);
  const [down, setDown] = useState(false);
  const attackerRef = useRef({ q: "", page: 1 });
  attackerRef.current = { q: attackerQ, page: attackerPage };
  const attInit = useRef("");
  const loadAttackers = useCallback(async (q: string, page: number) => {
    const qs = new URLSearchParams({ page: String(page), limit: "10" });
    if (q.trim()) qs.set("q", q.trim());
    const d = await api<AttackersResult>(`/api/incidents/${id}/attackers?${qs}`);
    if (d.ok && attackerRef.current.q === q && attackerRef.current.page === page) setAttackers(d.data);
  }, [id]);
  const load = useCallback(async () => {
    const { q, page } = attackerRef.current;
    // render each section as soon as its own endpoint resolves instead of blocking the page on the slowest one
    await Promise.all([
      api<IncidentDetail>(`/api/incidents/${id}`).then((a) => {
        setDown(!a.ok && !!a.err.down);
        if (a.ok) setInc(a.data);
      }),
      api<Job[]>(`/api/incidents/${id}/jobs`).then((b) => { if (b.ok) setJobs(b.data); }),
      api<VhostRow[]>(`/api/incidents/${id}/vhosts`).then((c) => { if (c.ok) setVhosts(c.data); }),
      api<AgentConfigPublic>("/api/agent/config").then((e) => { if (e.ok) setAiCfg(e.data); }),
      api<AgentRunRecord[]>(`/api/incidents/${id}/agent/runs`).then((f) => { if (f.ok) setAiRuns(f.data); }),
      loadAttackers(q, page),
    ]);
  }, [id, loadAttackers]);
  useEffect(() => { void load(); }, [load]);
  // only poll while a job is queued/running, chained after each load completes so slow responses never pile up
  const hasActiveJob = jobs.some((j) => j.status === "queued" || j.status === "running");
  useEffect(() => {
    if (!hasActiveJob) return;
    let stop = false;
    let t: ReturnType<typeof setTimeout>;
    const tick = async () => {
      await load();
      if (!stop) t = setTimeout(tick, 2000);
    };
    t = setTimeout(tick, 2000);
    return () => { stop = true; clearTimeout(t); };
  }, [hasActiveJob, load]);
  useEffect(() => {
    if (attInit.current !== id) { attInit.current = id; return; }
    loadAttackers(attackerQ, attackerPage);
  }, [id, loadAttackers, attackerQ, attackerPage]);

  const attackerPages = Math.max(1, Math.ceil(attackers.total / attackers.limit));
  useEffect(() => {
    if (attackerPage > attackerPages) setAttackerPage(attackerPages);
  }, [attackerPage, attackerPages]);

  async function rerunResolver() {
    await api(`/api/incidents/${id}/resolve`, { body: {} });
    load();
  }

  const hostName = (hid: string) => inc?.hosts.find((h) => h.id === hid)?.hostname ?? hid;

  if (!inc) return <main>{down ? <ApiDown onRetry={load} /> : <Skeleton />}</main>;
  return (
    <main>
      <div className="pagehead">
        <h1>{inc.name}</h1>
        <span className="sub">{id}</span>
        <span className="spacer" />
        <Link className="btn primary" href={`/incidents/${id}/discover`}>Open Discover<Icon name="arrowRight" /></Link>
      </div>
      {down && <ApiDown onRetry={load} />}

      <div className="stats">
        <div className="stat"><div className="l">Hosts</div><div className="v">{num(inc.hosts.length)}</div></div>
        <div className="stat"><div className="l">Acquisitions</div><div className="v">{num(inc.acquisitions.length)}</div></div>
        <div className="stat"><div className="l">Files</div><div className="v">{num(inc.acquisitions.reduce((s, a) => s + a.files, 0))}</div></div>
        <div className="stat"><div className="l">Events</div><div className="v">{num(inc.hosts.reduce((s, h) => s + h.events, 0))}</div></div>
        <div className="stat"><div className="l">Virtual hosts</div><div className="v">{num(vhosts.length)}</div></div>
        <div className="stat"><div className="l">Attacker IPs</div><div className={`v${attackers.total_all ? " warn" : ""}`}>{num(attackers.total_all)}</div></div>
      </div>

      <section className="ai-card" aria-label="AI Investigation Assistant">
        <div className="ai-card-top">
          <div>
            <div className="row" style={{ gap: 8 }}>
              <span className="ai-card-title"><Icon name="sparkles" size={15} />AI Investigation Assistant</span>
              {aiCfg && (
                <span className="ai-card-status">
                  <span className="dot" style={{ color: aiCfg.configured ? "var(--ok)" : "var(--warn)" }} aria-hidden />
                  {aiCfg.configured ? `${aiCfg.provider} · ${aiCfg.model}` : "API key or MCP ready"}
                </span>
              )}
            </div>
            <small className="ai-card-desc">
              Generate attack summaries, investigate attacker IPs with auto-saved Discover searches, or build a full 4-section Markdown IR report — using your AI API key or built-in MCP.
            </small>
          </div>
          <div className="row" style={{ gap: 6 }}>
            <Link className="btn sm ai-btn" href={`/incidents/${id}/discover?agent=1&mode=summary`}><Icon name="sparkles" size={12} />Attack Summary</Link>
            <Link className="btn sm" href={`/incidents/${id}/discover?agent=1&mode=ip`}>Investigate IP</Link>
            <Link className="btn sm" href={`/incidents/${id}/discover?agent=1&mode=full`}>Full IR Report</Link>
            <Link className="btn sm ghost" href={`/incidents/${id}/discover?agent=1&tab=mcp`}><Icon name="terminal" size={12} />MCP</Link>
            <Link className="btn sm" href={`/incidents/${id}/reports`}>
              <Icon name="file" size={12} />Reports{aiRuns.length > 0 ? ` (${aiRuns.length})` : ""}
            </Link>
          </div>
        </div>
        {aiRuns.length > 0 && (
          <div className="ai-card-runs">
            <small>Recent AI reports:</small>
            {aiRuns.slice(0, 3).map((r) => (
              <Link key={r.id} className="ai-run-link" href={`/incidents/${id}/reports?run=${encodeURIComponent(r.id)}`}>
                <Badge kind="info">{r.mode}</Badge>
                <span className="ai-run-title">{r.title}</span>
                <span className="mono muted">{r.created_at.slice(0, 16).replace("T", " ")}</span>
              </Link>
            ))}
          </div>
        )}
      </section>

      <Acquisition inc={inc} />

      <h2>Hosts</h2>
      <table className="t">
        <thead><tr><th>Host</th><th className="num">Acquisitions</th><th className="num">Events</th><th style={{ width: 1 }} /></tr></thead>
        <tbody>
          {inc.hosts.map((h) => (
            <tr key={h.id}>
              <td className="mono"><Icon name="server" className="ico muted" /> {h.hostname}</td>
              <td className="num mono">{num(h.acquisitions)}</td>
              <td className="num mono">{num(h.events)}</td>
              <td style={{ whiteSpace: "nowrap" }}>
                <Link className="btn sm ghost" href={`/incidents/${id}/discover?host=${encodeURIComponent(h.id)}`}><Icon name="search" size={12} />Events</Link>
                <Link className="btn sm ghost" href={sourceUrl(id, h.id, "/")}><Icon name="code" size={12} />Source</Link>
              </td>
            </tr>
          ))}
          {inc.hosts.length === 0 && <tr><td colSpan={4} className="empty"><Icon name="server" size={24} />No hosts yet. Import an evidence folder below.</td></tr>}
        </tbody>
      </table>

      <h2>Detected attackers</h2>
      {attackers.total_all > 0 && (
        <div className="row" style={{ marginBottom: 6 }}>
          <input
            type="search"
            className="input mono"
            style={{ width: 200, minHeight: 24, padding: "2px 8px", fontSize: 12 }}
            value={attackerQ}
            onChange={(e) => { setAttackerQ(e.target.value); setAttackerPage(1); }}
            placeholder="Search IP..."
            aria-label="Search attacker IP"
            spellCheck={false}
          />
          <Link className="btn sm" href={`/incidents/${id}/discover?all=1&q=${encodeURIComponent("attacker:true")}`}><Icon name="search" size={12} />All attacker activity</Link>
          <Link className="btn sm ghost" href={`/incidents/${id}/discover?all=1&q=${encodeURIComponent("attack:*")}`}><Icon name="filter" size={12} />Attack events only</Link>
          <small>Every IP that triggers a detection rule is marked as an attacker across all its events.</small>
          <span className="spacer" />
          {attackers.total > 0 && (
            <div className="row" style={{ gap: 6 }}>
              <small className="mono">
                {num((attackers.page - 1) * attackers.limit + 1)}–{num((attackers.page - 1) * attackers.limit + attackers.rows.length)} of {num(attackers.total)}
              </small>
              {attackerPages > 1 && (
                <div className="seg" role="group" aria-label="Attackers pagination">
                  <button type="button" className="btn sm" disabled={attackerPage <= 1} onClick={() => setAttackerPage((p) => Math.max(1, p - 1))} aria-label="Previous page"><Icon name="chevronLeft" size={12} />Prev</button>
                  <button type="button" className="btn sm" disabled={attackerPage >= attackerPages} onClick={() => setAttackerPage((p) => Math.min(attackerPages, p + 1))} aria-label="Next page">Next<Icon name="chevronRight" size={12} /></button>
                </div>
              )}
            </div>
          )}
        </div>
      )}
      <table className="t">
        <thead><tr><th>Source IP</th><th>Detected attacks</th><th className="num">Attack events</th><th className="num">All IP events</th><th>Window (UTC)</th><th style={{ width: 1 }} /></tr></thead>
        <tbody>
          {attackers.rows.map((a) => (
            <tr key={a.ip}>
              <td className="mono">{a.ip}</td>
              <td>
                <span className="row" style={{ gap: 4 }} title={`Rules: ${a.rules.join(", ")}`}>
                  {a.attacks.map((t) => <Badge key={t} kind="err">{t}</Badge>)}
                </span>
              </td>
              <td className="num mono">{num(a.attack_events)}</td>
              <td className="num mono">{num(a.total_events)}</td>
              <td className="mono">{a.first_seen ? `${a.first_seen.slice(0, 19).replace("T", " ")} → ${a.last_seen?.slice(0, 19).replace("T", " ") ?? ""}` : "-"}</td>
              <td style={{ whiteSpace: "nowrap" }}>
                <Link className="btn sm ghost" href={`/incidents/${id}/discover?all=1&q=${encodeURIComponent(`source.ip:"${a.ip}"`)}`}><Icon name="search" size={12} />Track IP</Link>
                <Link className="btn sm ghost" href={`/incidents/${id}/discover?all=1&q=${encodeURIComponent(`source.ip:"${a.ip}" AND attack:*`)}`}><Icon name="filter" size={12} />Attacks</Link>
                <Link className="btn sm ghost ai-inline" href={`/incidents/${id}/discover?agent=1&mode=ip&ip=${encodeURIComponent(a.ip)}`} title={`Investigate ${a.ip} with AI Agent`}><Icon name="sparkles" size={12} />Ask AI</Link>
              </td>
            </tr>
          ))}
          {attackers.rows.length === 0 && (
            <tr><td colSpan={6} className="empty">{attackerQ.trim() ? `No attacker IPs match "${attackerQ.trim()}".` : "No attack patterns detected yet."}</td></tr>
          )}
        </tbody>
      </table>

      <h2>Acquisitions</h2>
      <table className="t">
        <thead><tr><th>Host</th><th>Kind</th><th>Acquired at</th><th className="num">Files</th></tr></thead>
        <tbody>
          {inc.acquisitions.map((a) => (
            <tr key={a.id}>
              <td className="mono">{hostName(a.host_id)}</td><td className="mono">{a.kind}</td>
              <td className="mono">{a.acquired_at?.slice(0, 19) ?? "-"}</td><td className="num mono">{num(a.files)}</td>
            </tr>
          ))}
          {inc.acquisitions.length === 0 && <tr><td colSpan={4} className="empty">Nothing imported yet.</td></tr>}
        </tbody>
      </table>

      <h2>Virtual hosts</h2>
      <div className="row" style={{ marginBottom: 6 }}>
        <button className="btn" onClick={rerunResolver} title="Re-parse the web server config, resolve requests to files, and re-run attack detection"><Icon name="refresh" />Re-run resolver &amp; detection</button>
        <small>Runs automatically after each import.</small>
      </div>
      <table className="t">
        <thead><tr><th>Server name</th><th>Document root</th><th>Access log</th><th>Config</th></tr></thead>
        <tbody>
          {vhosts.map((v) => (
            <tr key={v.id}>
              <td className="mono">{v.server_name}{v.server_aliases.length > 0 && <small> +{v.server_aliases.length} aliases</small>}{v.is_default && <small> (global config)</small>}</td>
              <td className="mono">{v.document_root ?? "-"}</td>
              <td className="mono">{v.access_logs.join(", ") || "-"}</td>
              <td className="mono"><Link href={sourceUrl(id, v.host_id, v.conf_file, v.conf_line)}>{v.conf_file}:{v.conf_line}</Link></td>
            </tr>
          ))}
          {vhosts.length === 0 && <tr><td colSpan={4} className="empty">No Apache virtual hosts found (needs /etc/httpd/conf/httpd.conf in an acquisition).</td></tr>}
        </tbody>
      </table>

      <h2>Import</h2>
      <ImportPanel id={id} onImported={load} />

      <h2>Jobs</h2>
      <table className="t">
        <thead><tr><th>Created</th><th>Kind</th><th>Status</th><th style={{ width: 160 }}>Progress</th><th>Details</th></tr></thead>
        <tbody>
          {jobs.map((j) => (
            <tr key={j.id}>
              <td className="mono">{j.created_at.slice(0, 19)}</td>
              <td>{j.kind}</td>
              <td><Badge kind={statusKind(j.status)}><span className={`dot${j.status === "running" ? " live" : ""}`} aria-hidden />{j.status}</Badge></td>
              <td>
                <div className="progress" role="progressbar" aria-valuenow={j.progress} aria-valuemin={0} aria-valuemax={100}><div style={{ width: `${j.progress}%` }} /></div>
              </td>
              <td>
                {j.error && <div className="err-text">{j.error}</div>}
                {j.log && <details><summary>log ({j.log.split("\n").length} lines)</summary><pre className="raw">{j.log}</pre></details>}
              </td>
            </tr>
          ))}
          {jobs.length === 0 && <tr><td colSpan={5} className="empty">No jobs yet.</td></tr>}
        </tbody>
      </table>
    </main>
  );
}
