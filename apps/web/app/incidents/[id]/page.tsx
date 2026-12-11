"use client";
import type { AttackerSummary, IncidentDetail, Job } from "@ir/shared";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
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
  const [attackers, setAttackers] = useState<AttackerSummary[]>([]);
  const [down, setDown] = useState(false);
  const load = useCallback(async () => {
    const [a, b, c, d] = await Promise.all([
      api<IncidentDetail>(`/api/incidents/${id}`),
      api<Job[]>(`/api/incidents/${id}/jobs`),
      api<VhostRow[]>(`/api/incidents/${id}/vhosts`),
      api<AttackerSummary[]>(`/api/incidents/${id}/attackers`),
    ]);
    if (c.ok) setVhosts(c.data);
    if (d.ok) setAttackers(d.data);
    setDown(!a.ok && !!a.err.down);
    if (a.ok) setInc(a.data);
    if (b.ok) setJobs(b.data);
  }, [id]);
  useEffect(() => {
    load();
    const t = setInterval(load, 2000); // polling is enough for v1
    return () => clearInterval(t);
  }, [load]);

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
        <div className="stat"><div className="l">Attacker IPs</div><div className={`v${attackers.length ? " warn" : ""}`}>{num(attackers.length)}</div></div>
      </div>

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
      {attackers.length > 0 && (
        <div className="row" style={{ marginBottom: 6 }}>
          <Link className="btn sm" href={`/incidents/${id}/discover?all=1&q=${encodeURIComponent("attacker:true")}`}><Icon name="search" size={12} />All attacker activity</Link>
          <Link className="btn sm ghost" href={`/incidents/${id}/discover?all=1&q=${encodeURIComponent("attack:*")}`}><Icon name="filter" size={12} />Attack events only</Link>
          <small>Every IP that triggers a detection rule is marked as an attacker across all its events.</small>
        </div>
      )}
      <table className="t">
        <thead><tr><th>Source IP</th><th>Detected attacks</th><th className="num">Attack events</th><th className="num">All IP events</th><th>Window (UTC)</th><th style={{ width: 1 }} /></tr></thead>
        <tbody>
          {attackers.map((a) => (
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
              </td>
            </tr>
          ))}
          {attackers.length === 0 && <tr><td colSpan={6} className="empty">No attack patterns detected yet.</td></tr>}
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
