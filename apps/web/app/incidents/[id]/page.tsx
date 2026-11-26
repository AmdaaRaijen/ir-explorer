"use client";
import type { IncidentDetail, Job } from "@ir/shared";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import { ApiDown, Badge, Skeleton } from "../../components/Bits";
import { api } from "../../lib/api";
import { sourceUrl } from "../../lib/links";

interface Preview {
  artifacts: { name: string; host: string; kind: string; acquiredAt: string | null; files: number }[];
  unmatched: string[];
}

interface VhostRow { id: string; host_id: string; hostname: string | null; server_name: string; server_aliases: string[]; document_root: string | null; access_logs: string[]; conf_file: string; conf_line: number; is_default: boolean }

const statusKind = (s: string) => (s === "done" ? "ok" : s === "failed" ? "err" : s === "running" ? "info" : "warn");
const num = (n: number) => n.toLocaleString("en-US");

export default function IncidentPage() {
  const { id } = useParams<{ id: string }>();
  const [inc, setInc] = useState<IncidentDetail | null>(null);
  const [jobs, setJobs] = useState<Job[]>([]);
  const [vhosts, setVhosts] = useState<VhostRow[]>([]);
  const [down, setDown] = useState(false);
  const [path, setPath] = useState("");
  const [err, setErr] = useState("");
  const [preview, setPreview] = useState<Preview | null>(null);
  const [off, setOff] = useState<Set<string>>(new Set()); // unchecked folder names, sent as `exclude`

  const load = useCallback(async () => {
    const [a, b, c] = await Promise.all([api<IncidentDetail>(`/api/incidents/${id}`), api<Job[]>(`/api/incidents/${id}/jobs`), api<VhostRow[]>(`/api/incidents/${id}/vhosts`)]);
    if (c.ok) setVhosts(c.data);
    setDown(!a.ok && !!a.err.down);
    if (a.ok) setInc(a.data);
    if (b.ok) setJobs(b.data);
  }, [id]);
  useEffect(() => {
    load();
    const t = setInterval(load, 2000); // polling is enough for v1
    return () => clearInterval(t);
  }, [load]);

  async function runPreview(e: React.FormEvent) {
    e.preventDefault();
    const r = await api<Preview>(`/api/incidents/${id}/import/preview`, { body: { path } });
    setErr(r.ok ? "" : r.err.error);
    setPreview(r.ok ? r.data : null);
    setOff(new Set());
  }

  async function rerunResolver() {
    const r = await api(`/api/incidents/${id}/resolve`, { body: {} });
    setErr(r.ok ? "" : r.err.error);
    load();
  }

  async function startImport() {
    const r = await api(`/api/incidents/${id}/import`, { body: { path, exclude: [...off] } });
    setErr(r.ok ? "" : r.err.error);
    if (r.ok) setPreview(null);
    load();
  }

  const toggle = (name: string) => setOff((o) => { const n = new Set(o); if (!n.delete(name)) n.add(name); return n; });
  const byHost = preview ? Object.entries(Object.groupBy(preview.artifacts, (a) => a.host)) : [];
  const hostName = (hid: string) => inc?.hosts.find((h) => h.id === hid)?.hostname ?? hid;

  if (!inc) return <main>{down ? <ApiDown onRetry={load} /> : <Skeleton />}</main>;
  return (
    <main>
      <h1>{inc.name}</h1>
      {down && <ApiDown onRetry={load} />}
      <p><Link className="btn primary" href={`/incidents/${id}/discover`}>Open Discover</Link></p>

      <h2>Hosts</h2>
      <div className="cards">
        {inc.hosts.map((h) => (
          <div key={h.id} className="card">
            <div className="name mono">{h.hostname}</div>
            <div className="muted">{h.acquisitions} acquisitions</div>
            <div className="muted">{num(h.events)} events</div>
          </div>
        ))}
        {inc.hosts.length === 0 && <div className="muted">No hosts yet. Import an evidence folder below.</div>}
      </div>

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
        <button className="btn" onClick={rerunResolver} title="Re-parse the Apache config and resolve every request to a file again">Re-run resolver</button>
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
      <form onSubmit={runPreview} className="row">
        <input className="input mono" value={path} onChange={(e) => setPath(e.target.value)} placeholder="Absolute folder path on the server" aria-label="Evidence folder path" size={64} required />
        <button className="btn">Preview</button>
        {err && <span className="err-text" role="alert">{err}</span>}
      </form>
      {preview && (
        <div className="panel" style={{ marginTop: 8 }}>
          {byHost.map(([host, arts]) => (
            <table key={host} className="t" style={{ marginBottom: 8 }}>
              <caption style={{ textAlign: "left", padding: "4px 0" }}><b className="mono">{host}</b></caption>
              <tbody>
                {arts!.map((a) => (
                  <tr key={a.name}>
                    <td style={{ width: 28 }}><input type="checkbox" aria-label={`Import ${a.name}`} checked={!off.has(a.name)} onChange={() => toggle(a.name)} /></td>
                    <td className="mono">{a.name}</td><td>{a.kind}</td><td className="mono">{a.acquiredAt ?? "-"}</td><td className="num">{a.files} entries</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ))}
          {preview.unmatched.length > 0 && <p className="muted">Not recognised (ignored): <span className="mono">{preview.unmatched.join(", ")}</span></p>}
          <button className="btn primary" onClick={startImport} disabled={off.size === preview.artifacts.length}>Import selected</button>
        </div>
      )}

      <h2>Jobs</h2>
      <table className="t">
        <thead><tr><th>Created</th><th>Kind</th><th>Status</th><th style={{ width: 160 }}>Progress</th><th>Details</th></tr></thead>
        <tbody>
          {jobs.map((j) => (
            <tr key={j.id}>
              <td className="mono">{j.created_at.slice(0, 19)}</td>
              <td>{j.kind}</td>
              <td><Badge kind={statusKind(j.status)}>{j.status}</Badge></td>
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
