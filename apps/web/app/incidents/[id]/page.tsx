"use client";
import type { IncidentDetail, Job } from "@ir/shared";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useState } from "react";

interface Preview {
  artifacts: { name: string; host: string; kind: string; acquiredAt: string | null; files: number }[];
  unmatched: string[];
}

export default function IncidentPage() {
  const { id } = useParams<{ id: string }>();
  const [inc, setInc] = useState<IncidentDetail | null>(null);
  const [jobs, setJobs] = useState<Job[]>([]);
  const [path, setPath] = useState("");
  const [err, setErr] = useState("");
  const [preview, setPreview] = useState<Preview | null>(null);
  const [off, setOff] = useState<Set<string>>(new Set()); // unchecked folder names, sent as `exclude`

  const load = async () => {
    const [a, b] = await Promise.all([fetch(`/api/incidents/${id}`), fetch(`/api/incidents/${id}/jobs`)]);
    if (a.ok) setInc(await a.json());
    if (b.ok) setJobs(await b.json());
  };
  useEffect(() => {
    load();
    const t = setInterval(load, 2000); // polling is enough for v1
    return () => clearInterval(t);
  }, [id]);

  const post = (suffix: string, body: object) =>
    fetch(`/api/incidents/${id}/import${suffix}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });

  async function runPreview(e: React.FormEvent) {
    e.preventDefault();
    const r = await post("/preview", { path });
    setErr(r.ok ? "" : (await r.json()).error);
    setPreview(r.ok ? await r.json() : null);
    setOff(new Set());
  }

  async function startImport() {
    const r = await post("", { path, exclude: [...off] });
    setErr(r.ok ? "" : (await r.json()).error);
    if (r.ok) setPreview(null);
    load();
  }

  const toggle = (name: string) =>
    setOff((o) => { const n = new Set(o); if (!n.delete(name)) n.add(name); return n; });
  const byHost = preview ? Object.entries(Object.groupBy(preview.artifacts, (a) => a.host)) : [];

  if (!inc) return <p>Loading...</p>;
  const host = (hid: string) => inc.hosts.find((h) => h.id === hid)?.hostname ?? hid;
  return (
    <main>
      <p><Link href="/">&larr; Incidents</Link></p>
      <h1>{inc.name}</h1>
      <p><Link href={`/incidents/${id}/discover`}>Open Discover</Link></p>
      <h2>Import</h2>
      <form onSubmit={runPreview}>
        <input value={path} onChange={(e) => setPath(e.target.value)} placeholder="Absolute folder path on the server" size={60} required />{" "}
        <button>Preview</button> <span style={{ color: "crimson" }}>{err}</span>
      </form>
      {preview && (
        <div>
          {byHost.map(([host, arts]) => (
            <table key={host} cellPadding={4}>
              <caption style={{ textAlign: "left" }}><b>{host}</b></caption>
              <tbody>
                {arts!.map((a) => (
                  <tr key={a.name}>
                    <td><input type="checkbox" checked={!off.has(a.name)} onChange={() => toggle(a.name)} /></td>
                    <td>{a.name}</td><td>{a.kind}</td><td>{a.acquiredAt ?? "-"}</td><td>{a.files} entries</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ))}
          {preview.unmatched.length > 0 && <p>Not recognised (ignored): {preview.unmatched.join(", ")}</p>}
          <button onClick={startImport} disabled={off.size === preview.artifacts.length}>Import selected</button>
        </div>
      )}
      <h2>Hosts</h2>
      <ul>{inc.hosts.map((h) => <li key={h.id}>{h.hostname}</li>)}</ul>
      <h2>Acquisitions</h2>
      <table cellPadding={4}>
        <thead><tr><th>Host</th><th>Kind</th><th>Acquired</th><th>Source</th></tr></thead>
        <tbody>
          {inc.acquisitions.map((a) => (
            <tr key={a.id}><td>{host(a.host_id)}</td><td>{a.kind}</td><td>{a.acquired_at ?? "-"}</td><td>{a.source_path}</td></tr>
          ))}
        </tbody>
      </table>
      <h2>Jobs</h2>
      <table cellPadding={4}>
        <thead><tr><th>Created</th><th>Kind</th><th>Status</th><th>Progress</th><th>Error</th></tr></thead>
        <tbody>
          {jobs.map((j) => (
            <tr key={j.id}><td>{j.created_at}</td><td>{j.kind}</td><td>{j.status}</td><td>{j.progress}%</td><td>{j.error}</td></tr>
          ))}
        </tbody>
      </table>
    </main>
  );
}
