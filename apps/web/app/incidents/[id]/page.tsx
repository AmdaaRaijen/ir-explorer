"use client";
import type { IncidentDetail, Job } from "@ir/shared";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useState } from "react";

export default function IncidentPage() {
  const { id } = useParams<{ id: string }>();
  const [inc, setInc] = useState<IncidentDetail | null>(null);
  const [jobs, setJobs] = useState<Job[]>([]);
  const [path, setPath] = useState("");
  const [err, setErr] = useState("");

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

  async function startImport(e: React.FormEvent) {
    e.preventDefault();
    const r = await fetch(`/api/incidents/${id}/import`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ path }) });
    setErr(r.ok ? "" : (await r.json()).error);
    load();
  }

  if (!inc) return <p>Loading...</p>;
  const host = (hid: string) => inc.hosts.find((h) => h.id === hid)?.hostname ?? hid;
  return (
    <main>
      <p><Link href="/">&larr; Incidents</Link></p>
      <h1>{inc.name}</h1>
      <h2>Import</h2>
      <form onSubmit={startImport}>
        <input value={path} onChange={(e) => setPath(e.target.value)} placeholder="Absolute folder path on the server" size={60} required />{" "}
        <button>Import</button> <span style={{ color: "crimson" }}>{err}</span>
      </form>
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
