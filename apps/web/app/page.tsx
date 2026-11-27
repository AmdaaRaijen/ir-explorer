"use client";
import type { IncidentSummary } from "@ir/shared";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { ApiDown, Skeleton } from "./components/Bits";
import { api } from "./lib/api";

export default function Home() {
  const router = useRouter();
  const [list, setList] = useState<IncidentSummary[] | null>(null);
  const [down, setDown] = useState(false);
  const [name, setName] = useState("");
  const [err, setErr] = useState("");

  const load = async () => {
    const r = await api<IncidentSummary[]>("/api/incidents");
    setDown(!r.ok && !!r.err.down);
    if (r.ok) setList(r.data);
  };
  useEffect(() => { load(); }, []);

  async function create(e: React.FormEvent) {
    e.preventDefault();
    const r = await api<{ id: string }>("/api/incidents", { body: { name } });
    setErr(r.ok ? "" : r.err.error);
    if (r.ok) router.push(`/incidents/${r.data.id}`); // straight to the acquisition guide of the new incident
  }

  return (
    <main>
      <h1>Incidents</h1>
      {down && <ApiDown onRetry={load} />}
      <form onSubmit={create} className="row" style={{ marginBottom: 12 }}>
        <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="New incident name" aria-label="New incident name" required size={36} />
        <button className="btn primary">Create</button>
        {err && <span className="err-text" role="alert">{err}</span>}
      </form>
      {list === null && !down ? <Skeleton rows={4} /> : (
        <table className="t">
          <thead><tr><th>Name</th><th>Id</th><th>Created</th><th className="num">Hosts</th><th className="num">Events</th></tr></thead>
          <tbody>
            {list?.map((i) => (
              <tr key={i.id}>
                <td><Link href={`/incidents/${i.id}`}>{i.name}</Link></td>
                <td className="mono">{i.id}</td>
                <td className="mono">{i.created_at.slice(0, 19)}</td>
                <td className="num mono">{i.hosts}</td>
                <td className="num mono">{i.events.toLocaleString("en-US")}</td>
              </tr>
            ))}
            {list?.length === 0 && <tr><td colSpan={5} className="empty">No incidents yet. Create one above.</td></tr>}
          </tbody>
        </table>
      )}
    </main>
  );
}
