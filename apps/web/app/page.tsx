"use client";
import type { IncidentSummary } from "@ir/shared";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { ApiDown, Skeleton } from "./components/Bits";
import Icon from "./components/Icon";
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
      <div className="pagehead">
        <h1>Incidents</h1>
        {list && <span className="sub">{list.length}</span>}
        <span className="spacer" />
        <form onSubmit={create} className="row">
          <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="New incident name" aria-label="New incident name" required size={32} />
          <button className="btn primary"><Icon name="plus" />Create</button>
        </form>
      </div>
      {err && <div className="err-text" role="alert" style={{ margin: "-8px 0 12px", textAlign: "right" }}>{err}</div>}
      {down && <ApiDown onRetry={load} />}
      {list === null && !down ? <Skeleton rows={4} /> : (
        <table className="t">
          <thead><tr><th>Name</th><th>Id</th><th>Created</th><th className="num">Hosts</th><th className="num">Events</th></tr></thead>
          <tbody>
            {list?.map((i) => (
              <tr key={i.id}>
                <td><Link href={`/incidents/${i.id}`} style={{ fontWeight: 500 }}>{i.name}</Link></td>
                <td className="mono">{i.id}</td>
                <td className="mono">{i.created_at.slice(0, 19)}</td>
                <td className="num mono">{i.hosts}</td>
                <td className="num mono">{i.events.toLocaleString("en-US")}</td>
              </tr>
            ))}
            {list?.length === 0 && <tr><td colSpan={5} className="empty"><Icon name="folder" size={24} />No incidents yet. Name one above and press Create.</td></tr>}
          </tbody>
        </table>
      )}
    </main>
  );
}
