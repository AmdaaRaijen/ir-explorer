"use client";
import type { Incident } from "@ir/shared";
import Link from "next/link";
import { useEffect, useState } from "react";

export default function Home() {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [name, setName] = useState("");
  const [err, setErr] = useState("");

  const load = () => fetch("/api/incidents").then((r) => r.json()).then(setIncidents);
  useEffect(() => { load(); }, []);

  async function create(e: React.FormEvent) {
    e.preventDefault();
    const r = await fetch("/api/incidents", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ name }) });
    setErr(r.ok ? "" : (await r.json()).error);
    if (r.ok) { setName(""); load(); }
  }

  return (
    <main>
      <h1>Incidents</h1>
      <form onSubmit={create}>
        <input value={name} onChange={(e) => setName(e.target.value)} placeholder="New incident name" required />{" "}
        <button>Create</button> <span style={{ color: "crimson" }}>{err}</span>
      </form>
      <ul>
        {incidents.map((i) => (
          <li key={i.id}><Link href={`/incidents/${i.id}`}>{i.name}</Link> <small>({i.id})</small></li>
        ))}
      </ul>
    </main>
  );
}
