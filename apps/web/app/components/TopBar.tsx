"use client";
import Link from "next/link";
import { useParams, usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { api } from "../lib/api";

function ThemeToggle() {
  const [theme, setTheme] = useState<"light" | "dark" | null>(null); // null until mounted: server and first client render agree
  useEffect(() => {
    const forced = document.documentElement.getAttribute("data-theme");
    setTheme(forced === "light" || forced === "dark" ? forced : matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  }, []);
  const flip = () => {
    const next = theme === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    try { localStorage.setItem("ir-theme", next); } catch { /* private mode: the choice just does not persist */ }
    setTheme(next);
  };
  return (
    <button className="btn sm" onClick={flip} aria-label="Toggle dark and light theme" title="Toggle theme">
      {theme === null ? "Theme" : theme === "dark" ? "Dark" : "Light"}
    </button>
  );
}

export default function TopBar() {
  const { id } = useParams<{ id?: string }>();
  const path = usePathname();
  const [name, setName] = useState<string | null>(null);
  const [hostId, setHostId] = useState<string | null>(null);
  useEffect(() => {
    setName(null);
    setHostId(null);
    if (!id) return;
    api<{ name: string; hosts: { id: string }[] }>(`/api/incidents/${id}`).then((r) => { if (r.ok) { setName(r.data.name); setHostId(r.data.hosts[0]?.id ?? null); } }).catch(() => {});
  }, [id]);

  return (
    <header className="topbar">
      <Link href="/" className="brand">IR Explorer</Link>
      <nav className="crumbs" aria-label="Breadcrumb">
        <Link href="/">Incidents</Link>
        {id && <><span aria-hidden>/</span><span className="cur">{name ?? id}</span></>}
      </nav>
      {id && (
        <nav className="tabs" aria-label="Incident sections">
          <Link href={`/incidents/${id}`} aria-current={path === `/incidents/${id}` ? "page" : undefined}>Overview</Link>
          <Link href={`/incidents/${id}/discover`} aria-current={path?.endsWith("/discover") ? "page" : undefined}>Discover</Link>
          {hostId ? (
            <Link href={`/incidents/${id}/source/${hostId}`} aria-current={path?.includes("/source/") ? "page" : undefined}>Source</Link>
          ) : (
            <span aria-disabled="true" title="Import evidence first">Source</span>
          )}
        </nav>
      )}
      <div className="spacer" />
      <ThemeToggle />
    </header>
  );
}
