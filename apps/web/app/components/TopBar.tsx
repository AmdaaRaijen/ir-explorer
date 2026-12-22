"use client";
import Link from "next/link";
import { useParams, usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { api } from "../lib/api";
import Icon from "./Icon";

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
    <button className="btn ghost icon" onClick={flip} aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"} title="Toggle theme">
      {theme !== null && <Icon name={theme === "dark" ? "sun" : "moon"} />}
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
      <Link href="/" className="brand"><span className="mark" aria-hidden>IR</span>IR Explorer</Link>
      <nav className="crumbs" aria-label="Breadcrumb">
        <Link href="/">Incidents</Link>
        {id && <><span aria-hidden>/</span><span className="cur">{name ?? id}</span></>}
      </nav>
      <nav className="tabs" aria-label="Incident sections">
        {id && (
          <>
            <Link href={`/incidents/${id}`} aria-current={path === `/incidents/${id}` ? "page" : undefined}>Overview</Link>
            <Link href={`/incidents/${id}/discover`} aria-current={path?.endsWith("/discover") ? "page" : undefined}>Discover</Link>
            {hostId ? (
              <Link href={`/incidents/${id}/source/${hostId}`} aria-current={path?.includes("/source/") ? "page" : undefined}>Source</Link>
            ) : (
              <span aria-disabled="true" title="Import evidence first">Source</span>
            )}
            <Link href={`/incidents/${id}/reports`} aria-current={path?.includes("/reports") ? "page" : undefined}>
              <Icon name="sparkles" size={13} style={{ marginRight: 5 }} />AI Reports
            </Link>
          </>
        )}
        <Link href="/parsers" aria-current={path === "/parsers" ? "page" : undefined}>
          <Icon name="code" size={13} style={{ marginRight: 5 }} />Parsers
        </Link>
      </nav>
      <div className="spacer" />
      <ThemeToggle />
    </header>
  );
}
