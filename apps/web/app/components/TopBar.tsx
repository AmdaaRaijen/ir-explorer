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
  const [lastId, setLastId] = useState<string | null>(null);
  const [name, setName] = useState<string | null>(null);
  const [hostId, setHostId] = useState<string | null>(null);

  useEffect(() => {
    if (id) {
      setLastId(id);
      try { localStorage.setItem("ir-last-incident", id); } catch { /* ignore */ }
      return;
    }
    if (path === "/parsers" || path === "/mcp-guide") {
      const q = new URLSearchParams(window.location.search).get("incident");
      let stored: string | null = null;
      try { stored = localStorage.getItem("ir-last-incident"); } catch { /* ignore */ }
      setLastId(q || stored);
    } else {
      setLastId(null);
    }
  }, [id, path]);

  const activeId = id ?? (path === "/parsers" || path === "/mcp-guide" ? lastId ?? undefined : undefined);

  useEffect(() => {
    setName(null);
    setHostId(null);
    if (!activeId) return;
    let live = true;
    api<{ name: string; hosts: { id: string }[] }>(`/api/incidents/${activeId}`).then((r) => {
      if (!live) return;
      if (r.ok) {
        setName(r.data.name);
        setHostId(r.data.hosts[0]?.id ?? null);
      } else if (!id && !r.err.down) {
        setLastId(null);
        try { localStorage.removeItem("ir-last-incident"); } catch { /* ignore */ }
      }
    }).catch(() => {});
    return () => { live = false; };
  }, [activeId, id]);

  const parsersHref = activeId ? `/parsers?incident=${encodeURIComponent(activeId)}` : "/parsers";
  const mcpGuideHref = activeId ? `/mcp-guide?incident=${encodeURIComponent(activeId)}` : "/mcp-guide";

  return (
    <header className="topbar">
      <Link href="/" className="brand"><span className="mark" aria-hidden>IR</span>IR Explorer</Link>
      <nav className="crumbs" aria-label="Breadcrumb">
        <Link href="/">Incidents</Link>
        {activeId && <><span aria-hidden>/</span><span className="cur">{name ?? activeId}</span></>}
      </nav>
      <nav className="tabs" aria-label="Incident sections">
        {activeId && (
          <>
            <Link href={`/incidents/${activeId}`} aria-current={path === `/incidents/${activeId}` ? "page" : undefined}>Overview</Link>
            <Link href={`/incidents/${activeId}/discover`} aria-current={path?.endsWith("/discover") ? "page" : undefined}>Discover</Link>
            {hostId ? (
              <Link href={`/incidents/${activeId}/source/${hostId}`} aria-current={path?.includes("/source/") ? "page" : undefined}>Source</Link>
            ) : (
              <span aria-disabled="true" title="Import evidence first">Source</span>
            )}
            <Link href={`/incidents/${activeId}/reports`} aria-current={path?.includes("/reports") ? "page" : undefined}>
              <Icon name="sparkles" size={13} style={{ marginRight: 5 }} />AI Reports
            </Link>
          </>
        )}
        <Link href={parsersHref} aria-current={path === "/parsers" ? "page" : undefined}>
          <Icon name="code" size={13} style={{ marginRight: 5 }} />Parsers
        </Link>
        <Link href={mcpGuideHref} aria-current={path === "/mcp-guide" ? "page" : undefined}>
          <Icon name="terminal" size={13} style={{ marginRight: 5 }} />MCP Guide
        </Link>
      </nav>
      <div className="spacer" />
      <ThemeToggle />
    </header>
  );
}
