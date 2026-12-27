"use client";
import {
  AGENT_MAX_BRIEFING_CHARS,
  AGENT_MAX_CONTEXT_RUNS,
  type AgentConfigPublic,
  type AgentModeKind,
  type AgentRunRecord,
  type AgentStep,
  type AiProvider,
  type AttackersResult,
  type SavedQuery,
} from "@ir/shared";
import Link from "next/link";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Badge, CopyButton } from "../../../components/Bits";
import HandoffBox from "../../../components/HandoffBox";
import Icon from "../../../components/Icon";
import Markdown from "../../../components/Markdown";
import { api } from "../../../lib/api";

const PROVIDER_META: Record<AiProvider, { label: string; defaultModel: string; models: string[]; baseHint: string }> = {
  openai: {
    label: "OpenAI / Compatible",
    defaultModel: "gpt-4o-mini",
    models: ["gpt-4o-mini", "gpt-4.1", "gpt-4.1-mini", "o4-mini"],
    baseHint: "Optional (e.g. https://openrouter.ai/api/v1 or http://localhost:11434/v1)",
  },
  anthropic: {
    label: "Anthropic Claude",
    defaultModel: "claude-sonnet-4-20250514",
    models: ["claude-sonnet-4-20250514", "claude-3-7-sonnet-latest", "claude-3-5-haiku-latest"],
    baseHint: "Optional (default https://api.anthropic.com)",
  },
  gemini: {
    label: "Google Gemini",
    defaultModel: "gemini-2.5-flash",
    models: ["gemini-2.5-flash", "gemini-2.5-pro", "gemini-2.0-flash"],
    baseHint: "Optional (default https://generativelanguage.googleapis.com)",
  },
};

const MODE_LABELS: Record<AgentModeKind, string> = {
  summary: "Attack Summary",
  ip: "Investigate IP",
  full: "Full IR Report",
  chat: "Ask Agent",
};

interface Props {
  incidentId: string;
  savedQueries: SavedQuery[];
  initialMode?: AgentModeKind;
  initialIp?: string;
  initialView?: "agent" | "mcp";
  initialRunId?: string;
  onSavedRefresh: () => void;
  onApplySaved: (sq: SavedQuery) => void;
  onClose: () => void;
}

export default function AgentPanel({ incidentId, savedQueries, initialMode, initialIp, initialView, initialRunId, onSavedRefresh, onApplySaved, onClose }: Props) {
  const [cfg, setCfg] = useState<AgentConfigPublic | null>(null);
  const [runs, setRuns] = useState<AgentRunRecord[]>([]);
  const [attackers, setAttackers] = useState<string[]>([]);
  const [view, setView] = useState<"agent" | "mcp">(initialView ?? "agent");
  const [showSettings, setShowSettings] = useState(false);

  // settings form
  const [provider, setProvider] = useState<AiProvider>("openai");
  const [model, setModel] = useState(PROVIDER_META.openai.defaultModel);
  const [baseUrl, setBaseUrl] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [cfgBusy, setCfgBusy] = useState(false);
  const [cfgMsg, setCfgMsg] = useState<string | null>(null);
  const [cfgErr, setCfgErr] = useState<string | null>(null);

  // run inputs
  const [mode, setMode] = useState<AgentModeKind>(initialMode ?? "summary");
  const [ip, setIp] = useState(initialIp ?? "");
  const [question, setQuestion] = useState("");
  const [resumeNote, setResumeNote] = useState("");
  const [selectedContextIds, setSelectedContextIds] = useState<string[]>([]);
  const [running, setRunning] = useState(false);
  const [liveRunId, setLiveRunId] = useState<string | null>(null);
  const [stopping, setStopping] = useState(false);
  const [statusText, setStatusText] = useState("");
  const [liveSteps, setLiveSteps] = useState<AgentStep[]>([]);
  const [runErr, setRunErr] = useState<string | null>(null);
  const [activeRunId, setActiveRunId] = useState<string | null>(initialRunId ?? null);
  const acRef = useRef<AbortController | null>(null);
  const unmountedRef = useRef(false);

  // MCP helper prompt IP
  const [mcpIp, setMcpIp] = useState("");

  const loadInit = useCallback(async () => {
    const [c, r, a] = await Promise.all([
      api<AgentConfigPublic>("/api/agent/config"),
      api<AgentRunRecord[]>(`/api/incidents/${incidentId}/agent/runs`),
      api<AttackersResult>(`/api/incidents/${incidentId}/attackers?limit=8`),
    ]);
    if (c.ok) {
      setCfg(c.data);
      setProvider(c.data.provider);
      setModel(c.data.model);
      setBaseUrl(c.data.base_url);
      if (!c.data.configured) setShowSettings(true);
    }
    if (r.ok) setRuns(r.data);
    if (a.ok) {
      const ips = a.data.rows.map((x) => x.ip);
      setAttackers(ips);
      if (ips[0]) {
        setIp((cur) => cur || ips[0]);
        setMcpIp((cur) => cur || ips[0]);
      }
    }
  }, [incidentId]);

  useEffect(() => {
    unmountedRef.current = false;
    void loadInit();
    return () => {
      // Unmounting only detaches the browser stream listener; server-side background job keeps running
      unmountedRef.current = true;
      acRef.current?.abort();
    };
  }, [loadInit]);

  // Detect any running server-side job for this incident when user returns to Discover
  const backgroundRun = useMemo(
    () => (!running ? runs.find((r) => r.status === "running") ?? null : null),
    [runs, running],
  );
  const isBusy = running || !!backgroundRun;

  useEffect(() => {
    if (!backgroundRun) return;
    const watchedId = backgroundRun.id;
    const id = setInterval(async () => {
      const r = await api<AgentRunRecord[]>(`/api/incidents/${incidentId}/agent/runs`);
      if (!r.ok || unmountedRef.current) return;
      setRuns(r.data);
      const cur = r.data.find((x) => x.id === watchedId);
      if (cur && cur.status !== "running") {
        setActiveRunId(cur.id);
        if (cur.saved_query_ids.length > 0) onSavedRefresh();
        window.dispatchEvent(new Event("ir:agent-job-update"));
      }
    }, 2000);
    return () => clearInterval(id);
  }, [backgroundRun, incidentId, onSavedRefresh]);

  const activeRun = useMemo(() => runs.find((r) => r.id === activeRunId) ?? null, [runs, activeRunId]);
  const savedById = useMemo(() => new Map(savedQueries.map((s) => [s.id, s])), [savedQueries]);
  const activeSaved = useMemo(
    () => (activeRun ? activeRun.saved_query_ids.map((sid) => savedById.get(sid)).filter((x): x is SavedQuery => !!x) : []),
    [activeRun, savedById],
  );

  async function saveSettings(clearKey = false) {
    setCfgBusy(true);
    setCfgErr(null);
    setCfgMsg(null);
    const body: Record<string, unknown> = { provider, model, base_url: baseUrl };
    if (clearKey) body.clear_key = true;
    else if (apiKey.trim()) body.api_key = apiKey.trim();
    const r = await api<AgentConfigPublic>("/api/agent/config", { method: "PUT", body });
    setCfgBusy(false);
    if (!r.ok) { setCfgErr(r.err.error); return; }
    setCfg(r.data);
    setApiKey("");
    setCfgMsg(clearKey ? "API key cleared." : "Settings saved.");
    if (r.data.configured && !clearKey) setShowSettings(false);
  }

  async function refreshRuns(selectLatestInterrupted = false) {
    const r = await api<AgentRunRecord[]>(`/api/incidents/${incidentId}/agent/runs`);
    if (r.ok) {
      setRuns(r.data);
      if (selectLatestInterrupted) {
        const hit = r.data.find((x) => x.status === "interrupted" && x.resumable);
        if (hit) setActiveRunId(hit.id);
      }
    }
  }

  async function stopRunningJob(targetId?: string | null) {
    const rid = targetId ?? liveRunId ?? backgroundRun?.id;
    if (!rid) {
      acRef.current?.abort();
      return;
    }
    setStopping(true);
    await api(`/api/incidents/${incidentId}/agent/runs/${encodeURIComponent(rid)}/cancel`, {
      method: "POST",
      body: {},
    });
    setStopping(false);
    window.dispatchEvent(new Event("ir:agent-job-update"));
  }

  async function executeAgentStream(payload: Record<string, unknown>, startLabel: string) {
    acRef.current?.abort();
    const ac = new AbortController();
    acRef.current = ac;
    setRunning(true);
    setLiveRunId(null);
    setRunErr(null);
    setLiveSteps([]);
    setStatusText(startLabel);

    let createdSaved = false;
    try {
      const res = await fetch(`/api/incidents/${incidentId}/agent/run`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
        signal: ac.signal,
      });
      if (!res.ok) {
        const j = await res.json().catch(() => null);
        setRunErr(j?.error ?? `HTTP ${res.status}`);
        return;
      }
      const reader = res.body?.getReader();
      if (!reader) { setRunErr("Streaming response unavailable"); return; }
      const dec = new TextDecoder();
      let buf = "";

      const handleLine = (line: string) => {
        if (!line.trim()) return;
        const ev = JSON.parse(line);
        if (ev.type === "started" && typeof ev.run_id === "string") {
          setLiveRunId(ev.run_id);
          window.dispatchEvent(new Event("ir:agent-job-update"));
        } else if (ev.type === "status") {
          setStatusText(String(ev.text ?? ""));
        } else if (ev.type === "resumed") {
          if (typeof ev.run_id === "string") setLiveRunId(ev.run_id);
          if (Array.isArray(ev.steps)) setLiveSteps(ev.steps as AgentStep[]);
          window.dispatchEvent(new Event("ir:agent-job-update"));
        } else if (ev.type === "step") {
          setLiveSteps((prev) => [...prev, ev.step as AgentStep]);
          if (ev.step?.tool === "create_saved_query" && ev.step?.ok) createdSaved = true;
        } else if (ev.type === "done" && ev.run) {
          const run = ev.run as AgentRunRecord;
          setRuns((prev) => [run, ...prev.filter((x) => x.id !== run.id)]);
          setActiveRunId(run.id);
          setResumeNote("");
          if (run.saved_query_ids.length > 0) createdSaved = true;
          window.dispatchEvent(new Event("ir:agent-job-update"));
        } else if (ev.type === "interrupted" && ev.run) {
          const run = ev.run as AgentRunRecord;
          setRuns((prev) => [run, ...prev.filter((x) => x.id !== run.id)]);
          setActiveRunId(run.id);
          setRunErr(`${String(ev.error ?? "Connection interrupted")} — Progress tersimpan di checkpoint, klik Resume untuk melanjutkan.`);
          if (run.saved_query_ids.length > 0) createdSaved = true;
          window.dispatchEvent(new Event("ir:agent-job-update"));
        } else if (ev.type === "error") {
          setRunErr(String(ev.error ?? "Agent run failed"));
        }
      };

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        let nl: number;
        while ((nl = buf.indexOf("\n")) !== -1) {
          handleLine(buf.slice(0, nl));
          buf = buf.slice(nl + 1);
        }
      }
      if (buf.trim()) handleLine(buf);
      if (createdSaved) onSavedRefresh();
    } catch (e) {
      if (unmountedRef.current) return;
      if ((e as Error).name !== "AbortError") {
        const detail = e instanceof Error && e.message ? ` (${e.message})` : "";
        setRunErr(`Koneksi browser terputus.${detail} Job tetap berjalan di server (cek panel AI Jobs di pojok kanan bawah).`);
      }
      await new Promise((res) => setTimeout(res, 250));
      await refreshRuns(true);
      window.dispatchEvent(new Event("ir:agent-job-update"));
      if (createdSaved) onSavedRefresh();
    } finally {
      if (!unmountedRef.current) {
        setRunning(false);
        setLiveRunId(null);
        setStatusText("");
      }
    }
  }

  async function runAgent() {
    if (!cfg?.configured) { setShowSettings(true); setRunErr("Enter an AI API key in Settings first, or switch to the MCP tab."); return; }
    if (mode === "ip" && !ip.trim()) { setRunErr("Enter a target IP address."); return; }
    if (mode === "chat" && !question.trim()) { setRunErr("Enter a question for the agent."); return; }
    if (question.trim().length > AGENT_MAX_BRIEFING_CHARS) {
      setRunErr(`Briefing is too long (max ${AGENT_MAX_BRIEFING_CHARS.toLocaleString()} chars).`);
      return;
    }
    await executeAgentStream({
      mode,
      ip: mode === "ip" ? ip.trim() : undefined,
      question: question.trim() || undefined,
      context_run_ids: selectedContextIds.length ? selectedContextIds : undefined,
    }, "Starting investigation...");
  }

  async function resumeAgent(run: AgentRunRecord) {
    if (!cfg?.configured) { setShowSettings(true); setRunErr("Enter an AI API key in Settings first."); return; }
    if (resumeNote.trim().length > AGENT_MAX_BRIEFING_CHARS) {
      setRunErr(`Resume note is too long (max ${AGENT_MAX_BRIEFING_CHARS.toLocaleString()} chars).`);
      return;
    }
    await executeAgentStream({
      resume_run_id: run.id,
      question: resumeNote.trim() || undefined,
    }, `Resuming "${run.title}" from saved checkpoint...`);
  }

  async function deleteRun(run: AgentRunRecord) {
    const r = await api<{ ok: boolean }>(`/api/incidents/${incidentId}/agent/runs/${run.id}`, { method: "DELETE" });
    if (!r.ok) return;
    setSelectedContextIds((prev) => prev.filter((id) => id !== run.id));
    setRuns((prev) => {
      const next = prev.filter((x) => x.id !== run.id);
      if (activeRunId === run.id) setActiveRunId(null);
      return next;
    });
  }

  function toggleContextRun(runId: string) {
    setSelectedContextIds((prev) => {
      if (prev.includes(runId)) return prev.filter((id) => id !== runId);
      if (prev.length >= AGENT_MAX_CONTEXT_RUNS) return prev;
      return [...prev, runId];
    });
  }

  function handleRunUpdated(updated: AgentRunRecord) {
    setRuns((prev) => prev.map((x) => (x.id === updated.id ? updated : x)));
  }

  function onBriefingKeyDown(e: React.KeyboardEvent<HTMLTextAreaElement>) {
    if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
      e.preventDefault();
      if (!isBusy && cfg?.configured) void runAgent();
    }
  }

  function downloadMd(run: AgentRunRecord) {
    const blob = new Blob([run.markdown], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${incidentId}-${run.mode}-report.md`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const mcpGuideHref = `/mcp-guide?incident=${encodeURIComponent(incidentId)}`;
  const mcpUrl = typeof window !== "undefined" ? `${window.location.protocol}//${window.location.hostname}:4000/mcp` : "http://localhost:4000/mcp";
  const mcpConfigJson = JSON.stringify({ mcpServers: { "ir-explorer": { url: mcpUrl } } }, null, 2);
  const mcpPrompts = [
    {
      title: "1. Attack Summary",
      text: `Gunakan MCP ir-explorer untuk incident "${incidentId}". Cek list_hosts, list_attackers, aggregate (event.dataset, ir.attack.type, source.ip), dan sampel event berisiko tinggi, lalu buat Ringkasan Serangan dalam bahasa Indonesia beserta 1-2 saved search memakai create_saved_query.`,
    },
    {
      title: `2. Investigate IP (${mcpIp || "<IP>"})`,
      text: `Gunakan MCP ir-explorer untuk incident "${incidentId}". Investigasi semua aktivitas IP ${mcpIp || "<IP>"} lintas seluruh log (search_events, aggregate, resolve_request, file_timeline), jelaskan apa saja yang dilakukan IP tersebut, dan WAJIB buat 1 atau lebih saved search di Discover memakai create_saved_query.`,
    },
    {
      title: "3. Full IR Report (4 Sections + Saved Searches)",
      text: `Gunakan MCP ir-explorer untuk incident "${incidentId}". Lakukan investigasi penuh (list_hosts, list_vhosts, list_attackers, search_events, aggregate, resolve_request, read_file, file_timeline) dan buat laporan Markdown lengkap dalam bahasa Indonesia dengan struktur:\n1. EXECUTIVE SUMMARY\n2. ANALISIS TEKNIS & DETAIL INVESTIGASI (Profil Aset & Attack Surface, Akar Masalah & Mekanisme Serangan, Kronologi Serangan Lengkap, Diagram Alur Serangan Mermaid, Pemetaan IoC, Pemetaan MITRE ATT&CK)\n3. PENILAIAN DAMPAK (IMPACT ASSESSMENT)\n4. REKOMENDASI PENANGANAN & MITIGASI\nWAJIB buat full saved search untuk tiap bagian temuan memakai create_saved_query dan sertakan link Discover-nya di laporan.`,
    },
  ];

  return (
    <section className="agent-panel" aria-label="AI Agent Mode">
      <div className="agent-head">
        <div className="row" style={{ gap: 8 }}>
          <span className="agent-badge"><Icon name="sparkles" size={14} />AI Agent Mode</span>
          {cfg && (
            <span className="agent-status">
              <span className={`dot${cfg.configured ? "" : " warn"}`} style={{ color: cfg.configured ? "var(--ok)" : "var(--warn)" }} aria-hidden />
              {cfg.configured ? `${PROVIDER_META[cfg.provider].label} · ${cfg.model}` : "API key not configured"}
            </span>
          )}
        </div>
        <div className="row" style={{ gap: 6 }}>
          <div className="seg" role="group" aria-label="Agent backend">
            <button type="button" className={`btn sm${view === "agent" ? " active" : ""}`} onClick={() => setView("agent")}>
              <Icon name="sparkles" size={12} />Built-in AI
            </button>
            <button type="button" className={`btn sm${view === "mcp" ? " active" : ""}`} onClick={() => setView("mcp")}>
              <Icon name="terminal" size={12} />Use MCP
            </button>
          </div>
          {view === "agent" && (
            <button type="button" className={`btn sm${showSettings ? " active" : ""}`} onClick={() => { setShowSettings((s) => !s); setCfgMsg(null); setCfgErr(null); }}>
              <Icon name="settings" size={12} />API Key
            </button>
          )}
          <button type="button" className="btn sm ghost" onClick={onClose} title="Exit AI Agent Mode">
            <Icon name="x" size={13} />Exit
          </button>
        </div>
      </div>

      {view === "mcp" ? (
        <div className="agent-body">
          <div className="agent-mcp">
            <div>
              <div className="row" style={{ gap: 8, marginBottom: 4 }}>
                <div className="pop-h">Connect via Built-in MCP (No API Key Required)</div>
                <span className="spacer" />
                <Link className="btn sm primary" href={mcpGuideHref}>
                  <Icon name="terminal" size={12} />Buka Tutorial MCP
                </Link>
              </div>
              <small>Point your MCP client (Claude Desktop, Cursor, Windsurf, or any Streamable HTTP MCP client) to IR Explorer&apos;s MCP endpoint. All evidence tools plus <code>list_attackers</code>, <code>list_vhosts</code>, <code>create_saved_query</code>, <code>list_agent_runs</code>, and <code>read_agent_run</code> are available.</small>
              <div className="md-code" style={{ marginTop: 8 }}>
                <div className="md-code-h"><span>MCP Endpoint: {mcpUrl}</span><CopyButton text={mcpConfigJson} label="copy config" /></div>
                <pre className="raw">{mcpConfigJson}</pre>
              </div>
            </div>
            <div>
              <div className="row" style={{ marginBottom: 6 }}>
                <div className="pop-h">Ready-to-copy Prompts for Incident <code>{incidentId}</code></div>
                <span className="spacer" />
                <input className="input mono" style={{ width: 170, minHeight: 26, fontSize: 12 }} value={mcpIp} onChange={(e) => setMcpIp(e.target.value)} placeholder="Target IP for prompt #2" aria-label="Target IP for MCP prompt" />
              </div>
              <div className="agent-prompts">
                {mcpPrompts.map((p) => (
                  <div key={p.title} className="agent-pcard">
                    <div className="row" style={{ marginBottom: 4 }}>
                      <strong style={{ fontSize: 12.5 }}>{p.title}</strong>
                      <span className="spacer" />
                      <CopyButton text={p.text} label="copy prompt" />
                    </div>
                    <div className="agent-ptext">{p.text}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      ) : (
        <div className="agent-body">
          {showSettings && (
            <form className="agent-cfg" onSubmit={(e) => { e.preventDefault(); void saveSettings(false); }}>
              <div className="row" style={{ marginBottom: 6 }}>
                <strong style={{ fontSize: 13 }}>AI Provider &amp; API Key</strong>
                <small>Stored in server DB for the team (raw key is never sent back to the browser).</small>
              </div>
              <div className="agent-cfg-grid">
                <label className="pop-lbl">
                  Provider
                  <div className="seg" role="group" aria-label="AI provider">
                    {(["openai", "anthropic", "gemini"] as AiProvider[]).map((p) => (
                      <button key={p} type="button" className={`btn sm${provider === p ? " active" : ""}`} onClick={() => {
                        setProvider(p);
                        if (!model || Object.values(PROVIDER_META).some((m) => m.defaultModel === model || m.models.includes(model))) {
                          setModel(PROVIDER_META[p].defaultModel);
                        }
                      }}>{PROVIDER_META[p].label}</button>
                    ))}
                  </div>
                </label>
                <label className="pop-lbl">
                  Model
                  <input className="input mono" list="ir-ai-models" value={model} onChange={(e) => setModel(e.target.value)} required />
                  <datalist id="ir-ai-models">
                    {PROVIDER_META[provider].models.map((m) => <option key={m} value={m} />)}
                  </datalist>
                </label>
                <label className="pop-lbl">
                  API Key {cfg?.key_hint && <span className="mono">({cfg.key_hint})</span>}
                  <input className="input mono" type="password" value={apiKey} onChange={(e) => setApiKey(e.target.value)}
                    placeholder={cfg?.configured ? "Saved — enter new key to replace" : "Paste API key..."} autoComplete="off" />
                </label>
                <label className="pop-lbl">
                  Base URL (optional)
                  <input className="input mono" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} placeholder={PROVIDER_META[provider].baseHint} />
                </label>
              </div>
              {cfgErr && <div className="err-text" role="alert" style={{ fontSize: 12, marginTop: 6 }}>{cfgErr}</div>}
              {cfgMsg && <div style={{ color: "var(--ok)", fontSize: 12, marginTop: 6 }}>{cfgMsg}</div>}
              <div className="row" style={{ marginTop: 8 }}>
                <button type="submit" className="btn primary sm" disabled={cfgBusy}>Save settings</button>
                {cfg?.configured && <button type="button" className="btn sm" disabled={cfgBusy} onClick={() => void saveSettings(true)}>Clear key</button>}
                <button type="button" className="btn ghost sm" onClick={() => setView("mcp")}>Or use MCP without an API key</button>
                <span className="spacer" />
                {cfg?.configured && <button type="button" className="btn ghost sm" onClick={() => setShowSettings(false)}>Hide</button>}
              </div>
            </form>
          )}

          <div className="agent-controls">
            <div className="seg" role="tablist" aria-label="Agent analysis modes">
              {(["summary", "ip", "full", "chat"] as AgentModeKind[]).map((m) => (
                <button key={m} type="button" role="tab" aria-selected={mode === m} className={`btn sm${mode === m ? " active" : ""}`} onClick={() => { setMode(m); setRunErr(null); }}>
                  {MODE_LABELS[m]}
                </button>
              ))}
            </div>

            <form className="agent-form" onSubmit={(e) => { e.preventDefault(); void runAgent(); }}>
              {mode === "ip" && (
                <div className="row" style={{ width: "100%", flexWrap: "wrap", gap: 6 }}>
                  <input className="input mono" style={{ width: 210 }} value={ip} onChange={(e) => setIp(e.target.value)} placeholder="Target IP (e.g. 203.0.113.5)" aria-label="Target IP" required />
                  {attackers.length > 0 && (
                    <div className="row" style={{ gap: 4, flexWrap: "wrap" }}>
                      <small>Detected:</small>
                      {attackers.map((aip) => (
                        <button key={aip} type="button" className={`btn sm mono${ip === aip ? " active" : ""}`} onClick={() => setIp(aip)}>{aip}</button>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {runs.length > 0 && (
                <div className="agent-ctx-pick">
                  <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                    <small className="agent-ctx-lbl">
                      <Icon name="link" size={12} /> Prior findings ({selectedContextIds.length}/{AGENT_MAX_CONTEXT_RUNS}):
                    </small>
                    {runs.map((r) => {
                      const picked = selectedContextIds.includes(r.id);
                      const atCap = !picked && selectedContextIds.length >= AGENT_MAX_CONTEXT_RUNS;
                      return (
                        <button
                          key={r.id}
                          type="button"
                          className={`btn sm agent-ctx-chip${picked ? " active" : ""}`}
                          aria-pressed={picked}
                          disabled={atCap || isBusy}
                          onClick={() => toggleContextRun(r.id)}
                          title={
                            atCap
                              ? `Maximum ${AGENT_MAX_CONTEXT_RUNS} prior reports selected`
                              : `${picked ? "Remove" : "Include"} handoff summary from ${r.title} (${r.created_at.slice(0, 16).replace("T", " ")} UTC)`
                          }
                        >
                          <span aria-hidden>{picked ? "✓" : "+"}</span>
                          <Badge kind="info">{r.mode}</Badge>
                          <span>{r.title}</span>
                          {r.status === "interrupted" && <Badge kind="warn">interrupted</Badge>}
                          {r.status !== "interrupted" && r.exhausted && <Badge kind="warn">partial</Badge>}
                        </button>
                      );
                    })}
                    {selectedContextIds.length > 0 && (
                      <button type="button" className="btn sm ghost" disabled={isBusy} onClick={() => setSelectedContextIds([])}>
                        Clear
                      </button>
                    )}
                  </div>
                </div>
              )}

              <textarea
                className="input agent-ta"
                rows={mode === "chat" ? 3 : 2}
                value={question}
                maxLength={AGENT_MAX_BRIEFING_CHARS}
                onChange={(e) => setQuestion(e.target.value)}
                onKeyDown={onBriefingKeyDown}
                required={mode === "chat"}
                aria-label={
                  mode === "ip"
                    ? "Optional briefing about target IP"
                    : mode === "summary"
                      ? "Optional summary briefing"
                      : mode === "full"
                        ? "Optional full report scope or briefing"
                        : "Ask AI Agent"
                }
                placeholder={
                  mode === "ip"
                    ? "Optional briefing / focus about this IP (supports multi-line IoCs, hypotheses, or SOP notes)..."
                    : mode === "summary"
                      ? "Optional briefing / focus (leave blank for full attack summary)..."
                      : mode === "full"
                        ? "Optional scope / briefing notes — generates 4-part Markdown IR report + saved searches per section..."
                        : "Ask anything about this incident's logs, code, timeline, or paste IoCs / alert context..."
                }
              />

              <div className="row agent-form-foot" style={{ gap: 8 }}>
                <small className={`mono${question.length > AGENT_MAX_BRIEFING_CHARS * 0.9 ? " warn-text" : ""}`}>
                  {question.length.toLocaleString()} / {AGENT_MAX_BRIEFING_CHARS.toLocaleString()} chars
                </small>
                <small>· Ctrl+Enter to run</small>
                {selectedContextIds.length > 0 && (
                  <small>· {selectedContextIds.length} prior {selectedContextIds.length === 1 ? "report" : "reports"} attached</small>
                )}
                <span className="spacer" />
                {isBusy && (
                  <button type="button" className="btn" disabled={stopping} onClick={() => void stopRunningJob()}>
                    {stopping ? "Stopping..." : "Stop"}
                  </button>
                )}
                <button type="submit" className="btn primary" disabled={isBusy || !cfg?.configured}>
                  <Icon name="sparkles" size={14} />
                  {mode === "ip" ? "Investigate IP" : mode === "summary" ? "Generate Summary" : mode === "full" ? "Run Full Analysis" : "Ask Agent"}
                </button>
              </div>
            </form>
          </div>

          {runErr && <div className="banner" role="alert" style={{ margin: "8px 0 0" }}>{runErr}</div>}

          {isBusy && (
            <div className="agent-live" aria-live="polite">
              <div className="row" style={{ gap: 6 }}>
                <span className="dot live" style={{ color: "var(--accent)" }} aria-hidden />
                <strong>{(running ? statusText : backgroundRun?.live_status) || "Investigating in background..."}</strong>
                <span className="spacer" />
                <small>Berjalan di server — aman pindah halaman</small>
              </div>
              {(running ? liveSteps : backgroundRun?.steps ?? []).length > 0 && (
                <div className="agent-steps">
                  {(running ? liveSteps : backgroundRun?.steps ?? []).map((s, idx) => (
                    <span key={idx} className={`agent-step${s.ok ? "" : " err"}`} title={JSON.stringify(s.args)}>
                      <code>{s.tool}</code> {s.summary}
                    </span>
                  ))}
                </div>
              )}
            </div>
          )}

          {runs.length > 0 && (
            <div className="agent-hist">
              <small>Reports:</small>
              {runs.map((r) => (
                <button key={r.id} type="button" className={`btn sm${r.id === activeRunId ? " active" : " ghost"}`} aria-pressed={r.id === activeRunId}
                  onClick={() => setActiveRunId((cur) => (cur === r.id ? null : r.id))}
                  title={r.id === activeRunId ? "Click to hide report" : "Click to view report"}>
                  <Badge kind="info">{r.mode}</Badge> {r.title}
                  {r.status === "interrupted" && <Badge kind="warn">interrupted</Badge>}
                  {r.status === "running" && <Badge kind="muted">running</Badge>}
                </button>
              ))}
            </div>
          )}

          {activeRun && (
            <div className="agent-out">
              <div className="agent-out-h">
                <div className="row" style={{ gap: 8 }}>
                  <Badge kind="info">{MODE_LABELS[activeRun.mode]}</Badge>
                  {activeRun.status === "interrupted" && <Badge kind="warn">Interrupted</Badge>}
                  <strong>{activeRun.title}</strong>
                  <small className="mono">{activeRun.created_at.slice(0, 19).replace("T", " ")} UTC</small>
                </div>
                <div className="row" style={{ gap: 6 }}>
                  <Link className="btn sm" href={`/incidents/${incidentId}/reports?run=${encodeURIComponent(activeRun.id)}`} title="Open full-page Markdown Reader">
                    <Icon name="file" size={12} />Open Reader
                  </Link>
                  <CopyButton text={activeRun.markdown} label="copy md" />
                  <button type="button" className="btn sm" onClick={() => downloadMd(activeRun)}><Icon name="download" size={12} />Download .md</button>
                  <button type="button" className="btn sm ghost" aria-label="Delete report" title="Delete report" onClick={() => void deleteRun(activeRun)}><Icon name="trash" size={12} /></button>
                  <button type="button" className="btn sm ghost" aria-label="Hide report" title="Hide report preview" onClick={() => setActiveRunId(null)}><Icon name="x" size={12} />Hide</button>
                </div>
              </div>

              {activeRun.status === "interrupted" && activeRun.resumable && (
                <div className="agent-resume">
                  <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
                    <strong style={{ fontSize: 12.5 }}>Checkpoint tersimpan ({activeRun.steps.length} tool calls selesai)</strong>
                    {activeRun.error && <small className="mono">{activeRun.error}</small>}
                  </div>
                  <div className="row" style={{ gap: 6, marginTop: 6, flexWrap: "wrap" }}>
                    <input
                      className="input"
                      style={{ flex: 1, minWidth: 220 }}
                      value={resumeNote}
                      onChange={(e) => setResumeNote(e.target.value)}
                      placeholder="Catatan tambahan saat resume (opsional, misal arahkan ke fokus tertentu)..."
                      aria-label="Optional note when resuming investigation"
                    />
                    <button
                      type="button"
                      className="btn primary sm"
                      disabled={isBusy || !cfg?.configured}
                      onClick={() => void resumeAgent(activeRun)}
                    >
                      <Icon name="refresh" size={12} />Resume Investigation
                    </button>
                  </div>
                </div>
              )}

              {activeRun.status === "completed" && activeRun.exhausted && (
                <div className="agent-limit-tip">
                  <div className="row" style={{ gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                    <Badge kind="warn">Turn limit reached</Badge>
                    <strong style={{ fontSize: 12.5 }}>Butuh investigasi lebih mendalam tanpa batas step?</strong>
                    <span className="spacer" />
                    <Link className="btn sm primary" href={mcpGuideHref}>
                      <Icon name="terminal" size={12} />Tutorial Penggunaan MCP
                    </Link>
                    <button type="button" className="btn sm" onClick={() => setView("mcp")}>
                      Use MCP Tab
                    </button>
                  </div>
                  <small style={{ display: "block", marginTop: 4 }}>
                    Untuk investigasi panjang, interaktif, dan eksplorasi lebih dalam lintas log &amp; source code, gunakan <strong>MCP</strong> (Claude Desktop, Cursor, Windsurf, Claude Code).
                    {activeRun.resumable ? " Atau lanjutkan sementara +8 step lagi di Built-in Agent di bawah ini." : ""}
                  </small>
                  {activeRun.resumable && (
                    <div className="row" style={{ gap: 6, marginTop: 8, flexWrap: "wrap" }}>
                      <input
                        className="input"
                        style={{ flex: 1, minWidth: 220 }}
                        value={resumeNote}
                        onChange={(e) => setResumeNote(e.target.value)}
                        placeholder="Catatan tambahan saat lanjut (+8 steps), opsional..."
                        aria-label="Optional note when continuing investigation"
                      />
                      <button
                        type="button"
                        className="btn sm"
                        disabled={running || !cfg?.configured}
                        onClick={() => void resumeAgent(activeRun)}
                      >
                        <Icon name="refresh" size={12} />Continue (+8 steps)
                      </button>
                    </div>
                  )}
                </div>
              )}

              {activeSaved.length > 0 && (
                <div className="agent-saved">
                  <small><Icon name="bookmark" size={12} /> Saved searches created ({activeSaved.length}):</small>
                  {activeSaved.map((sq) => (
                    <button key={sq.id} type="button" className="btn sm" title={sq.q || "(all events)"} onClick={() => onApplySaved(sq)}>
                      <Icon name="search" size={11} />{sq.name}
                    </button>
                  ))}
                </div>
              )}

              <HandoffBox
                incidentId={incidentId}
                run={activeRun}
                allRuns={runs}
                keepAgent
                canRegenerate={!!cfg?.configured}
                onUpdated={handleRunUpdated}
                onSelectRun={(rid) => setActiveRunId(rid)}
              />

              {activeRun.steps.length > 0 && (
                <details className="agent-trace">
                  <summary>Investigation trace ({activeRun.steps.length} tool calls)</summary>
                  <div className="agent-steps" style={{ marginTop: 6 }}>
                    {activeRun.steps.map((s, idx) => (
                      <span key={idx} className={`agent-step${s.ok ? "" : " err"}`} title={JSON.stringify(s.args)}>
                        <code>{s.tool}</code> {s.summary}
                      </span>
                    ))}
                  </div>
                </details>
              )}

              <div className="agent-md">
                <Markdown content={activeRun.markdown} incidentId={incidentId} keepAgent />
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
