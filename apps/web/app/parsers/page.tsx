"use client";
import type { CustomParser, ParserFraming, ParserGenerateResult, ParserTestResult } from "@ir/shared";
import { useCallback, useEffect, useState } from "react";
import { ApiDown, Badge, Skeleton } from "../components/Bits";
import Icon from "../components/Icon";
import { api, type ApiError } from "../lib/api";

interface Draft {
  id: string | null;
  name: string;
  dataset: string;
  enabled: boolean;
  priority: number;
  framing: ParserFraming;
  multiline_start: string;
  file_pattern: string;
  match_pattern: string;
  skip_pattern: string;
  vrl_script: string;
  default_cols: string;
  sample_input: string;
}

const BLANK_SAMPLE = `2026-01-02T03:04:05Z INFO src=198.51.100.10 user=alice action=login status=200 path=/api/login
2026-01-02T03:04:08Z WARN src=198.51.100.10 user=admin action=login status=401 path=/api/login`;

const BLANK_VRL = `m = parse_regex(to_string(.message) ?? "", r'^(?P<ts>\\S+)\\s+(?P<lvl>\\S+)\\s+(?P<rest>.*)$') ?? {}
kv = parse_key_value(to_string(m.rest)) ?? {}
."@timestamp" = m.ts
."log.level" = m.lvl
."source.ip" = kv.src
."user.name" = kv.user
."event.action" = kv.action
."http.response.status_code" = kv.status
."url.original" = kv.path`;

const emptyDraft = (): Draft => ({
  id: null,
  name: "",
  dataset: "custom.log",
  enabled: true,
  priority: 100,
  framing: "lines",
  multiline_start: "",
  file_pattern: "\\.(?:log|txt)(?:\\.gz)?$",
  match_pattern: "",
  skip_pattern: "",
  vrl_script: BLANK_VRL,
  default_cols: "log.level,source.ip,user.name,event.action,url.path,message",
  sample_input: BLANK_SAMPLE,
});

const fromParser = (p: CustomParser): Draft => ({
  id: p.id,
  name: p.name,
  dataset: p.dataset,
  enabled: p.enabled,
  priority: p.priority,
  framing: p.framing,
  multiline_start: p.multiline_start,
  file_pattern: p.file_pattern,
  match_pattern: p.match_pattern,
  skip_pattern: p.skip_pattern,
  vrl_script: p.vrl_script,
  default_cols: p.default_cols,
  sample_input: p.sample_input,
});

export default function ParsersPage() {
  const [list, setList] = useState<CustomParser[]>([]);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState<ApiError | null>(null);
  const [draft, setDraft] = useState<Draft>(emptyDraft);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [generating, setGenerating] = useState(false);
  const [aiHint, setAiHint] = useState("");
  const [aiFilename, setAiFilename] = useState("");
  const [aiNote, setAiNote] = useState<string | null>(null);
  const [msg, setMsg] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [testRes, setTestRes] = useState<ParserTestResult | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    const r = await api<CustomParser[]>("/api/parsers");
    setLoading(false);
    if (!r.ok) { setErr(r.err); return; }
    setErr(null);
    setList(r.data);
  }, []);

  useEffect(() => { void load(); }, [load]);

  const set = <K extends keyof Draft>(k: K, v: Draft[K]) => setDraft((d) => ({ ...d, [k]: v }));

  async function runTest() {
    setTesting(true);
    setMsg(null);
    const r = await api<ParserTestResult>("/api/parsers/test", {
      body: {
        framing: draft.framing,
        multiline_start: draft.multiline_start,
        match_pattern: draft.match_pattern,
        skip_pattern: draft.skip_pattern,
        vrl_script: draft.vrl_script,
        sample_input: draft.sample_input,
      },
    });
    setTesting(false);
    if (!r.ok) { setMsg({ kind: "err", text: r.err.error }); return; }
    setTestRes(r.data);
  }

  async function generateWithAi() {
    if (!draft.sample_input.trim()) {
      setMsg({ kind: "err", text: "Paste sample log lines first before generating with AI." });
      return;
    }
    setGenerating(true);
    setMsg(null);
    setAiNote(null);
    const r = await api<ParserGenerateResult>("/api/parsers/generate", {
      body: { sample_input: draft.sample_input, filename: aiFilename, hint: aiHint },
    });
    setGenerating(false);
    if (!r.ok) { setMsg({ kind: "err", text: r.err.error }); return; }
    const g = r.data;
    setDraft((d) => ({
      ...d,
      name: d.id ? d.name : g.name,
      dataset: g.dataset,
      framing: g.framing,
      multiline_start: g.multiline_start,
      file_pattern: g.file_pattern,
      match_pattern: g.match_pattern,
      skip_pattern: g.skip_pattern,
      vrl_script: g.vrl_script,
      default_cols: g.default_cols,
    }));
    setTestRes(g.test);
    setAiNote(`AI generated & compiled in ${g.attempts} attempt${g.attempts > 1 ? "s" : ""}${g.explanation ? ` — ${g.explanation}` : ""}`);
  }

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setMsg(null);
    const body = {
      name: draft.name,
      dataset: draft.dataset,
      enabled: draft.enabled,
      priority: draft.priority,
      framing: draft.framing,
      multiline_start: draft.multiline_start,
      file_pattern: draft.file_pattern,
      match_pattern: draft.match_pattern,
      skip_pattern: draft.skip_pattern,
      vrl_script: draft.vrl_script,
      default_cols: draft.default_cols,
      sample_input: draft.sample_input,
    };
    const r = draft.id
      ? await api<CustomParser>(`/api/parsers/${draft.id}`, { method: "PUT", body })
      : await api<CustomParser>("/api/parsers", { body });
    setSaving(false);
    if (!r.ok) { setMsg({ kind: "err", text: r.err.error }); return; }
    setDraft(fromParser(r.data));
    setMsg({ kind: "ok", text: `Saved parser "${r.data.name}" (${r.data.dataset}). Re-import matching logs to ingest with this parser.` });
    void load();
  }

  async function remove(p: CustomParser) {
    const r = await api<{ ok: boolean }>(`/api/parsers/${p.id}`, { method: "DELETE" });
    if (!r.ok) { setMsg({ kind: "err", text: r.err.error }); return; }
    if (draft.id === p.id) { setDraft(emptyDraft()); setTestRes(null); }
    setMsg({ kind: "ok", text: `Deleted parser "${p.name}".` });
    void load();
  }

  function loadSampleFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setAiFilename(file.name);
    const slice = file.slice(0, 32_768);
    slice.text().then((text) => set("sample_input", text)).catch(() => {});
    e.target.value = "";
  }

  return (
    <main>
      <div className="pagehead">
        <div>
          <h1>Custom VRL Parsers</h1>
          <div className="sub">Hybrid ingestion: built-in native parsers run first; unmatched files run through enabled Vector VRL (WASM) parsers below.</div>
        </div>
        <span className="spacer" />
        <button type="button" className="btn primary" onClick={() => { setDraft(emptyDraft()); setTestRes(null); setMsg(null); setAiNote(null); }}>
          <Icon name="plus" size={14} />New parser
        </button>
      </div>

      {err?.down && <ApiDown onRetry={load} />}

      <div className="parser-layout">
        <aside className="parser-side">
          <div className="row" style={{ justifyContent: "space-between", marginBottom: 4 }}>
            <h2 style={{ margin: 0 }}>Saved Parsers ({list.length})</h2>
          </div>
          {loading ? <Skeleton rows={4} /> : list.length === 0 ? (
            <div className="panel">
              <small>No custom VRL parsers yet. Paste sample log lines on the right and click <b>Generate with AI</b> or write VRL directly.</small>
            </div>
          ) : (
            <div className="rep-list">
              {list.map((p) => (
                <div key={p.id} className={`rep-item${draft.id === p.id ? " active" : ""}`} onClick={() => { setDraft(fromParser(p)); setTestRes(null); setMsg(null); setAiNote(null); }}>
                  <div className="rep-item-top">
                    <span className="mono">{p.dataset}</span>
                    <span className="row" style={{ gap: 4 }}>
                      <Badge kind={p.enabled ? "ok" : "muted"}>{p.enabled ? p.framing : "disabled"}</Badge>
                    </span>
                  </div>
                  <div className="rep-item-title">{p.name}</div>
                  <div className="rep-item-meta mono" style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <span>prio {p.priority}</span>
                    <button type="button" className="btn sm icon ghost" title="Delete parser" aria-label={`Delete ${p.name}`}
                      onClick={(ev) => { ev.stopPropagation(); void remove(p); }}>
                      <Icon name="trash" size={12} />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </aside>

        <section className="parser-main">
          <div className="panel" style={{ marginBottom: 12 }}>
            <div className="row" style={{ justifyContent: "space-between", marginBottom: 8 }}>
              <div style={{ fontWeight: 600, fontSize: 13 }}>1. Sample Log &amp; AI Generator</div>
              <label className="btn sm" style={{ cursor: "pointer" }}>
                <Icon name="upload" size={12} />Load sample file (first 32 KB)
                <input type="file" onChange={loadSampleFile} style={{ display: "none" }} />
              </label>
            </div>
            <textarea className="input mono" rows={6} style={{ width: "100%", fontSize: 12 }} value={draft.sample_input}
              onChange={(e) => set("sample_input", e.target.value)}
              placeholder="Paste 5–20 sample lines (including CSV header if CSV)..." />
            <div className="row" style={{ marginTop: 8 }}>
              <input className="input mono" style={{ width: 200 }} value={aiFilename} onChange={(e) => setAiFilename(e.target.value)} placeholder="Filename (optional)" />
              <input className="input" style={{ flex: 1, minWidth: 220 }} value={aiHint} onChange={(e) => setAiHint(e.target.value)} placeholder="Optional hint for AI (e.g. FortiGate traffic CSV, extract srcip/action/policy)" />
              <button type="button" className="btn ai-btn" disabled={generating} onClick={generateWithAi}>
                <Icon name="sparkles" size={14} />{generating ? "Generating & compiling..." : "Generate with AI"}
              </button>
            </div>
            {aiNote && <div className="hint" style={{ marginTop: 6, color: "var(--ok)" }}>{aiNote}</div>}
          </div>

          <form className="panel" onSubmit={save}>
            <div className="row" style={{ justifyContent: "space-between", marginBottom: 10 }}>
              <div style={{ fontWeight: 600, fontSize: 13 }}>2. Parser Definition &amp; VRL Script</div>
              <label className="pop-chk">
                <input type="checkbox" checked={draft.enabled} onChange={(e) => set("enabled", e.target.checked)} />
                Enabled during auto-import
              </label>
            </div>

            <div className="parser-grid">
              <label className="pop-lbl">
                Name
                <input className="input" required value={draft.name} onChange={(e) => set("name", e.target.value)} placeholder="e.g. FortiGate Traffic CSV" />
              </label>
              <label className="pop-lbl">
                Dataset (event.dataset)
                <input className="input mono" required value={draft.dataset} onChange={(e) => set("dataset", e.target.value)} placeholder="e.g. fortigate.traffic" />
              </label>
              <label className="pop-lbl">
                Framing
                <select className="select" value={draft.framing} onChange={(e) => set("framing", e.target.value as ParserFraming)}>
                  <option value="lines">lines (1 line = 1 event)</option>
                  <option value="jsonl">jsonl (pre-parsed .json)</option>
                  <option value="csv">csv (multiline RFC 4180, pre-parsed .csv)</option>
                  <option value="multiline">multiline (group by start regex)</option>
                </select>
              </label>
              <label className="pop-lbl">
                Priority (lower runs first)
                <input className="input mono" type="number" min={1} max={9999} value={draft.priority} onChange={(e) => set("priority", Number(e.target.value) || 100)} />
              </label>
              <label className="pop-lbl">
                File pattern (JS regex, case-insensitive)
                <input className="input mono" value={draft.file_pattern} onChange={(e) => set("file_pattern", e.target.value)} placeholder="e.g. \.csv(?:\.gz)?$" />
              </label>
              <label className="pop-lbl">
                First-line / header match (JS regex)
                <input className="input mono" value={draft.match_pattern} onChange={(e) => set("match_pattern", e.target.value)} placeholder="e.g. ^date,time,srcip," />
              </label>
              {draft.framing === "multiline" && (
                <label className="pop-lbl">
                  Multiline record start (JS regex)
                  <input className="input mono" value={draft.multiline_start} onChange={(e) => set("multiline_start", e.target.value)} placeholder="e.g. ^\d{4}-\d{2}-\d{2} " />
                </label>
              )}
              <label className="pop-lbl">
                Pre-skip noise regex (optional, runs before WASM)
                <input className="input mono" value={draft.skip_pattern} onChange={(e) => set("skip_pattern", e.target.value)} placeholder="e.g. :LOG:\s+duration: [\d.]+ ms$" />
              </label>
            </div>

            <label className="pop-lbl" style={{ marginTop: 10 }}>
              VRL Script (Vector Remap Language v0.19 — set <code>.&quot;@timestamp&quot;</code>, ECS fields like <code>.&quot;source.ip&quot;</code>, extra keys auto-saved to <code>extra.*</code>, <code>._drop = true</code> to skip)
              <textarea className="input mono" rows={11} style={{ width: "100%", fontSize: 12.5, lineHeight: 1.5 }} spellCheck={false}
                value={draft.vrl_script} onChange={(e) => set("vrl_script", e.target.value)} required />
            </label>

            {msg && (
              <div className={msg.kind === "err" ? "banner" : "hint"} style={msg.kind === "ok" ? { color: "var(--ok)", marginTop: 8 } : undefined} role="alert">
                <pre style={{ margin: 0, whiteSpace: "pre-wrap", font: "inherit" }}>{msg.text}</pre>
              </div>
            )}

            <div className="row" style={{ marginTop: 10 }}>
              <button type="button" className="btn" disabled={testing} onClick={runTest}>
                <Icon name="terminal" size={14} />{testing ? "Testing..." : "Test on sample"}
              </button>
              <button type="submit" className="btn primary" disabled={saving}>
                <Icon name="bookmark" size={14} />{saving ? "Saving..." : draft.id ? "Update parser" : "Save parser"}
              </button>
              {draft.id && (
                <button type="button" className="btn ghost" onClick={() => { setDraft(emptyDraft()); setTestRes(null); setMsg(null); }}>
                  Cancel edit
                </button>
              )}
            </div>
          </form>

          {testRes && (
            <div className="panel" style={{ marginTop: 12 }}>
              <div className="row" style={{ justifyContent: "space-between", marginBottom: 8 }}>
                <div className="row">
                  <span style={{ fontWeight: 600, fontSize: 13 }}>3. VRL Test Preview</span>
                  {testRes.compileError ? <Badge kind="err">compile error</Badge> : (
                    <>
                      <Badge kind={testRes.kept > 0 ? "ok" : "warn"}>{testRes.kept} parsed</Badge>
                      {testRes.dropped > 0 && <Badge kind="muted">{testRes.dropped} dropped</Badge>}
                      {testRes.failed > 0 && <Badge kind="err">{testRes.failed} failed</Badge>}
                      {testRes.matched !== null && (
                        <Badge kind={testRes.matched ? "ok" : "warn"}>first-line match: {testRes.matched ? "yes" : "no"}</Badge>
                      )}
                    </>
                  )}
                </div>
                <small className="mono">{testRes.durationMs} ms (WASM batch)</small>
              </div>

              {testRes.compileError ? (
                <pre className="raw err-text">{testRes.compileError}</pre>
              ) : testRes.rows.length === 0 ? (
                <small>No records produced from sample.</small>
              ) : (
                <div style={{ overflowX: "auto" }}>
                  <table className="t" style={{ fontSize: 12 }}>
                    <thead>
                      <tr>
                        <th style={{ width: 52 }}>Line</th>
                        <th style={{ width: 175 }}>@timestamp</th>
                        <th>Extracted ECS Fields</th>
                        <th>Extra (KQL extra.*)</th>
                      </tr>
                    </thead>
                    <tbody>
                      {testRes.rows.map((r) => (
                        <tr key={r.line_no}>
                          <td className="mono num">{r.line_no}</td>
                          <td className="mono">
                            {r.dropped ? <Badge kind="muted">dropped</Badge>
                              : r.ok ? r.timestamp
                              : <span className="err-text">{r.error}</span>}
                          </td>
                          <td className="mono" style={{ whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
                            {Object.entries(r.fields).map(([k, v]) => `${k}=${v}`).join("  ") || "-"}
                          </td>
                          <td className="mono" style={{ whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
                            {Object.entries(r.extra).map(([k, v]) => `${k}=${v}`).join("  ") || "-"}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </section>
      </div>
    </main>
  );
}
