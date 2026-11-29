"use client";
import type { Job } from "@ir/shared";
import { useEffect, useRef, useState } from "react";
import { Badge } from "../../components/Bits";
import Icon from "../../components/Icon";
import { api } from "../../lib/api";

interface Preview {
  artifacts: { name: string; host: string; kind: string; acquiredAt: string | null; files: number }[];
  unmatched: string[];
}

/** preview of an importable folder: folders grouped by host with a checkbox each, then Import selected */
function PreviewImport({ id, path, onImported }: { id: string; path: string; onImported: () => void }) {
  const [preview, setPreview] = useState<Preview | null>(null);
  const [err, setErr] = useState("");
  const [off, setOff] = useState<Set<string>>(new Set()); // unchecked folder names, sent as `exclude`

  useEffect(() => {
    setPreview(null);
    setErr("");
    setOff(new Set());
    api<Preview>(`/api/incidents/${id}/import/preview`, { body: { path } }).then((r) => (r.ok ? setPreview(r.data) : setErr(r.err.error)));
  }, [id, path]);

  async function startImport() {
    const r = await api(`/api/incidents/${id}/import`, { body: { path, exclude: [...off] } });
    setErr(r.ok ? "" : r.err.error);
    if (r.ok) { setPreview(null); onImported(); }
  }

  const toggle = (name: string) => setOff((o) => { const n = new Set(o); if (!n.delete(name)) n.add(name); return n; });
  const byHost = preview ? Object.entries(Object.groupBy(preview.artifacts, (a) => a.host)) : [];
  return (
    <>
      {err && <div className="err-text" role="alert" style={{ marginTop: 6 }}>{err}</div>}
      {preview && (
        <div className="panel" style={{ marginTop: 8 }}>
          {byHost.map(([host, arts]) => (
            <table key={host} className="t" style={{ marginBottom: 8 }}>
              <caption style={{ textAlign: "left", padding: "4px 0" }}><b className="mono">{host}</b></caption>
              <tbody>
                {arts!.map((a) => (
                  <tr key={a.name}>
                    <td style={{ width: 28 }}><input type="checkbox" aria-label={`Import ${a.name}`} checked={!off.has(a.name)} onChange={() => toggle(a.name)} /></td>
                    <td className="mono">{a.name}</td><td>{a.kind}</td><td className="mono">{a.acquiredAt ?? "-"}</td><td className="num">{a.files} entries</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ))}
          {preview.artifacts.length === 0 && <p className="muted">No <code>&lt;HOST&gt;_&lt;timestamp&gt;_&lt;kind&gt;</code> folders found in this location.</p>}
          {preview.unmatched.length > 0 && <p className="muted">Not recognised (ignored): <span className="mono">{preview.unmatched.join(", ")}</span></p>}
          <button className="btn primary" onClick={startImport} disabled={off.size === preview.artifacts.length}><Icon name="download" />Import selected</button>
        </div>
      )}
    </>
  );
}

const fmtMB = (n: number) => `${(n / 1048576).toFixed(1)} MB`;

function UploadTab({ id, onImported }: { id: string; onImported: () => void }) {
  const [file, setFile] = useState<File | null>(null);
  const [phase, setPhase] = useState<"idle" | "uploading" | "extracting" | "ready" | "error">("idle");
  const [sent, setSent] = useState(0);
  const [msg, setMsg] = useState("");
  const [extracted, setExtracted] = useState("");
  const [job, setJob] = useState<Job | null>(null);
  const timer = useRef<ReturnType<typeof setInterval> | null>(null);
  useEffect(() => () => { if (timer.current) clearInterval(timer.current); }, []);

  function pick(f: File | null) {
    setFile(f);
    setPhase("idle");
    setMsg(f && /\.zip$/i.test(f.name) ? "zip is not supported: use a .tar.gz (the acquisition script produces one)" : f && !/\.(tar\.gz|tgz|tar)$/i.test(f.name) ? "Only .tar.gz, .tgz and .tar archives can be uploaded" : "");
  }

  function upload() {
    if (!file || msg) return;
    setPhase("uploading");
    setSent(0);
    setMsg("");
    // XMLHttpRequest, not fetch: it reports upload progress
    const xhr = new XMLHttpRequest();
    xhr.open("PUT", `/api/incidents/${id}/uploads?name=${encodeURIComponent(file.name)}`);
    xhr.setRequestHeader("content-type", "application/octet-stream");
    xhr.upload.onprogress = (e) => setSent(e.loaded);
    xhr.onerror = () => { setPhase("error"); setMsg("Cannot reach the API"); };
    xhr.onload = () => {
      let body: { jobId?: string; extractedPath?: string; error?: string } = {};
      try { body = JSON.parse(xhr.responseText); } catch { /* proxy error page */ }
      if (xhr.status !== 201 || !body.jobId) { setPhase("error"); setMsg(body.error ?? `Upload failed (HTTP ${xhr.status})`); return; }
      setPhase("extracting");
      setExtracted(body.extractedPath!);
      const poll = async () => {
        const r = await api<Job[]>(`/api/incidents/${id}/jobs`);
        const j = r.ok ? r.data.find((x) => x.id === body.jobId) : undefined;
        if (!j) return;
        setJob(j);
        if (j.status === "done" || j.status === "failed") {
          if (timer.current) clearInterval(timer.current);
          if (j.status === "done") setPhase("ready"); else { setPhase("error"); setMsg(j.error ?? "Extraction failed"); }
        }
      };
      timer.current = setInterval(poll, 1000);
      poll();
    };
    xhr.send(file);
  }

  const pct = file ? Math.min(100, Math.round((sent / file.size) * 100)) : 0;
  return (
    <div>
      <div className="row">
        <input type="file" accept=".tar.gz,.tgz,.tar" aria-label="Acquisition archive" onChange={(e) => pick(e.target.files?.[0] ?? null)} />
        <button className="btn primary" onClick={upload} disabled={!file || !!msg || phase === "uploading" || phase === "extracting"}><Icon name="upload" />Upload</button>
      </div>
      <p className="muted" style={{ margin: "6px 0" }}>The <code>.tar.gz</code> produced by the acquisition script. It is kept as received and extracted on the server.</p>
      {phase === "uploading" && file && (
        <div className="row">
          <div className="progress" style={{ flex: 1 }} role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}><div style={{ width: `${pct}%` }} /></div>
          <span className="mono">{pct}% ({fmtMB(sent)} / {fmtMB(file.size)})</span>
        </div>
      )}
      {phase === "extracting" && <div className="row"><Badge kind="info"><span className="dot live" aria-hidden />{job?.status ?? "queued"}</Badge> Extracting on the server...</div>}
      {phase === "ready" && <div className="row"><Badge kind="ok">extracted</Badge> Review the folders below and import them.</div>}
      {msg && <div className="err-text" role="alert">{msg}</div>}
      {job?.log && <details style={{ marginTop: 4 }}><summary>extraction log</summary><pre className="raw">{job.log}</pre></details>}
      {phase === "ready" && <PreviewImport id={id} path={extracted} onImported={onImported} />}
    </div>
  );
}

function PathTab({ id, onImported }: { id: string; onImported: () => void }) {
  const [path, setPath] = useState("");
  const [submitted, setSubmitted] = useState("");
  return (
    <div>
      <form onSubmit={(e) => { e.preventDefault(); setSubmitted(path); }} className="row">
        <input className="input mono" value={path} onChange={(e) => setPath(e.target.value)} placeholder="Absolute folder path on the server" aria-label="Evidence folder path" size={64} required />
        <button className="btn"><Icon name="search" />Preview</button>
      </form>
      <p className="muted" style={{ margin: "6px 0" }}>A folder on the IR server that holds the <code>&lt;HOST&gt;_&lt;timestamp&gt;_&lt;kind&gt;</code> folders. It must be inside <code>IR_IMPORT_ROOTS</code>.</p>
      {submitted && <PreviewImport id={id} path={submitted} onImported={onImported} />}
    </div>
  );
}

export default function ImportPanel({ id, onImported }: { id: string; onImported: () => void }) {
  const [tab, setTab] = useState<"path" | "upload">("upload");
  return (
    <div>
      <div className="dtabs" role="tablist">
        <button role="tab" aria-selected={tab === "upload"} onClick={() => setTab("upload")}>Upload archive</button>
        <button role="tab" aria-selected={tab === "path"} onClick={() => setTab("path")}>Server path</button>
      </div>
      {tab === "upload" ? <UploadTab id={id} onImported={onImported} /> : <PathTab id={id} onImported={onImported} />}
    </div>
  );
}
