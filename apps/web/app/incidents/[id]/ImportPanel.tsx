"use client";
import type { Job } from "@ir/shared";
import { useEffect, useRef, useState } from "react";
import { Badge } from "../../components/Bits";
import Icon from "../../components/Icon";
import { api } from "../../lib/api";

interface Preview {
  artifacts: { name: string; host: string; kind: string; acquiredAt: string | null; files: number; suspect: boolean }[];
  unmatched: string[];
  looseFiles: string[];
  nested: { path: string; artifacts: number }[];
}

const ARTIFACT = <code>&lt;HOST&gt;_&lt;timestamp&gt;_&lt;kind&gt;</code>;
const lastPart = (p: string) => p.split(/[\\/]/).filter(Boolean).pop() ?? "";
/** dir + a relative path (/ separators), in the separator style of dir */
const join = (dir: string, name: string) => {
  const sep = dir.includes("\\") ? "\\" : "/";
  return dir.replace(/[\\/]+$/, "") + sep + name.split("/").join(sep);
};
const rel = (root: string, p: string) => (p.startsWith(root) ? p.slice(root.length).replace(/^[\\/]/, "") || "." : p);
/** a host name from an upload or folder name: WEB01_20261124T071819Z.tar.gz -> WEB01, PROJ-downloaded-logs-20260101-070000.csv -> PROJ */
const hostGuess = (name: string) =>
  name.replace(/\.(?:tar\.gz|tgz|tar|zip|csv(?:\.gz)?|json(?:\.gz)?|jsonl(?:\.gz)?|ndjson(?:\.gz)?)$/i, "").replace(/-?downloaded-logs.*$/, "").split("_")[0].replace(/[^A-Za-z0-9.-]/g, "") || "HOST";

/**
 * Shown when the folder is not laid out as <HOST>_<kind> folders: what is wrong, and the fixes that need no file changes
 * (open the wrapper folder that holds them, open a folder, or import this folder as one acquisition under a name typed here).
 */
function FormatCheck({ preview, path, root, nameHint, open, importAs }: {
  preview: Preview; path: string; root: string; nameHint: string; open: (p: string) => void; importAs: (name: string) => void;
}) {
  const suspect = preview.artifacts.filter((a) => a.suspect);
  const usable = preview.artifacts.length - suspect.length;
  const [host, setHost] = useState(hostGuess(nameHint));
  const [kind, setKind] = useState(
    suspect.length === 1 ? suspect[0].name
    : preview.looseFiles.some((f) => /akamai/i.test(f)) ? "akamai_siem"
    : preview.looseFiles.some((f) => /aurora|postgres/i.test(f)) ? "postgresql"
    : preview.looseFiles.some((f) => /xql|cortex/i.test(f)) ? "cortex_xdr"
    : preview.looseFiles.some((f) => /\.(?:json|jsonl|ndjson)(?:\.gz)?$/i.test(f)) ? "siem"
    : "evidence",
  );
  if (usable && !suspect.length && !preview.looseFiles.length && !preview.unmatched.length) return null;
  const name = `${host}_${kind}`;
  const valid = /^[A-Za-z0-9.-]+$/.test(host) && /^[\w.-]+$/.test(kind) && !kind.includes("..");
  // a wrapper folder was found: opening it is the fix, importing the wrapper as one acquisition would be wrong
  const offerAs = !preview.nested.length && (!usable || suspect.length > 0 || preview.looseFiles.length > 0);
  return (
    <div className="panel" style={{ marginTop: 8, borderLeft: "3px solid var(--warn)" }}>
      <p style={{ marginTop: 0 }}><Badge kind="warn">format</Badge> An import expects {ARTIFACT} folders at the top of this folder, as the acquisition script makes them.</p>
      <ul className="steps">
        {preview.nested.map((n) => (
          <li key={n.path}>
            The acquisition folders are inside a subfolder: <code>{n.path}</code> ({n.artifacts} found).{" "}
            <button className="btn" onClick={() => open(join(path, n.path))}><Icon name="folder" />Use this folder</button>
          </li>
        ))}
        {suspect.length > 0 && (
          <li><span className="mono">{suspect.map((a) => a.name).join(", ")}</span> look like server folders (the contents of one acquisition), not {ARTIFACT} folders: their host would be read as <code>{suspect[0].host}</code>.</li>
        )}
        {!usable && !preview.nested.length && <li>No {ARTIFACT} folders here.</li>}
        {preview.unmatched.length > 0 && (
          <li>
            Not recognised (no <code>_</code> in the name), open one to check it:{" "}
            {preview.unmatched.map((u) => <button key={u} className="btn" style={{ marginRight: 4 }} onClick={() => open(join(path, u))}><Icon name="folder" />{u}</button>)}
          </li>
        )}
        {preview.looseFiles.length > 0 && (
          <li>Files directly in this folder are only imported when the folder is imported as one acquisition: <span className="mono">{preview.looseFiles.join(", ")}</span></li>
        )}
      </ul>
      {offerAs && (
        <form className="row" style={{ marginTop: 10, flexWrap: "wrap" }} onSubmit={(e) => { e.preventDefault(); if (valid) importAs(name); }}>
          <span>Fix: import this whole folder as one acquisition of host</span>
          <input className="input mono" value={host} onChange={(e) => setHost(e.target.value)} aria-label="Host name" size={16} />
          <span>kind</span>
          <input className="input mono" value={kind} onChange={(e) => setKind(e.target.value)} aria-label="Acquisition kind" size={12} />
          <button className="btn primary" disabled={!valid}><Icon name="download" />Import as <span className="mono">{name}</span></button>
          {!valid && <span className="err-text">Host: letters, digits, . and - (no _). Kind: letters, digits, _ . -</span>}
        </form>
      )}
      {offerAs && <p className="hint">Importing the same host and kind again replaces that acquisition, so give each distinct one its own kind. Need a custom log format? <a href="/parsers">Create a VRL parser</a> first.</p>}
      <details style={{ marginTop: 8 }}>
        <summary>Or fix the files and import again</summary>
        <p className="hint">
          Put each acquisition in its own folder named {ARTIFACT} (timestamp optional, HOST without <code>_</code>, e.g. <code>WEB01_20261124T071819Z_var_log</code> or <code>CLOUD01_gcp_logs</code>),
          with the server paths inside it (<code>var_log/var/log/httpd/access_log</code>) and exported logs as plain files in it. Then pack those folders, not their parent:
        </p>
        <pre className="raw">tar -czf WEB01.tar.gz WEB01_20261124T071819Z_var_log WEB01_20261124T071819Z_etc_httpd</pre>
      </details>
    </div>
  );
}

/** preview of an importable folder: folders grouped by host with a checkbox each, then Import selected; a format check when the layout is off */
function PreviewImport({ id, path: root, nameHint, onImported, onError }: {
  id: string; path: string; nameHint: string; onImported: () => void; onError?: (e: string) => void;
}) {
  const [path, setPath] = useState(root); // a subfolder once the format check opened one
  const [preview, setPreview] = useState<Preview | null>(null);
  const [err, setErr] = useState("");
  const [off, setOff] = useState<Set<string>>(new Set()); // unchecked folder names, sent as `exclude`

  useEffect(() => setPath(root), [root]);
  useEffect(() => {
    setPreview(null);
    setErr("");
    setOff(new Set());
    api<Preview>(`/api/incidents/${id}/import/preview`, { body: { path } }).then((r) => {
      // folders like var_log are not <HOST>_<kind> folders: unchecked until someone ticks them
      if (r.ok) { setPreview(r.data); setOff(new Set(r.data.artifacts.filter((a) => a.suspect).map((a) => a.name))); }
      else { setErr(r.err.error); onError?.(r.err.error); }
    });
  }, [id, path]); // onError: a fresh closure each render, re-running on it would loop

  async function startImport(as?: string) {
    const r = await api(`/api/incidents/${id}/import`, { body: as ? { path, as } : { path, exclude: [...off] } });
    setErr(r.ok ? "" : r.err.error);
    if (r.ok) { setPreview(null); onImported(); }
  }

  const toggle = (name: string) => setOff((o) => { const n = new Set(o); if (!n.delete(name)) n.add(name); return n; });
  const byHost = preview ? Object.entries(Object.groupBy(preview.artifacts, (a) => a.host)) : [];
  return (
    <>
      {err && <div className="err-text" role="alert" style={{ marginTop: 6 }}>{err}</div>}
      {path !== root && <p className="hint">Looking at <code>{rel(root, path)}</code> <button className="btn" onClick={() => setPath(root)}>Back</button></p>}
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
          {preview.artifacts.length > 0 && (
            <button className="btn primary" onClick={() => startImport()} disabled={off.size === preview.artifacts.length}><Icon name="download" />Import selected</button>
          )}
          <FormatCheck key={path} preview={preview} path={path} root={root} nameHint={path === root ? nameHint : lastPart(path)} open={setPath} importAs={startImport} />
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
    setMsg(f && !/\.(?:tar\.gz|tgz|tar|zip|csv(?:\.gz)?|json(?:\.gz)?|jsonl(?:\.gz)?|ndjson(?:\.gz)?)$/i.test(f.name) ? "Only .tar.gz, .tgz, .tar and .zip archives, or a single .csv/.json/.jsonl/.ndjson log export, can be uploaded" : "");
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
        <input type="file" accept=".tar.gz,.tgz,.tar,.zip,.csv,.csv.gz,.json,.json.gz,.jsonl,.jsonl.gz,.ndjson,.ndjson.gz" aria-label="Acquisition archive or log export" onChange={(e) => pick(e.target.files?.[0] ?? null)} />
        <button className="btn primary" onClick={upload} disabled={!file || !!msg || phase === "uploading" || phase === "extracting"}><Icon name="upload" />Upload</button>
      </div>
      <p className="muted" style={{ margin: "6px 0" }}>
        The <code>.tar.gz</code> produced by the acquisition script, another <code>.tar</code>/<code>.zip</code> of evidence, or a single <code>.csv</code> / <code>.json</code> / <code>.jsonl</code> / <code>.ndjson</code> log export
        (e.g. Google Cloud Logs Explorer, Akamai SIEM, Cortex XDR XQL, or Anti-Agentic Shield SIEM). It is kept as received and extracted on the server; you name the host before importing if the layout needs it.
      </p>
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
      {phase === "ready" && <PreviewImport id={id} path={extracted} nameHint={file?.name ?? ""} onImported={onImported} />}
    </div>
  );
}

/** where a Server path import may come from and how to add a folder there (IR_IMPORT_ROOTS of the api) */
function SetupHelp({ open }: { open: boolean }) {
  const [info, setInfo] = useState<{ roots: string[]; docker: boolean } | null>(null);
  useEffect(() => { api<{ roots: string[]; docker: boolean }>("/api/import-roots").then((r) => { if (r.ok) setInfo(r.data); }); }, []);
  const roots = info?.roots.join(",") ?? "";
  return (
    <details open={open || undefined} style={{ marginTop: 6 }}>
      <summary>How to set up a server path</summary>
      <ol className="steps" style={{ marginTop: 8 }}>
        <li>
          Copy the evidence to the machine that runs the <b>api</b> (not the machine of your browser), one {ARTIFACT} folder per acquisition:
          <pre className="raw">{`<case folder>                <- enter this path above
  WEB01_20261124T071819Z_var_log/var_log/var/log/httpd/access_log
  WEB01_20261124T071819Z_etc_httpd/...
  CLOUD01_gcp_logs/downloaded-logs-20260101-070000.csv
  SHIELD01_siem/siem-events.jsonl`}</pre>
        </li>
        <li>
          The case folder must be inside a folder the running api allows (<code>IR_IMPORT_ROOTS</code>):
          {info ? <ul style={{ margin: "4px 0" }}>{info.roots.map((r) => <li key={r} className="mono">{r}</li>)}</ul> : <span className="muted"> (api not reachable)</span>}
        </li>
        <li>
          To allow another folder, restart the api with it added. Keep the folders already listed: the source view reads imported files from there.
          {info?.docker ? (
            <pre className="raw">{`# .env next to docker-compose.yml: that host folder is mounted read-only at /evidence
EVIDENCE_DIR=D:\\Evidence
docker compose up -d
# then enter /evidence/<case folder> as the path`}</pre>
          ) : (
            <pre className="raw">{`# PowerShell, from the repo folder
$env:IR_IMPORT_ROOTS="${roots ? roots + "," : ""}D:\\Evidence"; pnpm --filter @ir/api start
# bash
IR_IMPORT_ROOTS="${roots ? roots + "," : ""}/srv/evidence" pnpm --filter @ir/api start`}</pre>
          )}
        </li>
      </ol>
      <p className="hint">No access to the api machine? Use <b>Upload archive</b>: uploads need no setup.</p>
    </details>
  );
}

function PathTab({ id, onImported }: { id: string; onImported: () => void }) {
  const [path, setPath] = useState("");
  const [submitted, setSubmitted] = useState("");
  const [setupErr, setSetupErr] = useState(false);
  return (
    <div>
      <form onSubmit={(e) => { e.preventDefault(); setSetupErr(false); setSubmitted(path); }} className="row">
        <input className="input mono" value={path} onChange={(e) => setPath(e.target.value)} placeholder="Absolute folder path on the api server" aria-label="Evidence folder path" size={64} required />
        <button className="btn"><Icon name="search" />Preview</button>
      </form>
      <p className="muted" style={{ margin: "6px 0" }}>A folder on the api server that holds the {ARTIFACT} folders. It must be inside <code>IR_IMPORT_ROOTS</code>.</p>
      <SetupHelp open={setupErr} />
      {submitted && (
        <PreviewImport id={id} path={submitted} nameHint={lastPart(submitted)} onImported={onImported}
          onError={(e) => setSetupErr(e.includes("IR_IMPORT_ROOTS") || e.includes("does not exist"))} />
      )}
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
