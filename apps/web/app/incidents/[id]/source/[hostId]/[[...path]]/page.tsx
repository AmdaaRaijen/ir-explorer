"use client";
import type { Host } from "@ir/shared";
import dynamic from "next/dynamic";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useCallback, useEffect, useRef, useState, type CSSProperties } from "react";
import { Badge, CopyButton, Skeleton } from "../../../../../components/Bits";
import Icon from "../../../../../components/Icon";
import { statusClass } from "../../../discover/util";
import { api } from "../../../../../lib/api";
import { discoverUrl, sourceUrl } from "../../../../../lib/links";
import { useIsDark } from "../../../../../lib/theme";

// Monaco is loaded from our own origin (public/monaco, copied by scripts/copy-monaco.mjs), never from a CDN
const Editor = dynamic(
  async () => {
    const m = await import("@monaco-editor/react");
    m.loader.config({ paths: { vs: "/monaco/vs" } });
    return m.default;
  },
  { ssr: false, loading: () => <Skeleton rows={12} /> },
);

interface Entry { name: string; path: string; id: string | null; type: string; size: number | null; mode: string | null; owner: string | null; group: string | null; link_target: string | null; mtime: string | null; atime: string | null; ctime: string | null; has_content: boolean; child_count: number }
interface Tree { path: string; entries: Entry[]; truncated: boolean }
interface FileDetail {
  id: string; host_id: string; path: string; type: string; size: number | null; mode: string | null; owner: string | null; group: string | null; mtime: string | null; atime: string | null; ctime: string | null;
  sha256: string | null; has_content: boolean; content: string | null; binary: boolean; truncated: boolean; reason: string | null; link_target: string | null;
}
interface Requests { total: number; first_seen: string | null; last_seen: string | null; top_ips: { value: string; count: number }[]; statuses: { status: number | null; count: number }[]; kql: string }
interface Similar { suffix: string; files: { id: string; path: string; size: number | null; has_content: boolean; match: "sha256" | "size" | "suffix" }[] }

const LANG: Record<string, string> = {
  php: "php", phtml: "php", inc: "php", js: "javascript", mjs: "javascript", ts: "typescript", json: "json", html: "html", htm: "html", css: "css", xml: "xml",
  sh: "shell", py: "python", sql: "sql", yml: "yaml", yaml: "yaml", md: "markdown", conf: "ini", ini: "ini", cnf: "ini", java: "java", rb: "ruby", go: "go", c: "c", h: "c", cpp: "cpp",
};
const langOf = (p: string) => LANG[p.split(".").pop()?.toLowerCase() ?? ""] ?? "plaintext";
const fmtSize = (n: number | null) => (n === null ? "-" : n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);
const fmtTime = (s: string | null) => (s ? s.slice(0, 19).replace("T", " ") : "-");
const parent = (p: string) => p.replace(/\/[^/]*$/, "") || "/";
const ancestors = (p: string) => { const parts = p.split("/").filter(Boolean); return ["/", ...parts.map((_, i) => "/" + parts.slice(0, i + 1).join("/"))]; };
const parseHash = (h: string) => { const m = /^#L(\d+)(?:-L?(\d+))?$/.exec(h); return m ? { from: Number(m[1]), to: Number(m[2] ?? m[1]) } : null; };

function TreeView({ incident, hostId, current, currentDir, filter, go }: { incident: string; hostId: string; current: string; currentDir: string; filter: string; go: (p: string) => void }) {
  const [kids, setKids] = useState<Record<string, Tree>>({});
  const [open, setOpen] = useState<Set<string>>(new Set(["/"]));
  const loading = useRef(new Set<string>());

  const load = useCallback(async (dir: string) => {
    if (loading.current.has(dir)) return;
    loading.current.add(dir);
    const r = await api<Tree>(`/api/incidents/${incident}/hosts/${hostId}/tree?path=${encodeURIComponent(dir)}`);
    loading.current.delete(dir);
    if (r.ok) setKids((k) => ({ ...k, [dir]: r.data }));
  }, [incident, hostId]);

  useEffect(() => { setKids({}); loading.current.clear(); }, [incident, hostId]);
  // open and load every ancestor of the current location
  useEffect(() => {
    const need = ancestors(currentDir);
    setOpen((o) => new Set([...o, ...need]));
    need.forEach((d) => !kids[d] && load(d));
  }, [currentDir, hostId, kids, load]);

  const toggle = (dir: string) => {
    setOpen((o) => { const n = new Set(o); if (!n.delete(dir)) n.add(dir); return n; });
    if (!kids[dir]) load(dir);
  };

  const render = (dir: string, depth: number): React.ReactNode => {
    const t = kids[dir];
    if (!t) return <div className="muted" style={{ paddingLeft: depth * 12 + 20 }}>Loading...</div>;
    const f = dir === currentDir ? filter.trim().toLowerCase() : "";
    const list = f ? t.entries.filter((e) => e.name.toLowerCase().includes(f)) : t.entries;
    return (
      <>
        {list.map((e) => {
          const isDir = e.type === "d";
          const isOpen = open.has(e.path);
          return (
            <div key={e.path}>
              <div className={`tn${e.path === current ? " sel" : ""}`} style={{ paddingLeft: depth * 12 + 4 }}>
                {isDir ? <button className="tw" aria-label={isOpen ? "Collapse" : "Expand"} aria-expanded={isOpen} onClick={() => toggle(e.path)}><Icon name={isOpen ? "chevronDown" : "chevronRight"} size={12} /></button> : <span className="tw" />}
                <Icon name={isDir ? "folder" : "file"} size={14} className={`ico${isDir ? " dir" : ""}`} />
                <button className={`tl${e.type === "f" && !e.has_content ? " dim" : ""}`} onClick={() => go(e.path)} title={e.type === "f" && !e.has_content ? `${e.path} (listing only)` : e.path}>{e.name}</button>
              </div>
              {isDir && isOpen && e.path !== dir && depth < 64 && render(e.path, depth + 1)}
            </div>
          );
        })}
        {t.truncated && <div className="muted" style={{ paddingLeft: depth * 12 + 20 }}>Showing the first 2000 entries</div>}
      </>
    );
  };
  return <div className="tree" role="tree" aria-label="Files">{render("/", 0)}</div>;
}

function CodeEditor({ file, dark }: { file: FileDetail; dark: boolean }) {
  const ed = useRef<any>(null);
  const mon = useRef<any>(null);
  const deco = useRef<string[]>([]);

  const highlight = useCallback(() => {
    const e = ed.current, m = mon.current;
    if (!e || !m) return;
    const h = parseHash(window.location.hash);
    deco.current = e.deltaDecorations(deco.current, h ? [{ range: new m.Range(h.from, 1, h.to, 1), options: { isWholeLine: true, className: "hl-line", linesDecorationsClassName: "hl-gutter" } }] : []);
    if (h) { e.revealLineInCenter(h.from); e.setPosition({ lineNumber: h.from, column: 1 }); }
  }, []);

  useEffect(() => {
    window.addEventListener("hashchange", highlight);
    return () => window.removeEventListener("hashchange", highlight);
  }, [highlight]);
  useEffect(highlight, [file.id, highlight]);

  return (
    <Editor
      height="62vh" path={file.path} language={langOf(file.path)} value={file.content ?? ""} theme={dark ? "ir-dark" : "ir-light"}
      beforeMount={(m) => {
        // same values as --surface / --surface-2 / --border in globals.css (Monaco needs hex, not CSS variables)
        m.editor.defineTheme("ir-dark", { base: "vs-dark", inherit: true, rules: [], colors: { "editor.background": "#131418", "editorGutter.background": "#131418", "editorLineNumber.foreground": "#5f5f68", "editor.lineHighlightBackground": "#1b1c21" } });
        m.editor.defineTheme("ir-light", { base: "vs", inherit: true, rules: [], colors: { "editor.background": "#ffffff", "editorLineNumber.foreground": "#9a9aa4", "editor.lineHighlightBackground": "#f1f1f3" } });
      }}
      options={{ readOnly: true, domReadOnly: true, minimap: { enabled: false }, scrollBeyondLastLine: false, fontSize: 13, automaticLayout: true, renderLineHighlight: "none", wordWrap: "off" }}
      onMount={(e, m) => {
        ed.current = e;
        mon.current = m;
        // click a line number to link to that line
        e.onMouseDown((ev: any) => {
          if (ev.target.type === m.editor.MouseTargetType.GUTTER_LINE_NUMBERS && ev.target.position) {
            history.replaceState(null, "", `#L${ev.target.position.lineNumber}`);
            highlight();
          }
        });
        highlight();
      }}
    />
  );
}

export default function SourcePage() {
  const { id, hostId, path: segs } = useParams<{ id: string; hostId: string; path?: string[] }>();
  const router = useRouter();
  const dark = useIsDark();
  const fullPath = "/" + (segs ?? []).map((s) => { try { return decodeURIComponent(s); } catch { return s; } }).join("/");
  const [hosts, setHosts] = useState<Host[]>([]);
  const [file, setFile] = useState<FileDetail | null>(null);
  const [dirListing, setDirListing] = useState<Tree | null>(null);
  const [state, setState] = useState<"loading" | "file" | "dir">("loading");
  const [filter, setFilter] = useState("");
  const [reqs, setReqs] = useState<Requests | null>(null);
  const [similar, setSimilar] = useState<Similar | null>(null);

  useEffect(() => { api<{ hosts: Host[] }>(`/api/incidents/${id}`).then((r) => r.ok && setHosts(r.data.hosts)); }, [id]);

  useEffect(() => {
    let live = true;
    setState("loading"); setFile(null); setDirListing(null); setReqs(null); setSimilar(null); setFilter("");
    (async () => {
      const found = fullPath === "/" ? null : await api<{ files: { id: string; type: string }[] }>(`/api/incidents/${id}/files/by-path?host=${hostId}&path=${encodeURIComponent(fullPath)}`);
      const hit = found?.ok ? found.data.files.find((f) => f.type === "f") ?? found.data.files[0] : undefined;
      if (hit && hit.type === "f") {
        const d = await api<FileDetail>(`/api/incidents/${id}/files/${hit.id}`);
        if (!live || !d.ok) return;
        setFile(d.data);
        setState("file");
        api<Requests>(`/api/incidents/${id}/files/${hit.id}/requests`).then((r) => live && r.ok && setReqs(r.data));
        api<Similar>(`/api/incidents/${id}/files/${hit.id}/similar`).then((r) => live && r.ok && setSimilar(r.data));
      } else {
        const t = await api<Tree>(`/api/incidents/${id}/hosts/${hostId}/tree?path=${encodeURIComponent(fullPath)}`);
        if (live) { setDirListing(t.ok ? t.data : { path: fullPath, entries: [], truncated: false }); setState("dir"); }
      }
    })();
    return () => { live = false; };
  }, [id, hostId, fullPath]);

  const go = (p: string) => router.push(sourceUrl(id, hostId, p));
  const currentDir = state === "file" ? parent(fullPath) : fullPath;
  const crumbs = ancestors(fullPath);

  return (
    <main>
      <div className="pathbar">
        <label className="row muted" style={{ gap: 6 }}><Icon name="server" />
          <select className="select" value={hostId} onChange={(e) => router.push(sourceUrl(id, e.target.value, "/"))} aria-label="Host">
            {hosts.map((h) => <option key={h.id} value={h.id}>{h.hostname}</option>)}
          </select>
        </label>
        <nav aria-label="Path">
          {crumbs.map((c, i) => (
            <span key={c}>{i > 1 && <span className="s">/</span>}{i === crumbs.length - 1 ? <b>{c === "/" ? "/" : c.split("/").pop()}</b> : <Link href={sourceUrl(id, hostId, c)}>{c === "/" ? "/" : c.split("/").pop()}</Link>}</span>
          ))}
        </nav>
      </div>

      <div className="srclayout">
        <aside className="side" aria-label="File tree">
          <input className="input" style={{ marginBottom: 6 }} value={filter} onChange={(e) => setFilter(e.target.value)} placeholder={`Filter ${currentDir}`} aria-label="Filter the current directory" />
          <TreeView incident={id} hostId={hostId} current={fullPath} currentDir={currentDir} filter={filter} go={go} />
        </aside>

        <section style={{ minWidth: 0 }}>
          {state === "loading" && <Skeleton rows={10} />}

          {state === "dir" && dirListing && (
            <table className="t">
              <thead><tr><th>Name</th><th className="num">Size</th><th>Owner</th><th>Mode</th><th>Modified</th><th title="Last access on the server (atime)">Accessed</th><th title="Last inode change on the server (ctime)">Changed</th><th>Content</th></tr></thead>
              <tbody>
                {dirListing.entries.map((e) => (
                  <tr key={e.path}>
                    <td className="mono"><Icon name={e.type === "d" ? "folder" : "file"} size={14} className="ico muted" /> <Link href={sourceUrl(id, hostId, e.path)}>{e.name}{e.type === "d" ? "/" : ""}</Link></td>
                    <td className="num mono">{e.type === "d" ? `${e.child_count} items` : fmtSize(e.size)}</td>
                    <td className="mono">{e.owner ? `${e.owner}:${e.group}` : "-"}</td><td className="mono">{e.mode ?? "-"}</td><td className="mono">{fmtTime(e.mtime)}</td><td className="mono">{fmtTime(e.atime)}</td><td className="mono">{fmtTime(e.ctime)}</td>
                    <td>{e.type === "f" ? (e.has_content ? <Badge kind="ok">acquired</Badge> : <Badge kind="warn">listing only</Badge>) : ""}</td>
                  </tr>
                ))}
                {dirListing.entries.length === 0 && <tr><td colSpan={8} className="empty">Nothing at {fullPath} for this host.</td></tr>}
              </tbody>
            </table>
          )}

          {state === "file" && file && (
            <>
              <div style={{ marginBottom: 10 }}>
                <div className="row" style={{ marginBottom: 4 }}>
                  <Icon name="file" className="ico muted" />
                  <span className="mono" style={{ fontWeight: 600, overflowWrap: "anywhere", flex: 1, minWidth: 0 }}>{file.path}</span>
                  {file.has_content && <a className="btn sm" href={`/api/incidents/${id}/files/${file.id}/raw`} download><Icon name="download" size={12} />Download raw</a>}
                </div>
                <div className="meta">
                  <span><b className="mono">{fmtSize(file.size)}</b></span>
                  <span className="mono">{file.owner ? `${file.owner}:${file.group}` : "owner unknown"}</span>
                  <span className="mono">{file.mode ?? "-"}</span>
                  <span>modified <b className="mono">{fmtTime(file.mtime)}</b></span>
                  <span title="atime">accessed <span className="mono">{fmtTime(file.atime)}</span></span>
                  <span title="ctime">changed <span className="mono">{fmtTime(file.ctime)}</span></span>
                  {file.sha256 && <span className="mono row" style={{ gap: 6 }} title={file.sha256}>sha256 {file.sha256.slice(0, 12)}... <CopyButton text={file.sha256} label="copy sha256" /></span>}
                </div>
              </div>

              {file.content !== null ? (
                <>
                  {file.truncated && <div className="banner" role="status">Only the first 5 MB are shown. Download the raw file for the rest.</div>}
                  <div className="editor"><CodeEditor file={file} dark={dark} /></div>
                </>
              ) : (
                <div className="panel empty" role="status">
                  {!file.has_content ? <><b>Content not acquired (listing only)</b><br /><span>The listing describes this file but its bytes are not in the evidence (for example a truncated tar). Similar files below may show what it contained.</span></>
                    : file.binary ? <><b>Binary file</b><br /><span>Not shown as text. Download the raw file to inspect it.</span></>
                    : <><b>Content not available</b><br /><span>{file.reason}</span></>}
                </div>
              )}

              <h2>Requests to this file</h2>
              <div className="panel">
                {!reqs ? <Skeleton rows={2} /> : reqs.total === 0 ? <span className="muted">No logged request was resolved to this file.</span> : (
                  <>
                    <div className="row">
                      <b className="mono" style={{ fontSize: 15 }}>{reqs.total.toLocaleString("en-US")}</b> requests
                      <span className="muted mono">{fmtTime(reqs.first_seen)} to {fmtTime(reqs.last_seen)} UTC</span>
                      <span className="spacer" />
                      <Link className="btn sm primary" href={discoverUrl(id, reqs.kql)}>Open in Discover<Icon name="arrowRight" size={12} /></Link>
                    </div>
                    <div className="row mono" style={{ marginTop: 8, fontSize: 12 }}>
                      {reqs.statuses.map((s) => <span key={String(s.status)}><span className={`chip ${statusClass(s.status)}`}>{s.status ?? "-"}</span> <span className="muted">{s.count.toLocaleString("en-US")}</span></span>)}
                    </div>
                    <h3 className="muted" style={{ margin: "12px 0 4px", fontSize: 11, textTransform: "uppercase", letterSpacing: "0.06em" }}>Top source IPs</h3>
                    <div className="bars" style={{ maxWidth: 420 }}>
                      {reqs.top_ips.map((i) => (
                        <div key={i.value} className="val" style={{ "--p": `${(i.count / reqs.total) * 100}%` } as CSSProperties}>
                          <span className="v">{i.value}</span><span className="c">{i.count.toLocaleString("en-US")}</span>
                        </div>
                      ))}
                    </div>
                  </>
                )}
              </div>

              <h2>Similar files</h2>
              <div className="panel">
                {!similar ? <Skeleton rows={2} /> : similar.files.length === 0 ? <span className="muted">No file on this host ends with <code>{similar.suffix}</code>.</span> : (
                  <>
                    <div className="muted" style={{ marginBottom: 4 }}>Same app-relative path <code>{similar.suffix}</code> elsewhere on this host</div>
                    <table className="t">
                      <tbody>
                        {similar.files.map((f) => (
                          <tr key={f.id}>
                            <td className="mono"><Link href={sourceUrl(id, hostId, f.path)}>{f.path}</Link></td>
                            <td><Badge kind={f.match === "sha256" ? "ok" : f.match === "size" ? "info" : "warn"}>{f.match === "sha256" ? "identical (sha256)" : f.match === "size" ? "same size" : "same name only"}</Badge></td>
                            <td>{f.has_content ? <span className="muted">acquired</span> : <span className="muted">listing only</span>}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </>
                )}
              </div>
            </>
          )}
        </section>
      </div>
    </main>
  );
}
