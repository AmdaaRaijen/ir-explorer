"use client";
import { ACQ_ITEMS, type AcqItem, type IncidentDetail } from "@ir/shared";
import { useState } from "react";
import { Badge, CopyButton } from "../../components/Bits";
import Icon from "../../components/Icon";

const LEVEL = { required: "err", recommended: "warn", optional: "muted" } as const;
const num = (n: number) => n.toLocaleString("en-US");

function health(item: AcqItem, h: IncidentDetail["health"][string] | undefined) {
  if (!h) return null;
  if (item.kind === "var_log") return { text: `${num(h.access_events)} access events`, ok: h.access_events > 0 };
  if (item.kind === "etc_httpd") return { text: `${num(h.vhosts)} virtual hosts parsed`, ok: h.vhosts > 0 };
  if (item.kind === "var_www") return { text: `${num(h.files_with_content)} files with content, ${num(h.files_listing_only)} listing only`, ok: h.files_with_content > 0 };
  return null;
}

function ScriptView() {
  const [text, setText] = useState<string | null>(null);
  const [sha, setSha] = useState("");
  async function load(open: boolean) {
    if (!open || text !== null) return;
    const r = await fetch("/api/acquisition/script");
    setSha(r.headers.get("x-script-sha256") ?? "");
    setText(r.ok ? await r.text() : "Could not load the script.");
  }
  return (
    <details onToggle={(e) => load((e.target as HTMLDetailsElement).open)}>
      <summary>View the script</summary>
      {text === null ? <p className="muted">Loading...</p> : (
        <>
          <p className="muted">sha256 <span className="mono">{sha}</span> <CopyButton text={sha} label="copy sha256" /></p>
          <pre className="raw" style={{ maxHeight: 360, overflow: "auto" }}>{text}</pre>
        </>
      )}
    </details>
  );
}

export default function Acquisition({ inc }: { inc: IncidentDetail }) {
  const total = inc.hosts.reduce((s, h) => s + h.events, 0);
  const [open, setOpen] = useState<boolean | null>(null); // decided once the first data is in: open when there is nothing imported yet
  const isOpen = open ?? total === 0;
  // older acquisitions name the volatile folder data_volatile
  const present = (hostId: string, kind: string) => inc.acquisitions.some((a) => a.host_id === hostId && (a.kind === kind || (kind === "volatile" && a.kind.endsWith("_volatile"))));
  const requiredMissing = ACQ_ITEMS.filter((i) => i.level === "required").filter((i) => !inc.hosts.length || inc.hosts.some((h) => !present(h.id, i.kind)));

  return (
    <details open={isOpen} onToggle={(e) => setOpen((e.target as HTMLDetailsElement).open)} className="panel" style={{ marginBottom: 12 }}>
      <summary style={{ cursor: "pointer", fontWeight: 600, color: "var(--text)" }}>
        Acquisition{" "}
        {inc.hosts.length > 0 && (requiredMissing.length === 0 ? <Badge kind="ok">all required items imported</Badge> : <Badge kind="warn">{requiredMissing.length} required missing</Badge>)}
      </summary>

      <h2>What to acquire</h2>
      <table className="t">
        <thead><tr><th>Level</th><th>Item</th><th>Collected paths</th><th>Why</th><th>Status</th></tr></thead>
        <tbody>
          {ACQ_ITEMS.map((i) => (
            <tr key={i.kind}>
              <td><Badge kind={LEVEL[i.level]}>{i.level}</Badge></td>
              <td><b>{i.label}</b><br /><code>{i.kind}</code></td>
              <td className="mono" style={{ overflowWrap: "anywhere" }}>{i.paths.join("  ")}</td>
              <td>{i.why}</td>
              <td>
                {inc.hosts.length === 0 ? <Badge kind="muted">missing</Badge> : inc.hosts.map((h) => {
                  const ok = present(h.id, i.kind);
                  const hl = ok ? health(i, inc.health?.[h.id]) : null;
                  return (
                    <div key={h.id} style={{ marginBottom: 4 }}>
                      <span className="mono">{h.hostname}</span> {ok ? <Badge kind="ok">present</Badge> : <Badge kind={i.level === "required" ? "err" : "muted"}>missing</Badge>}
                      {hl && <div className={hl.ok ? "muted" : "err-text"}>{hl.text}</div>}
                    </div>
                  );
                })}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="muted">Also collected when present: <code>/etc/apache2</code> (Debian and Ubuntu Apache, kind <code>etc_apache2</code>) and <code>/etc/nginx</code> (kind <code>etc_nginx</code>); both are read to link requests to code like <code>/etc/httpd</code>.</p>

      <h2>Acquisition script</h2>
      <p>
        <a className="btn primary" href="/api/acquisition/script" download><Icon name="download" />Download ir-acquire.sh</a>{" "}
        <small>bash, run as root. Uses only coreutils, find, tar, gzip and sha256sum; ps, ss/netstat, lsof, who, last and ip when present. Writes only to its output folder.</small>
      </p>
      <ScriptView />

      <h2>Step by step</h2>
      <ol className="steps">
        <li>Download the script here, on your workstation, check its sha256 against the one shown under <b>View the script</b>, and copy it to the server with <code>scp</code>. Do not download it from the compromised host to the IR server.</li>
        <li>Run it as root, with an output folder on a disk that has enough free space: <code>bash ir-acquire.sh /mnt/usb/ir-acq</code>. Add every application dir outside <code>/var/www</code> that triage found, and its log dir, after the output folder: <code>bash ir-acquire.sh /mnt/usb/ir-acq /home/nodeapp/app /home/nodeapp/.pm2/logs</code>. Volatile state is collected first, then the files; right after the volatile step the script warns about a listening process that runs from a dir it will not collect. Optional parts that are missing on this server are skipped.</li>
        <li>Note the archive path, size and sha256 that the script prints at the end.</li>
        <li>Copy the <code>.tar.gz</code> and its <code>.sha256</code> file off the server, and verify the hash on the receiving side (<code>sha256sum -c</code>).</li>
        <li>Import: use <b>Upload archive</b> below, or extract the archive on the IR server yourself and use <b>Server path</b> (one <code>&lt;HOST&gt;_&lt;TS&gt;_&lt;kind&gt;</code> folder per artifact; the folder must be inside <code>IR_IMPORT_ROOTS</code>).</li>
        <li>Check that the table above turns green for every required item. Re-acquire what is missing and import again: re-imports do not duplicate anything.</li>
      </ol>
    </details>
  );
}
