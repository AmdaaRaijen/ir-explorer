"use client";
import type { Incident } from "@ir/shared";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useMemo, useState } from "react";
import { Badge, CopyButton, Skeleton } from "../components/Bits";
import Icon from "../components/Icon";
import { api } from "../lib/api";

type ClientTab = "claude-desktop" | "cursor" | "windsurf" | "claude-code";

const MCP_TOOLS: { group: string; items: { name: string; mode: "read" | "write"; desc: string }[] }[] = [
  {
    group: "Inventaris & Pencarian Log",
    items: [
      { name: "list_incidents", mode: "read", desc: "Daftar incident, jumlah host/event, dan rentang waktu log." },
      { name: "list_hosts", mode: "read", desc: "Daftar host, timezone, jumlah event, dan akuisisi yang sudah di-import." },
      { name: "list_vhosts", mode: "read", desc: "Konfigurasi virtual host Apache/nginx, document root, dan lokasi log." },
      { name: "list_attackers", mode: "read", desc: "Daftar IP penyerang terdeteksi beserta kategori serangan, rule, dan first/last seen." },
      { name: "search_events", mode: "read", desc: "Cari log lintas dataset memakai KQL (access, error, auth, audit, cloud, dll.)." },
      { name: "aggregate", mode: "read", desc: "Top values (terms) per field KQL atau distribusi waktu (histogram)." },
      { name: "event_context", mode: "read", desc: "Baca baris log mentah sebelum & sesudah sebuah event di file yang sama." },
    ],
  },
  {
    group: "Forensik Source Code & File",
    items: [
      { name: "resolve_request", mode: "read", desc: "Petakan HTTP request ke file, baris, dan fungsi/controller yang mengeksekusinya." },
      { name: "list_dir", mode: "read", desc: "Daftar isi direktori pada host beserta owner, mode, mtime, ctime, dan atime." },
      { name: "read_file", mode: "read", desc: "Baca isi file hasil akuisisi per rentang baris (maks. 2.000 baris per panggilan)." },
      { name: "file_timeline", mode: "read", desc: "Cari file yang dibuat/diubah pada jendela waktu tertentu (deteksi webshell/dropper)." },
      { name: "requests_to_file", mode: "read", desc: "Ringkasan seluruh request yang mengarah ke sebuah file beserta IP & status code." },
    ],
  },
  {
    group: "Saved Searches & Laporan AI Sebelumnya",
    items: [
      { name: "list_saved_queries", mode: "read", desc: "Daftar saved search Discover untuk incident ini maupun global." },
      { name: "create_saved_query", mode: "write", desc: "Simpan query KQL ke Discover agar analis bisa membukanya dengan 1 klik." },
      { name: "list_agent_runs", mode: "read", desc: "Daftar laporan AI Agent sebelumnya lengkap dengan Agent Handoff Summary." },
      { name: "read_agent_run", mode: "read", desc: "Baca isi lengkap laporan AI Agent sebelumnya per rentang baris untuk drill-down." },
    ],
  },
];

function McpGuideInner() {
  const sp = useSearchParams();
  const paramIncident = sp.get("incident") ?? "";

  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [selectedIncident, setSelectedIncident] = useState(paramIncident);
  const [targetIp, setTargetIp] = useState("");
  const [clientTab, setClientTab] = useState<ClientTab>("claude-desktop");
  const [originHost, setOriginHost] = useState("http://localhost:4000");

  useEffect(() => {
    if (typeof window !== "undefined") {
      setOriginHost(`${window.location.protocol}//${window.location.hostname}:4000`);
    }
    let live = true;
    api<Incident[]>("/api/incidents").then((r) => {
      if (!live || !r.ok) return;
      setIncidents(r.data);
      if (!paramIncident) {
        let stored = "";
        try { stored = localStorage.getItem("ir-last-incident") ?? ""; } catch { /* ignore */ }
        const match = r.data.find((x) => x.id === stored) ?? r.data[0];
        if (match) setSelectedIncident((cur) => cur || match.id);
      }
    }).catch(() => {});
    return () => { live = false; };
  }, [paramIncident]);

  const mcpUrl = `${originHost}/mcp`;
  const incId = selectedIncident || "<incident-id>";
  const ipVal = targetIp.trim() || "<IP-TARGET>";

  const configs = useMemo(() => {
    const httpJson = JSON.stringify({
      mcpServers: {
        "ir-explorer": {
          url: mcpUrl,
        },
      },
    }, null, 2);

    const claudeRemoteJson = JSON.stringify({
      mcpServers: {
        "ir-explorer": {
          command: "npx",
          args: ["-y", "mcp-remote", mcpUrl],
        },
      },
    }, null, 2);

    const cursorJson = JSON.stringify({
      mcpServers: {
        "ir-explorer": {
          url: mcpUrl,
          type: "http",
        },
      },
    }, null, 2);

    const claudeCli = `claude mcp add --transport http ir-explorer ${mcpUrl}`;

    return { httpJson, claudeRemoteJson, cursorJson, claudeCli };
  }, [mcpUrl]);

  const prompts = useMemo(() => [
    {
      title: "1. Investigasi Mendalam Tanpa Batas Step (Full IR Report)",
      badge: "Recommended",
      text: `Gunakan MCP ir-explorer untuk incident "${incId}".\nLakukan investigasi forensik menyeluruh (cek list_agent_runs dulu jika sudah ada laporan sebelumnya agar tidak mengulang pekerjaan yang sama, lalu lanjutkan dengan list_hosts, list_vhosts, list_attackers, aggregate, search_events, resolve_request, read_file, dan file_timeline).\nBuat laporan Markdown lengkap dalam bahasa Indonesia dengan struktur:\n1. EXECUTIVE SUMMARY\n2. ANALISIS TEKNIS & DETAIL INVESTIGASI (Profil Aset & Attack Surface, Akar Masalah & Mekanisme Serangan, Kronologi Serangan Lengkap UTC, Diagram Alur Serangan Mermaid, Pemetaan IoC, Pemetaan MITRE ATT&CK)\n3. PENILAIAN DAMPAK (IMPACT ASSESSMENT)\n4. REKOMENDASI PENANGANAN & MITIGASI\nWAJIB buat saved search di Discover memakai create_saved_query untuk setiap bagian temuan penting dan sertakan tautannya.`,
    },
    {
      title: `2. Deep Investigation untuk IP (${ipVal})`,
      badge: "IP Focus",
      text: `Gunakan MCP ir-explorer untuk incident "${incId}".\nTelusuri seluruh aktivitas IP ${ipVal} lintas semua log (aggregate pada event.dataset, url.path, http.response.status_code, ir.attack.type, ir.attack.rule, user.name, lalu search_events sort="asc").\nJika ada endpoint/file mencurigakan, korelasikan memakai resolve_request, read_file, dan file_timeline.\nBuatkan saved search yang relevan memakai create_saved_query (hindari duplikasi dengan list_saved_queries) dan tulis kronologi lengkap beserta indikasi dampaknya.`,
    },
    {
      title: "3. Lanjutkan Laporan AI Agent yang Terhenti / Turn Limit Reached",
      badge: "Continue",
      text: `Gunakan MCP ir-explorer untuk incident "${incId}".\n1. Panggil list_agent_runs untuk melihat laporan investigasi sebelumnya dan baca handoff_summary-nya.\n2. Panggil read_agent_run pada laporan terakhir jika butuh detail tambahan.\n3. Fokus ONLY pada bagian "Open Leads & Unexamined Gaps" yang belum sempat diperiksa — jangan ulangi query yang sudah tercatat bersih di "Already Checked".\n4. Verifikasi temuan lanjutan di log & source code, buat saved search baru jika ada temuan baru, lalu sajikan hasil investigasi lanjutan yang komprehensif.`,
    },
    {
      title: "4. Attack Summary Cepat + Validasi IoC",
      badge: "Triage",
      text: `Gunakan MCP ir-explorer untuk incident "${incId}".\nLakukan triage cepat dengan list_hosts, list_attackers, dan aggregate (event.dataset, ir.attack.type, ir.attack.rule, source.ip), ambil sampel event berisiko tinggi (attack:*, status >= 400, ir.code.method:missing), lalu buatkan 1-2 saved search utama memakai create_saved_query dan tulis ringkasan serangan dalam bahasa Indonesia.`,
    },
  ], [incId, ipVal]);

  return (
    <main className="mcp-guide-page">
      <div className="pagehead">
        <h1><Icon name="terminal" size={18} className="ico" style={{ color: "var(--accent)", marginRight: 6 }} />Tutorial Penggunaan MCP (Model Context Protocol)</h1>
        <span className="sub">Investigasi mendalam tanpa batas step & tanpa API key tambahan</span>
        <span className="spacer" />
        {selectedIncident && (
          <>
            <Link className="btn" href={`/incidents/${encodeURIComponent(selectedIncident)}/reports`}>
              <Icon name="file" size={14} />AI Reports
            </Link>
            <Link className="btn primary" href={`/incidents/${encodeURIComponent(selectedIncident)}/discover?agent=1&tab=mcp`}>
              <Icon name="sparkles" size={14} />Kembali ke Discover
            </Link>
          </>
        )}
      </div>

      <section className="panel mcp-hero">
        <div className="mcp-hero-grid">
          <div>
            <h2>Kenapa pakai MCP untuk investigasi mendalam?</h2>
            <p>
              Mode <strong>Built-in AI Agent</strong> di Discover sengaja dibatasi jumlah step-nya (<code>10–22 step</code>) agar cepat dan hemat biaya API.
              Saat menangani insiden besar dengan banyak host, ratusan IP penyerang, atau perlu penelusuran log + source code yang panjang,
              hubungkan IR Explorer ke client MCP pilihanmu (<strong>Claude Desktop, Cursor, Windsurf, Claude Code, Antigravity</strong>, dll.):
            </p>
            <ul className="mcp-list">
              <li><strong>Tanpa batas turn bawaan:</strong> bisa diskusi multi-turn interaktif, menggali puluhan file & query, dan memverifikasi hipotesis bertahap.</li>
              <li><strong>Tanpa API key di IR Explorer:</strong> memakai akun/langganan atau model lokal yang sudah kamu gunakan di client MCP-mu.</li>
              <li><strong>Integrasi dua arah:</strong> MCP client bisa membuat <em>Saved Searches</em> di Discover (<code>create_saved_query</code>) dan membaca laporan AI Agent sebelumnya (<code>list_agent_runs</code> / <code>read_agent_run</code>).</li>
              <li><strong>Aman & read-only terhadap bukti:</strong> semua log dan file bukti tidak bisa diubah dan selalu dibungkus <code>&lt;untrusted-evidence&gt;</code> untuk mencegah <em>prompt injection</em>.</li>
            </ul>
          </div>
          <div className="mcp-endpoint-card">
            <div className="pop-h">Endpoint MCP Server</div>
            <div className="md-code" style={{ marginTop: 6 }}>
              <div className="md-code-h">
                <span>Streamable HTTP (POST)</span>
                <CopyButton text={mcpUrl} label="copy url" />
              </div>
              <pre className="raw">{mcpUrl}</pre>
            </div>
            <small style={{ display: "block", marginTop: 8 }}>
              Jika client MCP berjalan di komputer berbeda dari server IR Explorer, ganti <code>localhost</code> dengan IP atau hostname server ini (pastikan port <code>4000</code> dapat diakses).
            </small>
            <div className="row" style={{ gap: 6, marginTop: 10, flexWrap: "wrap" }}>
              <Badge kind="ok">Read-only Evidence</Badge>
              <Badge kind="info">16 Tools Ready</Badge>
              <Badge kind="muted">Streamable HTTP</Badge>
            </div>
          </div>
        </div>
      </section>

      <section className="panel" style={{ padding: 16 }}>
        <div className="row" style={{ marginBottom: 10, flexWrap: "wrap", gap: 8 }}>
          <h2 style={{ margin: 0, fontSize: 16 }}>Langkah 1 — Hubungkan Client MCP</h2>
          <span className="spacer" />
          <div className="seg" role="tablist" aria-label="Pilih MCP Client">
            {([
              ["claude-desktop", "Claude Desktop"],
              ["cursor", "Cursor"],
              ["windsurf", "Windsurf / Lainnya"],
              ["claude-code", "Claude Code CLI"],
            ] as [ClientTab, string][]).map(([key, label]) => (
              <button
                key={key}
                type="button"
                role="tab"
                aria-selected={clientTab === key}
                className={`btn sm${clientTab === key ? " active" : ""}`}
                onClick={() => setClientTab(key)}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        {clientTab === "claude-desktop" && (
          <div className="mcp-step-body">
            <p>
              Buka file konfigurasi Claude Desktop lalu tambahkan entri <code>ir-explorer</code> di bawah <code>mcpServers</code>, kemudian restart Claude Desktop:
            </p>
            <ul className="mcp-list">
              <li><strong>Windows:</strong> <code>%APPDATA%\Claude\claude_desktop_config.json</code></li>
              <li><strong>macOS:</strong> <code>~/Library/Application Support/Claude/claude_desktop_config.json</code></li>
            </ul>
            <div className="mcp-two-col">
              <div className="md-code">
                <div className="md-code-h">
                  <span>Opsi A — Native Streamable HTTP (disarankan)</span>
                  <CopyButton text={configs.httpJson} label="copy json" />
                </div>
                <pre className="raw">{configs.httpJson}</pre>
              </div>
              <div className="md-code">
                <div className="md-code-h">
                  <span>Opsi B — Via mcp-remote (jika versi client hanya mendukung stdio)</span>
                  <CopyButton text={configs.claudeRemoteJson} label="copy json" />
                </div>
                <pre className="raw">{configs.claudeRemoteJson}</pre>
              </div>
            </div>
          </div>
        )}

        {clientTab === "cursor" && (
          <div className="mcp-step-body">
            <p>
              Buka <strong>Cursor Settings → MCP → Add new global MCP server</strong> (atau buat file <code>.cursor/mcp.json</code> di proyek / <code>~/.cursor/mcp.json</code>), lalu tempel konfigurasi berikut:
            </p>
            <div className="md-code">
              <div className="md-code-h">
                <span>.cursor/mcp.json</span>
                <CopyButton text={configs.cursorJson} label="copy json" />
              </div>
              <pre className="raw">{configs.cursorJson}</pre>
            </div>
          </div>
        )}

        {clientTab === "windsurf" && (
          <div className="mcp-step-body">
            <p>
              Untuk <strong>Windsurf</strong>, <strong>Antigravity</strong>, atau client lain yang mendukung <em>Streamable HTTP MCP</em>, masukkan konfigurasi berikut pada file <code>mcp_config.json</code> / pengaturan MCP client:
            </p>
            <div className="md-code">
              <div className="md-code-h">
                <span>mcp_config.json</span>
                <CopyButton text={configs.httpJson} label="copy json" />
              </div>
              <pre className="raw">{configs.httpJson}</pre>
            </div>
          </div>
        )}

        {clientTab === "claude-code" && (
          <div className="mcp-step-body">
            <p>
              Jalankan satu perintah berikut di terminal untuk mendaftarkan server MCP IR Explorer ke Claude Code CLI:
            </p>
            <div className="md-code">
              <div className="md-code-h">
                <span>Terminal Command</span>
                <CopyButton text={configs.claudeCli} label="copy command" />
              </div>
              <pre className="raw">{configs.claudeCli}</pre>
            </div>
            <small>Verifikasi koneksi dengan perintah <code>claude mcp list</code>.</small>
          </div>
        )}
      </section>

      <section className="panel" style={{ padding: 16 }}>
        <div className="row" style={{ marginBottom: 10, flexWrap: "wrap", gap: 8 }}>
          <div>
            <h2 style={{ margin: 0, fontSize: 16 }}>Langkah 2 — Pilih Incident & Salin Prompt Investigasi</h2>
            <small>Prompt di bawah otomatis mengisi ID incident dan IP target yang kamu pilih.</small>
          </div>
          <span className="spacer" />
          <label className="row" style={{ gap: 6 }}>
            <small>Incident:</small>
            {incidents.length > 0 ? (
              <select
                className="input mono"
                style={{ minHeight: 30, fontSize: 12.5 }}
                value={selectedIncident}
                onChange={(e) => setSelectedIncident(e.target.value)}
                aria-label="Pilih incident untuk template prompt"
              >
                {incidents.map((inc) => (
                  <option key={inc.id} value={inc.id}>{inc.name} ({inc.id})</option>
                ))}
              </select>
            ) : (
              <input
                className="input mono"
                style={{ width: 190, minHeight: 30, fontSize: 12.5 }}
                value={selectedIncident}
                onChange={(e) => setSelectedIncident(e.target.value)}
                placeholder="incident-id"
                aria-label="Incident ID"
              />
            )}
          </label>
          <label className="row" style={{ gap: 6 }}>
            <small>Target IP:</small>
            <input
              className="input mono"
              style={{ width: 165, minHeight: 30, fontSize: 12.5 }}
              value={targetIp}
              onChange={(e) => setTargetIp(e.target.value)}
              placeholder="e.g. 203.0.113.5"
              aria-label="Target IP untuk prompt"
            />
          </label>
        </div>

        <div className="mcp-prompt-grid">
          {prompts.map((p) => (
            <div key={p.title} className="agent-pcard">
              <div className="row" style={{ marginBottom: 6, gap: 6 }}>
                <Badge kind="info">{p.badge}</Badge>
                <strong style={{ fontSize: 13 }}>{p.title}</strong>
                <span className="spacer" />
                <CopyButton text={p.text} label="copy prompt" />
              </div>
              <pre className="agent-ptext" style={{ maxHeight: 150, margin: 0 }}>{p.text}</pre>
            </div>
          ))}
        </div>
      </section>

      <section className="panel" style={{ padding: 16 }}>
        <h2 style={{ margin: "0 0 10px", fontSize: 16 }}>Langkah 3 — Tool yang Tersedia di MCP IR Explorer</h2>
        <div className="mcp-tools-grid">
          {MCP_TOOLS.map((grp) => (
            <div key={grp.group} className="mcp-tool-group">
              <h3>{grp.group}</h3>
              <ul className="mcp-tool-list">
                {grp.items.map((t) => (
                  <li key={t.name}>
                    <div className="row" style={{ gap: 6 }}>
                      <code className="mono">{t.name}</code>
                      <Badge kind={t.mode === "write" ? "warn" : "muted"}>{t.mode === "write" ? "save query" : "read-only"}</Badge>
                    </div>
                    <small>{t.desc}</small>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      </section>

      <section className="panel" style={{ padding: 16 }}>
        <h2 style={{ margin: "0 0 8px", fontSize: 16 }}>Tips & Troubleshooting</h2>
        <ul className="mcp-list">
          <li>
            <strong>Baca laporan dari MCP client di UI IR Explorer:</strong> Simpan hasil laporan Markdown (<code>.md</code>) dari Claude/Cursor ke disk, lalu buka lewat tombol <strong>Open .md file</strong> di halaman{" "}
            {selectedIncident ? (
              <Link href={`/incidents/${encodeURIComponent(selectedIncident)}/reports`}>AI Reports &amp; Markdown Reader</Link>
            ) : (
              <span>AI Reports &amp; Markdown Reader</span>
            )}
            {" "}agar semua link Event, Source Code, dan diagram Mermaid ter-render rapi dan bisa di-Print/PDF.
          </li>
          <li>
            <strong>Pastikan API berjalan di port 4000:</strong> MCP dilayani oleh proses <code>apps/api</code> pada <code>POST /mcp</code> (bukan port <code>3000</code> milik Next.js).
          </li>
          <li>
            <strong>Validasi field KQL:</strong> Field penting untuk agregasi antara lain <code>source.ip</code>, <code>event.dataset</code>, <code>url.path</code>, <code>http.response.status_code</code>, <code>ir.attack.type</code>, <code>ir.attack.rule</code>, <code>rule.name</code>, <code>user.name</code>, dan <code>ir.code.symbol</code>.
          </li>
          <li>
            <strong>Keamanan jaringan:</strong> IR Explorer v1 belum menggunakan autentikasi pada endpoint <code>/mcp</code>; jalankan hanya di jaringan internal/VPN yang tepercaya.
          </li>
        </ul>
      </section>
    </main>
  );
}

export default function Page() {
  return <Suspense fallback={<Skeleton rows={10} />}><McpGuideInner /></Suspense>;
}
