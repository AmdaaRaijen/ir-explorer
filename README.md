# IR Explorer

Incident response workbench for compromised web servers. Ingest the logs and source code you acquired from a server, query them like Kibana Discover, and click from any web request to the file, line and function that served it.

![A request resolved to the CodeIgniter controller method that served it](docs/screenshots/route-to-code.png)

## What it does

- **Ingest** an acquisition folder or an uploaded `.tar.gz`: Apache, nginx and Tomcat access logs; Apache, nginx and PHP error logs; Laravel and CodeIgniter app logs; secure/auth, syslog, auditd, wtmp/btmp, MySQL and yum logs; every other text file under `/var/log`. Each event keeps its exact source address (`acquisition + file + line_no`); unparsed lines are kept, never dropped.
- **Discover**: KQL-subset search over ECS fields, histogram, top values, context lines, URL/base64/hex decoding, and **Saved queries** (per-incident or global, storing KQL, index pattern, columns, host, time range, and sort).
- **AI Agent Mode & AI Reports Reader**: toggle **AI Agent** inside Discover (or launch from the **AI Investigation Assistant** card / attacker **Ask AI** buttons on the incident overview) to run **Attack Summary**, **Investigate IP** (auto-creates Discover saved searches for the target IP), **Full IR Report** (structured 4-section Markdown report with asset/attack surface, root cause, timeline, Mermaid attack-flow diagram, IoCs, MITRE ATT&CK mapping, impact assessment, recommendations, and saved searches per section), or **Ask Agent**. Supports **OpenAI / OpenAI-compatible** (OpenRouter, Ollama, vLLM), **Anthropic Claude**, and **Google Gemini** via a team-shared API key in the server DB (raw key is never returned to the browser), or zero-key usage through the built-in **MCP** tab with ready-to-copy client config and prompts. Generated reports (and any local `.md` file) can be read in the dedicated **AI Reports & Markdown Reader** (`/incidents/:id/reports`) with an automatic Table of Contents, Rendered/Raw toggle, Print/PDF, and one-click links to Discover saved searches.
- **Resolve** each request to code: the active Apache or nginx config gives the vhost and DocumentRoot, then the request is matched to a file (`exact`), a framework route (`route`: CodeIgniter 3 + HMVC, Laravel, WordPress), the front controller (`guess`), or flagged as `missing` (2xx for a file no acquisition has). See [docs/resolver.md](docs/resolver.md) for the full support matrix (what resolves by language/framework, and what doesn't).
- **Attack detection & attacker IP tracking**: runs automatically after import and resolve to tag signature attacks (`webshell`, `rce`, `sqli`, `path_traversal`, `ssrf`, `xss`, `sensitive_file`, `web_scan`) and behavioral attacks (404 scan bursts; SSH, MySQL and web login brute force) in `ir.attack.type` / `ir.attack.rule`. Every source IP that triggers a rule is tagged `ir.attacker:true` across all of its events and summarized on the incident overview with IP search, pagination, and one-click links into Discover (`attacker:true`, `attack:*`, or per-IP activity).
- **Source view** with Monaco, linked both ways: request to line, file to every request that hit it.
- **MCP** (`POST /mcp`): tools for agents to inspect events, code resolution, files, attackers (`list_attackers`), vhosts (`list_vhosts`), and Discover saved searches (`list_saved_queries`, `create_saved_query`). Evidence remains strictly read-only and every tool result is wrapped as `<untrusted-evidence>`.
- **Export** the current query as an Elasticsearch `_bulk` NDJSON body.

## Screenshots

Discover with a base64 payload decoded in the event detail:

![Discover with an event's base64 payload decoded](docs/screenshots/discover-decode.png)

Requests answered with 200 for a file no acquisition contains, listed as indicators of compromise:

![Discover filtered to missing files](docs/screenshots/missing-ioc.png)

Detected attackers and attacker IP tracking on the incident overview (with IP search, pagination, and one-click tracking into Discover):

![Detected attackers and attacker IP tracking](docs/screenshots/attack-detection.png)

Incident overview with the acquisition checklist:

![Incident overview and acquisition checklist](docs/screenshots/overview.png)

All data shown is synthetic.

## Evidence rules

- Evidence is read-only: nothing under an imported folder is written, moved or deleted.
- User input never runs as SQL: queries go through the KQL compiler, which emits parameterized SQL.
- File content is served only from paths inside the allowed import roots.
- There is no auth in v1. Run it on a network you trust.

## Run with Docker

```sh
EVIDENCE_DIR=/path/to/case docker compose up --build
```

Web on `:3000`, API on `:4000`. The evidence dir is mounted read-only at `/evidence`; import it by entering `/evidence/...` as the path. Data lives in `./data` (`IR_DATA_HOST` to change).

## Run locally

Requires Node 22 and pnpm.

```sh
pnpm install
pnpm dev                     # web :3000 + api :4000
pnpm test                    # Vitest
pnpm lint                    # tsc --noEmit per package
node fixtures/gen-sample.mjs # regenerate the synthetic sample incident
```

Env: `PORT` (web), `API_PORT` (api), `API_URL` (web to api), `IR_DATA_DIR` (default `./data`), `IR_IMPORT_ROOTS` (comma-separated absolute dirs allowed for import; default `fixtures/`), `IR_UPLOAD_MAX_GB` (default 50).

## Acquiring a server

`scripts/acquire/ir-acquire.sh` (also served at `GET /api/acquisition/script`) collects `/var/log`, the web server config, the web root, volatile state (incl. `listen_procs.txt`: where each listening process runs from), `/tmp`, system files and the app dirs passed after the output dir (`bash ir-acquire.sh <out> /home/nodeapp/app /home/nodeapp/.pm2/logs`, kind `app`, for apps outside `/var/www` such as Node behind a reverse proxy) into a `<HOST>_<TS>.tar.gz` with a `.sha256`. Upload it from the incident page, or copy it to an import root and import the extracted folder.

## Connect an MCP client

Point your MCP client (Claude Desktop, Cursor, Windsurf, or any Streamable HTTP client) at `http://<api host>:4000/mcp`:

```json
{
  "mcpServers": {
    "ir-explorer": {
      "url": "http://localhost:4000/mcp"
    }
  }
}
```

Discover's **AI Agent → Use MCP** tab also provides ready-to-copy investigation prompts pre-filled with the current incident ID (Attack Summary, IP Investigation, and Full IR Report).

## Layout

```
apps/web         Next.js App Router UI
apps/api         Node 22 + Fastify, the only process that opens DuckDB
packages/shared  TS types and pure decode helpers
fixtures/        synthetic sample incident (no real evidence)
scripts/acquire  acquisition script
```

## License

[MIT](LICENSE)
