# IR Explorer

Team web app for incident response on compromised servers: ingest acquired logs + source code per incident, query them like Kibana Discover, and click from any web request to the file/line/function that served it.

Design doc (source of truth for decisions): https://claude.ai/artifact/KUeaUa5FUkbBjHon6gQJxU
If this file and the design doc disagree, ask the team lead; do not pick one silently.

## Stack (decided, do not change without the team lead)

- Monorepo, pnpm workspaces: `apps/web` (Next.js App Router), `apps/api` (Node 22 + Fastify), `packages/shared` (TS types + pure decode helpers, tested).
- Database: DuckDB via `@duckdb/node-api`. `data/catalog.duckdb` (incidents, hosts, acquisitions, jobs; jobs also has `log` for import messages) + `data/incidents/<id>/incident.duckdb` (events, files, vhosts; resolver output lives in `events.ir.code.*`, no routes table).
- ONLY `apps/api` opens DuckDB. `apps/web` talks to the api over REST (`/api/*`). Never import DuckDB in web.
- Event fields use ECS names (`@timestamp`, `source.ip`, `url.path`, `http.response.status_code`, ...). Our own fields use the `ir.` prefix (`ir.code.file_id`, `ir.code.line`, `ir.code.symbol`, `ir.code.method`).
- Tests: Vitest. UI: Monaco (read-only) for code, ECharts for the histogram.
- Deploy: Docker Compose (`web`, `api`, volume `data/`). No auth in v1.

## Hard rules

1. Evidence is read-only. Code never writes, moves or deletes anything under an imported source folder.
2. Real client evidence NEVER enters the repo (no logs, listings, hostnames, IPs, file names from real cases). Tests use synthetic fixtures under `fixtures/` that copy the real *format*. A real sample may be used locally only via env `IR_SAMPLE_DIR`, never committed, never quoted in code or commits.
3. Every log line keeps its address: `acquisition_id + file path + line_no` (1-based, exact). Event id = deterministic hash of those. Unparsed lines are kept as `<dataset>.unparsed` events with the raw `message`; nothing is dropped.
4. User input is never executed as SQL. Queries come from the KQL-subset compiler, which emits parameterized SQL. No raw-SQL endpoint, and never in MCP.
5. File-serving endpoints resolve paths inside the incident evidence dir only (reject `..`, absolute paths, symlinks out).
6. Every parser, resolver and the KQL compiler ships with Vitest tests. A milestone is done only when its exit check passes.
7. No new dependency when the platform or an existing dep does it. Say why in the commit message when you add one.
8. Smallest change that fully works. No speculative options, abstractions or "for later" code. A known limit gets `// shortcut: <limit>, <when to upgrade>`.
9. Code, identifiers and UI text in English. Design docs/reports in Indonesian.

## Acquisition format (v1 import contract)

One folder per artifact: `<HOST>_<YYYYMMDDTHHMMSSZ>_<kind>` (timestamp may be missing), e.g. `WEB01_20261124T071819Z_var_log`. Inside: the original server paths nested under a prefix dir (e.g. `var_log/var/log/httpd/site_access.log`), optional `<name>.tar` + `<name>.tar.sha256`, optional `*_listing.txt` (`ls -laR --time-style=full-iso` output), optional `*_times.txt` (`<atime epoch> <ctime epoch> <abs path>` per line, `find -printf '%A@ %C@ /%p\n'`, taken before the copy so reading does not change atime; the only source of `files.atime`/`ctime`, which stay NULL without it), optional `*_original.sha256` (`sha256sum` output), `*_stat.txt`, and for volatile: `00_time.txt`, `ps_tree.txt`, `net_conn.txt`, `lsof.txt`.
Known quirks to handle: rotated logs present both plain and `.gz` for the same rotation (ingest once); tar archives may be truncated (listing still describes files whose content is missing → `files.stored_path = NULL`); Apache config backups (`ssl.conf.ORG`, `*.bkp*`) exist next to active configs — only follow `Include`/`IncludeOptional` from `conf/httpd.conf`; `CustomLog logs/x.log` is relative to `ServerRoot` (`/etc/httpd/logs` → `/var/log/httpd`).

## Resolver (log → code), in order

1. vhost: active Apache config → log file ↔ vhost ↔ DocumentRoot (keep `conf_file:line`).
2. direct file: `docroot + url.path` exists in `files` → `exact`. 2xx to a file absent from the acquisition → `missing` (shown as IoC).
3. framework routes → `route`: CodeIgniter 3 + HMVC first (`/index.php/<module>/<method>` → `modules/<module>/controllers/<Module>.php`, method line), then Laravel, WordPress.
4. only a known front controller → `guess`.
Resolve per unique `(vhost, method, url.path)`, then join back to events.

## Milestones

- M0 Foundation: workspaces, compose, lint, Vitest; `pnpm dev` runs both apps; `GET /api/health` → `{ ok: true }`.
- M1 Ingest core: catalog, import a local folder as host+acquisitions, artifact detector, Apache access log parser in DuckDB SQL, `files` from extracted tree + listing. Exit: synthetic fixture ingested, event count == line count, `line_no` matches the source line.
- M2 Discover: KQL subset → SQL, search, histogram, top values, context lines, URL/base64/hex decode.
- M3 Source + resolver: tree + Monaco, Apache vhost parser, direct + CI3 resolvers, links both ways.
- M4 MCP (read-only tools) + Elastic `_bulk` export + error/secure/messages/audit parsers + acquisition script.

## Roles

Team lead (Opus) owns specs and review. Implementers (sub-agents) build one milestone at a time, stop at its exit check, and report: what was built, how it was verified (commands + output), what was skipped, open questions. Do not start the next milestone unasked.

## Commands

```
pnpm install                 # workspaces
pnpm dev                     # web :3000 + api :4000 (env: PORT web, API_PORT api, API_URL web->api, IR_DATA_DIR default ./data)
pnpm test                    # vitest (projects: apps/api, packages/shared)
pnpm lint                    # tsc --noEmit per package
docker compose config -q     # validate compose; docker compose up --build to run
node fixtures/gen-sample.mjs # regenerate fixtures/sample-incident (synthetic)
```
API (M1): `POST /api/incidents {name}`, `GET /api/incidents[/:id]`, `POST /api/incidents/:id/import/preview {path}` (detected folders + unmatched, nothing imported), `POST /api/incidents/:id/import {path, exclude?: string[]}` (absolute dir; exclude = plain artifact folder names to skip; returns job id), `GET /api/incidents/:id/jobs`.
Discover API (M2), under `/api/incidents/:id/events`, all GET, all take `q` (KQL subset, see `apps/api/src/kql.ts`), `index` (Kibana-style pattern over `event.dataset`: comma-separated, `*` wildcard, empty = all; e.g. `apache.access*`, `system.*`), `from`, `to` (ISO, inclusive), `host` (host id): `search` (`limit` <= 500, `sort=desc|asc` by `@timestamp`, default desc, NULLs last either way, keyset `after` cursor from `next`; `total` only on the first page), `histogram` (auto bucket 1s..365d, <= 100 buckets, 50-100 for typical ranges, `missing` = events without a timestamp), `top?field=` (top 10), `fields` (each with `count` of events of the index that have a value), `indices` (every dataset with its count), `range` (min/max timestamp), `:eventId`, `:eventId/context?before=&after=` (same file, by line_no). Bad queries: 400 `{ error, position }`. Web: `/incidents/:id/discover` (state in URL params q, index, cols (table columns, comma-separated, `-` = none, absent = defaults per dataset family from `packages/shared/src/indexpattern.ts`), from, to, all=1, host, tz, log=1, sort=asc; with no range it defaults to the 30 days before the latest event). `GET /api/incidents` also returns `hosts` and `events` counts; the detail returns per-host `acquisitions`/`events` and per-acquisition `files`.
Source + resolver (M3): `src/vhost.ts` parses the active Apache config per host (httpd.conf, Include/IncludeOptional globs against ServerRoot, `<VirtualHost>` blocks; backups that are not included are never read) into the `vhosts` table with `conf_file:conf_line`; logs are matched to vhosts by dir + base name (symlinks from the listing, `/etc/httpd/logs` -> `/var/log/httpd` fallback, rotation suffixes stripped). `src/resolve.ts` resolves each unique (vhost, method, url.path, `ROUTE_KEY` = WordPress `action` for admin-ajax.php else `rest_route`) once and joins back with one UPDATE into `ir.vhost_id`, `ir.code.*` (`exact`, `route` for CodeIgniter 3 + HMVC, Laravel `routes/web.php`+`api.php` by verb, WordPress `wp_ajax_*` / `register_rest_route` under wp-content, `guess` = front controller only, `missing` = 2xx for a path no acquisition has). Error log events link by their own `log.origin.file.name`/`line` (PHP `in <file> on line N`): `exact`, or `missing` when no acquisition has the file. Search rows carry the virtual `ir.code.path` and `ir.code.mtime`; the UI flags "changed after" when mtime > @timestamp. It runs at the end of every import job and via `POST /api/incidents/:id/resolve` (job kind `resolve`). KQL aliases `code` (ir.code.symbol), `code.method`. Source API: `GET /api/incidents/:id/hosts/:hostId/tree?path=`, `/files/by-path?host=&path=`, `/files/:fileId` (text up to 5 MB, `binary`, `truncated`), `/files/:fileId/raw` (always an attachment, octet-stream, nosniff), `/files/:fileId/requests`, `/files/:fileId/similar`, `/vhosts`. Content is read only from a `stored_path` in the DB whose realpath is inside `IR_IMPORT_ROOTS`. Web: `/incidents/:id/source/:hostId/<path>#L<n>`; Monaco is served from `apps/web/public/monaco` (copied from `node_modules/monaco-editor/min/vs` by `apps/web/scripts/copy-monaco.mjs` before `dev` and `build`, never from a CDN).
Error logs (`src/errorlog.ts`, M4 part 1): Apache 2.2/2.4, nginx and PHP error_log under /var/log/{httpd,nginx,apache2,php-fpm} and /etc/httpd/logs (name contains `error`) -> `apache.error` / `nginx.error` / `php.error` with `log.level`, `process.pid`, `source.ip`, `log.origin.file.*`. They have no UTC offset: the host's (`hosts.timezone`, else the most common offset in its access logs, then saved) is used; PHP `UTC` stamps stay UTC. Web: stable event page `/incidents/:id/events/:eventId` (permalink in the event detail).
System logs (M4): `src/syslog.ts` reads /var/log/{secure,auth.log} -> `system.auth` and {messages,syslog,cron,maillog,mail.log,kern.log,daemon.log,user.log} -> `system.syslog` (BSD and ISO stamps; `host.hostname`, `process.name`/`pid`; logins, invalid users, PAM failures, sudo, sessions, useradd & co -> `event.action`, `event.outcome`, `user.name`, `source.ip`). BSD lines have no year: counted back from the file mtime (listing first) across Dec -> Jan wraps, local time with the host offset. `src/audit.ts`: /var/log/audit/audit.log* -> `auditd.log` (epoch time, `event.action` = record type, pid, comm/exe, acct, addr, res/success).
MCP (M4): `POST /mcp` on the api (Streamable HTTP, stateless, JSON responses, no SDK dependency; GET/DELETE 405, foreign `Origin` 403). Tools, all read-only and calling the REST handlers through `app.inject`: list_incidents, list_hosts, search_events, aggregate (terms|histogram), event_context, resolve_request, list_dir, read_file (<= 2000 lines), file_timeline (mtime/ctime/atime window, the only own SQL, parameterized), requests_to_file. Every result is wrapped in `<untrusted-evidence>` with `<` escaped. Connect an MCP client to `http://<api host>:4000/mcp`.
Export (M4): `GET /api/incidents/:id/events/export?q=&index=&from=&to=&host=&es_index=` streams an Elasticsearch `_bulk` NDJSON body (nested ECS, `_id` = event id, our fields under `ir.*`, `host.name`, `log.file.path`; `es_index` default `ir-<incident>`); Discover has an "Export _bulk" button. Load it with `curl -H 'Content-Type: application/x-ndjson' --data-binary @file <es>/_bulk`.
Acquisition and upload (M3.1): `packages/shared/src/acquisition.ts` (`ACQ_ITEMS`) is the single list of artifact kinds (required: var_log, etc_httpd, var_www; recommended: volatile, tmp, system, etc_php; optional: etc_mysql); `scripts/acquire/ir-acquire.sh` collects exactly those kinds (+ etc_apache2, collected but not parsed yet) into the import contract and a `<HOST>_<TS>.tar.gz` with `.sha256` (env `MAX_FILE_MB` default 50 for /var/www, `IR_HOST`, `ROOT` for tests only); served by `GET /api/acquisition/script` (attachment, `X-Script-Sha256`). `PUT /api/incidents/:id/uploads?name=x.tar.gz` (body application/octet-stream, streamed to `<IR_DATA_DIR>/uploads/<incident>/<uploadId>/`, cap `IR_UPLOAD_MAX_GB` default 50, only .tar.gz/.tgz/.tar) queues an `extract` job (`src/tar.ts`: files and dirs only, absolute paths, `..`, symlinks, hardlinks and devices skipped and counted, extracted tree read-only, archive kept); the response has `extractedPath`, which is then previewed and imported like any server path. `<IR_DATA_DIR>/uploads` is always an import/read root. The web app sends uploads through `apps/web/app/api/incidents/[id]/uploads/route.ts` (streaming proxy; the generic `/api` rewrite is a `fallback` rewrite) because Next buffers rewritten request bodies (default cap 10 MB, `proxyClientMaxBodySize`). The incident detail also returns `health` per host.
Import allowlist (no auth in v1): `IR_IMPORT_ROOTS` = comma-separated absolute dirs; `POST .../import` is rejected (400) unless `realpath(path)` is inside one. Default when unset: the repo `fixtures/` dir. Compose (all env, all optional): `WEB_HOST_PORT` (3000), `API_HOST_PORT` (4000), `IR_DATA_HOST` (host dir for `./data`), `EVIDENCE_DIR` (host dir mounted read-only at `/evidence`, default `./fixtures`), `IR_IMPORT_ROOTS` (default `/app/fixtures,/evidence`); uploads need no root, they live in the data dir (`IR_UPLOAD_MAX_GB` to cap them). Import evidence in Docker by setting `EVIDENCE_DIR` and entering `/evidence/...` as the path.
Web build output dir: `NEXT_DIST_DIR` (default `.next`); use another dir for `next build` / a second server while `pnpm dev` is running, e.g. `NEXT_DIST_DIR=.next-check`.
Theme: tokens in `apps/web/app/globals.css`; dark/light follows `prefers-color-scheme`, the top-bar toggle stores `ir-theme` in localStorage and `public/theme-init.js` applies it before first paint.
Import layout: every subdirectory of an artifact dir is a prefix root. If it has a child named like a top-level dir (etc, var, tmp, ...) its children are an absolute tree (`P/var/log/x` -> `/var/log/x`), otherwise `P` maps to `/` + P with `_` as `/` (`var_log/audit/a.log` -> `/var/log/audit/a.log`). Files directly in the artifact dir are indexed as `/_acq/<artifact folder>/<file>`. Every file gets a sha256. A log whose sha256 already has events for the same host (any acquisition) is not ingested again. Acquisition id = hash(host, artifact folder name), so moving the evidence folder does not duplicate. Jobs left `queued`/`running` at api startup are marked failed (`interrupted by restart`).
