# Resolver support (log → code)

The resolver turns a web request into the file/line that served it. It runs at the end of
every import job and via `POST /api/incidents/:id/resolve`. Output is written to each event:

- `ir.vhost_id` — the matched virtual host
- `ir.code.file_id`, `ir.code.line`, `ir.code.symbol`
- `ir.code.method` — **how** it was resolved: `exact` | `route` | `guess` | `missing`

Search rows also carry the virtual `ir.code.path` and `ir.code.mtime`.

## Resolution methods

| `ir.code.method` | Meaning |
|------------------|---------|
| `exact`  | Request maps to a real file on disk under the vhost `DocumentRoot` (direct file). |
| `route`  | No such file; a framework router maps the URL to a controller/handler (file + method line). |
| `guess`  | Only the front controller is known (e.g. `index.php`); the exact handler is not determined. |
| `missing`| A `2xx` response to a path that **no** acquisition contains — shown as an IoC (deleted/anti-forensics, or served from somewhere not collected). |

Each unique `(vhost, method, url.path, ROUTE_KEY)` is resolved once, then joined back to every
matching event.

## Order of resolution

1. **vhost** — active server config → log file ↔ vhost ↔ `DocumentRoot` (keeps `conf_file:line`).
2. **direct file** — `DocumentRoot + url.path` exists in `files` → `exact`. A `2xx` to a file absent from the acquisition → `missing`.
3. **framework routes** → `route` (see below).
4. **front controller only** → `guess`.

## What is supported, by layer

### Web servers / virtual hosts (`ir.vhost_id`)

- **Apache** — RHEL `httpd.conf` layout and Debian/Ubuntu `apache2.conf` with `sites-enabled`
  symlinks, `${VAR}` from envvars/`Define`, `Include`/`IncludeOptional` globs against `ServerRoot`,
  `<VirtualHost>` blocks. Config backups that are not `Include`d are never read.
- **nginx** — `server {}` blocks with `root` / `location / { root }`, `access_log`, `index`,
  `alias`, `fastcgi_param SCRIPT_FILENAME` / `try_files` PHP front controllers, values inherited from `http {}`.

Logs are matched to vhosts by directory + base name (symlinks from the listing,
`/etc/httpd/logs → /var/log/httpd` fallback, rotation suffixes stripped).

### Direct file — **any language** (`exact`)

Step 2 is **content-agnostic**: it only checks whether `DocumentRoot + url.path` is a file in the
`files` table. It does not care about the file's language. So **`.php`, `.jsp`, `.html`, static
assets, and attacker-dropped webshells all resolve to the exact file** (line 1), with no
language-specific code.

> This is why a Java/JSP app deployed as an exploded webapp on disk (under an Apache/nginx
> `DocumentRoot`) resolves out of the box — e.g. `GET /cmd.jsp` → `exact` →
> `/var/www/<site>/cmd.jsp`. No Java resolver is involved.

### Framework route resolvers — **PHP only** (`route`)

| Framework | What is matched |
|-----------|-----------------|
| **CodeIgniter 3** (+ HMVC) | `/index.php/<module>/<method>` → `modules/<module>/controllers/<Module>.php` at the method line; `routes.php`; module controllers (`modules/` next to `application/`, and `application/modules/`); `application/controllers/[subdir/]`. Follows the front controller's `$system_path` / `$application_folder` (e.g. `index.php` alone in `public/`). |
| **Laravel** | Package service providers from `bootstrap/cache/packages.php` (their `loadRoutesFrom`), then `routes/web.php` + `api.php`. Handles groups/`prefix`/`namespace`/`controller`, `resource`/`apiResource` with `only`/`except`, `Auth::routes()`, multi-line and chained calls. Resolves classes via `vendor/composer/autoload_psr4.php`; a method missing in the controller is looked up in its traits. Matches by verb; a `POST` with no `POST` route tries `PUT`/`PATCH`/`DELETE` (`_method`). |
| **WordPress** | `wp-admin/admin-ajax.php?action=X` → the `wp_ajax_X` callback; `/wp-json/<route>` or `?rest_route=<route>` → the `register_rest_route` callback for the request's verb (`'methods'`, incl. `WP_REST_Server::READABLE` & co), scanned under `wp-content`. |
| **Custom PHP front controller** | Configured via nginx `location /` (`fastcgi_param SCRIPT_FILENAME` or `try_files ... /index.php`): follows prefix-guarded `require`/`include` sub-routers, literal `if`/`switch` routes (with HTTP verb checks), `preg_match` routes (with inner verb branches), and route-map arrays. Unmatched extension-less paths fall back to `guess` on the matching sub-router or front controller. |

### Error-log line links

Error-log events link by their own `log.origin.file.name` / `line` (PHP `in <file> on line N`):
`exact`, or `missing` when no acquisition has the file. Applies to Apache/nginx/PHP error logs
and the app logs (Laravel, CodeIgniter) that carry `at <file>:<line>` / stack frames, and to Node.js stack frames
(`at fn (/app/x.js:21:25)`, `at /app/x.js:21:25`, `at file:///app/x.mjs:3:9`) in pm2 logs (`~/.pm2/logs`, collected with
the acquisition script's `APP_DIR` arguments) and in any log under `/var/log`.

## Not supported (and how it falls back)

- **No framework *route* resolver for non-PHP stacks** — Java (Spring `@RequestMapping`,
  servlet-mapping in `web.xml`), Python, Ruby, Node, .NET. Their **file-based** URLs (e.g. `.jsp`)
  still resolve via direct file; their **annotation/config-based** routes do not.
- **Reverse-proxied apps with no `DocumentRoot`** — e.g. a Spring Boot fat-jar behind an Apache
  `ProxyPass`. The vhost still matches (`ir.vhost_id` is set), but there is nothing on disk to
  point at, so `ir.code.*` stays empty. Deploy the app as files under a `DocumentRoot` to get
  `exact` resolution.
- **WordPress routes defined outside the plugin file, and core** — a namespace/route built from literals, class
  constants (`self::route_namespace`), properties (`$this->namespace`, `'/' . $this->rest_base`) or variables **of the
  same file** is resolved, across lines. A name defined in another file (a parent class's `$namespace`) is not followed,
  and core's `/wp/v2` (under `wp-includes`) is not scanned; those requests fall back to `guess index.php`.
- **WordPress AJAX via POST** — `action` is in the request body, which access logs do not record, so the request
  resolves to `admin-ajax.php` itself (`exact`). Only `?action=` in the query string reaches the callback.

## Quick reference

| Deployment | `url.path` example | Result |
|------------|--------------------|--------|
| PHP file under docroot | `/admin/upload.php` | `exact` |
| JSP / webshell under docroot | `/cmd.jsp` | `exact` |
| CodeIgniter 3 | `/index.php/user/login` | `route` |
| Laravel | `/api/orders` | `route` |
| WordPress AJAX | `/wp-admin/admin-ajax.php?action=save` | `route` |
| Front controller only | `/` (unknown handler) | `guess` |
| `2xx` to a path not collected | `/shell.php` (deleted) | `missing` |
| Fat-jar behind `ProxyPass` | `/api/x` | vhost only, `ir.code.*` empty |
