// Regenerates fixtures/sample-incident (all data invented: RFC 5737 IPs, example.test hosts). Run: node fixtures/gen-sample.mjs
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "sample-incident");
rmSync(root, { recursive: true, force: true });
const put = (rel, data) => {
  const p = path.join(root, rel);
  mkdirSync(path.dirname(p), { recursive: true });
  writeFileSync(p, data);
};

const ips = ["192.0.2.10", "192.0.2.77", "198.51.100.23", "203.0.113.5"];
const uas = ["Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/120.0", "curl/8.4.0", "-"];
const paths = ["/", "/index.php", "/login.php?next=%2Fcart", "/search.php?q=red+shoes&page=2", "/uploads/shell.php?cmd=id", "/missing.php"]; // relative to the shop docroot
const status = [200, 200, 302, 200, 200, 404];
const ts = (s) => `01/Jan/2026:${String(7 + Math.floor(s / 3600)).padStart(2, "0")}:${String(Math.floor(s / 60) % 60).padStart(2, "0")}:${String(s % 60).padStart(2, "0")} +0700`;

function lines(count, offset, withBad) {
  const out = [];
  for (let i = 0; i < count; i++) {
    const k = (i + offset) % paths.length;
    const ip = ips[(i + offset) % ips.length];
    const t = ts(i * 37 + offset);
    if (withBad && i === 12) out.push("this line is not an access log entry");
    else if (withBad && i === 25) out.push("");
    else if (withBad && i === 40) out.push(`${ip} - - [broken-timestamp "GET /x HTTP/1.1" 200`);
    else if (i % 5 === 3) out.push(`${ip} - - [${t}] "GET ${paths[k]} HTTP/1.1" ${status[k]} ${k === 5 ? "-" : 512 + i}`); // common format
    else out.push(`${ip} - ${i % 7 === 0 ? "alice" : "-"} [${t}] "${k % 2 ? "POST" : "GET"} ${paths[k]} HTTP/1.1" ${status[k]} ${512 + i} "http://shop.example.test/" "${uas[i % uas.length]}"`);
  }
  return out.join("\n") + "\n";
}

const log = "WEB01_20260101T000000Z_var_log/var_log/var/log/httpd/";
// 9 requests for the resolver, appended after the 50 generated lines (line numbers 51..59)
const hit = (n, method, url, status) => `${ips[n % ips.length]} - - [${ts(1900 + n * 37)}] "${method} ${url} HTTP/1.1" ${status} ${600 + n} "-" "curl/8.4.0"`;
const resolverLines = [
  hit(0, "GET", "/index.php/settings/get_list?x=1", 200), // module method (HMVC)
  hit(1, "GET", "/index.php/my/settings", 200), // custom route from routes.php
  hit(2, "GET", "/uploads/x.php?cmd=ls", 200), // direct webshell
  hit(3, "GET", "/index.php/orders/show/12", 200), // controller that exists only in the listing
  hit(4, "GET", "/nonexistent_backdoor.php", 200), // 200 for a file nobody has: missing
  hit(5, "GET", "/", 200), // DirectoryIndex
  hit(6, "GET", "/../../../etc/passwd", 404), // traversal: must stay unresolved
  hit(7, "GET", "/uploads/../index.php", 200), // normalises to a file inside the docroot
  hit(8, "GET", "/index.php/nosuchmodule/run", 404), // only the front controller is known: guess
];
// 36 synthetic attack-detection lines (line numbers 60..95) covering SQLi, traversal, XSS, RCE, SSRF, sensitive file, web scan & brute force
const atk = (ip, s, method, url, status = 200, ua = "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/120.0") =>
  `${ip} - - [${ts(s)}] "${method} ${url} HTTP/1.1" ${status} 512 "-" "${ua}"`;
const attackLines = [
  // Attacker 1 (203.0.113.99): benign recon + multi-vector web attacks + benign post-exploitation visit
  atk("203.0.113.99", 2300, "GET", "/", 200),
  atk("203.0.113.99", 2305, "GET", "/catalog.php?q=1%27%20UNION%20SELECT%201,2,3--", 200),
  atk("203.0.113.99", 2310, "GET", "/catalog.php?id=1+OR+1=1", 200),
  atk("203.0.113.99", 2315, "GET", "/view.php?file=php://filter/convert.base64-encode/resource=index.php", 200),
  atk("203.0.113.99", 2320, "GET", "/feedback.php?msg=%3Cscript%3Ealert(1)%3C/script%3E", 200),
  atk("203.0.113.99", 2325, "GET", "/diag.php?host=127.0.0.1;whoami", 200),
  atk("203.0.113.99", 2330, "GET", "/proxy.php?url=http://169.254.169.254/latest/meta-data/", 200),
  atk("203.0.113.99", 2335, "GET", "/.env", 404),
  atk("203.0.113.99", 2340, "GET", "/index.php", 200),
  // Attacker 2 (198.51.100.88): scanner UA + 404 burst directory scan + web login brute force + benign hit
  atk("198.51.100.88", 2400, "GET", "/robots.txt", 200, "Nikto/2.1.6"),
  ...Array.from({ length: 15 }, (_, i) => atk("198.51.100.88", 2405 + i, "GET", `/scan-probe-${String(i + 1).padStart(2, "0")}.php`, 404)),
  ...Array.from({ length: 10 }, (_, i) => atk("198.51.100.88", 2430 + i, "POST", "/wp-login.php", 401)),
  atk("198.51.100.88", 2450, "GET", "/about", 200),
];
const shopLog = lines(50, 0, true) + [...resolverLines, ...attackLines].join("\n") + "\n";
put(log + "shop_access.log", shopLog);
const rotated = lines(10, 3, false);
put(log + "shop_access.log-20251231", rotated);
put(log + "shop_access.log-20251231.gz", gzipSync(rotated)); // same rotation twice: must be ingested once
put(log + "shop_access.log-20251230.gz", gzipSync(lines(6, 1, false)));
// Apache 2.4 error log, local time (no offset; the access logs say +0700): PHP messages link to code, the stack trace lines stay unparsed.
// Its own artifact folder (a later collection), so tests about the 75 access lines can exclude it.
put("WEB01_20260101T000300Z_httpd_errors/var_log/var/log/httpd/error_log", [
  "[Thu Jan 01 07:00:00.000000 2026] [core:notice] [pid 900] AH00094: Command line: '/usr/sbin/httpd -D FOREGROUND'",
  "[Thu Jan 01 07:30:05.123456 2026] [php7:warn] [pid 901] [client 192.0.2.66:51234] PHP Warning:  include(/tmp/.x): failed to open stream: No such file or directory in /var/www/html/shop/uploads/x.php on line 1, referer: http://shop.example.test/",
  "[Thu Jan 01 07:31:00.000000 2026] [php7:error] [pid 902] [client 192.0.2.66:51240] PHP Fatal error:  Uncaught Error: Call to undefined function x() in /var/www/html/shop/uploads/gone.php:7",
  "Stack trace:",
  "#0 {main}",
  "  thrown in /var/www/html/shop/uploads/gone.php on line 7",
].join("\n") + "\n");

const www = "WEB01_20260101T000100Z_var_www/";
const shop = www + "var_www/var/www/html/shop/";
// shop is a CodeIgniter 3 + HMVC app
put(shop + "index.php", "<?php // CodeIgniter front controller\nrequire_once BASEPATH . 'core/CodeIgniter.php';\n");
put(shop + "system/core/CodeIgniter.php", "<?php // CI3 core marker (inert)\n");
put(shop + "application/config/routes.php", [
  "<?php",
  "defined('BASEPATH') OR exit('No direct script access allowed');",
  "$route['default_controller'] = 'welcome';",
  "$route['404_override'] = '';",
  "$route['my/settings'] = 'settings/get_list';",
  "$route['product/(:num)'] = 'orders/show/$1';",
  "",
].join("\n"));
const settingsPhp = [
  "<?php",
  "defined('BASEPATH') OR exit('No direct script access allowed');",
  "",
  "class Settings extends MX_Controller",
  "{",
  "    public function __construct()",
  "    {",
  "        parent::__construct();",
  "    }",
  "",
  "    public function index()",
  "    {",
  "        echo 'settings';",
  "    }",
  "",
  "    public function get_list()", // line 16
  "    {",
  "        echo json_encode([]);",
  "    }",
  "}",
  "",
].join("\n");
put(shop + "modules/settings/controllers/Settings.php", settingsPhp);
put(shop + "uploads/x.php", "<?php // inert placeholder: direct webshell request\n");
// sibling app with the same module bytes, and an Orders controller that the shop lost to the truncated tar (it is only in the shop listing)
const blog = www + "var_www/var/www/html/blog/";
put(blog + "modules/settings/controllers/Settings.php", settingsPhp);
const ordersPhp = "<?php\nclass Orders extends MX_Controller\n{\n    public function show($id)\n    {\n        echo $id;\n    }\n}\n";
put(blog + "modules/orders/controllers/Orders.php", ordersPhp);
put(shop + "login.php", "<?php // login\n");
put(shop + "old copy.php", "<?php // name with a space\n");
put(shop + "uploads/shell.php", "<?php // inert placeholder for tests\n");
const L = (perm, owner, size, time, name) => `${perm}. 1 ${owner} ${owner} ${String(size).padStart(5)} 2025-12-0${time}.000000000 +0700 ${name}`;
put(www + "var_www_listing.txt", [
  "/var/www/html/shop:",
  "total 20",
  L("drwxr-xr-x", "apache", 4096, "1 10:00:00", "."),
  L("drwxr-xr-x", "root", 4096, "1 09:00:00", ".."),
  L("-rw-r--r--", "apache", 19, "1 10:00:01", "index.php"),
  L("-rw-r--r--", "apache", 14, "1 10:00:02", "login.php"),
  L("-rw-r--r--", "apache", 31, "2 11:30:00", "old copy.php"),
  L("-rw-r--r--", "apache", 77, "3 04:15:09", "missing_backdoor.php"), // listed, not in the tree
  L("lrwxrwxrwx", "root", 8, "1 10:00:03", "current -> releases/v1"),
  L("drwxr-xr-x", "apache", 4096, "3 04:15:00", "uploads"),
  L("drwxr-xr-x", "apache", 4096, "1 10:00:00", "modules"),
  "",
  "/var/www/html/shop/modules/orders/controllers:",
  "total 4",
  L("drwxr-xr-x", "apache", 4096, "1 10:00:00", "."),
  L("-rw-r--r--", "apache", ordersPhp.length, "1 10:00:05", "Orders.php"), // listing only: the tar was truncated; same size as the sibling app's copy
  "",
  "/var/www/html/shop/uploads:",
  "total 4",
  L("drwxr-xr-x", "apache", 4096, "3 04:15:00", "."),
  L("drwxr-xr-x", "apache", 4096, "1 10:00:00", ".."),
  L("-rw-r--r--", "apache", 38, "3 04:15:09", "shell.php"),
  "",
].join("\n"));

// atime/ctime as the acquisition script writes them (find -printf '%A@ %C@ /%p\n'); files not in it keep atime/ctime NULL
const T = (iso) => `${Date.parse(iso) / 1000}.000000000`;
put(www + "var_www_times.txt", [
  `${T("2025-12-05T08:00:00Z")} ${T("2025-12-02T21:15:09Z")} /var/www/html/shop/uploads/shell.php`,
  `${T("2025-12-04T01:02:03Z")} ${T("2025-12-02T21:15:09Z")} /var/www/html/shop/missing_backdoor.php`,
  "",
].join("\n"));

// same log reached through the /etc/httpd/logs symlink on the server: byte-identical, must be ingested once
put("WEB01_etc_httpd_logs/var_log/etc/httpd/logs/shop_access.log", shopLog);

// Apache config of the host: only what httpd.conf includes is active; the backups next to it must be ignored
const httpd = "WEB01_etc_httpd/etc_httpd/etc/httpd/";
put(httpd + "conf/httpd.conf", [
  "# main config (invented)",
  'ServerRoot "/etc/httpd"',
  "Listen 80",
  'DocumentRoot "/var/www/html"',
  'ErrorLog "logs/error_log"',
  'CustomLog "logs/access_log" combined',
  "IncludeOptional conf.d/*.conf",
  "",
].join("\n"));
put(httpd + "conf.d/ssl.conf", [
  "# vhosts",
  "<VirtualHost *:443>",
  "    ServerName shop.example.test",
  "    ServerAlias www.shop.example.test \\",
  "                m.shop.example.test",
  "    DocumentRoot /var/www/html/shop",
  "    CustomLog logs/shop_access.log combined",
  "    ErrorLog logs/shop_error.log",
  "</VirtualHost>",
  "",
  "<VirtualHost *:443>",
  "    ServerName blog.example.test",
  '    DocumentRoot "/var/www/html/blog"',
  "    CustomLog logs/blog_access.log combined",
  "</VirtualHost>",
  "",
].join("\n"));
put(httpd + "conf.d/ssl.conf.ORG", [
  "<VirtualHost *:443>",
  "    ServerName shop.example.test",
  "    DocumentRoot /var/www/old/shop",
  "    CustomLog logs/shop_access.log combined",
  "</VirtualHost>",
  "",
].join("\n"));
// prefix dir holds the CONTENTS of /var/log (no absolute tree inside)
put("WEB01_system/var_log/secure", [
  "Jan  1 07:00:01 web01 sshd[1001]: Failed password for invalid user admin from 203.0.113.5 port 40022 ssh2",
  "Jan  1 07:00:09 web01 sshd[1003]: Accepted publickey for deploy from 192.0.2.77 port 40100 ssh2",
  "",
].join("\n"));
put("WEB01_system/var_log/audit/audit.log", "type=USER_LOGIN msg=audit(1767225609.000:100): pid=1003 uid=0 res=success\n");
// server mtime of secure: syslog lines have no year, it is counted back from this (a checkout's mtime would change the year)
put("WEB01_system/system_listing.txt", [
  "/var/log:",
  "total 8",
  "-rw-------. 1 root root   200 2026-01-01 08:00:00.000000000 +0700 secure",
  "drwx------. 2 root root  4096 2026-01-01 08:00:00.000000000 +0700 audit",
  "",
].join("\n"));
// volatile acquisition: files directly in the artifact dir, no prefix dir
put("WEB01_20260101T000200Z_data_volatile/ps_tree.txt", "systemd(1)---httpd(900)---httpd(901)\n");
// prefix 'tmp' whose child is 'tmp'
put("WEB01_tmp/tmp/tmp/.x", "hidden file\n");
