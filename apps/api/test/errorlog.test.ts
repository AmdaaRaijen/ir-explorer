import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { incidentDb, rows } from "../src/db.js";
import { ingestErrorLog, isErrorLogPath } from "../src/errorlog.js";
import { useTmp } from "./helpers.js";

const t = useTmp();

async function ingest(text: string, logicalPath = "/var/log/httpd/error_log", offset = "+07:00") {
  const file = path.join(t.dir, "e.log");
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, text);
  const inst = await incidentDb("t");
  const c = await inst.connect();
  const n = await ingestErrorLog(c, { hostId: "h", acquisitionId: "a", fileId: "f", path: logicalPath, storedPath: file }, offset);
  c.closeSync();
  const ev = await rows<any>(inst, `SELECT line_no, strftime("@timestamp" AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%f') AS ts, "event.dataset" AS ds, "source.ip" AS ip,
    "log.level" AS level, "process.pid" AS pid, "log.origin.file.name" AS ofile, "log.origin.file.line" AS oline, message FROM events ORDER BY line_no`);
  return { n, ev };
}

describe("error log parser", () => {
  it("Apache 2.4 / 2.2 lines: local time + host offset, level, pid, client without port, PHP origin file and line", async () => {
    const { n, ev } = await ingest([
      "[Thu Jan 01 07:30:05.123456 2026] [php7:warn] [pid 901:tid 140] [client 192.0.2.66:51234] PHP Warning:  include(x): failed to open stream in /var/www/a.php on line 12, referer: http://x.test/",
      "[Sun Feb  1 08:00:00 2026] [error] [client 198.51.100.4] File does not exist: /var/www/html/favicon.ico",
      "[Thu Jan 01 07:31:00.000000 2026] [php7:error] [pid 902] [client 192.0.2.66:51240] PHP Fatal error:  Uncaught Error: x() in /var/www/b.php:7",
      "",
      "Stack trace:",
    ].join("\n") + "\n");
    expect(n).toBe(5);
    expect(ev).toHaveLength(5); // nothing is dropped, the empty line included
    expect(ev[0]).toMatchObject({ line_no: 1, ts: "2026-01-01T00:30:05.123456", ds: "apache.error", ip: "192.0.2.66", level: "warn", pid: 901, ofile: "/var/www/a.php", oline: 12 });
    expect(ev[1]).toMatchObject({ ts: "2026-02-01T01:00:00.000000", level: "error", ip: "198.51.100.4", pid: null, ofile: null });
    expect(ev[2]).toMatchObject({ level: "error", ofile: "/var/www/b.php", oline: 7 });
    expect(ev[3]).toMatchObject({ line_no: 4, ds: "apache.error.unparsed", message: "" });
    expect(ev[4]).toMatchObject({ line_no: 5, ds: "apache.error.unparsed", ts: null, message: "Stack trace:", ofile: null });
  });

  it("Apache 2.4 with an empty module ([:error], mod_php) is parsed, not unparsed", async () => {
    const { ev } = await ingest("[Thu Jan 01 07:30:05.123456 2026] [:error] [pid 12345] [client 192.0.2.66:51234] PHP Warning:  x() in /var/www/a.php on line 3\n");
    expect(ev[0]).toMatchObject({ ds: "apache.error", level: "error", pid: 12345, ip: "192.0.2.66", ofile: "/var/www/a.php", oline: 3 });
  });

  it("nginx: level, pid, client from the message", async () => {
    const { ev } = await ingest(
      `2026/01/01 07:00:01 [error] 1234#0: *5 open() "/usr/share/nginx/html/x" failed (2: No such file or directory), client: 203.0.113.9, server: x.test, request: "GET /x HTTP/1.1"\n`,
      "/var/log/nginx/error.log");
    expect(ev[0]).toMatchObject({ ds: "nginx.error", ts: "2026-01-01T00:00:01.000000", level: "error", pid: 1234, ip: "203.0.113.9" });
  });

  it("PHP error_log: a UTC stamp is UTC, other zones use the host offset; level from the PHP prefix", async () => {
    const { ev } = await ingest([
      "[01-Jan-2026 00:30:05 UTC] PHP Parse error:  syntax error, unexpected end of file in /var/www/c.php on line 3",
      "[01-Jan-2026 07:30:05 Asia/Jakarta] PHP Notice:  Undefined index: x in /var/www/d.php on line 9",
    ].join("\n") + "\n", "/var/log/php-fpm/www-error.log");
    expect(ev[0]).toMatchObject({ ds: "php.error", ts: "2026-01-01T00:30:05.000000", level: "parse error", ofile: "/var/www/c.php", oline: 3 });
    expect(ev[1]).toMatchObject({ ts: "2026-01-01T00:30:05.000000", level: "notice", ofile: "/var/www/d.php", oline: 9 });
  });

  it("isErrorLogPath: httpd/nginx/php-fpm error logs and rotations, not access logs or archives", () => {
    for (const p of ["/var/log/httpd/error_log", "/var/log/httpd/ssl_error_log-20251231.gz", "/etc/httpd/logs/shop_error.log", "/var/log/nginx/error.log", "/var/log/php-fpm/www-error.log", "/var/log/php_errors.log", "/var/log/virtualmin/example.test_error_log-20260101.gz"])
      expect(isErrorLogPath(p), p).toBe(true);
    for (const p of ["/var/log/httpd/access_log", "/var/log/httpd/error_log.tar", "/var/log/virtualmin/.example.test_error_log.swo", "/var/log/messages", "/var/www/html/error.php"]) expect(isErrorLogPath(p), p).toBe(false);
  });
});
