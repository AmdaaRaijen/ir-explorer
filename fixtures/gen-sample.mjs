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
const paths = ["/", "/shop/index.php", "/shop/login.php?next=%2Fshop%2Fcart", "/shop/search.php?q=red+shoes&page=2", "/shop/uploads/shell.php?cmd=id", "/shop/missing.php"];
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
put(log + "shop_access.log", lines(50, 0, true));
const rotated = lines(10, 3, false);
put(log + "shop_access.log-20251231", rotated);
put(log + "shop_access.log-20251231.gz", gzipSync(rotated)); // same rotation twice: must be ingested once
put(log + "shop_access.log-20251230.gz", gzipSync(lines(6, 1, false)));
put(log + "error_log", "[Thu Jan 01 07:00:00.000000 2026] [core:notice] not an access log\n");

const www = "WEB01_20260101T000100Z_var_www/";
const shop = www + "var_www/var/www/html/shop/";
put(shop + "index.php", "<?php echo 'shop';\n");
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
  "",
  "/var/www/html/shop/uploads:",
  "total 4",
  L("drwxr-xr-x", "apache", 4096, "3 04:15:00", "."),
  L("drwxr-xr-x", "apache", 4096, "1 10:00:00", ".."),
  L("-rw-r--r--", "apache", 38, "3 04:15:09", "shell.php"),
  "",
].join("\n"));

// same log reached through the /etc/httpd/logs symlink on the server: byte-identical, must be ingested once
put("WEB01_etc_httpd_logs/var_log/etc/httpd/logs/shop_access.log", lines(50, 0, true));
// prefix dir holds the CONTENTS of /var/log (no absolute tree inside)
put("WEB01_system/var_log/secure", [
  "Jan  1 07:00:01 web01 sshd[1001]: Failed password for invalid user admin from 203.0.113.5 port 40022 ssh2",
  "Jan  1 07:00:09 web01 sshd[1003]: Accepted publickey for deploy from 192.0.2.77 port 40100 ssh2",
  "",
].join("\n"));
put("WEB01_system/var_log/audit/audit.log", "type=USER_LOGIN msg=audit(1767225609.000:100): pid=1003 uid=0 res=success\n");
// volatile acquisition: files directly in the artifact dir, no prefix dir
put("WEB01_20260101T000200Z_data_volatile/ps_tree.txt", "systemd(1)---httpd(900)---httpd(901)\n");
// prefix 'tmp' whose child is 'tmp'
put("WEB01_tmp/tmp/tmp/.x", "hidden file\n");
