import { ACQ_EXTRA_KINDS, ACQ_ITEMS } from "@ir/shared";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { idle } from "../src/import.js";
import { buildApp } from "../src/server.js";
import { useTmp } from "./helpers.js";

const t = useTmp();
const SCRIPT = path.resolve(import.meta.dirname, "../../../scripts/acquire/ir-acquire.sh");
const text = readFileSync(SCRIPT, "utf8");

/** a bash with GNU tar/find/sha256sum: Git bash on Windows (not WSL), the system bash elsewhere; null = skip the run-the-script tests */
function findBash(): string | null {
  const cands = [process.env.IR_TEST_BASH, ...(process.platform === "win32" ? ["C:\\Program Files\\Git\\bin\\bash.exe"] : ["bash"])].filter(Boolean) as string[];
  for (const c of cands) {
    const r = spawnSync(c, ["-c", "tar --version | head -1; find --version | head -1; sha256sum --version | head -1; ls --version | head -1"], { encoding: "utf8" });
    if (r.status === 0 && /GNU tar/.test(r.stdout) && /GNU findutils/.test(r.stdout) && /coreutils/.test(r.stdout)) return c;
  }
  return null;
}
const bash = findBash();
const posix = (p: string) => (process.platform === "win32" && bash ? spawnSync(bash, ["-c", 'cygpath -u "$1"', "_", p], { encoding: "utf8" }).stdout.trim() : p);

describe("acquisition script", () => {
  it("collects exactly the kinds in ACQ_ITEMS (+ etc_apache2, etc_nginx), and every listed path is in the script", () => {
    const kinds = new Set([...text.matchAll(/^collect_files (\w+) /gm)].map((m) => m[1]));
    if (/^collect_volatile$/m.test(text)) kinds.add("volatile");
    expect([...kinds].sort()).toEqual([...ACQ_ITEMS.map((i) => i.kind), ...ACQ_EXTRA_KINDS].sort());
    for (const i of ACQ_ITEMS) for (const p of i.paths) expect(text, `${i.kind}: ${p}`).toContain(p);
    expect(ACQ_ITEMS.filter((i) => i.level === "required").map((i) => i.kind)).toEqual(["var_log", "etc_httpd", "var_www"]);
  });

  it.skipIf(!bash)("passes bash -n", () => {
    const r = spawnSync(bash!, ["-n", posix(SCRIPT)], { encoding: "utf8" });
    expect(r.stderr).toBe("");
    expect(r.status).toBe(0);
  });

  it("never writes outside the output dir and refuses an output dir inside a collected path", () => {
    expect(text).not.toMatch(/\brm\s+-rf?\b/); // nothing is deleted
    expect(text).toMatch(/must not be inside a collected path/);
  });

  it.skipIf(!bash)("rejects a relative APP_DIR, / and an output dir inside an APP_DIR, before writing anything", () => {
    const out = path.join(t.dir, "never");
    for (const args of [[posix(out), "home/app"], [posix(out), "/"], [posix(path.join(out, "sub")), posix(out)]]) {
      const r = spawnSync(bash!, [posix(SCRIPT), ...args], { encoding: "utf8", env: { ...process.env, ROOT: posix(t.dir) } });
      expect(r.status, args.join(" ")).toBe(1);
      expect(r.stderr).toMatch(/APP_DIR must be an absolute path|must not be inside a collected path/);
      expect(existsSync(out)).toBe(false);
    }
  });

  describe.skipIf(!bash)("end to end: script -> archive -> upload -> import -> resolver", () => {
    it("produces the import contract and everything arrives in the app", async () => {
      const root = path.join(t.dir, "srv");
      const out = path.join(t.dir, "acq");
      const w = (p: string, data: string | Buffer) => {
        mkdirSync(path.dirname(path.join(root, p)), { recursive: true });
        writeFileSync(path.join(root, p), data);
      };
      const LOGS = [
        '192.0.2.10 - - [01/Jan/2026:07:00:05 +0700] "GET /index.php HTTP/1.1" 200 5 "-" "curl/8"',
        '192.0.2.11 - - [01/Jan/2026:07:00:06 +0700] "GET /missing.php HTTP/1.1" 200 5 "-" "curl/8"',
        '192.0.2.10 - - [01/Jan/2026:07:00:07 +0700] "GET / HTTP/1.1" 200 5 "-" "curl/8"',
        '192.0.2.12 - - [01/Jan/2026:07:00:08 +0700] "GET /nothing HTTP/1.1" 404 5 "-" "curl/8"',
      ];
      w("var/log/httpd/shop_access.log", LOGS.join("\n") + "\n");
      w("var/log/secure", "Jan  1 07:00:01 web01 sshd[1]: Failed password for root\n");
      w("etc/httpd/conf/httpd.conf", 'ServerRoot "/etc/httpd"\n<VirtualHost *:80>\n  ServerName shop.example.test\n  DocumentRoot /var/www/html/shop\n  CustomLog logs/shop_access.log combined\n</VirtualHost>\n');
      w("var/www/html/shop/index.php", "<?php echo 1;\n");
      w("var/www/html/shop/big.bin", Buffer.alloc(2 * 1024 * 1024, 7)); // above MAX_FILE_MB=1: listing only
      w("tmp/dropper.sh", "#!/bin/sh\n");
      w("etc/passwd", "root:x:0:0:root:/root:/bin/bash\n");
      w("etc/group", "root:x:0:\n");
      w("home/nodeapp/app/routes/api.js", "router.get('/status', h);\n"); // a Node app outside /var/www, named by the responder
      w("home/nodeapp/.pm2/logs/nodeapp-error-0.log", "TypeError: x\n    at /home/nodeapp/app/routes/api.js:1:1\n");
      w("home/other/app.js", "not named, not collected\n");

      const run = spawnSync(bash!, [posix(SCRIPT), posix(out), "/home/nodeapp/app/", "/home/nodeapp/.pm2/logs"], {
        encoding: "utf8", timeout: 120_000, env: { ...process.env, ROOT: posix(root), IR_HOST: "web01", MAX_FILE_MB: "1" },
      });
      expect(run.status, run.stderr).toBe(0);
      expect(run.stderr).toContain("Done.");
      expect(run.stderr).toMatch(/sha256:\s+[0-9a-f]{64}/);

      // one folder per kind, one timestamp, names per the import contract
      const dirs = readdirSync(out).filter((n) => !n.endsWith(".tar.gz") && !n.endsWith(".sha256"));
      const m = dirs.map((d) => /^web01_(\d{8}T\d{6}Z)_(\w+)$/.exec(d));
      expect(m.every(Boolean), dirs.join(",")).toBe(true);
      expect(new Set(m.map((x) => x![1])).size).toBe(1);
      expect(m.map((x) => x![2]).sort()).toEqual(["app", "etc_httpd", "system", "tmp", "var_log", "var_www", "volatile"]); // kinds with nothing on the server are skipped
      const ts = m[0]![1];
      const d = (kind: string) => path.join(out, `web01_${ts}_${kind}`);

      // volatile: files directly in the folder; missing commands are noted, not fatal
      for (const f of ["00_time.txt", "ps_tree.txt", "net_conn.txt", "lsof.txt", "who.txt", "last.txt", "uname.txt", "ip_addr.txt", "crontabs.txt", "listen_procs.txt"]) expect(existsSync(path.join(d("volatile"), f)), f).toBe(true);
      expect(readFileSync(path.join(d("volatile"), "00_time.txt"), "utf8")).toMatch(/collected_utc: \d{4}-\d{2}-\d{2}/);

      // file kinds: <kind>/<absolute tree>, listing, sha256 of the copied files
      expect(readFileSync(path.join(d("var_log"), "var_log/var/log/httpd/shop_access.log"), "utf8")).toBe(LOGS.join("\n") + "\n");
      expect(existsSync(path.join(d("var_www"), "var_www/var/www/html/shop/index.php"))).toBe(true);
      expect(existsSync(path.join(d("var_www"), "var_www/var/www/html/shop/big.bin"))).toBe(false); // too big to copy
      const listing = readFileSync(path.join(d("var_www"), "var_www_listing.txt"), "utf8");
      expect(listing).toMatch(/^\/var\/www\/html\/shop:$/m); // headers are server paths, ROOT stripped
      expect(listing).toContain("big.bin"); // but the listing is complete
      expect(listing).toContain("index.php");
      expect(listing).toMatch(/\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+ [+-]\d{4} /); // full-iso
      const times = readFileSync(path.join(d("var_www"), "var_www_times.txt"), "utf8");
      expect(times).toMatch(/^\d+\.\d+ \d+\.\d+ \/var\/www\/html\/shop\/index\.php$/m); // server path, ROOT stripped
      expect(times).toContain("/var/www/html/shop/big.bin"); // complete, like the listing
      const sums = readFileSync(path.join(d("var_www"), "var_www_original.sha256"), "utf8").trim().split("\n");
      expect(sums.length).toBe(1);
      expect(sums[0]).toContain(createHash("sha256").update("<?php echo 1;\n").digest("hex"));
      expect(readFileSync(path.join(d("system"), "system_listing.txt"), "utf8")).toContain("/etc/passwd"); // file arguments are listed too
      // app: exactly the APP_DIR arguments (trailing slash ignored), as an absolute tree
      expect(readFileSync(path.join(d("app"), "app/home/nodeapp/app/routes/api.js"), "utf8")).toBe("router.get('/status', h);\n");
      expect(existsSync(path.join(d("app"), "app/home/nodeapp/.pm2/logs/nodeapp-error-0.log"))).toBe(true);
      expect(existsSync(path.join(d("app"), "app/home/other"))).toBe(false);
      expect(readFileSync(path.join(d("app"), "app_listing.txt"), "utf8")).toMatch(/^\/home\/nodeapp\/app\/routes:$/m);

      // the archive and its hash
      const archive = path.join(out, `web01_${ts}.tar.gz`);
      const bytes = readFileSync(archive);
      expect(readFileSync(archive + ".sha256", "utf8").split(/\s+/)[0]).toBe(createHash("sha256").update(bytes).digest("hex"));

      // upload it, import it, and the resolver finds the file
      const app = buildApp();
      await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "Contract" } });
      const up = await app.inject({ method: "PUT", url: "/api/incidents/contract/uploads?name=" + encodeURIComponent(path.basename(archive)), payload: bytes, headers: { "content-type": "application/octet-stream" } });
      expect(up.statusCode).toBe(201);
      await idle("contract");
      const jobs = (await app.inject({ url: "/api/incidents/contract/jobs" })).json();
      expect(jobs[0]).toMatchObject({ kind: "extract", status: "done" });
      const prev = (await app.inject({ method: "POST", url: "/api/incidents/contract/import/preview", payload: { path: up.json().extractedPath } })).json();
      expect(prev.unmatched).toEqual([]);
      expect(prev.artifacts.map((a: any) => a.kind).sort()).toEqual(["app", "etc_httpd", "system", "tmp", "var_log", "var_www", "volatile"]);
      expect((await app.inject({ method: "POST", url: "/api/incidents/contract/import", payload: { path: up.json().extractedPath } })).statusCode).toBe(202);
      await idle("contract");

      const detail = (await app.inject({ url: "/api/incidents/contract" })).json();
      expect(detail.hosts.map((h: any) => h.hostname)).toEqual(["web01"]);
      expect(detail.hosts[0].events).toBe(LOGS.length + 1 + 2); // + the /var/log/secure line + the pm2 log from the app kind
      const frame = (await app.inject({ url: "/api/incidents/contract/events/search", query: { index: "pm2.log*", q: "code:api.js" } })).json().rows;
      expect(frame).toMatchObject([{ "ir.code.method": "exact", "ir.code.path": "/home/nodeapp/app/routes/api.js", "ir.code.line": 1 }]);
      const auth = (await app.inject({ url: "/api/incidents/contract/events/search", query: { q: "event.dataset:system.auth" } })).json().rows;
      expect(auth).toMatchObject([{ "process.name": "sshd", "host.hostname": "web01", "event.action": "ssh_login", "event.outcome": "failure", "user.name": "root" }]);
      expect(detail.health[detail.hosts[0].id]).toMatchObject({ access_events: LOGS.length, vhosts: 1 });
      const vh = (await app.inject({ url: "/api/incidents/contract/vhosts" })).json();
      expect(vh.map((v: any) => [v.server_name, v.document_root, v.conf_file])).toEqual([["shop.example.test", "/var/www/html/shop", "/etc/httpd/conf/httpd.conf"]]);
      const ev = (await app.inject({ url: "/api/incidents/contract/events/search", query: { q: "path:/index.php" } })).json().rows;
      expect(ev).toHaveLength(1);
      expect(ev[0]).toMatchObject({ "ir.code.method": "exact", "ir.code.symbol": "index.php", "ir.code.path": "/var/www/html/shop/index.php" });
      const miss = (await app.inject({ url: "/api/incidents/contract/events/search", query: { q: "path:/missing.php" } })).json().rows;
      expect(miss[0]["ir.code.method"]).toBe("missing"); // 2xx for a file that is in no acquisition
      const root_ = (await app.inject({ url: "/api/incidents/contract/events/search", query: { q: "path:/" } })).json().rows;
      expect(root_.find((e: any) => e["url.original"] === "/")).toMatchObject({ "ir.code.method": "exact", "ir.code.symbol": "index.php" }); // DirectoryIndex
      const src = await app.inject({ url: "/api/incidents/contract/files/by-path", query: { host: detail.hosts[0].id, path: "/home/nodeapp/app/routes/api.js" } });
      expect(src.statusCode).toBe(200); // the app outside /var/www is on the Source page
      expect(src.json().files).toHaveLength(1);
      await app.close();
    }, 180_000);
  });
});
