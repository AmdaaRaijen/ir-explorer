import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { idle } from "../src/import.js";
import { buildApp } from "../src/server.js";
import { FIXTURE, useTmp } from "./helpers.js";

const t = useTmp();

function makeLog(dir: string, accessLines: string[], secureLines: string[] = []) {
  const logDir = path.join(dir, "SRV01_20260102T000000Z_var_log/var_log/var/log/httpd");
  mkdirSync(logDir, { recursive: true });
  writeFileSync(path.join(logDir, "site_access.log"), accessLines.join("\n") + "\n");
  if (secureLines.length) {
    const sysDir = path.join(dir, "SRV01_20260102T000000Z_system/var_log");
    mkdirSync(sysDir, { recursive: true });
    writeFileSync(path.join(sysDir, "secure"), secureLines.join("\n") + "\n");
  }
}

const hit = (ip: string, sec: number, method: string, url: string, status = 200, ua = "Mozilla/5.0") =>
  `${ip} - - [02/Jan/2026:10:00:${String(sec).padStart(2, "0")} +0700] "${method} ${url} HTTP/1.1" ${status} 512 "-" "${ua}"`;

describe("attack detection on import", () => {
  it("detects signature & behavioral attacks, tags all events of attacker IPs, and serves /attackers", async () => {
    const evDir = path.join(t.dir, "ev");
    const access = [
      // Clean user: normal traffic including a benign single ../ normalization and a few 404s
      hit("192.0.2.1", 1, "GET", "/"),
      hit("192.0.2.1", 2, "GET", "/products?page=2&sort=asc"),
      hit("192.0.2.1", 3, "GET", "/uploads/../index.php"),
      hit("192.0.2.1", 4, "GET", "/missing-1", 404),
      hit("192.0.2.1", 5, "GET", "/missing-2", 404),

      // Attacker A (203.0.113.10): benign recon + SQLi + path traversal + XSS + RCE + SSRF + webshell + sensitive file
      hit("203.0.113.10", 10, "GET", "/"), // benign request from attacker IP -> ir.attacker='true', ir.attack.type=NULL
      hit("203.0.113.10", 11, "GET", "/search?q=1%27%20UNION%20SELECT%201,2,3--", 200),
      hit("203.0.113.10", 12, "GET", "/item?id=1+OR+1=1", 200),
      hit("203.0.113.10", 13, "GET", "/download?f=../../../../etc/passwd", 400),
      hit("203.0.113.10", 14, "GET", "/view?file=php://filter/convert.base64-encode/resource=index.php", 200),
      hit("203.0.113.10", 15, "GET", "/comment?text=%3Cscript%3Ealert(1)%3C/script%3E", 200),
      hit("203.0.113.10", 16, "GET", "/ping?host=127.0.0.1;whoami", 200),
      hit("203.0.113.10", 17, "GET", "/fetch?url=http://169.254.169.254/latest/meta-data/", 200),
      hit("203.0.113.10", 18, "GET", "/.env", 404),
      hit("203.0.113.10", 19, "GET", "/uploads/shell.php?cmd=id", 200),
      hit("203.0.113.10", 20, "GET", "/dashboard", 200), // post-exploitation benign-looking hit -> still marked attacker

      // Attacker B (198.51.100.50): scanner UA + 404 burst web scanning + normal home hit
      hit("198.51.100.50", 25, "GET", "/about", 200), // normal UA & benign path -> still tagged ir.attacker='true'
      hit("198.51.100.50", 26, "GET", "/robots.txt", 200, "Nikto/2.1.6"),
      ...Array.from({ length: 16 }, (_, i) => hit("198.51.100.50", 30 + i, "GET", `/probe-${i}.php`, 404)),

      // Attacker C (198.51.100.99): web login brute force (10 POST 401s)
      ...Array.from({ length: 10 }, (_, i) => hit("198.51.100.99", 10 + i, "POST", "/wp-login.php", 401)),
    ];
    // Attacker D (203.0.113.77): SSH brute force in system.auth (5 failures) + 1 normal web visit
    access.push(hit("203.0.113.77", 55, "GET", "/contact", 200));
    const secure = [
      ...Array.from({ length: 5 }, (_, i) => `Jan  2 10:01:0${i} srv01 sshd[200${i}]: Failed password for invalid user root from 203.0.113.77 port 5000${i} ssh2`),
      // Clean IP with only 1 failed SSH login (below threshold 5) -> must NOT be marked attacker
      "Jan  2 10:02:00 srv01 sshd[2099]: Failed password for alice from 192.0.2.1 port 50100 ssh2",
    ];
    makeLog(evDir, access, secure);

    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "Det" } });
    await app.inject({ method: "POST", url: "/api/incidents/det/import", payload: { path: evDir } });
    await idle("det");

    const jobs = (await app.inject({ url: "/api/incidents/det/jobs" })).json();
    expect(jobs[0]).toMatchObject({ status: "done", progress: 100 });
    expect(jobs[0].log).toContain("detect:");

    const search = async (q: string) => (await app.inject({ url: "/api/incidents/det/events/search", query: { q, limit: "500" } })).json();

    // Clean user: zero attacks, never marked as attacker
    expect((await search("ip:192.0.2.1 AND attack:*")).total).toBe(0);
    expect((await search("ip:192.0.2.1 AND attacker:true")).total).toBe(0);

    // Per-type KQL queries via aliases `attack`, `attack.rule`, `attacker`
    expect((await search("attack:sqli")).total).toBe(2);
    expect((await search("attack:path_traversal")).total).toBe(2);
    expect((await search("attack:xss")).total).toBe(1);
    expect((await search("attack:rce")).total).toBe(1);
    expect((await search("attack:ssrf")).total).toBe(1);
    expect((await search("attack:sensitive_file")).total).toBe(1);
    expect((await search("attack:webshell")).total).toBe(1);
    expect((await search("attack:web_scan")).total).toBe(17); // 1 Nikto UA + 16 404 burst
    expect((await search("attack.rule:scan_ua")).total).toBe(1);
    expect((await search("attack.rule:scan_404_burst")).total).toBe(16);
    expect((await search("attack:bruteforce")).total).toBe(15); // 10 web + 5 ssh
    expect((await search("attack.rule:auth_bruteforce")).total).toBe(5);
    expect((await search("attack.rule:web_bruteforce")).total).toBe(10);

    // Attacker IP propagation: benign events from attacker IPs are marked `ir.attacker = 'true'`
    const aAll = await search("ip:203.0.113.10 AND attacker:true");
    expect(aAll.total).toBe(11); // 9 attack events + 2 benign requests (`/` and `/dashboard`)
    expect((await search("ip:203.0.113.10 AND attacker:true AND NOT attack:*")).total).toBe(2);
    // Cross-log propagation: SSH attacker's benign web request is ALSO marked as attacker
    const dWeb = await search("ip:203.0.113.77 AND path:/contact");
    expect(dWeb.rows).toHaveLength(1);
    expect(dWeb.rows[0]["ir.attacker"]).toBe("true");
    expect(dWeb.rows[0]["ir.attack.type"]).toBeNull();

    // /attackers endpoint summarizes all 4 attacker IPs accurately (paginated + searchable)
    const res = await app.inject({ url: "/api/incidents/det/attackers" });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body).toMatchObject({ total: 4, total_all: 4, page: 1, limit: 10 });
    const attackers = body.rows;
    expect(attackers.map((a: any) => a.ip).sort()).toEqual(["198.51.100.50", "198.51.100.99", "203.0.113.10", "203.0.113.77"]);
    const attA = attackers.find((a: any) => a.ip === "203.0.113.10");
    expect(attA).toMatchObject({
      attack_events: 9,
      total_events: 11,
      attacks: ["path_traversal", "rce", "sensitive_file", "sqli", "ssrf", "webshell", "xss"],
    });
    expect(attA.first_seen).toMatch(/^2026-01-02T/);
    expect(attA.last_seen).toMatch(/^2026-01-02T/);

    // pagination (page & limit) + IP search (q) + validation
    const p1 = (await app.inject({ url: "/api/incidents/det/attackers", query: { page: "1", limit: "2" } })).json();
    const p2 = (await app.inject({ url: "/api/incidents/det/attackers", query: { page: "2", limit: "2" } })).json();
    expect(p1).toMatchObject({ total: 4, total_all: 4, page: 1, limit: 2 });
    expect(p1.rows).toHaveLength(2);
    expect(p2.rows).toHaveLength(2);
    expect([...p1.rows, ...p2.rows].map((a: any) => a.ip)).toEqual(attackers.map((a: any) => a.ip));
    const filtered = (await app.inject({ url: "/api/incidents/det/attackers", query: { q: "203.0.113." } })).json();
    expect(filtered).toMatchObject({ total: 2, total_all: 4, page: 1, limit: 10 });
    expect(filtered.rows.map((a: any) => a.ip).sort()).toEqual(["203.0.113.10", "203.0.113.77"]);
    expect((await app.inject({ url: "/api/incidents/det/attackers", query: { page: "abc" } })).statusCode).toBe(400);
    expect((await app.inject({ url: "/api/incidents/nope/attackers" })).statusCode).toBe(404);

    // Re-running resolve/detection is idempotent
    await app.inject({ method: "POST", url: "/api/incidents/det/resolve", payload: {} });
    await idle("det");
    expect((await app.inject({ url: "/api/incidents/det/attackers" })).json().rows).toEqual(attackers);

    await app.close();
  });

  it("detects all attack categories present in the synthetic sample fixture", async () => {
    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "Fix" } });
    await app.inject({ method: "POST", url: "/api/incidents/fix/import", payload: { path: FIXTURE } });
    await idle("fix");

    const attackers = (await app.inject({ url: "/api/incidents/fix/attackers" })).json().rows;
    const types = new Set(attackers.flatMap((a: any) => a.attacks));
    for (const k of ["sqli", "path_traversal", "xss", "rce", "ssrf", "sensitive_file", "webshell", "web_scan", "bruteforce"]) {
      expect(types.has(k), `missing attack type ${k}`).toBe(true);
    }
    const multi = attackers.find((a: any) => a.ip === "203.0.113.99");
    expect(multi).toMatchObject({ attack_events: 7, total_events: 9 });
    const scan = attackers.find((a: any) => a.ip === "198.51.100.88");
    expect(scan).toMatchObject({ attack_events: 26, total_events: 27, attacks: ["bruteforce", "web_scan"] });
    await app.close();
  });
});
