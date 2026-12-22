import { clearIncidentCache, incidentDb } from "./db.js";

export interface AttackRule {
  type: string;
  rule: string;
  /** DuckDB SQL boolean predicate over `events` columns (RE2 regexes, no user input) */
  when: string;
}

const q = (s: string) => `'${s.replace(/'/g, "''")}'`;
const rx = (col: string, pat: string) => `regexp_matches(${col}, ${q(pat)}, 'i')`;

// Inspected web request text: decoded + raw URL (catches both decoded and double-encoded payloads) + base64-decoded URL parts
const URL_ALL = `COALESCE("url.decoded", '') || ' ' || COALESCE("url.original", '') || ' ' || COALESCE("ir.url.base64", '')`;
const PATH = `COALESCE("url.path", '')`;
const QUERY_OR_B64 = `COALESCE("url.query", '') || ' ' || COALESCE("ir.url.base64", '')`;
const UA = `COALESCE("user_agent.original", '')`;
const WEB_HDR = `${URL_ALL} || ' ' || ${UA} || ' ' || COALESCE("http.request.referrer", '')`;

/**
 * Per-event signature rules evaluated in priority order (first match wins for `ir.attack.type` / `ir.attack.rule`).
 * All regexes are RE2-compatible (no lookarounds or backreferences).
 */
export const EVENT_RULES: AttackRule[] = [
  // Webshell access: known webshell names or PHP scripts executed inside upload/media/tmp directories
  {
    type: "webshell",
    rule: "webshell_path",
    when: rx(PATH, String.raw`/(?:shell|c99|r57|wso|b374k|webshell|backdoor|alfa|mini|cmd)\.(?:php\d?|phtml|jsp|jspx|asp|aspx)$`),
  },
  {
    type: "webshell",
    rule: "webshell_upload_php",
    when: rx(PATH, String.raw`/(?:uploads?|images?|img|media|files|tmp|cache|assets)/[^/?#]+\.(?:php\d?|phtml)$`),
  },
  // Remote code execution / command injection / Log4Shell
  {
    type: "rce",
    rule: "rce_jndi",
    when: rx(WEB_HDR, String.raw`\$\{jndi:(?:ldap|ldaps|rmi|dns|iiop|http)`),
  },
  {
    type: "rce",
    rule: "rce_cmd_inject",
    when: `${rx(URL_ALL, String.raw`(?:[;&|\x60]|%0a)\s*(?:id|whoami|uname|cat|ls|wget|curl|bash|sh|nc|ncat|python\d?|perl|php|powershell|cmd\.exe)\b|\$\([^)]+\)|/bin/(?:ba)?sh\b`)} OR ${rx(URL_ALL, String.raw`[?&](?:cmd|exec|command|shell)=`)}`,
  },
  {
    type: "rce",
    rule: "rce_php_exec",
    when: rx(URL_ALL, String.raw`\b(?:shell_exec|passthru|system|proc_open|popen|eval|assert|base64_decode)\s*\(`),
  },
  // SQL injection
  {
    type: "sqli",
    rule: "sqli_union",
    when: rx(URL_ALL, String.raw`\bunion\s+(?:all\s+)?select\b`),
  },
  {
    type: "sqli",
    rule: "sqli_boolean",
    when: rx(URL_ALL, String.raw`(?:'|"|%27)\s*(?:or|and)\s+(?:'?\d+'?\s*=\s*'?\d+'?|true\b)|\bor\s+1\s*=\s*1\b|'\s*(?:--|#|/\*)`),
  },
  {
    type: "sqli",
    rule: "sqli_time_error",
    when: rx(URL_ALL, String.raw`\b(?:sleep|benchmark|pg_sleep|extractvalue|updatexml|load_file)\s*\(|\bwaitfor\s+delay\b|\binto\s+(?:out|dump)file\b`),
  },
  {
    type: "sqli",
    rule: "sqli_schema_stacked",
    when: rx(URL_ALL, String.raw`\binformation_schema\b|;\s*(?:select|drop|insert|update|delete|alter|create)\s+`),
  },
  // Path traversal / LFI
  {
    type: "path_traversal",
    rule: "traversal_dotdot",
    when: rx(URL_ALL, String.raw`(?:\.\.[/\\]){2,}|%2e%2e|\.\.%2f|\.\.%5c|\.\.[/\\](?:etc|proc|var|usr|root|home|windows|winnt|boot\.ini)`),
  },
  {
    type: "path_traversal",
    rule: "traversal_os_file",
    when: rx(URL_ALL, String.raw`/(?:etc/(?:passwd|shadow|hosts|issue)|proc/self/(?:environ|cmdline|fd)|windows/win\.ini|boot\.ini)\b`),
  },
  {
    type: "path_traversal",
    rule: "traversal_php_wrapper",
    when: rx(URL_ALL, String.raw`(?:php|expect|phar|zip)://`),
  },
  // SSRF / cloud metadata probing
  {
    type: "ssrf",
    rule: "ssrf_metadata",
    when: rx(URL_ALL, String.raw`169\.254\.169\.254|metadata\.google\.internal|169\.254\.170\.2|(?:gopher|dict|file)://`),
  },
  {
    type: "ssrf",
    rule: "ssrf_localhost",
    when: rx(QUERY_OR_B64, String.raw`https?://(?:127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\])(?::\d+)?(?:/|$)`),
  },
  // Cross-site scripting
  {
    type: "xss",
    rule: "xss_payload",
    when: rx(URL_ALL, String.raw`<script[\s>/]|</script>|javascript:|<iframe[\s>]|<svg[^>]+on[a-z]+\s*=|\bon(?:error|load|mouseover|focus|click)\s*=|document\.cookie|\balert\s*\(`),
  },
  // Sensitive / exposed config, backup or admin files
  {
    type: "sensitive_file",
    rule: "sensitive_path",
    when: rx(PATH, String.raw`(?:^|/)(?:\.env(?:\.[a-z0-9_-]+)?|\.git(?:/|$)|\.svn(?:/|$)|\.ht(?:passwd|access)|\.aws(?:/|$)|\.ds_store|wp-config\.php(?:\.bak|~|\.old|\.swp)?|phpinfo\.php|adminer(?:-[0-9.]+)?\.php|phpmyadmin(?:/|$)|server-status|actuator(?:/|$)|cgi-bin/|[^/]+\.(?:sql|bak|old|orig|swp|save)$|(?:backup|dump|db|database|site|www)\.(?:zip|tar\.gz|tgz))$`),
  },
  // Known vulnerability / directory scanner user agents
  {
    type: "web_scan",
    rule: "scan_ua",
    when: rx(UA, String.raw`\b(?:sqlmap|nikto|nmap|masscan|dirbuster|gobuster|feroxbuster|ffuf|wfuzz|nuclei|acunetix|nessus|wpscan|zgrab|hydra|havij|arachni|openvas|metasploit|dirb|whatweb|jaeles|burpsuite)\b`),
  },
];

// Thresholds for behavioral (multi-event) detection
const SCAN_404_PATHS = 15;
const AUTH_BRUTE_FAILS = 5;
const WEB_BRUTE_POSTS = 10;

const WEB_LOGIN_RX = String.raw`/(?:wp-login\.php|xmlrpc\.php|[^/]*(?:login|signin|auth)[^/]*)$`;

/**
 * Run attack detection rules over all events of an incident, mark every event from any detected attacker IP
 * with `ir.attacker = 'true'`, and refresh the `attackers` summary table. Idempotent.
 * shortcut: rule set is static (built-in) and single primary label per event; add custom rules or multi-tag arrays if analysts need them.
 */
export async function detectIncident(incidentId: string, log: (s: string) => void) {
  const t0 = performance.now();
  const inc = await incidentDb(incidentId);
  const c = await inc.connect();
  try {
    await c.run("BEGIN");
    await c.run(`UPDATE events SET "ir.attack.type" = NULL, "ir.attack.rule" = NULL, "ir.attacker" = NULL`);
    await c.run(`DELETE FROM attackers`);

    // 1. Per-event signature rules (only evaluated on rows that carry web fields)
    const typeCase = `CASE ${EVENT_RULES.map((r) => `WHEN ${r.when} THEN ${q(r.type)}`).join(" ")} END`;
    const ruleCase = `CASE ${EVENT_RULES.map((r) => `WHEN ${r.when} THEN ${q(r.rule)}`).join(" ")} END`;
    await c.run(
      `UPDATE events SET "ir.attack.type" = ${typeCase}, "ir.attack.rule" = ${ruleCase}
       WHERE "url.original" IS NOT NULL OR "url.decoded" IS NOT NULL OR "user_agent.original" IS NOT NULL OR "ir.url.base64" IS NOT NULL`,
    );

    // 1b. SIEM alerts from anti-agentic-shield: HIGH/CRITICAL detections or confirmed/contained autonomous agents
    // Runs before scan_404_burst / web_bruteforce so 403 honeytoken/containment alerts keep their SIEM rule instead of generic web rules.
    await c.run(
      `UPDATE events SET "ir.attack.type" = 'agentic_attack', "ir.attack.rule" = COALESCE("rule.name", "rule.id", 'anti_agentic')
       WHERE "ir.attack.type" IS NULL
         AND "event.dataset" = 'anti_agentic.detection'
         AND (upper(COALESCE("log.level", '')) IN ('HIGH', 'CRITICAL')
              OR "anti_agentic.actor_class" = 'CONFIRMED_AGENTIC'
              OR "anti_agentic.session_state" = 'CONTAINED')`,
    );

    // 2. Behavioral: web directory / vulnerability scanning (many distinct 400/403/404 paths from one IP)
    await c.run(
      `UPDATE events SET "ir.attack.type" = 'web_scan', "ir.attack.rule" = 'scan_404_burst'
       WHERE "ir.attack.type" IS NULL
         AND "http.response.status_code" IN (400, 403, 404)
         AND "source.ip" IN (
           SELECT "source.ip" FROM events
           WHERE "source.ip" IS NOT NULL AND "source.ip" <> ''
             AND "url.path" IS NOT NULL
             AND "http.response.status_code" IN (400, 403, 404)
           GROUP BY 1 HAVING count(DISTINCT "url.path") >= ${SCAN_404_PATHS}
         )`,
    );

    // 3. Behavioral: SSH / system auth brute force
    await c.run(
      `UPDATE events SET "ir.attack.type" = 'bruteforce', "ir.attack.rule" = 'auth_bruteforce'
       WHERE "ir.attack.type" IS NULL
         AND "event.dataset" = 'system.auth' AND "event.outcome" = 'failure'
         AND "source.ip" IN (
           SELECT "source.ip" FROM events
           WHERE "source.ip" IS NOT NULL AND "source.ip" <> ''
             AND "event.dataset" = 'system.auth' AND "event.outcome" = 'failure'
           GROUP BY 1 HAVING count(*) >= ${AUTH_BRUTE_FAILS}
         )`,
    );

    // 4. Behavioral: MySQL / PostgreSQL auth brute force
    await c.run(
      `UPDATE events SET "ir.attack.type" = 'bruteforce', "ir.attack.rule" = CASE WHEN "event.dataset" = 'postgresql.log' THEN 'postgres_bruteforce' ELSE 'mysql_bruteforce' END
       WHERE "ir.attack.type" IS NULL
         AND "event.dataset" IN ('mysql.error', 'postgresql.log') AND "event.outcome" = 'failure'
         AND "source.ip" IN (
           SELECT "source.ip" FROM events
           WHERE "source.ip" IS NOT NULL AND "source.ip" <> ''
             AND "event.dataset" IN ('mysql.error', 'postgresql.log') AND "event.outcome" = 'failure'
           GROUP BY 1 HAVING count(*) >= ${AUTH_BRUTE_FAILS}
         )`,
    );

    // 5. Behavioral: Web login / xmlrpc brute force
    const webLoginPred = `upper(COALESCE("http.request.method", '')) = 'POST' AND ${rx(PATH, WEB_LOGIN_RX)}
      AND ("http.response.status_code" IN (401, 403) OR ${rx(PATH, String.raw`/(?:wp-login\.php|xmlrpc\.php)$`)})`;
    await c.run(
      `UPDATE events SET "ir.attack.type" = 'bruteforce', "ir.attack.rule" = 'web_bruteforce'
       WHERE "ir.attack.type" IS NULL
         AND ${webLoginPred}
         AND "source.ip" IN (
           SELECT "source.ip" FROM events
           WHERE "source.ip" IS NOT NULL AND "source.ip" <> '' AND ${webLoginPred}
           GROUP BY 1 HAVING count(*) >= ${WEB_BRUTE_POSTS}
         )`,
    );

    // 6. Mark EVERY event from any IP that triggered an attack rule as attacker activity
    await c.run(
      `UPDATE events SET "ir.attacker" = 'true'
       WHERE "source.ip" IN (
         SELECT DISTINCT "source.ip" FROM events
         WHERE "ir.attack.type" IS NOT NULL AND "source.ip" IS NOT NULL AND "source.ip" <> ''
       )`,
    );

    // 7. Materialize attacker summary table (one row per attacker IP)
    await c.run(
      `INSERT INTO attackers (ip, attacks, rules, attack_events, total_events, first_seen, last_seen)
       SELECT
         "source.ip" AS ip,
         CAST(to_json(list_sort(list_distinct(list("ir.attack.type") FILTER (WHERE "ir.attack.type" IS NOT NULL)))) AS VARCHAR) AS attacks,
         CAST(to_json(list_sort(list_distinct(list("ir.attack.rule") FILTER (WHERE "ir.attack.rule" IS NOT NULL)))) AS VARCHAR) AS rules,
         count(*) FILTER (WHERE "ir.attack.type" IS NOT NULL) AS attack_events,
         count(*) AS total_events,
         min("@timestamp") AS first_seen,
         max("@timestamp") AS last_seen
       FROM events
       WHERE "ir.attacker" = 'true' AND "source.ip" IS NOT NULL AND "source.ip" <> ''
       GROUP BY "source.ip"`,
    );

    const byType = (await c.runAndReadAll(
      `SELECT "ir.attack.type" AS t, count(*) AS n FROM events WHERE "ir.attack.type" IS NOT NULL GROUP BY 1 ORDER BY 2 DESC, 1`,
    )).getRowObjectsJson() as { t: string; n: string }[];
    const [att] = (await c.runAndReadAll(`SELECT count(*) AS n FROM attackers`)).getRowObjectsJson() as { n: string }[];
    await c.run("COMMIT");
    clearIncidentCache(incidentId);

    const total = byType.reduce((s, r) => s + Number(r.n), 0);
    const detail = byType.length ? ` (${byType.map((r) => `${r.t} ${r.n}`).join(", ")})` : "";
    log(`detect: ${total} attack events across ${Number(att?.n ?? 0)} attacker IPs${detail}, ${Math.round(performance.now() - t0)} ms`);
  } catch (e) {
    await c.run("ROLLBACK").catch(() => {});
    throw e;
  } finally {
    c.closeSync();
  }
}
