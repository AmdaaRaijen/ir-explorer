import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { incidentDb, rows } from "../src/db.js";
import { idle } from "../src/import.js";
import { parseListenerLine, sniffOracle, splitJsonObjects } from "../src/oracle.js";
import { buildApp } from "../src/server.js";
import { useTmp } from "./helpers.js";

const t = useTmp();

describe("Oracle parsers + content-sniffed auditd & Laravel", () => {
  it("parses Oracle TNS listener lines (establish, service_update, error)", () => {
    const est = parseListenerLine(
      "24-DEC-2026 19:00:00 * (CONNECT_DATA=(SID=testdb)(CID=(PROGRAM=JDBC Thin Client)(HOST=app01.example.test)(USER=svc_app))) * (ADDRESS=(PROTOCOL=tcp)(HOST=198.51.100.28)(PORT=34179)) * establish * testdb * 0",
      "+07:00",
    );
    expect(est).toMatchObject({
      ts: "2026-12-24T19:00:00+07:00",
      ds: "oracle.listener",
      service: "testdb",
      proc: "JDBC Thin Client",
      user: "svc_app",
      ip: "198.51.100.28",
      port: "34179",
      action: "establish",
      outcome: "success",
      extra: { tns_code: "0", client_host: "app01.example.test" },
    });

    const upd = parseListenerLine("24-DEC-2026 19:00:04 * service_update * TESTDB * 0", "+07:00");
    expect(upd).toMatchObject({ action: "service_update", service: "TESTDB", outcome: "success" });

    const err = parseListenerLine("25-DEC-2026 01:28:40 * <unknown connect data> * 12537", "+07:00");
    expect(err).toMatchObject({ action: "unknown_connect", outcome: "failure", ruleId: "TNS-12537" });
  });

  it("splits concatenated JSON query exports", () => {
    const objs = splitJsonObjects('{"select 1": [{"A": 1}]}\n{"select 2": [{"B": "x}y"}]}');
    expect(objs).toHaveLength(2);
  });

  it("sniffs and imports Oracle (.aud, listener, alert, sql_export), auditd.log, and Laravel .txt with learned +07:00 timezone", async () => {
    const root = path.join(t.dir, "DB01_oracle");
    const adump = path.join(root, "collected", "adump");
    mkdirSync(adump, { recursive: true });

    const audFile = path.join(adump, "TESTDB_ora_1234.aud");
    writeFileSync(
      audFile,
      [
        "Audit file /opt/oracle/admin/TESTDB/adump/TESTDB_ora_1234.aud",
        "Oracle Database 11g Enterprise Edition Release 11.2.0.4.0 - 64bit Production",
        "Node name:\tdb01.example.test",
        "Instance name: TESTDB",
        "Unix process pid: 1234, image: oracle@db01.example.test (TNS V1-V3)",
        "",
        "Thu Oct  1 22:05:00 2026 +07:00",
        "LENGTH : '158'",
        "ACTION :[7] 'CONNECT'",
        "DATABASE USER:[1] '/'",
        "PRIVILEGE :[6] 'SYSDBA'",
        "CLIENT USER:[6] 'oracle'",
        "CLIENT TERMINAL:[5] 'pts/0'",
        "STATUS:[1] '0'",
        "DBID:[9] '123456789'",
        "",
        "Thu Oct  1 22:05:05 2026 +07:00",
        "LENGTH : '190'",
        "ACTION :[35] 'SELECT 'ok' FROM DUAL'",
        "DATABASE USER:[3] 'SYS'",
        "PRIVILEGE :[6] 'SYSDBA'",
        "CLIENT USER:[7] 'analyst'",
        "CLIENT TERMINAL:[7] 'unknown'",
        "STATUS:[4] '1017'",
        "DBID:[9] '123456789'",
      ].join("\n"),
    );

    const lsnrFile = path.join(root, "collected", "lsnr.txt");
    writeFileSync(
      lsnrFile,
      [
        "24-DEC-2026 19:00:00 * (CONNECT_DATA=(SID=testdb)(CID=(PROGRAM=sqlplus)(HOST=__jdbc__)(USER=appuser))) * (ADDRESS=(PROTOCOL=tcp)(HOST=203.0.113.20)(PORT=50123)) * establish * testdb * 0",
        "24-DEC-2026 19:00:04 * service_update * TESTDB * 0",
      ].join("\n") + "\n",
    );

    const alertFile = path.join(root, "collected", "alert_TESTDB.log");
    writeFileSync(
      alertFile,
      [
        "Thu Dec 24 19:05:00 2026",
        "Starting ORACLE instance (normal)",
        "Thu Dec 24 19:10:00 2026",
        "Fatal NI connect error 12170.",
        "TNS-12535: TNS:operation timed out",
        "  Client address: (ADDRESS=(PROTOCOL=tcp)(HOST=203.0.113.55)(PORT=44444))",
      ].join("\n") + "\n",
    );

    const sqlExport = path.join(root, "collected", "audit.log");
    writeFileSync(
      sqlExport,
      [
        "{",
        '"select owner, object_name, object_type, created from dba_objects": [',
        '  { "OWNER": "SYS", "OBJECT_NAME": "EVIL_PROC", "OBJECT_TYPE": "PROCEDURE", "CREATED": "2026-12-24T12:00:00.000Z" }',
        "]}",
        "{",
        '"select sql_id, last_active_time, substr(sql_text,1,200) from v$sql": [',
        '  { "SQL_ID": "abc1234567890", "LAST_ACTIVE_TIME": "2026-12-24T12:05:00.000Z", "SUBSTR(SQL_TEXT,1,200)": "SELECT 1 FROM DUAL" }',
        "]}",
      ].join("\n"),
    );

    const auditdFile = path.join(root, "collected", "auditd.log");
    writeFileSync(
      auditdFile,
      [
        `type=USER_LOGIN msg=audit(1798113600.000:100): pid=2001 uid=0 msg='op=login acct="root" exe="/usr/sbin/sshd" addr=198.51.100.77 res=success'`,
        `type=PROCTITLE msg=audit(1798113601.000:101): proctitle=2F7573722F62696E2F6375726C002D7300687474703A2F2F3139382E35312E3130302E39`,
        `type=PROCTITLE msg=audit(1798113602.000:102): proctitle="/bin/sh"`,
        `type=PROCTITLE msg=audit(1798113603.000:103): proctitle=737368643A20756E6B6E6F776E205B707269765D`,
      ].join("\n") + "\n",
    );

    const laravelFile = path.join(root, "collected", "L1.txt");
    writeFileSync(
      laravelFile,
      [
        `[2026-12-24 19:20:00] local.ERROR: SQLSTATE[08006] connection failed`,
        `[stacktrace]`,
        `#0 /app/src/Db.php(42): connect()`,
      ].join("\n") + "\n",
    );

    expect(await sniffOracle(audFile)).toBe("audit");
    expect(await sniffOracle(lsnrFile)).toBe("listener");
    expect(await sniffOracle(alertFile)).toBe("alert");
    expect(await sniffOracle(sqlExport)).toBe("sql_export");

    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "OraTest" } });
    const imp = await app.inject({ method: "POST", url: "/api/incidents/oratest/import", payload: { path: root, as: "DB01_oracle" } });
    expect(imp.statusCode).toBe(202);
    await idle("oratest");

    const inc = await incidentDb("oratest");
    const ds = await rows<{ d: string; n: string }>(inc, `SELECT "event.dataset" AS d, count(*) AS n FROM events GROUP BY 1 ORDER BY 1`);
    expect(ds).toEqual([
      { d: "auditd.log", n: "4" },
      { d: "laravel.log", n: "3" },
      { d: "oracle.alert", n: "2" },
      { d: "oracle.audit", n: "2" },
      { d: "oracle.listener", n: "2" },
      { d: "oracle.sql_export", n: "2" },
    ]);

    // Verify auditd PROCTITLE hex + quoted decoding into process.command_line and process.name, queryable via KQL
    const pt = await rows<{ proc: string; cmd: string }>(
      inc,
      `SELECT "process.name" AS proc, "process.command_line" AS cmd FROM events WHERE "event.dataset" = 'auditd.log' AND "event.action" = 'proctitle' ORDER BY line_no`,
    );
    expect(pt).toEqual([
      { proc: "curl", cmd: "/usr/bin/curl -s http://198.51.100.9" },
      { proc: "sh", cmd: "/bin/sh" },
      { proc: "sshd", cmd: "sshd: unknown [priv]" },
    ]);
    const kqlHit = (
      await app.inject({
        url: "/api/incidents/oratest/events/search",
        query: { index: "auditd.log", q: "cmd:*198.51.100.9*" },
      })
    ).json();
    expect(kqlHit.total).toBe(1);
    expect(kqlHit.rows[0]["process.command_line"]).toBe("/usr/bin/curl -s http://198.51.100.9");

    // Verify local-time logs (oracle.listener, oracle.alert, laravel.log) inherited +07:00 from oracle.audit
    const lsnrTs = await rows<{ ts: string; ip: string }>(
      inc,
      `SELECT strftime("@timestamp" AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%SZ') AS ts, "source.ip" AS ip FROM events WHERE "event.dataset" = 'oracle.listener' AND "event.action" = 'establish'`,
    );
    expect(lsnrTs).toEqual([{ ts: "2026-12-24T12:00:00Z", ip: "203.0.113.20" }]);

    const alertErr = await rows<{ lvl: string; rule: string; ip: string }>(
      inc,
      `SELECT "log.level" AS lvl, "rule.id" AS rule, "source.ip" AS ip FROM events WHERE "event.dataset" = 'oracle.alert' AND "rule.id" IS NOT NULL`,
    );
    expect(alertErr).toEqual([{ lvl: "error", rule: "TNS-12535", ip: "203.0.113.55" }]);

    const audRows = await rows<{ user: string; act: string; out: string; host: string; svc: string }>(
      inc,
      `SELECT "user.name" AS user, "event.action" AS act, "event.outcome" AS out, "host.hostname" AS host, "service.name" AS svc FROM events WHERE "event.dataset" = 'oracle.audit' ORDER BY line_no`,
    );
    expect(audRows).toEqual([
      { user: "oracle", act: "CONNECT", out: "success", host: "db01.example.test", svc: "TESTDB" },
      { user: "SYS", act: "SELECT 'ok' FROM DUAL", out: "failure", host: "db01.example.test", svc: "TESTDB" },
    ]);

    await app.close();
  });
});
