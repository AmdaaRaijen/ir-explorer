import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { incidentDb, rows } from "../src/db.js";
import { idle } from "../src/import.js";
import { ingestLogin, isLoginPath, parseUtmp } from "../src/login.js";
import { ingestMysqlLog, isMysqlLogPath } from "../src/mysql.js";
import { ingestOtherLog, isOtherLogPath, isTextFile, otherDataset } from "../src/otherlog.js";
import { ingestPackageLog, isPackageLogPath } from "../src/package.js";
import { buildApp } from "../src/server.js";
import { useTmp } from "./helpers.js";

const t = useTmp();
const COLS = `line_no, strftime("@timestamp" AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%f') AS ts, "event.dataset" AS ds, "log.level" AS level,
  "process.name" AS prog, "process.pid" AS pid, "event.action" AS action, "event.outcome" AS outcome, "user.name" AS user, "source.ip" AS ip,
  "package.name" AS pkg, "package.version" AS ver, "package.architecture" AS arch, message`;

async function load(data: string | Buffer, logical: string, run: (c: any, ref: any) => Promise<number>) {
  const file = path.join(t.dir, `l${Math.random()}${logical.endsWith(".gz") ? ".gz" : ""}`);
  writeFileSync(file, data);
  const inst = await incidentDb("t");
  const c = await inst.connect();
  const n = await run(c, { hostId: "h", acquisitionId: "a", fileId: file, path: logical, storedPath: file });
  c.closeSync();
  return { n, ev: await rows<any>(inst, `SELECT ${COLS} FROM events WHERE file_id = $1 ORDER BY line_no`, [file]) };
}

/** one glibc struct utmp record (384 bytes, little endian) */
function utmp(type: number, o: { pid?: number; tty?: string; user?: string; host?: string; sec?: number; ip4?: number[] } = {}) {
  const b = Buffer.alloc(384);
  b.writeInt16LE(type, 0);
  b.writeInt32LE(o.pid ?? 0, 4);
  b.write(o.tty ?? "", 8, 32);
  b.write(o.user ?? "", 44, 32);
  b.write(o.host ?? "", 76, 256);
  b.writeInt32LE(o.sec ?? 0, 340);
  b.writeInt32LE(500000, 344);
  if (o.ip4) Buffer.from(o.ip4).copy(b, 348);
  return b;
}
const T0 = Date.UTC(2026, 0, 1, 0, 0, 0) / 1000;

describe("wtmp / btmp", () => {
  it("logins, logouts, boot and shutdown with user, source ip and exact UTC time; unknown types and a truncated tail are kept unparsed", async () => {
    const buf = Buffer.concat([
      utmp(2, { user: "reboot", tty: "~", host: "3.10.0", sec: T0 }),
      utmp(7, { pid: 1001, tty: "pts/0", user: "deploy", host: "192.0.2.77", sec: T0 + 60, ip4: [192, 0, 2, 77] }),
      utmp(7, { pid: 1002, tty: "pts/1", user: "root", host: "client.example.test", sec: T0 + 61, ip4: [198, 51, 100, 4] }),
      utmp(8, { pid: 1001, tty: "pts/0", sec: T0 + 120 }),
      utmp(1, { user: "shutdown", tty: "~", sec: T0 + 180 }),
      utmp(42),
      Buffer.alloc(10),
    ]);
    const { n, ev } = await load(buf, "/var/log/wtmp", (c, r) => ingestLogin(c, r));
    expect(n).toBe(7);
    expect(ev.map((e) => e.line_no)).toEqual([1, 2, 3, 4, 5, 6, 7]);
    expect(ev[0]).toMatchObject({ ds: "system.login", action: "boot", user: null, ts: "2026-01-01T00:00:00.500000" });
    expect(ev[1]).toMatchObject({ action: "login", outcome: "success", user: "deploy", ip: "192.0.2.77", pid: 1001, message: "type=USER_PROCESS user=deploy tty=pts/0 host=192.0.2.77 pid=1001" });
    expect(ev[2]).toMatchObject({ user: "root", ip: "198.51.100.4" }); // host is a name: the address field gives the ip
    expect(ev[2].message).toContain("addr=198.51.100.4");
    expect(ev[3]).toMatchObject({ action: "logout", outcome: null, user: null });
    expect(ev[4]).toMatchObject({ action: "shutdown", user: null });
    expect(ev[5]).toMatchObject({ ds: "system.login.unparsed", ts: null, message: "unknown utmp record type 42" });
    expect(ev[6]).toMatchObject({ ds: "system.login.unparsed", message: "truncated record (10 bytes)" });
  });

  it("btmp: every record is a failed login, also gzipped rotations", async () => {
    const { ev } = await load(gzipSync(utmp(6, { pid: 7, tty: "ssh:notty", user: "admin", host: "203.0.113.5", sec: T0 })), "/var/log/btmp-20260101.gz", (c, r) => ingestLogin(c, r));
    expect(ev[0]).toMatchObject({ ds: "system.login", action: "login", outcome: "failure", user: "admin", ip: "203.0.113.5" });
  });

  it("parseUtmp reads IPv6 addresses", () => {
    const b = utmp(7, { user: "u" });
    Buffer.from("20010db8000000000000000000000007", "hex").copy(b, 348);
    expect((parseUtmp(b).records[0] as any).addr).toBe("2001:db8::7");
  });
});

describe("mysql error log", () => {
  it("5.7/8.0 and 5.5/MariaDB formats, levels, access denied -> user/ip/outcome; continuation lines unparsed", async () => {
    const { ev } = await load([
      "2026-01-01T00:00:01.123456Z 0 [Warning] TIMESTAMP with implicit DEFAULT value is deprecated.",
      "2026-01-01T07:00:02.5+07:00 12 [Note] [MY-010926] [Server] Access denied for user 'app'@'192.0.2.10' (using password: YES)",
      "2026-01-01T00:00:03Z 13 [Note] Access denied for user ''@'localhost' (using password: NO)",
      "260101  7:00:04 [ERROR] Can't open the mysql.plugin table.",
      "2026-01-01  7:00:05 14 [Note] InnoDB: Starting shutdown...",
      "InnoDB: continuation of a dump",
    ].join("\n") + "\n", "/var/log/mysqld.log", (c, r) => ingestMysqlLog(c, r, "+07:00"));
    expect(ev[0]).toMatchObject({ ts: "2026-01-01T00:00:01.123456", ds: "mysql.error", level: "warning", action: null });
    expect(ev[1]).toMatchObject({ ts: "2026-01-01T00:00:02.500000", level: "note", action: "authentication", outcome: "failure", user: "app", ip: "192.0.2.10" });
    expect(ev[2]).toMatchObject({ user: "", ip: null, outcome: "failure" }); // empty user name as logged, localhost is not an ip
    expect(ev[3]).toMatchObject({ ts: "2026-01-01T00:00:04.000000", level: "error" });
    expect(ev[4]).toMatchObject({ ts: "2026-01-01T00:00:05.000000", level: "note" });
    expect(ev[5]).toMatchObject({ ds: "mysql.error.unparsed", ts: null });
  });
});

describe("yum.log", () => {
  it("action and package name / version / arch; the year is counted back from the mtime across Dec -> Jan", async () => {
    const { ev } = await load([
      "Dec 30 10:00:00 Installed: nmap-ncat-6.40-19.el7.x86_64",
      "Jan 02 10:00:00 Updated: 1:openssh-clients-7.4p1-21.el7.x86_64",
      "Jan 03 10:00:00 Erased: telnet",
      "not a yum line",
    ].join("\n") + "\n", "/var/log/yum.log", (c, r) => ingestPackageLog(c, r, "+07:00", { year: 2026, month: 1 }));
    expect(ev[0]).toMatchObject({ ts: "2025-12-30T03:00:00.000000", ds: "system.package", action: "installed", pkg: "nmap-ncat", ver: "6.40-19.el7", arch: "x86_64" });
    expect(ev[1]).toMatchObject({ ts: "2026-01-02T03:00:00.000000", action: "updated", pkg: "openssh-clients", ver: "7.4p1-21.el7", arch: "x86_64" });
    expect(ev[2]).toMatchObject({ action: "erased", pkg: "telnet", ver: null });
    expect(ev[3]).toMatchObject({ ds: "system.package.unparsed", action: null, pkg: null });
  });
});

describe("generic /var/log parser", () => {
  const other = (text: string, p: string) => load(text + "\n", p, (c, r) => ingestOtherLog(c, r, "+07:00", { year: 2026, month: 3 }));

  it("known time formats, level words and prog[pid]; lines without a time are unparsed", async () => {
    const { ev } = await other([
      "2026-01-01 07:00:00,123 INFO     tuned.daemon.daemon: starting tuning",
      "2026/01/01 07:00:01 [ERROR]  [connection error  dial tcp 192.0.2.9:6600: connect: connection refused]",
      "2026-01-01T07:00:02.5+0000 SUBDEBUG Installed: x",
      "[Jan 01 07:00:03.250] [ warning] [vmsvc] update failed",
      " 1 Feb 07:00:04 ntpd[512]: Listen normally on 2 lo 127.0.0.1 UDP 123",
      "01-Mar-2026 07:00:05.123 SEVERE [main] org.apache.catalina.startup.Catalina.start Failed",
      "192.0.2.1 - - [01/Mar/2026:07:00:06 +0000] \"GET / HTTP/1.1\" 200 5",
      "[    0.000000] Initializing cgroup subsys cpuset",
      "Thu Jan  1 07:00:00 is not at the start",
      "Mar 1, 2026 7:00:07 PM org.apache.catalina.startup.Catalina start",
      "Sun Mar  1 07:00:08 2026 falcon: started",
      "[1767225600] Start       : Begin search",
      "1772323209.123.0 [01/Mar/2026 07:00:09] root abc 192.0.2.5 global miniserv.pl \"login\" \"-\" \"-\"",
    ].join("\n"), "/var/log/misc.log");
    expect(ev[0]).toMatchObject({ ts: "2026-01-01T00:00:00.123000", ds: "other.misc", level: "info" });
    expect(ev[1]).toMatchObject({ ts: "2026-01-01T00:00:01.000000", level: "error" });
    expect(ev[2]).toMatchObject({ ts: "2026-01-01T07:00:02.500000", level: null }); // own zone wins
    expect(ev[3]).toMatchObject({ ts: "2026-01-01T00:00:03.250000", level: "warning" });
    expect(ev[4]).toMatchObject({ ts: "2026-02-01T00:00:04.000000", prog: "ntpd", pid: 512 });
    expect(ev[5]).toMatchObject({ ts: "2026-03-01T00:00:05.123000", level: "severe" });
    expect(ev[6]).toMatchObject({ ts: "2026-03-01T07:00:06.000000" });
    expect(ev[7]).toMatchObject({ ds: "other.misc.unparsed", ts: null });
    expect(ev[8]).toMatchObject({ ds: "other.misc.unparsed" });
    expect(ev[9]).toMatchObject({ ts: "2026-03-01T12:00:07.000000", ds: "other.misc" }); // 7 PM local
    expect(ev[10]).toMatchObject({ ts: "2026-03-01T00:00:08.000000" });
    expect(ev[11]).toMatchObject({ ts: "2026-01-01T00:00:00.000000" }); // epoch = UTC
    expect(ev[12]).toMatchObject({ ts: "2026-03-01T00:00:09.000000", ds: "other.misc" }); // webmin.log, host local
  });

  it("a Node.js stack frame is the origin file and line (app under systemd writing to /var/log/<app>/)", async () => {
    const lines = [
      "2026-12-03T08:32:09.010Z GET /api/v1/crash TypeError: x",
      "    at /var/www/nodeapp/routes/api.js:21:25",
      "    at Layer.handle [as handle_request] (/var/www/nodeapp/node_modules/express/lib/router/layer.js:95:5)",
    ];
    const { ev } = await other(lines.join("\n"), "/var/log/nodeapp/error.log");
    expect(ev.map((e) => e.ds)).toEqual(["other.nodeapp_error", "other.nodeapp_error.unparsed", "other.nodeapp_error.unparsed"]);
    const o = await rows<any>(await incidentDb("t"), `SELECT "log.origin.file.name" AS f, "log.origin.file.line" AS l FROM events WHERE "event.dataset" LIKE 'other.nodeapp_error%' ORDER BY line_no`);
    expect(o.map((e) => [e.f, e.l])).toEqual([[null, null], ["/var/www/nodeapp/routes/api.js", 21], ["/var/www/nodeapp/node_modules/express/lib/router/layer.js", 95]]);
  });

  it("dataset per file family", () => {
    expect(otherDataset("/var/log/ntp.log")).toBe("other.ntp");
    expect(otherDataset("/var/log/tuned/tuned.log")).toBe("other.tuned");
    expect(otherDataset("/var/log/tomcat/catalina.2019-07-14.log")).toBe("other.tomcat_catalina");
    expect(otherDataset("/var/log/tomcat/catalina.out-20260101.gz")).toBe("other.tomcat_catalina");
    expect(otherDataset("/var/log/vmware-network.3.log")).toBe("other.vmware-network");
    expect(otherDataset("/var/log/agent-2026-11-20T23-38-41.441.log")).toBe("other.agent");
    expect(otherDataset("/var/log/httpd/ssl_request_log-20260101")).toBe("other.httpd_ssl_request_log");
    expect(otherDataset("/var/log/anaconda/syslog")).toBe("other.anaconda_syslog");
    expect(otherDataset("/var/log/.x")).toBe("other.x");
  });

  it("isTextFile: a NUL byte in the first 8 KB means binary, gzip is looked into", async () => {
    const f = (name: string, data: string | Buffer) => { const p = path.join(t.dir, name); writeFileSync(p, data); return p; };
    expect(await isTextFile(f("a.log", "hello\n"))).toBe(true);
    expect(await isTextFile(f("b", Buffer.from([1, 0, 2])))).toBe(false);
    expect(await isTextFile(f("c.gz", gzipSync(Buffer.from([0, 0]))))).toBe(false);
    expect(await isTextFile(f("d", ""))).toBe(true);
  });

  it("path predicates", () => {
    expect(isLoginPath("/var/log/wtmp")).toBe(true);
    expect(isLoginPath("/var/log/btmp-20260101.gz")).toBe(true);
    expect(isLoginPath("/var/log/wtmpx")).toBe(false);
    expect(isMysqlLogPath("/var/log/mysqld.log")).toBe(true);
    expect(isMysqlLogPath("/var/log/mysql/error.log.1.gz")).toBe(true);
    expect(isMysqlLogPath("/var/log/mysql/mysql-slow.log")).toBe(false);
    expect(isPackageLogPath("/var/log/yum.log-20260101")).toBe(true);
    expect(isOtherLogPath("/var/log/x/y.log")).toBe(true);
    expect(isOtherLogPath("/var/log/journal/abc/system.journal")).toBe(false);
    expect(isOtherLogPath("/var/log/x.tar")).toBe(false);
    expect(isOtherLogPath("/etc/x.log")).toBe(false);
  });
});

describe("import routes /var/log files to their parser", () => {
  it("login, mysql, yum and generic logs get their datasets; binary files without a parser are skipped and logged", async () => {
    const root = path.join(t.dir, "ev");
    const put = (rel: string, data: string | Buffer) => { const p = path.join(root, "WEB02_var_log/var_log", rel); mkdirSync(path.dirname(p), { recursive: true }); writeFileSync(p, data); };
    put("wtmp", utmp(7, { user: "deploy", tty: "pts/0", host: "192.0.2.77", sec: T0 }));
    put("lastlog", Buffer.alloc(292));
    put("mysqld.log", "2026-01-01T00:00:01.000000Z 0 [Note] ready\n");
    put("yum.log", "Jan 01 07:00:00 Installed: nmap-ncat-6.40-19.el7.x86_64\n");
    put("tuned/tuned.log", "2026-01-01 07:00:00,000 INFO     tuned.daemon: started\n");
    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "routes" } });
    expect((await app.inject({ method: "POST", url: "/api/incidents/routes/import", payload: { path: root } })).statusCode).toBe(202);
    await idle("routes");
    const ix = (await app.inject({ url: "/api/incidents/routes/events/indices" })).json().indices.map((i: any) => `${i.name}:${i.count}`).sort();
    expect(ix).toEqual(["mysql.error:1", "other.tuned:1", "system.login:1", "system.package:1"]);
    const job = (await app.inject({ url: "/api/incidents/routes/jobs" })).json()[0];
    expect(job.status).toBe("done");
    expect(job.log).toContain("skip WEB02:/var/log/lastlog (binary, no parser)");
  });
});
