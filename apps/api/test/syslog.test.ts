import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { ingestAudit, isAuditPath } from "../src/audit.js";
import { incidentDb, rows } from "../src/db.js";
import { ingestSyslog, isSyslogPath } from "../src/syslog.js";
import { useTmp } from "./helpers.js";

const t = useTmp();
const COLS = `line_no, strftime("@timestamp" AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%f') AS ts, "event.dataset" AS ds, "host.hostname" AS host, "process.name" AS prog,
  "process.pid" AS pid, "event.action" AS action, "event.outcome" AS outcome, "user.name" AS user, "source.ip" AS ip, message`;

async function load(text: string, run: (c: any, ref: any) => Promise<number>) {
  const file = path.join(t.dir, `l${Math.random()}.log`);
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, text);
  const inst = await incidentDb("t");
  const c = await inst.connect();
  const n = await run(c, { hostId: "h", acquisitionId: "a", fileId: file, path: "", storedPath: file });
  c.closeSync();
  return { n, ev: await rows<any>(inst, `SELECT ${COLS} FROM events WHERE file_id = $1 ORDER BY line_no`, [file]) };
}
const syslog = (text: string, p = "/var/log/secure", ref = { year: 2026, month: 1 }, off = "+07:00") =>
  load(text, (c, r) => ingestSyslog(c, { ...r, path: p }, off, ref));

describe("syslog parser", () => {
  it("auth: ssh logins, invalid users, pam failures, sudo, su sessions, useradd -> action/outcome/user/ip; local time + host offset", async () => {
    const { n, ev } = await syslog([
      "Jan  1 07:00:01 web01 sshd[1001]: Failed password for invalid user admin from 203.0.113.5 port 40022 ssh2",
      "Jan  1 07:00:09 web01 sshd[1003]: Accepted publickey for deploy from 192.0.2.77 port 40100 ssh2",
      "Jan  1 07:00:10 web01 sshd[1003]: pam_unix(sshd:session): session opened for user deploy(uid=1000) by (uid=0)",
      "Jan  1 07:01:00 web01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash",
      "Jan  1 07:01:30 web01 sudo:   eve : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/id",
      "Jan  1 07:02:00 web01 sshd[1010]: Invalid user oracle from 198.51.100.9 port 5555",
      "Jan  1 07:02:01 web01 sshd[1010]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.9  user=root",
      "Jan  1 07:03:00 web01 useradd[1020]: new user: name=backdoor, UID=0, GID=0, home=/root, shell=/bin/bash",
      "Jan  1 07:04:00 web01 last message repeated 2 times",
      "Jan  1 07:05:00 web01 sshd[1030]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=client.example.test  user=root",
      "Jan  1 07:05:01 web01 sshd[1031]: Failed password for root from 2001:db8::7 port 22 ssh2",
      "garbage",
    ].join("\n") + "\n");
    expect(n).toBe(12);
    expect(ev[0]).toMatchObject({ ts: "2026-01-01T00:00:01.000000", ds: "system.auth", host: "web01", prog: "sshd", pid: 1001, action: "ssh_login", outcome: "failure", user: "admin", ip: "203.0.113.5" });
    expect(ev[1]).toMatchObject({ action: "ssh_login", outcome: "success", user: "deploy", ip: "192.0.2.77" });
    expect(ev[2]).toMatchObject({ action: "session_open", outcome: "success", user: "deploy", ip: null });
    expect(ev[3]).toMatchObject({ prog: "sudo", pid: null, action: "sudo", outcome: "success", user: "deploy" });
    expect(ev[4]).toMatchObject({ action: "sudo", outcome: "failure", user: "eve" });
    expect(ev[5]).toMatchObject({ action: "ssh_login", outcome: "failure", user: "oracle", ip: "198.51.100.9" });
    expect(ev[6]).toMatchObject({ action: "authentication", outcome: "failure", user: "root", ip: "198.51.100.9" });
    expect(ev[7]).toMatchObject({ prog: "useradd", action: "useradd", outcome: "success", user: "backdoor" });
    expect(ev[8]).toMatchObject({ ds: "system.auth", prog: null, action: null, outcome: null, user: null, ts: "2026-01-01T00:04:00.000000" });
    expect(ev[9]).toMatchObject({ action: "authentication", outcome: "failure", user: "root", ip: null }); // rhost is a host name, not an IP
    expect(ev[10]).toMatchObject({ action: "ssh_login", ip: "2001:db8::7" });
    expect(ev[11]).toMatchObject({ ds: "system.auth.unparsed", ts: null, message: "garbage" });
  });

  it("year: counted back from the file's mtime across Dec -> Jan wraps; a last line after the mtime month is last year", async () => {
    const { ev } = await syslog(["Nov 30 10:00:00 h cron[1]: a", "Dec 31 23:59:59 h cron[1]: b", "Jan  1 00:00:00 h cron[1]: c", "Feb  2 10:00:00 h cron[1]: d"].join("\n"),
      "/var/log/cron", { year: 2026, month: 3 }, "+00:00");
    expect(ev.map((e) => e.ts.slice(0, 10))).toEqual(["2025-11-30", "2025-12-31", "2026-01-01", "2026-02-02"]);
    expect(ev[0].ds).toBe("system.syslog");
    const late = await syslog("Dec 30 10:00:00 h cron[1]: x\n", "/var/log/cron", { year: 2026, month: 1 }, "+00:00"); // rotated on Jan 1
    expect(late.ev[0].ts.slice(0, 10)).toBe("2025-12-30");
  });

  it("ISO timestamps (RSYSLOG_FileFormat) keep their own offset", async () => {
    const { ev } = await syslog("2026-01-01T07:00:01.123456+07:00 web01 kernel: [ 1.0] booted\n", "/var/log/messages");
    expect(ev[0]).toMatchObject({ ts: "2026-01-01T00:00:01.123456", host: "web01", prog: "kernel", ds: "system.syslog" });
  });

  it("isSyslogPath / isAuditPath", () => {
    for (const p of ["/var/log/secure", "/var/log/secure-20251231", "/var/log/auth.log.1", "/var/log/messages-20251231.gz", "/var/log/syslog", "/var/log/cron", "/var/log/maillog"])
      expect(isSyslogPath(p), p).toBe(true);
    for (const p of ["/var/log/httpd/error_log", "/var/log/secure.tar", "/var/log/securex", "/var/log/audit/audit.log"]) expect(isSyslogPath(p), p).toBe(false);
    expect(isAuditPath("/var/log/audit/audit.log.3")).toBe(true);
    expect(isAuditPath("/var/log/audit/audit.log.tar")).toBe(false);
  });
});

describe("audit parser", () => {
  it("epoch time, record type, pid/comm/exe, acct, addr, res/success; quoted and bare values; auid is not uid", async () => {
    const { n, ev } = await load([
      `type=USER_LOGIN msg=audit(1767225609.123:100): pid=1003 uid=0 auid=1000 ses=1 msg='op=login acct="root" exe="/usr/sbin/sshd" hostname=? addr=192.0.2.1 terminal=ssh res=failed'`,
      `type=SYSCALL msg=audit(1767225610.000:101): arch=c000003e syscall=59 success=yes exit=0 pid=2222 auid=4294967295 uid=48 comm="sh" exe="/usr/bin/bash" key="webshell"`,
      `type=USER_CMD msg=audit(1767225611:102): pid=3 uid=0 msg='cwd="/" cmd=6964 exe="/usr/bin/sudo" res=success'`,
      "not audit",
    ].join("\n") + "\n", (c, r) => ingestAudit(c, { ...r, path: "/var/log/audit/audit.log" }));
    expect(n).toBe(4);
    expect(ev[0]).toMatchObject({ ts: "2026-01-01T00:00:09.123000", ds: "auditd.log", action: "user_login", pid: 1003, prog: "sshd", user: "root", ip: "192.0.2.1", outcome: "failure" });
    expect(ev[1]).toMatchObject({ action: "syscall", pid: 2222, prog: "sh", outcome: "success", user: null, ip: null });
    expect(ev[2]).toMatchObject({ ts: "2026-01-01T00:00:11.000000", action: "user_cmd", prog: "sudo", outcome: "success" });
    expect(ev[3]).toMatchObject({ ds: "auditd.log.unparsed", ts: null });
  });
});
