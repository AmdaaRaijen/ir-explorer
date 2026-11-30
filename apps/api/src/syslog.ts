import type { DuckDBConnection } from "@duckdb/node-api";
import { stageLines, type LogRef } from "./access.js";

const NOT_ARCHIVE = (p: string) => !/\.(tar|sha256|bz2|xz|zip|zst)$/.test(p);
const AUTH = /^\/var\/log\/(?:secure|auth\.log)(?:[.-][^/]*)?$/;
const SYSLOG = /^\/var\/log\/(?:messages|syslog|cron|maillog|mail\.log|kern\.log|daemon\.log|user\.log)(?:[.-][^/]*)?$/;
export const isSyslogPath = (p: string) => (AUTH.test(p) || SYSLOG.test(p)) && NOT_ARCHIVE(p);

// RE2. BSD (RFC 3164 as written by rsyslog's default template): "Jan  1 07:00:01 web01 sshd[1001]: msg"; the program part is optional
// ("last message repeated 2 times"). ISO (RSYSLOG_FileFormat): "2026-01-01T07:00:01.123456+07:00 web01 sshd[1]: msg".
const BSD = String.raw`^(\w{3}) +(\d{1,2}) (\d{2}:\d{2}:\d{2}) (\S+) (?:([^\s\[:]+)(?:\[(\d+)\])?: ?)?(.*)$`;
const ISO = String.raw`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})) (\S+) (?:([^\s\[:]+)(?:\[(\d+)\])?: ?)?(.*)$`;
const MONTHS = `['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec']`;
const ACCOUNT_TOOLS = `['useradd','userdel','usermod','groupadd','groupdel','passwd','chpasswd','chage']`;

/**
 * Lines with a month name but no year (BSD syslog, yum.log, ...): CTEs m1..m3 over `src` (rows where `where`, month name in `mon`) give each
 * line `later` = Dec -> Jan wraps after it and `lastmon` = the file's last month. `wrapYear` then counts the year back from the reference
 * year/month (the file's mtime, as SQL expressions): a file whose last line is in a later month than its mtime ended last year.
 */
export const wrapCtes = (src: string, mon: string, where: string) => `
     m1 AS (SELECT line_no, list_position(${MONTHS}, ${mon}) AS mon FROM ${src} WHERE ${where}),
     m2 AS (SELECT line_no, mon, CASE WHEN mon < lag(mon) OVER (ORDER BY line_no) THEN 1 ELSE 0 END AS wrap FROM m1),
     m3 AS (SELECT line_no, sum(wrap) OVER () - sum(wrap) OVER (ORDER BY line_no ROWS UNBOUNDED PRECEDING) AS later,
              last_value(mon) OVER (ORDER BY line_no ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING) AS lastmon FROM m2)`;
export const wrapYear = (year: string, month: string) => `CAST(${year} - (CASE WHEN lastmon > ${month} THEN 1 ELSE 0 END) - later AS VARCHAR)`;
export const isMonth = (e: string) => `list_position(${MONTHS}, ${e}) > 0`;

/** the reference year/month for yearless lines: the file's mtime (server time from the listing when there is one) in host local time */
export function localMonth(mtime: string, offset: string) {
  const [sign, hh, mm] = [offset[0] === "-" ? -1 : 1, Number(offset.slice(1, 3)), Number(offset.slice(4, 6))];
  const local = new Date(Date.parse(mtime) + sign * (hh * 60 + mm) * 60_000);
  return { year: local.getUTCFullYear(), month: local.getUTCMonth() + 1 };
}

/**
 * syslog files (messages, secure/auth.log, cron, maillog, ...) into system.auth / system.syslog events with host.hostname, process.name/pid,
 * and for logins, sudo, su and account changes: event.action, event.outcome, user.name, source.ip.
 * BSD lines have no year and no offset: the year is counted back from `ref` (the file's mtime, as local year/month) across every Dec -> Jan
 * wrap in the file, and the time is read with the host `offset`.
 * shortcut: one fixed offset per host (no DST), and a file spanning more than a year without a line every month gets the older years wrong.
 */
export async function ingestSyslog(c: DuckDBConnection, f: LogRef, offset: string, ref: { year: number; month: number }): Promise<number> {
  const n = await stageLines(c, f.storedPath, f.skipLines);
  const dataset = AUTH.test(f.path) ? "system.auth" : "system.syslog";
  await c.run(
    `INSERT INTO events (id, host_id, acquisition_id, file_id, line_no, "@timestamp", "event.dataset", message, "source.ip", "user.name",
       "process.pid", "host.hostname", "process.name", "event.action", "event.outcome")
     WITH x AS (
       SELECT line_no, message,
         regexp_extract(message, '${BSD}', ['mon','day','time','host','prog','pid','msg']) AS b, regexp_matches(message, '${BSD}') AS is_b,
         regexp_extract(message, '${ISO}', ['ts','host','prog','pid','msg']) AS i, regexp_matches(message, '${ISO}') AS is_i
       FROM stage_lines),
     -- year per BSD line: wraps (month going down) after this line, counted back from the reference year
     ${wrapCtes("x", "b.mon", "is_b AND NOT is_i")},
     y AS (
       SELECT x.*, m3.later, m3.lastmon,
         CASE WHEN is_i THEN i.prog WHEN is_b THEN b.prog END AS prog,
         CASE WHEN is_i THEN i.msg WHEN is_b THEN b.msg END AS msg
       FROM x LEFT JOIN m3 USING (line_no)),
     z AS (
       SELECT *,
         regexp_extract(msg, '^Accepted (\\S+) for (\\S+)(?: from (\\S+) port)?', ['how','user','ip']) AS acc,
         regexp_extract(msg, '^Failed (\\S+) for (?:invalid user )?(\\S+)(?: from (\\S+) port)?', ['how','user','ip']) AS fail,
         regexp_extract(msg, '^Invalid user (\\S*) from (\\S+)', ['user','ip']) AS inv,
         regexp_extract(msg, 'authentication failure;.*rhost=(\\S*)(?:\\s+user=(\\S+))?', ['ip','user']) AS pam,
         regexp_extract(msg, 'session opened for user (\\S+?)(?:\\(uid=\\d+\\))? ', ['user']) AS sess,
         regexp_extract(msg, '^\\s*(\\S+) : (?:(\\d+) incorrect password attempts? ; )?.*COMMAND=', ['user','bad']) AS sudo,
         regexp_extract(msg, '(?:name|user)[= ]''?(\\w[\\w.-]*)', ['user']) AS acct
       FROM y),
     w AS (
       SELECT *,
         CASE WHEN acc.user <> '' THEN 'ssh_login' WHEN fail.user <> '' OR inv.ip <> '' THEN 'ssh_login'
              WHEN prog = 'sudo' AND sudo.user <> '' THEN 'sudo' WHEN pam.ip <> '' OR pam.user <> '' THEN 'authentication'
              WHEN sess.user <> '' THEN 'session_open' WHEN list_contains(${ACCOUNT_TOOLS}, prog) THEN prog END AS action,
         COALESCE(NULLIF(acc.ip, ''), NULLIF(fail.ip, ''), NULLIF(inv.ip, ''), NULLIF(pam.ip, '')) AS ipraw
       FROM z)
     SELECT left(sha1($1 || '|' || $2 || '|' || line_no), 32), $3, $1, $4, line_no,
       CASE WHEN is_i THEN TRY_CAST(i.ts AS TIMESTAMPTZ)
            WHEN is_b THEN CAST(strftime(try_strptime(${wrapYear("$6", "$7")} || ' ' || b.mon || ' ' || b.day || ' ' || b.time,
                                                      '%Y %b %d %H:%M:%S'), '%Y-%m-%d %H:%M:%S') || $5 AS TIMESTAMPTZ) END,
       CASE WHEN is_i OR is_b THEN '${dataset}' ELSE '${dataset}.unparsed' END,
       message,
       -- sshd/PAM write a host name there when UseDNS resolves it: only an IPv4/IPv6 address is a source.ip (the name stays in message)
       CASE WHEN regexp_matches(ipraw, '^(?:\\d{1,3}\\.){3}\\d{1,3}$|^[0-9a-fA-F:.]*:[0-9a-fA-F:.]*$') THEN ipraw END,
       CASE WHEN action IS NULL THEN NULL
            ELSE COALESCE(NULLIF(acc.user, ''), NULLIF(fail.user, ''), NULLIF(inv.user, ''), NULLIF(sudo.user, ''), NULLIF(pam.user, ''), NULLIF(sess.user, ''),
                          CASE WHEN list_contains(${ACCOUNT_TOOLS}, prog) THEN NULLIF(acct.user, '') END) END,
       TRY_CAST(NULLIF(CASE WHEN is_i THEN i.pid WHEN is_b THEN b.pid END, '') AS INTEGER),
       NULLIF(CASE WHEN is_i THEN i.host WHEN is_b THEN b.host END, ''),
       NULLIF(prog, ''),
       action,
       CASE WHEN action IS NULL THEN NULL
            WHEN fail.user <> '' OR inv.ip <> '' OR action = 'authentication' OR sudo.bad <> '' THEN 'failure' ELSE 'success' END
     FROM w`,
    [f.acquisitionId, f.path, f.hostId, f.fileId, offset, ref.year, ref.month],
  );
  return n;
}
