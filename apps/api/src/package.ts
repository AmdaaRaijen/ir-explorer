import type { DuckDBConnection } from "@duckdb/node-api";
import { stageLines, type LogRef } from "./access.js";
import { wrapCtes, wrapYear } from "./syslog.js";

// shortcut: yum.log only; dnf (dnf.rpm.log) and apt (dpkg.log, apt/history.log) go to the generic parser until a host needs them
export const isPackageLogPath = (p: string) => /^\/var\/log\/yum\.log(?:[.-][^/]*)?$/.test(p) && !/\.(tar|sha256|bz2|xz|zip|zst)$/.test(p);

// RE2. "Mar 01 10:00:00 Updated: 1:openssh-clients-7.4p1-21.el7.x86_64" (epoch optional; "Erased:" lines carry only the name)
const LINE = String.raw`^(\w{3}) +(\d{1,2}) (\d{2}:\d{2}:\d{2}) ([\w-]+): (\S+)$`;
const NEVRA = String.raw`^(?:\d+:)?(.+)-([^-]+-[^-]+)\.([^.]+)$`;

/**
 * yum.log into system.package events: event.action (installed, updated, erased, dep-installed, ...), package.name / version (with release) /
 * architecture. The year is counted back from the file's mtime like syslog (`ref`), times are host local (`offset`).
 */
export async function ingestPackageLog(c: DuckDBConnection, f: LogRef, offset: string, ref: { year: number; month: number }): Promise<number> {
  const n = await stageLines(c, f.storedPath, f.skipLines);
  await c.run(
    `INSERT INTO events (id, host_id, acquisition_id, file_id, line_no, "@timestamp", "event.dataset", message, "event.action",
       "package.name", "package.version", "package.architecture")
     WITH x AS (SELECT line_no, message, regexp_extract(message, '${LINE}', ['mon','day','time','action','pkg']) AS m, regexp_matches(message, '${LINE}') AS ok FROM stage_lines),
     ${wrapCtes("x", "m.mon", "ok")},
     y AS (SELECT x.*, m3.later, m3.lastmon, regexp_extract(m.pkg, '${NEVRA}', ['name','ver','arch']) AS p, regexp_matches(m.pkg, '${NEVRA}') AS nevra_ok FROM x LEFT JOIN m3 USING (line_no))
     SELECT left(sha1($1 || '|' || $2 || '|' || line_no), 32), $3, $1, $4, line_no,
       CASE WHEN ok THEN CAST(strftime(try_strptime(${wrapYear("$6", "$7")} || ' ' || m.mon || ' ' || m.day || ' ' || m.time, '%Y %b %d %H:%M:%S'), '%Y-%m-%d %H:%M:%S') || $5 AS TIMESTAMPTZ) END,
       CASE WHEN ok THEN 'system.package' ELSE 'system.package.unparsed' END,
       message,
       CASE WHEN ok THEN lower(m.action) END,
       CASE WHEN ok THEN CASE WHEN nevra_ok THEN p.name ELSE m.pkg END END,
       CASE WHEN ok AND nevra_ok THEN p.ver END,
       CASE WHEN ok AND nevra_ok THEN p.arch END
     FROM y`,
    [f.acquisitionId, f.path, f.hostId, f.fileId, offset, ref.year, ref.month],
  );
  return n;
}
