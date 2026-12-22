import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { incidentDb, rows } from "../src/db.js";
import { idle } from "../src/import.js";
import { isPostgresLog, parsePgLine } from "../src/postgres.js";
import { buildApp } from "../src/server.js";
import { useTmp } from "./helpers.js";
import { zip } from "./zipbuild.js";

const t = useTmp();

const SAMPLE_LINES = [
  "2026-01-02 00:00:00.000\t2026-01-01 17:00:00 UTC:192.0.2.10(25401):appuser@appdb:[866]:LOG:  duration: 0.392 ms  execute <unnamed>: select id,",
  "\t    name,",
  "\t    created_at from items",
  "2026-01-02 00:00:00.000\t2026-01-01 17:00:00 UTC:192.0.2.10(25401):appuser@appdb:[866]:DETAIL:  parameters: $1 = 'ok'",
  "2026-01-02 00:00:08.000\t2026-01-01 17:00:08 UTC:[local]:[unknown]@[unknown]:[20068]:LOG:  connection received: host=[local]",
  "2026-01-01 17:00:09 UTC:2001:db8::5(54321):dba@postgres:[20069]:LOG:  connection authorized: user=dba database=postgres",
  "2026-01-02 00:00:10.000\t2026-01-01 17:00:10 UTC:192.0.2.10(25401):appuser@appdb:[866]:LOG:  duration: 0.412 ms",
  ...Array.from(
    { length: 5 },
    (_, i) => `2026-01-02 00:01:0${i}.000\t2026-01-01 17:01:0${i} UTC:198.51.100.99(${40000 + i}):admin@appdb:[${3000 + i}]:FATAL:  password authentication failed for user "admin"`,
  ),
];

describe("AWS RDS / Aurora PostgreSQL log parser", () => {
  it("parses IPv4, IPv6, [local]/[unknown], background workers, and rejects continuation lines", () => {
    expect(parsePgLine(SAMPLE_LINES[0])).toEqual({
      ts: "2026-01-01T17:00:00Z",
      level: "LOG",
      ip: "192.0.2.10",
      port: "25401",
      user: "appuser",
      db: "appdb",
      pid: "866",
      action: "query",
      outcome: undefined,
      error: undefined,
    });
    expect(parsePgLine(SAMPLE_LINES[1])).toBeNull();
    expect(parsePgLine(SAMPLE_LINES[4])).toMatchObject({
      ts: "2026-01-01T17:00:08Z",
      ip: undefined,
      user: undefined,
      db: undefined,
      pid: "20068",
      action: "connection",
    });
    expect(parsePgLine(SAMPLE_LINES[5])).toMatchObject({
      ip: "2001:db8::5",
      port: "54321",
      user: "dba",
      db: "postgres",
      action: "authentication",
      outcome: "success",
    });
    expect(parsePgLine("2026-01-01 17:00:10 UTC::@:[100]:LOG:  checkpoint starting: time")).toMatchObject({
      ip: undefined,
      user: undefined,
      db: undefined,
      pid: "100",
      level: "LOG",
    });
  });

  it("detects .log and .log.gz Aurora PostgreSQL files", async () => {
    const dir = path.join(t.dir, "sniff");
    mkdirSync(dir, { recursive: true });
    const a = path.join(dir, "aurora-log-2026-01-02.log.gz");
    const b = path.join(dir, "other.log");
    writeFileSync(a, gzipSync(SAMPLE_LINES.join("\n") + "\n"));
    writeFileSync(b, "plain text line\n");
    expect(await isPostgresLog(a)).toBe(true);
    expect(await isPostgresLog(b)).toBe(false);
  });

  it("uploads a .zip of stored .log.gz Aurora files, preserves continuation lines, and detects PG auth brute force", async () => {
    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "Aurora" } });

    const archive = zip([
      { name: "aurora-log-2026-01-02.log.gz", data: gzipSync(SAMPLE_LINES.join("\n") + "\n") },
    ]);
    const up = await app.inject({
      method: "PUT",
      url: "/api/incidents/aurora/uploads?name=aurora-export.zip",
      payload: archive,
      headers: { "content-type": "application/octet-stream" },
    });
    expect(up.statusCode).toBe(201);
    await idle("aurora");

    const imp = await app.inject({
      method: "POST",
      url: "/api/incidents/aurora/import",
      payload: { path: up.json().extractedPath, as: "DB01_postgresql" },
    });
    expect(imp.statusCode).toBe(202);
    await idle("aurora");

    const job = (await app.inject({ url: "/api/incidents/aurora/jobs" })).json()[0];
    expect(job.status).toBe("done");
    expect(job.log).toContain("aurora-log-2026-01-02.log.gz 11 events (12 lines, 1 bare duration skipped)");

    const ev = await rows<any>(
      await incidentDb("aurora"),
      `SELECT line_no, strftime("@timestamp" AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S') AS ts, "event.dataset" AS ds,
              "log.level" AS lvl, "source.ip" AS ip, "source.port" AS sport, "user.name" AS usr, "service.name" AS db,
              "process.pid" AS pid, "event.action" AS action, "event.outcome" AS outcome, "error.message" AS err,
              "ir.attack.type" AS atype, "ir.attack.rule" AS arule
       FROM events ORDER BY line_no`,
    );
    expect(ev).toHaveLength(11);
    // line 2 & 3 are continuation lines: carry line 1's timestamp, ip, user, db, pid
    expect(ev[1]).toMatchObject({ line_no: 2, ts: "2026-01-01T17:00:00", ds: "postgresql.log", ip: "192.0.2.10", sport: 25401, usr: "appuser", db: "appdb", pid: 866, action: null });
    expect(ev[2]).toMatchObject({ line_no: 3, ts: "2026-01-01T17:00:00", ds: "postgresql.log", ip: "192.0.2.10", usr: "appuser", db: "appdb" });
    // line 7 (bare duration) is skipped; line 8..12: 5 FATAL password failures from 198.51.100.99 -> postgres_bruteforce
    expect(ev[6]).toMatchObject({
      line_no: 8,
      lvl: "FATAL",
      ip: "198.51.100.99",
      usr: "admin",
      db: "appdb",
      action: "authentication",
      outcome: "failure",
      err: 'password authentication failed for user "admin"',
      atype: "bruteforce",
      arule: "postgres_bruteforce",
    });

    const att = (await app.inject({ url: "/api/incidents/aurora/attackers" })).json();
    expect(att.rows.map((a: any) => a.ip)).toEqual(["198.51.100.99"]);
    await app.close();
  });
});
