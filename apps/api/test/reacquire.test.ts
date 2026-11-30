import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { incidentDb, rows } from "../src/db.js";
import { idle } from "../src/import.js";
import { buildApp } from "../src/server.js";
import { useTmp } from "./helpers.js";

const t = useTmp();
const line = (i: number) => `192.0.2.1 - - [30/Nov/2026:09:00:${String(i).padStart(2, "0")} +0700] "GET /p${i} HTTP/1.1" 200 5 "-" "x"`;
const lines = (a: number, b: number) => Array.from({ length: b - a + 1 }, (_, k) => line(a + k)).join("\n");
const rec = (n: number) => { const b = Buffer.alloc(384); b.writeInt16LE(7, 0); b.writeInt32LE(n, 4); b.write("root", 44); b.writeInt32LE(1796000000 + n, 340); return b; };

/** one var_log acquisition of WEB01 taken at `ts`, with these files under /var/log */
function acquisition(root: string, ts: string, files: Record<string, string | Buffer>) {
  for (const [p, data] of Object.entries(files)) {
    const f = path.join(root, `WEB01_${ts}_var_log`, "var_log", "var", "log", p);
    mkdirSync(path.dirname(f), { recursive: true });
    writeFileSync(f, data);
  }
}

async function importInto(app: ReturnType<typeof buildApp>, dir: string) {
  expect((await app.inject({ method: "POST", url: "/api/incidents/re/import", payload: { path: dir } })).statusCode).toBe(202);
  await idle("re");
  const job = (await app.inject({ url: "/api/incidents/re/jobs" })).json()[0];
  expect(job.status).toBe("done");
  return job.log as string;
}

describe("acquiring the same host again", () => {
  it("a log that only grew: the new copy adds its new lines only, each at its own line_no; a half-written last line is taken again", async () => {
    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "re" } });
    const one = path.join(t.dir, "one"), two = path.join(t.dir, "two");
    acquisition(one, "20261130T030000Z", {
      "nginx/access.log": lines(1, 3) + "\n",
      "nginx/half_access.log": lines(1, 2) + "\n" + line(3).slice(0, 20), // the copy caught line 3 mid-write
      "nginx/rotated_access.log": lines(1, 2) + "\n",
      wtmp: Buffer.concat([rec(1), rec(2)]),
    });
    acquisition(two, "20261130T040000Z", {
      "nginx/access.log": lines(1, 5) + "\n",
      "nginx/half_access.log": lines(1, 4) + "\n",
      "nginx/rotated_access.log": lines(10, 11) + "\n", // rotated in between: different content, all of it is new
      wtmp: Buffer.concat([rec(1), rec(2), rec(3)]),
    });
    await importInto(app, one);
    const log = await importInto(app, two);
    expect(log).toContain("WEB01:/var/log/nginx/access.log lines 1..3 already ingested from an earlier copy of the same log");
    expect(log).toContain("WEB01:/var/log/wtmp lines 1..2 already ingested");
    const inc = await incidentDb("re");
    const per = async (p: string) => rows<any>(inc, `SELECT f.stored_path LIKE '%040000Z%' AS second, e.line_no, e.message FROM events e JOIN files f ON f.id = e.file_id WHERE f.path = $1 ORDER BY second, e.line_no`, [p]);

    const a = await per("/var/log/nginx/access.log");
    expect(a.map((e) => [e.second, e.line_no])).toEqual([[false, 1], [false, 2], [false, 3], [true, 4], [true, 5]]); // no line twice
    expect(a.every((e) => e.message === line(e.line_no))).toBe(true); // the address is exact in each copy
    const h = await per("/var/log/nginx/half_access.log");
    expect(h.map((e) => [e.second, e.line_no])).toEqual([[false, 1], [false, 2], [false, 3], [true, 3], [true, 4]]);
    expect(h.find((e) => e.second && e.line_no === 3).message).toBe(line(3)); // the complete line from the later copy
    expect((await per("/var/log/nginx/rotated_access.log")).map((e) => [e.second, e.line_no])).toEqual([[false, 1], [false, 2], [true, 1], [true, 2]]);
    expect((await per("/var/log/wtmp")).map((e) => [e.second, e.line_no])).toEqual([[false, 1], [false, 2], [true, 3]]);

    // importing the second acquisition again changes nothing
    await importInto(app, two);
    expect(await per("/var/log/nginx/access.log")).toHaveLength(5);
    await app.close();
  });

  it("the later, longer copy imported first: the earlier copy adds nothing", async () => {
    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "re" } });
    const one = path.join(t.dir, "one"), two = path.join(t.dir, "two");
    acquisition(one, "20261130T030000Z", { "nginx/access.log": lines(1, 3) + "\n" });
    acquisition(two, "20261130T040000Z", { "nginx/access.log": lines(1, 5) + "\n" });
    await importInto(app, two);
    const log = await importInto(app, one);
    expect(log).toContain("skip WEB01:/var/log/nginx/access.log (every line is in a later, longer copy of the same log)");
    const [{ n }] = await rows<any>(await incidentDb("re"), `SELECT count(*) AS n FROM events e JOIN files f ON f.id = e.file_id WHERE f.path = '/var/log/nginx/access.log'`);
    expect(Number(n)).toBe(5);
    await app.close();
  });
});
