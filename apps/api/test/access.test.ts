import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { dedupeRotations, ingestAccessLog, isAccessLogPath } from "../src/access.js";
import { hid, incidentDb, rows } from "../src/db.js";
import { useTmp } from "./helpers.js";

const t = useTmp();

async function ingest(file: string, logicalPath = "/var/log/httpd/x_access.log") {
  const inst = await incidentDb("t");
  const c = await inst.connect();
  const n = await ingestAccessLog(c, { hostId: "h", acquisitionId: "a", fileId: "f", path: logicalPath, storedPath: file });
  c.closeSync();
  return { n, ev: () => rows<any>(inst, `SELECT * FROM events ORDER BY line_no`) };
}
const write = (name: string, data: string | Buffer) => {
  const p = path.join(t.dir, name);
  mkdirSync(path.dirname(p), { recursive: true });
  writeFileSync(p, data);
  return p;
};

const COMBINED = `192.0.2.10 - bob [01/Jan/2026:07:00:05 +0700] "GET /a/b.php?x=1&y=a+b%2Bc%20d HTTP/1.1" 200 512 "http://example.test/" "curl/8.4.0"`;
const COMMON = `198.51.100.1 - - [31/Dec/2025:23:59:59 +0000] "POST /c HTTP/1.0" 404 -`;

describe("access log parser", () => {
  it("parses combined, common and unparsed lines", async () => {
    const { ev } = await ingest(write("a.log", [COMBINED, COMMON, "garbage", ""].join("\n") + "\n"));
    const [a, b, c, d] = await ev();
    expect(a).toMatchObject({
      "event.dataset": "apache.access", "source.ip": "192.0.2.10", "user.name": "bob", "http.request.method": "GET",
      "url.path": "/a/b.php", "url.query": "x=1&y=a+b%2Bc%20d", "http.version": "1.1", "http.response.status_code": 200,
      "http.response.body.bytes": "512", "http.request.referrer": "http://example.test/", "user_agent.original": "curl/8.4.0",
    });
    expect(b).toMatchObject({
      "event.dataset": "apache.access", "http.request.method": "POST", "http.version": "1.0", "http.response.status_code": 404,
      "http.response.body.bytes": null, "user.name": null, "user_agent.original": null,
    });
    expect(c).toMatchObject({ "event.dataset": "apache.access.unparsed", message: "garbage", "source.ip": null, "@timestamp": null });
    expect(d).toMatchObject({ "event.dataset": "apache.access.unparsed", message: "" });
  });

  it("names the dataset after the web server: apache2 is apache, tomcat (common format) is tomcat", async () => {
    const one = async (logical: string) => {
      const { ev } = await ingest(write(logical.replace(/\//g, "_"), COMMON + "\n"), logical);
      const r = (await ev()).find((e: any) => e["url.path"] && e.file_id === "f");
      await rows(await incidentDb("t"), `DELETE FROM events`);
      return r;
    };
    expect(await one("/var/log/apache2/access.log")).toMatchObject({ "event.dataset": "apache.access", "http.response.status_code": 404 });
    expect(await one("/var/log/tomcat9/localhost_access_log.2026-01-01.txt")).toMatchObject({ "event.dataset": "tomcat.access", "source.ip": "198.51.100.1", "url.path": "/c" });
    expect(await one("/var/log/nginx/access.log")).toMatchObject({ "event.dataset": "nginx.access" });
  });

  it("converts @timestamp to UTC", async () => {
    await ingest(write("a.log", COMBINED + "\n" + COMMON + "\n"));
    const r = await rows<any>(
      await incidentDb("t"),
      `SELECT strftime("@timestamp" AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S') AS ts FROM events ORDER BY line_no`,
    );
    expect(r.map((x) => x.ts)).toEqual(["2026-01-01T00:00:05", "2025-12-31T23:59:59"]);
  });

  it("url.decoded decodes percent-escapes and plus-as-space, and survives bad escapes", async () => {
    const bad = COMBINED.replace("/a/b.php?x=1&y=a+b%2Bc%20d", "/z?q=%zz%");
    const { ev } = await ingest(write("a.log", COMBINED + "\n" + bad + "\n"));
    const [a, b] = await ev();
    expect(a["url.original"]).toBe("/a/b.php?x=1&y=a+b%2Bc%20d");
    expect(a["url.decoded"]).toBe("/a/b.php?x=1&y=a b+c d");
    expect(b["event.dataset"]).toBe("apache.access"); // line is kept and parsed even if decoding fails
    expect(b["url.original"]).toBe("/z?q=%zz%");
  });

  it("reads .gz natively", async () => {
    const { n, ev } = await ingest(write("a.log.gz", gzipSync(COMBINED + "\n" + COMMON + "\n")));
    expect(n).toBe(2);
    expect((await ev())[1]["http.response.status_code"]).toBe(404);
  });

  it("event ids are deterministic: sha1(acquisition|path|line_no)", async () => {
    const { ev } = await ingest(write("a.log", COMBINED + "\n"));
    const want = createHash("sha1").update("a|/var/log/httpd/x_access.log|1").digest("hex").slice(0, 32);
    expect((await ev())[0].id).toBe(want);
    expect(hid("a", "/var/log/httpd/x_access.log", 1)).toBe(want);
  });
});

describe("mod_log_config escapes", () => {
  const line = (req: string, ua = "curl/8.4.0", ref = "-") =>
    String.raw`192.0.2.10 - - [01/Jan/2026:07:00:05 +0700] "${req}" 200 5 "${ref}" "${ua}"`;
  const parse = async (...ls: string[]) => (await ingest(write("e.log", ls.join("\n") + "\n"))).ev();

  it("parses an escaped quote in the URL; url.original stays raw, url.decoded unescapes", async () => {
    const [e] = await parse(line(String.raw`GET /a.php?id=1\" OR \"1\"=\"1 HTTP/1.1`));
    expect(e["event.dataset"]).toBe("apache.access");
    expect(e["http.request.method"]).toBe("GET");
    expect(e["url.path"]).toBe("/a.php");
    expect(e["url.original"]).toBe(String.raw`/a.php?id=1\" OR \"1\"=\"1`);
    expect(e["url.decoded"]).toBe(`/a.php?id=1" OR "1"="1`);
    expect(e["http.version"]).toBe("1.1");
    expect(e["user_agent.original"]).toBe("curl/8.4.0");
  });

  it("parses a user agent and referrer containing escaped quotes", async () => {
    const [e] = await parse(line("GET / HTTP/1.1", String.raw`Mozilla \"quoted\" x`, String.raw`http://example.test/?q=\"`));
    expect(e["event.dataset"]).toBe("apache.access");
    expect(e["user_agent.original"]).toBe(String.raw`Mozilla \"quoted\" x`);
    expect(e["http.request.referrer"]).toBe(String.raw`http://example.test/?q=\"`);
  });

  it("handles escaped backslashes, \\xhh bytes and plus-as-space together", async () => {
    const [a, b] = await parse(line(String.raw`GET /a\\b?q=x+y\x41 HTTP/1.1`), line(String.raw`GET /caf\xc3\xa9\\x41 HTTP/1.1`));
    expect(a["event.dataset"]).toBe("apache.access");
    expect(a["url.decoded"]).toBe(String.raw`/a\b?q=x yA`);
    expect(b["url.decoded"]).toBe(String.raw`/café\x41`); // \\ is a literal backslash, so \\x41 is not a hex escape
  });

  it("keeps TLS garbage as a parsed event without crashing", async () => {
    const [e] = await parse(line(String.raw`\x16\x03\x01\x00\xa5\x01\x00\x00\xa1\x03\x03`));
    expect(e["event.dataset"]).toBe("apache.access");
    expect(e["http.request.method"]).toBeNull();
    expect(e["http.response.status_code"]).toBe(200);
  });

  it("handles a request that ends with an escaped backslash right before the closing quote", async () => {
    const [e, f] = await parse(line(String.raw`GET /x\\`), line("GET /y HTTP/1.1"));
    expect(e["event.dataset"]).toBe("apache.access");
    expect(e["url.original"]).toBe(String.raw`/x\\`);
    expect(e["url.decoded"]).toBe("/x\\");
    expect(e["http.response.status_code"]).toBe(200);
    expect(f["event.dataset"]).toBe("apache.access");
  });
});

describe("url.decoded fallback", () => {
  const l = (target: string) => `192.0.2.10 - - [01/Jan/2026:07:00:05 +0700] "GET ${target} HTTP/1.1" 200 5`;
  it("is never NULL when url.original is set: lone invalid byte, mixed valid+invalid, bad escapes", async () => {
    const { ev } = await ingest(write("d.log", [l("/x%a5"), l("/caf%c3%a9%a5"), l("/ok%c3%a9"), l("/z?q=%zz%"), l(String.raw`/x\xa5`)].join("\n") + "\n"));
    const e = await ev();
    expect(e.map((x) => x["url.decoded"])).toEqual(["/x¥", "/café¥", "/oké", "/z?q=%zz%", "/x¥"]);
    expect(e.every((x) => x["url.original"] === null || x["url.decoded"] !== null)).toBe(true);
  });
});

describe("line_no exactness", () => {
  // blanks, tabs, quotes, backslashes, multibyte chars and more than one stream chunk, plain and gz
  const build = () => {
    const L: string[] = [];
    for (let i = 1; i <= 120_000; i++) {
      L.push(
        i % 1000 === 0 ? "" : i % 777 === 0 ? `x\t"q" \\ é日本 ${i}` : i % 5000 === 1 ? `${COMBINED} ${i}` : `line ${i} ${"é".repeat(i % 7)}`,
      );
    }
    return L;
  };
  for (const gz of [false, true]) {
    it(`matches the source line number for every line (${gz ? "gz" : "plain"})`, async () => {
      const L = build();
      const buf = Buffer.from(L.join("\n") + "\n");
      const { n } = await ingest(write(gz ? "big.log.gz" : "big.log", gz ? gzipSync(buf) : buf));
      expect(n).toBe(L.length);
      const got = await rows<any>(await incidentDb("t"), `SELECT line_no, message FROM events ORDER BY line_no`);
      expect(got.length).toBe(L.length);
      let bad = 0;
      got.forEach((r, i) => {
        if (r.line_no !== i + 1 || r.message !== L[i]) bad++;
      });
      expect(bad).toBe(0);
    });
  }

  it("keeps lines with invalid UTF-8 and strips CRLF", async () => {
    const raw = Buffer.concat([Buffer.from("ok1\r\nbad "), Buffer.from([0xff, 0xfe]), Buffer.from(" bytes\r\n\r\nok4")]);
    const { n, ev } = await ingest(write("b.log", raw));
    expect(n).toBe(4);
    const e = await ev();
    expect(e.map((x) => x.line_no)).toEqual([1, 2, 3, 4]);
    expect([e[0].message, e[2].message, e[3].message]).toEqual(["ok1", "", "ok4"]);
  });
});

describe("rotation dedupe", () => {
  it("keeps the plain file when plain and .gz both exist", () => {
    const p = ["/var/log/httpd/a_access.log-20230702", "/var/log/httpd/a_access.log-20230702.gz", "/var/log/httpd/a_access.log-20230701.gz"];
    expect(dedupeRotations(p)).toEqual({ keep: [p[0], p[2]], skipped: [p[1]] });
  });
  it("detects access logs by path", () => {
    expect(isAccessLogPath("/var/log/httpd/ssl_access_log-2023.gz")).toBe(true);
    expect(isAccessLogPath("/var/log/nginx/site/access.log.1")).toBe(true);
    expect(isAccessLogPath("/etc/httpd/logs/x_access.log")).toBe(true);
    expect(isAccessLogPath("/var/log/apache2/other_vhosts_access.log.2.gz")).toBe(true);
    expect(isAccessLogPath("/var/log/tomcat/localhost_access_log.2026-01-01.txt")).toBe(true);
    expect(isAccessLogPath("/var/log/tomcat9/localhost_access_log.2026-01-01.txt")).toBe(true);
    expect(isAccessLogPath("/var/log/virtualmin/example.test_access_log-20260101.gz")).toBe(true);
    expect(isAccessLogPath("/var/log/virtualmin/.example.test_access_log.swp")).toBe(false);
    expect(isAccessLogPath("/var/log/tomcat/catalina.2026-01-01.log")).toBe(false);
    expect(isAccessLogPath("/var/log/httpd/error_log")).toBe(false);
    expect(isAccessLogPath("/var/log/messages")).toBe(false);
    expect(isAccessLogPath("/tmp/access.log")).toBe(false);
    expect(isAccessLogPath("/var/log/httpd/access.log.tar")).toBe(false);
  });
});
