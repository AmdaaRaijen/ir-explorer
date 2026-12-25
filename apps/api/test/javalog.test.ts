import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { incidentDb, rows } from "../src/db.js";
import { idle } from "../src/import.js";
import { enrichLogbackBody, sniffJavaLog } from "../src/javalog.js";
import { buildApp } from "../src/server.js";
import { useTmp } from "./helpers.js";

const t = useTmp();

describe("Java Logback & bracketed app log parsers", () => {
  it("extracts real client IP from X-Real-IP, proxy_ip, method, path, responseCode, and exceptions", () => {
    const req = enrichLogbackBody(
      `REQUEST : {"IP":"10.0.0.1","URL":"/API","PATH":"/API","METHOD":"POST","HEADERS":"{\\"Host\\":\\"api.example.test\\",\\"X-Real-IP\\":\\"203.0.113.44\\",\\"user-agent\\":\\"TestClient/1.0\\",\\"reqid\\":\\"0004\\"}"}`,
      "info",
    );
    expect(req).toMatchObject({
      action: "request",
      ip: "203.0.113.44",
      host: "api.example.test",
      method: "POST",
      urlPath: "/API",
      ua: "TestClient/1.0",
      extra: { reqid: "0004", proxy_ip: "10.0.0.1" },
    });

    const resp = enrichLogbackBody(`IP : 10.0.0.1; RESP : {"responseCode":"00","responseDescription":"OK"}`, "info");
    expect(resp).toMatchObject({ action: "response", ip: "10.0.0.1", outcome: "success", extra: { response_code: "00", response_description: "OK" } });

    const ex = enrichLogbackBody(`IP : 10.0.0.1; Excep : java.lang.NullPointerException`, "info");
    expect(ex).toMatchObject({ action: "exception", level: "error", ip: "10.0.0.1", errMsg: "java.lang.NullPointerException" });
  });

  it("sniffs and imports multiline Java Logback (app + SQL) and bracketed app logs end to end", async () => {
    const root = path.join(t.dir, "APP01_logs");
    mkdirSync(root, { recursive: true });

    const appLog = path.join(root, "app.2026-12-23.log");
    writeFileSync(
      appLog,
      [
        `2026-12-23 00:00:54.850 [nioEventLoopGroup-3-1] INFO  com.example.svc - REQUEST : {"IP":"10.0.0.1","URL":"/API","PATH":"/API","METHOD":"POST","HEADERS":"{\\"Host\\":\\"api.example.test\\",\\"X-Real-IP\\":\\"198.51.100.77\\"}"}`,
        `2026-12-23 00:00:54.869 [nioEventLoopGroup-3-1] INFO  com.example.svc - REQ dec : {"MERCHANT_ID":"M001","OUTLET_ID":"O001","TYPE":"2"}||M001||2026-12-23 00:00:54`,
        `2026-12-23 00:00:54.923 [nioEventLoopGroup-3-1] INFO  com.example.svc - IP : 10.0.0.1; RESP : {"responseCode":"00","responseDescription":"OK"}`,
      ].join("\n") + "\n",
    );

    const dbLog = path.join(root, "db.2026-12-23.log");
    writeFileSync(
      dbLog,
      [
        `2026-12-23 00:00:54.888 [nioEventLoopGroup-3-1] INFO  com.example.svc.db - SQL : SELECT *`,
        `FROM DEMO_TABLE`,
        `WHERE ID = '1'`,
        `2026-12-23 00:01:00.000 [nioEventLoopGroup-3-1] INFO  com.example.svc.db - SQL : SELECT 2 FROM DUAL`,
      ].join("\n") + "\n",
    );

    const regLog = path.join(root, "REGSERVICE_2026-12-23.log");
    writeFileSync(
      regLog,
      [
        `[2026-12-23 00:01:19] START register`,
        `[2026-12-23 00:01:19] RESPONSE: {"responseCode":"15","responseDescription":"Validation failed","data":{"MERCHANT_ID":"M002"}}`,
      ].join("\n") + "\n",
    );

    expect(await sniffJavaLog(appLog)).toBe("logback");
    expect(await sniffJavaLog(dbLog)).toBe("logback");
    expect(await sniffJavaLog(regLog)).toBe("bracket_app");

    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "JavaTest" } });
    const imp = await app.inject({ method: "POST", url: "/api/incidents/javatest/import", payload: { path: root, as: "APP01_logs" } });
    expect(imp.statusCode).toBe(202);
    await idle("javatest");

    const inc = await incidentDb("javatest");
    const ds = await rows<{ d: string; n: string }>(inc, `SELECT "event.dataset" AS d, count(*) AS n FROM events GROUP BY 1 ORDER BY 1`);
    expect(ds).toEqual([
      { d: "app.log", n: "2" },
      { d: "java.logback", n: "5" },
    ]);

    const sqlRows = await rows<{ act: string; msg: string }>(inc, `SELECT "event.action" AS act, message AS msg FROM events WHERE "event.action" = 'sql' ORDER BY line_no`);
    expect(sqlRows).toHaveLength(2);
    expect(sqlRows[0].msg).toContain("FROM DEMO_TABLE");

    const regRows = await rows<{ svc: string; user: string; out: string }>(inc, `SELECT "service.name" AS svc, "user.name" AS user, "event.outcome" AS out FROM events WHERE "event.dataset" = 'app.log' AND "event.outcome" IS NOT NULL`);
    expect(regRows).toEqual([{ svc: "REGSERVICE", user: "M002", out: "failure" }]);

    await app.close();
  });
});
