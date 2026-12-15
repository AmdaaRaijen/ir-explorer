import { afterEach, describe, expect, it, vi } from "vitest";
import { idle } from "../src/import.js";
import { buildApp } from "../src/server.js";
import { FIXTURE, useTmp } from "./helpers.js";

useTmp();
afterEach(() => { vi.unstubAllGlobals(); });

async function setup() {
  const app = buildApp();
  await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "AgentCase" } });
  await app.inject({ method: "POST", url: "/api/incidents/agentcase/import", payload: { path: FIXTURE } });
  await idle("agentcase");
  return app;
}

const parseNdjson = (body: string) => body.trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));

describe("AI agent config & runs", () => {
  it("stores config in DB, masks API key, validates input, and blocks run without key", async () => {
    const app = await setup();

    expect((await app.inject({ url: "/api/agent/config" })).json()).toMatchObject({ provider: "openai", configured: false, key_hint: null });

    // running without API key fails with 400
    expect((await app.inject({ method: "POST", url: "/api/incidents/agentcase/agent/run", payload: { mode: "summary" } })).statusCode).toBe(400);

    // save config
    const put = await app.inject({
      method: "PUT",
      url: "/api/agent/config",
      payload: { provider: "openai", model: "gpt-4.1", base_url: "https://example.test/v1/", api_key: "sk-secret-key-9876" },
    });
    expect(put.statusCode).toBe(200);
    expect(put.json()).toEqual({ provider: "openai", model: "gpt-4.1", base_url: "https://example.test/v1", configured: true, key_hint: "sk-s••••9876" });
    expect(JSON.stringify(put.json())).not.toContain("sk-secret-key-9876");

    // updating model without api_key preserves existing key
    const upd = await app.inject({ method: "PUT", url: "/api/agent/config", payload: { provider: "gemini", model: "gemini-2.5-flash" } });
    expect(upd.statusCode).toBe(200);
    expect(upd.json()).toMatchObject({ provider: "gemini", model: "gemini-2.5-flash", configured: true, key_hint: "sk-s••••9876" });

    // invalid config rejected
    expect((await app.inject({ method: "PUT", url: "/api/agent/config", payload: { provider: "invalid" } })).statusCode).toBe(400);
    expect((await app.inject({ method: "PUT", url: "/api/agent/config", payload: { base_url: "ftp://bad" } })).statusCode).toBe(400);

    // run validation
    expect((await app.inject({ method: "POST", url: "/api/incidents/nope/agent/run", payload: { mode: "summary" } })).statusCode).toBe(404);
    expect((await app.inject({ method: "POST", url: "/api/incidents/agentcase/agent/run", payload: { mode: "ip", ip: "" } })).statusCode).toBe(400);
    expect((await app.inject({ method: "POST", url: "/api/incidents/agentcase/agent/run", payload: { mode: "chat", question: "   " } })).statusCode).toBe(400);

    // clear key
    const cleared = await app.inject({ method: "PUT", url: "/api/agent/config", payload: { clear_key: true } });
    expect(cleared.json()).toMatchObject({ configured: false, key_hint: null });
    await app.close();
  });

  it("executes OpenAI tool-calling loop, wraps evidence, creates saved searches, and stores run history", async () => {
    const app = await setup();
    await app.inject({ method: "PUT", url: "/api/agent/config", payload: { provider: "openai", model: "gpt-4o-mini", api_key: "sk-test-1234567890" } });

    const seenRequests: any[] = [];
    const fetchMock = vi.fn(async (_url: string, init?: RequestInit) => {
      const reqBody = JSON.parse(String(init?.body ?? "{}"));
      seenRequests.push(reqBody);
      if (seenRequests.length === 1) {
        return new Response(JSON.stringify({
          choices: [{
            message: {
              content: null,
              tool_calls: [
                { id: "c1", type: "function", function: { name: "list_hosts", arguments: JSON.stringify({ incident: "agentcase" }) } },
                { id: "c2", type: "function", function: { name: "create_saved_query", arguments: JSON.stringify({ incident: "agentcase", name: "IP 203.0.113.5 Activity", query: 'source.ip:"203.0.113.5"', all: true, sort: "asc" }) } },
              ],
            },
          }],
        }), { status: 200, headers: { "content-type": "application/json" } });
      }
      return new Response(JSON.stringify({
        choices: [{ message: { content: "# Hasil Investigasi IP 203.0.113.5\n\nDitemukan aktivitas mencurigakan." } }],
      }), { status: 200, headers: { "content-type": "application/json" } });
    });
    vi.stubGlobal("fetch", fetchMock);

    const r = await app.inject({ method: "POST", url: "/api/incidents/agentcase/agent/run", payload: { mode: "ip", ip: "203.0.113.5" } });
    expect(r.statusCode).toBe(200);
    const events = parseNdjson(r.body);
    const steps = events.filter((e) => e.type === "step");
    const done = events.find((e) => e.type === "done");
    expect(steps).toHaveLength(2);
    expect(steps.map((s) => s.step.tool)).toEqual(["list_hosts", "create_saved_query"]);
    expect(steps.every((s) => s.step.ok)).toBe(true);
    expect(done.run.markdown).toContain("203.0.113.5");
    expect(done.run.saved_query_ids).toHaveLength(1);

    // verify evidence sent back to LLM is wrapped in <untrusted-evidence>
    const toolMsgs = seenRequests[1].messages.filter((m: any) => m.role === "tool");
    expect(toolMsgs[0].content).toContain('<untrusted-evidence tool="list_hosts">');

    // verify saved query exists in Discover queries API
    const queries = (await app.inject({ url: "/api/incidents/agentcase/queries" })).json();
    expect(queries.map((q: any) => q.id)).toContain(done.run.saved_query_ids[0]);

    // verify run history list & delete
    const runs = (await app.inject({ url: "/api/incidents/agentcase/agent/runs" })).json();
    expect(runs).toHaveLength(1);
    expect(runs[0].id).toBe(done.run.id);
    expect((await app.inject({ method: "DELETE", url: `/api/incidents/agentcase/agent/runs/${done.run.id}` })).statusCode).toBe(200);
    expect((await app.inject({ url: "/api/incidents/agentcase/agent/runs" })).json()).toEqual([]);

    await app.close();
  });

  it("supports Anthropic and Gemini tool-calling formats", async () => {
    const app = await setup();

    // Anthropic
    await app.inject({ method: "PUT", url: "/api/agent/config", payload: { provider: "anthropic", model: "claude-sonnet-4-20250514", api_key: "sk-ant-1234567890" } });
    let callIdx = 0;
    vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
      callIdx++;
      expect(url).toContain("/v1/messages");
      expect((init?.headers as any)["x-api-key"]).toBe("sk-ant-1234567890");
      if (callIdx === 1) {
        return new Response(JSON.stringify({ content: [{ type: "tool_use", id: "tu_1", name: "list_attackers", input: { incident: "agentcase" } }] }), { status: 200 });
      }
      return new Response(JSON.stringify({ content: [{ type: "text", text: "## Ringkasan Serangan\nSelesai via Claude." }] }), { status: 200 });
    }));
    const ra = await app.inject({ method: "POST", url: "/api/incidents/agentcase/agent/run", payload: { mode: "summary" } });
    expect(parseNdjson(ra.body).find((e) => e.type === "done").run.markdown).toContain("Claude");

    // Gemini
    await app.inject({ method: "PUT", url: "/api/agent/config", payload: { provider: "gemini", model: "models/gemini-2.5-flash", api_key: "AIza-test-1234567890" } });
    callIdx = 0;
    vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
      callIdx++;
      expect(url).toContain("/v1beta/models/gemini-2.5-flash:generateContent");
      expect((init?.headers as any)["x-goog-api-key"]).toBe("AIza-test-1234567890");
      if (callIdx === 1) {
        return new Response(JSON.stringify({ candidates: [{ content: { parts: [{ functionCall: { name: "list_vhosts", args: { incident: "agentcase" } } }] } }] }), { status: 200 });
      }
      return new Response(JSON.stringify({ candidates: [{ content: { parts: [{ text: "## 1. EXECUTIVE SUMMARY\nSelesai via Gemini." }] } }] }), { status: 200 });
    }));
    const rg = await app.inject({ method: "POST", url: "/api/incidents/agentcase/agent/run", payload: { mode: "full" } });
    expect(parseNdjson(rg.body).find((e) => e.type === "done").run.markdown).toContain("EXECUTIVE SUMMARY");

    await app.close();
  });
});
