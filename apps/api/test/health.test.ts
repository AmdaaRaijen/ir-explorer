import { expect, it } from "vitest";
import { buildApp } from "../src/server.js";

it("GET /api/health", async () => {
  const app = buildApp();
  expect((await app.inject({ url: "/api/health" })).json()).toEqual({ ok: true });
  await app.close();
});
