import { expect, it } from "vitest";
import { buildApp } from "../src/server.js";
import { useTmp } from "./helpers.js";

useTmp();
it("GET /api/health", async () => {
  const app = buildApp();
  expect((await app.inject({ url: "/api/health" })).json()).toEqual({ ok: true });
  await app.close();
});
