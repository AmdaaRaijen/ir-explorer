import { defineConfig } from "vitest/config";

export default defineConfig({ test: { projects: ["apps/api"] } }); // web/shared have no tests yet; add their dirs when they do
