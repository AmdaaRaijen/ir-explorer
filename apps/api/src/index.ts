import { failInterruptedAgentRuns } from "./agent.js";
import { failInterruptedJobs } from "./import.js";
import { buildApp } from "./server.js";

await failInterruptedJobs();
await failInterruptedAgentRuns();
const app = buildApp();
const shutdown = () => { void app.close().finally(() => process.exit(0)); };
process.once("SIGINT", shutdown);
process.once("SIGTERM", shutdown);
await app.listen({ port: Number(process.env.API_PORT ?? 4000), host: process.env.HOST ?? "0.0.0.0" });
