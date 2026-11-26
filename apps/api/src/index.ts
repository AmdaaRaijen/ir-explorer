import { failInterruptedJobs } from "./import.js";
import { buildApp } from "./server.js";

await failInterruptedJobs();
const app = buildApp();
await app.listen({ port: Number(process.env.API_PORT ?? 4000), host: process.env.HOST ?? "0.0.0.0" });
