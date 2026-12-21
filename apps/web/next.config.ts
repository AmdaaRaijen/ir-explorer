import type { NextConfig } from "next";
import { existsSync } from "node:fs";
import path from "node:path";

// Next only reads apps/web/.env*; the repo-root .env holds ALLOWED_DEV_ORIGINS (existing env vars win)
const rootEnv = path.join(process.cwd(), "../../.env");
if (existsSync(rootEnv)) process.loadEnvFile(rootEnv);

const config: NextConfig = {
  // hosts (comma-separated) allowed to load `next dev` resources when the app is opened by IP, e.g. over a VPN
  allowedDevOrigins: process.env.ALLOWED_DEV_ORIGINS?.split(",").map((h) => h.trim()).filter(Boolean),
  // separate build output so `next build` / a second server never touches a running `next dev` (.next)
  distDir: process.env.NEXT_DIST_DIR || ".next",
  transpilePackages: ["@ir/shared"], // shared exports runtime decode helpers as TS source
  agentRules: false, // stop next dev from writing AGENTS.md
  experimental: { proxyTimeout: 300_000 }, // allow slow exports / large-incident queries past Next's 30s default
  // evaluated at build time: set API_URL before `next build` (see apps/web/Dockerfile)
  // fallback: route handlers (the streaming upload proxy in app/api/incidents/[id]/uploads) win over the generic proxy
  rewrites: async () => ({ beforeFiles: [], afterFiles: [], fallback: [{ source: "/api/:path*", destination: `${process.env.API_URL ?? "http://localhost:4000"}/api/:path*` }] }),
};

export default config;
