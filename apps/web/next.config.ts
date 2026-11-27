import type { NextConfig } from "next";

const config: NextConfig = {
  // separate build output so `next build` / a second server never touches a running `next dev` (.next)
  distDir: process.env.NEXT_DIST_DIR || ".next",
  transpilePackages: ["@ir/shared"], // shared exports runtime decode helpers as TS source
  agentRules: false, // stop next dev from writing AGENTS.md
  // evaluated at build time: set API_URL before `next build` (see apps/web/Dockerfile)
  // fallback: route handlers (the streaming upload proxy in app/api/incidents/[id]/uploads) win over the generic proxy
  rewrites: async () => ({ beforeFiles: [], afterFiles: [], fallback: [{ source: "/api/:path*", destination: `${process.env.API_URL ?? "http://localhost:4000"}/api/:path*` }] }),
};

export default config;
