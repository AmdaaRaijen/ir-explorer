import type { NextConfig } from "next";

const config: NextConfig = {
  transpilePackages: ["@ir/shared"], // shared exports runtime decode helpers as TS source
  agentRules: false, // stop next dev from writing AGENTS.md
  // evaluated at build time: set API_URL before `next build` (see apps/web/Dockerfile)
  rewrites: async () => [{ source: "/api/:path*", destination: `${process.env.API_URL ?? "http://localhost:4000"}/api/:path*` }],
};

export default config;
