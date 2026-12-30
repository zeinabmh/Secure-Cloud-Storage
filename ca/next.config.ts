import path from "node:path";
import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // The rules in the parent folder's AGENTS.md already apply here.
  agentRules: false,
  // The parent folder has its own lockfile, so Next.js could pick it as the root.
  turbopack: { root: path.resolve(__dirname) },
};

export default nextConfig;
