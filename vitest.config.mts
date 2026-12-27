import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

const rootDir = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  resolve: {
    // Mirrors tsconfig.json's "@/*" -> "./src/*" path alias — Next.js
    // resolves that one itself, but Vitest needs its own copy.
    alias: {
      "@": path.resolve(rootDir, "src"),
    },
  },
  test: {
    // Explicitly pinned to "node" (vitest's default) so that if a jsdom
    // dependency is ever added later (e.g. for component tests), it can't
    // silently swap in a different, possibly less complete, Web Crypto
    // implementation for these crypto tests.
    environment: "node",
    include: ["tests/**/*.test.ts"],
  },
});
