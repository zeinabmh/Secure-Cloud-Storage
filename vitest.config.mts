import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // Explicitly pinned to "node" (vitest's default) so that if a jsdom
    // dependency is ever added later (e.g. for component tests), it can't
    // silently swap in a different, possibly less complete, Web Crypto
    // implementation for these crypto tests.
    environment: "node",
    include: ["tests/**/*.test.ts"],
  },
});
