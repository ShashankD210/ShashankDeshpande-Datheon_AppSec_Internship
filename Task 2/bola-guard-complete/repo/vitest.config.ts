import { defineConfig } from "vitest/config";
import path from "node:path";

// Unit tests (fast, no Docker). Integration tests: see vitest.integration.config.ts.
export default defineConfig({
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "."),
      "server-only": path.resolve(__dirname, "tests/stubs/server-only.ts"),
    },
  },
  test: {
    environment: "node",
    include: ["**/*.test.ts"],
    exclude: ["node_modules", ".next", "tests/integration/**"],
  },
});
