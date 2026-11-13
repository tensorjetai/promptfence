import { defineConfig } from "vitest/config";
import { fileURLToPath } from "node:url";

export default defineConfig({
  resolve: {
    alias: {
      "@promptfence/scanner": fileURLToPath(new URL("./packages/scanner/src/index.ts", import.meta.url)),
      "@promptfence/shared": fileURLToPath(new URL("./packages/shared/src/index.ts", import.meta.url))
    }
  },
  test: {
    include: ["packages/*/src/**/*.test.ts"],
    coverage: {
      reporter: ["text", "json-summary"]
    }
  }
});
