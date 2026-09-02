import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    exclude: [
      "frontend/tests/e2e.spec.ts",
      "node_modules/**",
      ".git/**",
      "**/e2e.playwright/**",
    ],
    include: ["**/*.{test,spec}.?(c|m)[jt]s?(x)"],
  },
});
