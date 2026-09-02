import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    exclude: [
      "frontend/tests/e2e.spec.ts",
      "node_modules/**",
      ".git/**",
      "**/e2e.playwright/**",
      // never run compiled output — src/ is the source of truth (cwd-independent globs)
      "**/dist/**",
      "**/.next/**",
      "**/coverage/**",
    ],
    include: ["**/*.{test,spec}.?(c|m)[jt]s?(x)"],
  },
});
