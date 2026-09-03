// ESLint flat config for Next.js 16 (replaces removed `next lint`).
import { defineConfig, globalIgnores } from "eslint/config";
import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";

export default defineConfig([
  ...nextVitals,
  ...nextTs,
  {
    // The codebase uses `any` pervasively for API payloads by design;
    // the old `next lint` never enforced this. Warn, don't fail.
    // React Compiler rules are off: we don't compile with React Compiler,
    // and fetch-then-setState effects are correct classic React.
    rules: {
      "@typescript-eslint/no-explicit-any": "warn",
      "react-hooks/set-state-in-effect": "off",
      "react-hooks/purity": "off",
      "react-hooks/immutability": "off",
      "react-hooks/static-components": "off",
    },
  },
  globalIgnores([".next/**", "out/**", "build/**", "next-env.d.ts", "node_modules/**", "coverage/**"]),
]);
