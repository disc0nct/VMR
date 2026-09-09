// Test seam: vitest cannot import modules/inventory/routes.ts without the
// express app mounting; these are the PURE helpers re-exported from the
// module (single source of truth in routes.ts — this file only exists so
// unit tests can import them without the app-side effects).
export { evaluateHotfixCoverage, mergeReboot } from './routes.js';
