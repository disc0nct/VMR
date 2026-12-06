/**
 * THE MOUNT MANIFEST — identity-checked, not path-parsed from source.
 *
 * Express 4 keeps a mounted router's string path nowhere on the layer after
 * registration (`Layer.path` is only assigned during dispatch), so a walker can
 * recover it from the layer's compiled RegExp. That is fine for the literal
 * mounts this app uses, but a recovered path on its own would let a renamed or
 * duplicated mount slip through: `/api/v1/devices` could be remounted at
 * `/api/v1/foo` and every route would still be documented, under the wrong
 * prefix, with no failure.
 *
 * So every mount is declared here WITH ITS ROUTER OBJECT, and discovery
 * requires the live layer's `handle` to be that exact function. A new mount, a
 * moved mount, or a second mount of the same router throws until it is added
 * here. The path recorded in the spec is the one discovered from the live
 * layer; the manifest entry proves it is the mount we meant.
 *
 * This module is imported by scripts/tests only. Nothing in `src/` imports it,
 * so it has no production runtime cost.
 */
import type { Router } from 'express';

import { authRouter, enrollRouter } from '../../src/modules/auth/routes.js';
import { inventoryRouter } from '../../src/modules/inventory/routes.js';
import { deviceManagementRouter } from '../../src/modules/inventory/device-management.js';
import { vulnRouter } from '../../src/modules/vuln/routes.js';
import { lifecycleRouter } from '../../src/modules/lifecycle/routes.js';
import { remediationRouter, offlinePkgRouter } from '../../src/modules/remediation/routes.js';
import { taskRouter } from '../../src/modules/remediation/task-routes.js';
import { agentRouter as remediationAgentRouter } from '../../src/modules/remediation/agent-routes.js';
import { resultRouter } from '../../src/modules/remediation/agent-result-routes.js';
import { verifyRouter } from '../../src/modules/remediation/agent-verify-routes.js';
import { offlineRouter } from '../../src/modules/remediation/agent-offline-routes.js';
import { policyRouter } from '../../src/modules/policy/routes.js';
import { scanRouter } from '../../src/modules/scan/routes.js';
import { reportRouter } from '../../src/modules/report/routes.js';
import { auditRouter } from '../../src/modules/audit/routes.js';
import { integrationRouter } from '../../src/modules/integration/routes.js';
import { ticketingRouter } from '../../src/modules/integration/ticketing-routes.js';
import { intelRouter } from '../../src/modules/intel/routes.js';
import { agentRouter } from '../../src/modules/agent/routes.js';
import { estRouter } from '../../src/modules/agent/est.js';
import { installerRouter } from '../../src/modules/agent/installer.js';
import { bootstrapRouter } from '../../src/modules/agent/bootstrap.js';
import { msuRouter } from '../../src/modules/agent/msu.js';
import { trivyRouter } from '../../src/modules/agent/trivy-mirror.js';
import { postureRouter as postureMirrorRouter } from '../../src/modules/agent/posture-mirror.js';
import { managerRouter } from '../../src/modules/agent/manager-mirror.js';
import { packageRouter } from '../../src/modules/agent/package-mirror.js';
import { resultKeyRouter } from '../../src/modules/agent/result-key.js';
import { postureRouter } from '../../src/modules/posture/routes.js';
import { usersRouter } from '../../src/modules/users/routes.js';
import { settingsRouter } from '../../src/modules/settings/routes.js';
import { metricsRouter, statusRouter } from '../../src/modules/status/routes.js';
import { aiRouter } from '../../src/modules/ai/routes.js';

export interface TopLevelMount {
  /** Exact mount string passed to app.use, as main.ts declares it. */
  path: string;
  router: Router;
  /** Repository-relative module that owns the router, for diagnostics. */
  module: string;
}

export interface NestedMount {
  /** The router whose stack contains this mount. */
  parent: Router;
  /** Exact mount string passed to parent.use. */
  path: string;
  /** The mounted router; identity is the check. */
  child: Router;
  module: string;
}

/**
 * main.ts mounts, in its own order. Two entries intentionally share a router:
 * `inventoryRouter` is the agent-compatibility alias at /agents, and the
 * remediation router owns both the console and agent sub-routers.
 */
export const TOP_LEVEL_MOUNTS: readonly TopLevelMount[] = [
  { path: '/metrics', router: metricsRouter, module: 'src/modules/status/routes.ts' },
  { path: '/api/v1/auth', router: authRouter, module: 'src/modules/auth/routes.ts' },
  { path: '/api/v1/devices', router: inventoryRouter, module: 'src/modules/inventory/routes.ts' },
  { path: '/api/v1/findings', router: vulnRouter, module: 'src/modules/vuln/routes.ts' },
  { path: '/api/v1/lifecycle', router: lifecycleRouter, module: 'src/modules/lifecycle/routes.ts' },
  { path: '/api/v1/remediations', router: remediationRouter, module: 'src/modules/remediation/routes.ts' },
  { path: '/api/v1/policies', router: policyRouter, module: 'src/modules/policy/routes.ts' },
  { path: '/api/v1/scans', router: scanRouter, module: 'src/modules/scan/routes.ts' },
  { path: '/api/v1/reports', router: reportRouter, module: 'src/modules/report/routes.ts' },
  { path: '/api/v1/audit', router: auditRouter, module: 'src/modules/audit/routes.ts' },
  { path: '/api/v1/integrations', router: integrationRouter, module: 'src/modules/integration/routes.ts' },
  { path: '/api/v1/intel', router: intelRouter, module: 'src/modules/intel/routes.ts' },
  { path: '/api/v1/agent/offline-pkg', router: offlinePkgRouter, module: 'src/modules/remediation/routes.ts' },
  { path: '/api/v1/agent', router: agentRouter, module: 'src/modules/agent/routes.ts' },
  { path: '/api/v1/agent/est', router: estRouter, module: 'src/modules/agent/est.ts' },
  { path: '/api/v1/posture', router: postureRouter, module: 'src/modules/posture/routes.ts' },
  { path: '/api/v1/users', router: usersRouter, module: 'src/modules/users/routes.ts' },
  { path: '/api/v1/settings', router: settingsRouter, module: 'src/modules/settings/routes.ts' },
  { path: '/api/v1/status', router: statusRouter, module: 'src/modules/status/routes.ts' },
  { path: '/api/v1/ai', router: aiRouter, module: 'src/modules/ai/routes.ts' },
  { path: '/api/v1/agents', router: inventoryRouter, module: 'src/modules/inventory/routes.ts' },
  { path: '/api/v1/enroll', router: enrollRouter, module: 'src/modules/auth/routes.ts' },
];

/**
 * Nested mounts. Identity is (parent router, child router); the path is
 * asserted against the live layer so a moved child fails here instead of being
 * silently re-prefixed in the document.
 */
export const NESTED_MOUNTS: readonly NestedMount[] = [
  { parent: inventoryRouter, path: '/', child: deviceManagementRouter, module: 'src/modules/inventory/device-management.ts' },
  { parent: remediationRouter, path: '/', child: taskRouter, module: 'src/modules/remediation/task-routes.ts' },
  { parent: remediationRouter, path: '/', child: remediationAgentRouter, module: 'src/modules/remediation/agent-routes.ts' },
  { parent: remediationAgentRouter, path: '/', child: resultRouter, module: 'src/modules/remediation/agent-result-routes.ts' },
  { parent: remediationAgentRouter, path: '/', child: verifyRouter, module: 'src/modules/remediation/agent-verify-routes.ts' },
  { parent: remediationAgentRouter, path: '/', child: offlineRouter, module: 'src/modules/remediation/agent-offline-routes.ts' },
  { parent: integrationRouter, path: '/ticketing', child: ticketingRouter, module: 'src/modules/integration/ticketing-routes.ts' },
  // The agent surface is split into one router per concern (F-18 split); each
  // is mounted at '/' on the agent router, so identity — not the mount path —
  // is what distinguishes them.
  { parent: agentRouter, path: '/', child: installerRouter, module: 'src/modules/agent/installer.ts' },
  { parent: agentRouter, path: '/', child: bootstrapRouter, module: 'src/modules/agent/bootstrap.ts' },
  { parent: agentRouter, path: '/', child: msuRouter, module: 'src/modules/agent/msu.ts' },
  { parent: agentRouter, path: '/', child: trivyRouter, module: 'src/modules/agent/trivy-mirror.ts' },
  { parent: agentRouter, path: '/', child: postureMirrorRouter, module: 'src/modules/agent/posture-mirror.ts' },
  { parent: agentRouter, path: '/', child: managerRouter, module: 'src/modules/agent/manager-mirror.ts' },
  { parent: agentRouter, path: '/', child: packageRouter, module: 'src/modules/agent/package-mirror.ts' },
  { parent: agentRouter, path: '/', child: resultKeyRouter, module: 'src/modules/agent/result-key.ts' },
];

/**
 * Routes registered directly on `app` (not through a router). Keeping this
 * list explicit means a new app-level route cannot enter the document without
 * a reviewer seeing it here; it is not a path parser.
 */
export const APP_LEVEL_ROUTES: readonly { method: string; path: string }[] = [
  { method: 'get', path: '/health' },
  { method: 'get', path: '/api/v1/health' },
];

/** The CORS preflight catch-all is the one registered layer deliberately not documented. */
export const EXCLUDED_APP_ROUTES: readonly { method: string; path: string; reason: string }[] = [
  { method: 'options', path: '*', reason: 'app.options("*", cors(...)) is the browser preflight handler, not an API operation' },
];
