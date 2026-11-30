// F-18 stage 10: the agent-facing remediation routes are split by subject
// (result/rollback/retry, verify, offline bundles) and mounted here in the
// original registration order. The public surface is re-exported unchanged.
import { Router } from 'express';
import { resultRouter } from './agent-result-routes.js';
import { verifyRouter } from './agent-verify-routes.js';
import { offlineRouter } from './agent-offline-routes.js';

export const agentRouter = Router();
agentRouter.use('/', resultRouter);
agentRouter.use('/', verifyRouter);
agentRouter.use('/', offlineRouter);

export { resultRouter } from './agent-result-routes.js';
export { verifyRouter } from './agent-verify-routes.js';
export { offlineRouter, offlinePkgRouter, mirroredBundleOnDisk, reserveResolvedOfflineBundle, isLocateVersionFailure } from './agent-offline-routes.js';
export type { OfflineBundleReservation } from './agent-offline-routes.js';
