// F-18/backend-splits: posture route registrations stay HERE, in their original
// order, URLs and methods. Handler bodies live in focused modules and the
// public surface is re-exported below for every existing import.
import { Router } from 'express';
import { asyncHandler } from '../../middleware/async-handler.js';
import { requestPostureAudit } from './audit-request.js';
import {
  listDeviceRemediations,
  listPostureRemediations,
  proposePostureRemediation,
  approvePostureRemediation,
  rejectPostureRemediation,
} from './remediation-routes.js';
import {
  postureCatalog,
  listPostureFindings,
  listDevicePostureHistory,
  listUncataloguedChecks,
} from './query-routes.js';

export const postureRouter = Router();

// --- 1. Audit requests ---------------------------------------------------
postureRouter.post('/devices/:id/audit-request', asyncHandler(requestPostureAudit));

// --- 2. Posture remediations ---------------------------------------------
postureRouter.get('/devices/:id/remediations', asyncHandler(listDeviceRemediations));

postureRouter.get('/remediations', asyncHandler(listPostureRemediations));

postureRouter.post('/devices/:id/remediations', asyncHandler(proposePostureRemediation));

postureRouter.post('/remediations/:id/approve', asyncHandler(approvePostureRemediation));

postureRouter.post('/remediations/:id/reject', asyncHandler(rejectPostureRemediation));

// Catalog listing for the UI (which findings offer a Remediate button).
postureRouter.get('/catalog', postureCatalog);

// Fleet-wide posture page feed: the LATEST audit per device.
postureRouter.get('/findings', asyncHandler(listPostureFindings));

postureRouter.get('/devices/:id/history', asyncHandler(listDevicePostureHistory));

postureRouter.get('/uncatalogued-top', asyncHandler(listUncataloguedChecks));

// Compatibility surface: these names were exported by this file before the
// split and are imported from here by workers and tests. Each is a live
// re-export of the implementation, never a second copy.
export { completeRunningRequests, collectPostureCommands } from './audit-request.js';
export { collectPostureRemediationCommands, handlePostureCommandResult } from './commands.js';
export type { PostureCommandResultOutcome } from './commands.js';
export { verifyPostureRemediations, sweepPostureStuck } from './sweep.js';
export type { PostureStuckOutcome } from './sweep.js';
