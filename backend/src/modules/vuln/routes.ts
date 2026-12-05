// F-18/backend-splits: the vulnerability routes are registered HERE, in their
// original order and with their original URLs/methods, so the frontend nav and
// backend gate contract does not move. Handler bodies live in focused modules
// and the public surface is re-exported below for every existing import.
import { Router } from 'express';
import { asyncHandler } from '../../middleware/async-handler.js';
import { listFindings } from './finding-list.js';
import { listFindingAssignees, getFindingDetail } from './finding-detail.js';
import { bulkAssignFindings, bulkTriageFindings, triageFindingRoute, assignFindingRoute } from './triage-routes.js';
import { kevByDevice } from './kev.js';
import { listVulnerabilityCatalog, correlateSoftware } from './catalog.js';

export const vulnRouter = Router();

vulnRouter.get('/', asyncHandler(listFindings));

// F-06: declared BEFORE `GET /:id`; Express matches in registration order.
vulnRouter.get('/assignees', asyncHandler(listFindingAssignees));

vulnRouter.get('/:id', asyncHandler(getFindingDetail));

vulnRouter.post('/assign', asyncHandler(bulkAssignFindings));

vulnRouter.post('/bulk', asyncHandler(bulkTriageFindings));

vulnRouter.post('/:id/triage', asyncHandler(triageFindingRoute));

vulnRouter.patch('/:id/assign', asyncHandler(assignFindingRoute));

vulnRouter.get('/vulns/kev-by-device', asyncHandler(kevByDevice));

vulnRouter.get('/vulns/list', asyncHandler(listVulnerabilityCatalog));

vulnRouter.post('/correlate', asyncHandler(correlateSoftware));

// Compatibility surface: these names were exported by this file before the
// split and are imported from here by tests and other modules. Each is a
// live re-export of the implementation, never a second copy.
export { vulns, findings } from './stores.js';
export { SEVERITY_BANDS, normalizeSeverityBand } from './severity.js';
export { parseFutureDate, parseDismissedUntil, parseMitigation, triageFindingById, assignFindingById } from './triage.js';
export type { MitigationEvidence } from './triage.js';
