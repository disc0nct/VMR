/**
 * Re-export identity for the five backend-splits module paths.
 *
 * A "compatibility re-export" is only true if it is the SAME binding. If a
 * later edit restates a function in the original file, its behaviour can drift
 * from the implementation while every behavioural test still passes (they only
 * exercise one of the two copies). `toBe` is what distinguishes a re-export
 * from a second implementation, so that is the assertion used here.
 *
 * The Trivy worker already has an exhaustive identity suite at
 * `src/lib/trivy/exports.test.ts`; this file covers the other four paths and a
 * representative slice of the Trivy surface, so the five original module paths
 * are covered together by the same gate.
 */
import { describe, expect, it } from 'vitest';
import * as trivyWorker from '../src/worker/trivy-release.js';
import * as trivyChildProcess from '../src/lib/trivy/child-process.js';
import * as trivyVersion from '../src/lib/trivy/version.js';
import * as trivyMetadata from '../src/lib/trivy/metadata.js';
import * as trivySignature from '../src/lib/trivy/signature.js';
import * as vulnRoutes from '../src/modules/vuln/routes.js';
import * as vulnStores from '../src/modules/vuln/stores.js';
import * as vulnSeverity from '../src/modules/vuln/severity.js';
import * as vulnTriage from '../src/modules/vuln/triage.js';
import * as postureRoutes from '../src/modules/posture/routes.js';
import * as postureAuditRequest from '../src/modules/posture/audit-request.js';
import * as postureCommands from '../src/modules/posture/commands.js';
import * as postureSweep from '../src/modules/posture/sweep.js';
import * as ingest from '../src/modules/inventory/ingest.js';
import * as ingestReopen from '../src/modules/inventory/ingest-reopen.js';
import * as ingestSnapshots from '../src/modules/inventory/ingest-snapshots.js';
import * as ingestAudit from '../src/modules/inventory/ingest-audit.js';
import * as inventoryRoutes from '../src/modules/inventory/routes.js';
import * as agentRoutes from '../src/modules/agent/routes.js';
import * as agentMsu from '../src/modules/agent/msu.js';
import * as agentTrivyMirror from '../src/modules/agent/trivy-mirror.js';
import * as agentPostureMirror from '../src/modules/agent/posture-mirror.js';
import * as agentManagerMirror from '../src/modules/agent/manager-mirror.js';
import * as agentPackageMirror from '../src/modules/agent/package-mirror.js';

type Pair = [label: string, originalPath: string, actual: unknown, implementation: unknown];

const PAIRS: Pair[] = [
  // worker/trivy-release.ts (full suite: src/lib/trivy/exports.test.ts)
  ['runChecked', 'worker/trivy-release.ts', trivyWorker.runChecked, trivyChildProcess.runChecked],
  ['compareSemver', 'worker/trivy-release.ts', trivyWorker.compareSemver, trivyVersion.compareSemver],
  ['stagedVersion', 'worker/trivy-release.ts', trivyWorker.stagedVersion, trivyMetadata.stagedVersion],
  ['decideSignature', 'worker/trivy-release.ts', trivyWorker.decideSignature, trivySignature.decideSignature],

  // modules/vuln/routes.ts
  ['vulns', 'modules/vuln/routes.ts', vulnRoutes.vulns, vulnStores.vulns],
  ['findings', 'modules/vuln/routes.ts', vulnRoutes.findings, vulnStores.findings],
  ['SEVERITY_BANDS', 'modules/vuln/routes.ts', vulnRoutes.SEVERITY_BANDS, vulnSeverity.SEVERITY_BANDS],
  ['normalizeSeverityBand', 'modules/vuln/routes.ts', vulnRoutes.normalizeSeverityBand, vulnSeverity.normalizeSeverityBand],
  ['parseFutureDate', 'modules/vuln/routes.ts', vulnRoutes.parseFutureDate, vulnTriage.parseFutureDate],
  ['parseDismissedUntil', 'modules/vuln/routes.ts', vulnRoutes.parseDismissedUntil, vulnTriage.parseDismissedUntil],
  ['parseMitigation', 'modules/vuln/routes.ts', vulnRoutes.parseMitigation, vulnTriage.parseMitigation],
  ['triageFindingById', 'modules/vuln/routes.ts', vulnRoutes.triageFindingById, vulnTriage.triageFindingById],
  ['assignFindingById', 'modules/vuln/routes.ts', vulnRoutes.assignFindingById, vulnTriage.assignFindingById],

  // modules/posture/routes.ts
  ['completeRunningRequests', 'modules/posture/routes.ts', postureRoutes.completeRunningRequests, postureAuditRequest.completeRunningRequests],
  ['collectPostureCommands', 'modules/posture/routes.ts', postureRoutes.collectPostureCommands, postureAuditRequest.collectPostureCommands],
  ['collectPostureRemediationCommands', 'modules/posture/routes.ts', postureRoutes.collectPostureRemediationCommands, postureCommands.collectPostureRemediationCommands],
  ['handlePostureCommandResult', 'modules/posture/routes.ts', postureRoutes.handlePostureCommandResult, postureCommands.handlePostureCommandResult],
  ['verifyPostureRemediations', 'modules/posture/routes.ts', postureRoutes.verifyPostureRemediations, postureSweep.verifyPostureRemediations],
  ['sweepPostureStuck', 'modules/posture/routes.ts', postureRoutes.sweepPostureStuck, postureSweep.sweepPostureStuck],

  // modules/inventory/ingest.ts (and the inventory router consumer path)
  ['FINDING_REOPENABLE_STATUSES', 'modules/inventory/ingest.ts', ingest.FINDING_REOPENABLE_STATUSES, ingestReopen.FINDING_REOPENABLE_STATUSES],
  ['FINDING_REOPENABLE_CAS', 'modules/inventory/ingest.ts', ingest.FINDING_REOPENABLE_CAS, ingestReopen.FINDING_REOPENABLE_CAS],
  ['reopenCorrelationFinding', 'modules/inventory/ingest.ts', ingest.reopenCorrelationFinding, ingestReopen.reopenCorrelationFinding],
  ['DAY_MS', 'modules/inventory/ingest.ts', ingest.DAY_MS, ingestSnapshots.DAY_MS],
  ['isEcosystemRow', 'modules/inventory/ingest.ts', ingest.isEcosystemRow, ingestSnapshots.isEcosystemRow],
  ['normalizeEcosystemName', 'modules/inventory/ingest.ts', ingest.normalizeEcosystemName, ingestSnapshots.normalizeEcosystemName],
  ['evaluateHotfixCoverage', 'modules/inventory/ingest.ts', ingest.evaluateHotfixCoverage, ingestSnapshots.evaluateHotfixCoverage],
  ['hotfixCoverageForDevices', 'modules/inventory/ingest.ts', ingest.hotfixCoverageForDevices, ingestSnapshots.hotfixCoverageForDevices],
  ['appendAuditSafe', 'modules/inventory/ingest.ts', ingest.appendAuditSafe, ingestAudit.appendAuditSafe],
  ['auditDevice', 'modules/inventory/ingest.ts', ingest.auditDevice, ingestAudit.auditDevice],
  ['processInventoryJob', 'modules/inventory/ingest.ts', inventoryRoutes.processInventoryJob, ingest.processInventoryJob],

  // modules/agent/routes.ts
  ['loadMsuCatalog', 'modules/agent/routes.ts', agentRoutes.loadMsuCatalog, agentMsu.loadMsuCatalog],
  ['saveMsuCatalogAtomic', 'modules/agent/routes.ts', agentRoutes.saveMsuCatalogAtomic, agentMsu.saveMsuCatalogAtomic],
  ['msuSizeForKb', 'modules/agent/routes.ts', agentRoutes.msuSizeForKb, agentMsu.msuSizeForKb],
  ['MIN_USABLE_TRIVY_ENGINE_BYTES', 'modules/agent/routes.ts', agentRoutes.MIN_USABLE_TRIVY_ENGINE_BYTES, agentTrivyMirror.MIN_USABLE_TRIVY_ENGINE_BYTES],
  ['postureArtifact', 'modules/agent/routes.ts', agentRoutes.postureArtifact, agentPostureMirror.postureArtifact],
  ['managerArtifact', 'modules/agent/routes.ts', agentRoutes.managerArtifact, agentManagerMirror.managerArtifact],
  ['listMirroredPackages', 'modules/agent/routes.ts', agentRoutes.listMirroredPackages, agentPackageMirror.listMirroredPackages],
  ['resolveMirroredPackage', 'modules/agent/routes.ts', agentRoutes.resolveMirroredPackage, agentPackageMirror.resolveMirroredPackage],
  ['packageArtifact', 'modules/agent/routes.ts', agentRoutes.packageArtifact, agentPackageMirror.packageArtifact],
];

describe('backend-splits compatibility re-exports', () => {
  it('re-exports the extracted implementations by identity, not by restatement', () => {
    expect(PAIRS.length, 'the identity table is empty - the guard would pass for free').toBeGreaterThan(30);
    for (const [label, originalPath, actual, implementation] of PAIRS) {
      expect(implementation, `${label} is missing from the extracted module; the pair would compare undefined to undefined`).toBeDefined();
      expect(actual, `${originalPath} no longer exports ${label}`).toBeDefined();
      expect(actual, `${originalPath} restates ${label} instead of re-exporting it`).toBe(implementation);
    }
  });
});

type RouterLike = { stack?: any[] };

/** The live route surface of a router, in registration order. */
function routeSignatures(router: RouterLike): string[] {
  const out: string[] = [];
  for (const layer of router.stack || []) {
    if (layer.route) {
      const methods = Object.keys(layer.route.methods || {});
      for (const method of methods) out.push(`${method.toUpperCase()} ${layer.route.path}`);
      continue;
    }
    // A mounted subject router: recurse so the aggregate order is observable.
    if (layer.name === 'router' && layer.handle) out.push(...routeSignatures(layer.handle));
  }
  return out;
}

describe('backend-splits route registration order', () => {
  it('keeps vuln registrations in the original file, order, methods and paths', () => {
    expect(routeSignatures(vulnRoutes.vulnRouter)).toEqual([
      'GET /',
      'GET /assignees',
      'GET /:id',
      'POST /assign',
      'POST /bulk',
      'POST /:id/triage',
      'PATCH /:id/assign',
      'GET /vulns/kev-by-device',
      'GET /vulns/list',
      'POST /correlate',
    ]);
  });

  it('keeps posture registrations in the original file, order, methods and paths', () => {
    expect(routeSignatures(postureRoutes.postureRouter)).toEqual([
      'POST /devices/:id/audit-request',
      'GET /devices/:id/remediations',
      'GET /remediations',
      'POST /devices/:id/remediations',
      'POST /remediations/:id/approve',
      'POST /remediations/:id/reject',
      'GET /catalog',
      'GET /findings',
      'GET /devices/:id/history',
      'GET /uncatalogued-top',
    ]);
  });

  it('keeps the agent aggregate order across its subject routers', () => {
    expect(routeSignatures(agentRoutes.agentRouter)).toEqual([
      'GET /install.ps1',
      'GET /install-win7.ps1',
      'GET /install.sh',
      'GET /server-urls',
      'GET /collector.py',
      'GET /install-manifest',
      'GET /download/:file',
      'GET /downloads',
      'GET /msu/:kb',
      'GET /msu-catalog',
      'GET /health',
      'GET /trivy/manifest',
      'GET /trivy/binary',
      'GET /trivy/db',
      'GET /posture/manifest',
      'GET /posture/lynis',
      'GET /posture/apotrope',
      'GET /managers/manifest',
      'GET /managers/:kind',
      'GET /packages/manifest',
      'GET /packages/:app',
      'POST /result-key/challenge',
      'POST /result-key',
    ]);
  });
});
