/**
 * Vitest setup (TESTS ONLY): emulate the production writers' index stamping
 * for direct-DB test seeds. Every production create/update path stamps
 * Finding.evidenceKind/evidencePkg/evidenceKb and RemediationTask.targetCve/
 * targetPkg explicitly (lib/finding-index.ts); tests that seed rows straight
 * through prisma bypass those writers, so this middleware fills the same
 * columns whenever a write carries payload JSON without the derived fields.
 * The running server NEVER loads this file (vitest setupFiles only) - zero
 * production surface.
 */
import { prisma } from '../src/lib/prisma.js';
import { findingIndexFields, taskIndexFields } from '../src/lib/finding-index.js';

let installed = false;

async function installIndexStamping() {
  if (installed) return;
  installed = true;
  prisma.$use(async (params: any, next: any) => {
    try {
      if (params?.model === 'Finding') {
        const stampFrom = (data: any) => {
          if (data && typeof data === 'object' && data.evidenceJson !== undefined && !('evidenceKind' in data)) {
            Object.assign(data, findingIndexFields(data.evidenceJson));
          }
        };
        if (params.action === 'create' || params.action === 'update') stampFrom(params.args?.data);
        else if (params.action === 'createMany') (Array.isArray(params.args?.data) ? params.args.data : [params.args?.data]).forEach(stampFrom);
        else if (params.action === 'upsert') { stampFrom(params.args?.create); stampFrom(params.args?.update); }
        else if (params.action === 'updateMany') stampFrom(params.args?.data);
        else if (params.action === 'deleteMany') { /* no-op safe: index columns die with the row */ }
      }
      if (params?.model === 'RemediationTask') {
        const stampTask = (data: any) => {
          if (data && typeof data === 'object' && data.paramsJson !== undefined && !('targetCve' in data) && !('targetPkg' in data)) {
            Object.assign(data, taskIndexFields(data.paramsJson));
          }
        };
        if (params.action === 'create' || params.action === 'update') stampTask(params.args?.data);
        else if (params.action === 'upsert') { stampTask(params.args?.create); stampTask(params.args?.update); }
        else if (params.action === 'updateMany') stampTask(params.args?.data);
        else if (params.action === 'deleteMany') { /* no-op safe */ }
      }
    } catch { /* stamping shim must never break a query */ }
    return next(params);
  });
}

// vitest setupFiles execute the module for side effects (a default export is
// NOT auto-invoked) - self-attach at import time.
void installIndexStamping();
