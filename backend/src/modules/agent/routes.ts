// F-18/backend-splits: the agent routes are mounted as subject routers in their
// original registration order. Installer scripts, bootstrap downloads, mirror
// artifacts and result-key enrollment each live in their own module; the
// public surface remains re-exported here for existing imports.
import { Router } from 'express';
import { installerRouter } from './installer.js';
import { bootstrapRouter, agentHealth } from './bootstrap.js';
import { msuRouter } from './msu.js';
import { trivyRouter } from './trivy-mirror.js';
import { postureRouter } from './posture-mirror.js';
import { managerRouter } from './manager-mirror.js';
import { packageRouter } from './package-mirror.js';
import { resultKeyRouter } from './result-key.js';

export const agentRouter = Router();

agentRouter.use(installerRouter);
agentRouter.use(bootstrapRouter);
agentRouter.use(msuRouter);
// The health probe keeps its original position between the MSU and trivy
// groups. It is the only route the aggregator registers itself.
agentRouter.get('/health', agentHealth);
agentRouter.use(trivyRouter);
agentRouter.use(postureRouter);
agentRouter.use(managerRouter);
agentRouter.use(packageRouter);
agentRouter.use(resultKeyRouter);

// Compatibility surface: these names were exported by this file before the
// split and are imported from here by lib/msu-fetch.ts, the lifecycle routes
// and the agent tests. Each is a live re-export of the implementation.
export type { MsuCatalogEntry } from './msu.js';
export { loadMsuCatalog, saveMsuCatalogAtomic, msuSizeForKb } from './msu.js';
export { MIN_USABLE_TRIVY_ENGINE_BYTES } from './trivy-mirror.js';
export type { TrivyEngineArtifact } from './trivy-mirror.js';
export { postureArtifact } from './posture-mirror.js';
export { managerArtifact } from './manager-mirror.js';
export type { ManagerKind } from './manager-mirror.js';
export { listMirroredPackages, resolveMirroredPackage, packageArtifact } from './package-mirror.js';
