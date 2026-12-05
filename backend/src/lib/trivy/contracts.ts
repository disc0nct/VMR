import type { ChildOutcome, TrivyExecFile } from './child-process.js';
import type { TrivyBackoff } from './backoff.js';
import type { TrivySignatureRun, TrivySignatureTrust } from './signature.js';

/** Bounded egress: a single release asset larger than this is refused outright. */
export const TRIVY_MAX_ASSET_BYTES = 256 * 1024 * 1024;
/** The real checksum manifest is kilobytes; one MiB still bounds a hostile origin. */
export const TRIVY_MAX_MANIFEST_BYTES = 1024 * 1024;
/** Signature bundles are bounded independently from the manifest and assets. */
export const TRIVY_MAX_BUNDLE_BYTES = 1024 * 1024;

export interface TrivyAuditEvent {
  action: string;
  targetType: string;
  targetId: string;
  afterJson?: any;
}

/** One observable step of a mirror install. */
export interface TrivyInstallProgress {
  phase: 'starting' | 'manifest' | 'download' | 'verify' | 'extract' | 'publish' | 'db' | 'done' | 'failed' | 'declined';
  /** Human sentence for the console. Never contains a filesystem path. */
  message: string;
  /** The release version being installed, once known. */
  version?: string | null;
  /** Asset currently in flight, e.g. `trivy_0.76.0_Windows-64bit.zip`. */
  asset?: string | null;
  receivedBytes?: number | null;
  /** null when upstream declared no Content-Length: NOT zero. */
  totalBytes?: number | null;
  /** 0-100 across the whole install, or null when it cannot be computed. */
  percent?: number | null;
}

/** Everything a sync touches outside its own orchestration. */
export interface TrivySyncEnv {
  /** Mirror root. Defaults to the resolved agent/dist/trivy. */
  dir?: string;
  /** Reporting seam only: a slow or throwing reporter cannot stall a sync. */
  onProgress?: (p: TrivyInstallProgress) => void;
  /** Trivy's own local cache. Defaults to %LOCALAPPDATA%/trivy. */
  cacheDir?: string;
  exec?: TrivyExecFile;
  fetch?: typeof fetch;
  audit?: (e: TrivyAuditEvent) => Promise<unknown>;
  now?: () => number;
  maxAssetBytes?: number;
  /** Ceiling on the checksum manifest. Defaults to `TRIVY_MAX_MANIFEST_BYTES`. */
  maxManifestBytes?: number;
  /** Ceiling on a signature bundle. Defaults to `TRIVY_MAX_BUNDLE_BYTES`. */
  maxBundleBytes?: number;
  /** Operator trust configuration, resolved once per run by default. */
  signatureTrust?: TrivySignatureTrust;
  /** Owns the backoff pair; supplying it also disables the durable store. */
  backoff?: { db: TrivyBackoff; engine: TrivyBackoff };
  store?: TrivySyncStateStore;
  /** Every mirror write, attributed to the operation that owns the mirror. */
  onMirrorWrite?: (w: TrivyMirrorWrite) => void;
}

export interface TrivyFailure {
  ok: false;
  error: string;
  childCode: number | string | null;
  /** Which step failed: 'db-child' | 'archive' | 'verify' | 'publish' | 'download' | 'extract'. */
  stage: string;
}

export function fail(stage: string, error: string, childCode: number | string | null = null): TrivyFailure {
  return { ok: false, error, childCode, stage };
}

/** Fold a child's verdict into a stage-tagged failure. */
export function childFail(stage: string, prefix: string, outcome: ChildOutcome): TrivyFailure {
  return fail(stage, `${prefix}: ${outcome.error}`, outcome.childCode);
}

/** Durable carrier for the two backoff states, so a restart does not re-dial immediately. */
export interface TrivySyncStateStore {
  load(): Promise<{ db?: TrivyBackoff; engine?: TrivyBackoff }>;
  save(state: { db: TrivyBackoff; engine: TrivyBackoff }): Promise<void>;
}

/** The two operations that write the mirror. */
export type TrivyMirrorOp = 'engine' | 'db-seed';

export interface TrivyMirrorClaim {
  op: TrivyMirrorOp;
  /** Monotonic within a process, so two claims are never confusable. */
  id: number;
  startedAt: number;
}

export interface TrivyMirrorRefusal {
  op: TrivyMirrorOp;
  id: number;
  at: number;
  holderOp: TrivyMirrorOp;
  holderId: number;
  holderSince: number;
}

/** One write this worker made into the mirror tree, as an absolute path. */
export interface TrivyMirrorWrite {
  op: TrivyMirrorOp;
  kind: 'stage' | 'stage-entry' | 'publish';
  path: string;
}

export interface TrivyCheckResult {
  latest: string | null;
  staged: string | null;
  updateAvailable: boolean;
  error?: string;
  /** False when the caller only asked whether an update exists. */
  mayInstall?: boolean;
}

export interface TrivyCheckOptions {
  /** false = answer "is there an update?" and touch nothing else. */
  install?: boolean;
}

export interface TrivyDbSyncResult {
  ok: boolean;
  /** Why nothing was attempted. Never set together with `error`. */
  skipped?: string;
  /** Set only on a `skipped` that names a refusal by the ownership protocol. */
  declinedBy?: { op: TrivyMirrorOp; id: number; since: number };
  error?: string;
  childCode?: number | string | null;
  stage?: string;
  /** Size in bytes of the archive actually published, on success. */
  publishedBytes?: number;
  /** Epoch ms until which a further attempt is suppressed, when backoff is on. */
  retryAfter?: number;
}

/** What an operator watching an install is told. */
export interface TrivyInstallStatus {
  state: 'idle' | 'running' | 'done' | 'failed' | 'declined';
  version: string | null;
  progress: TrivyInstallProgress | null;
  /** Set on done/failed so the console can explain itself after the fact. */
  result?: TrivyMirrorResult | null;
  startedAt: string | null;
  finishedAt: string | null;
}

export interface TrivyInstallStart {
  started: boolean;
  /** Why not, when `started` is false. Never a bare false. */
  reason?: 'busy' | 'not-newer' | 'invalid-version' | 'no-update';
  message?: string;
  version?: string | null;
}

export interface TrivyMirrorDbResult {
  ok: boolean;
  error?: string;
  childCode?: number | string | null;
  stage?: string;
}

export interface TrivyMirrorResult {
  ok: boolean;
  /** Why nothing was attempted. Never set together with `error`. */
  skipped?: string;
  /** Set only on a `skipped` that names a refusal by the ownership protocol. */
  declinedBy?: { op: TrivyMirrorOp; id: number; since: number };
  error?: string;
  childCode?: number | string | null;
  stage?: string;
  version?: string;
  /** Who owned the mirror when this operation was declined, for the audit row. */
  holder?: TrivyMirrorClaim;
  /** The provenance decision for this run, on success and failure. */
  signature?: TrivySignatureRun;
  /** The DB seed refresh that rides along with an engine sync. */
  db?: TrivyMirrorDbResult;
}
