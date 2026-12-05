/**
 * Bounded copy-on-write audit archive worker.
 *
 * The worker never creates trust material or an archive directory. Missing
 * provisioning is a decline. It seals only pending checkpoint windows and uses
 * the registry for both its timer and shutdown drain.
 */
import fs from 'node:fs';
import pino from 'pino';
import {
  AuditArchiveError,
  archiveAuditCheckpoint,
  auditArchiveRoot,
  listAuditArchiveSegments,
} from '../lib/audit-archive.js';
import type { AuditArchiveSigningKey } from '../lib/audit-archive.js';
import { registerWorker, scheduleWorkerTick } from './worker-registry.js';

const logger = pino({ level: process.env.LOG_LEVEL || 'info' });
const DEFAULT_MAX_PER_PASS = 4;
export const AUDIT_ARCHIVE_MAX_PER_PASS = 96;

export type AuditArchiveDecline =
  | 'database-unavailable'
  | 'keyring-unavailable'
  | 'keyring-mismatch'
  | 'archive-dir-unavailable'
  | 'already-running'
  | 'shutting-down'
  | 'no-checkpoints';

export interface AuditArchiveWorkerFailure {
  checkpointSeq: number;
  code: string;
  message: string;
}

export interface AuditArchiveRunOutcome {
  ran: boolean;
  declined: AuditArchiveDecline | null;
  created: number;
  planned: number;
  failed: number;
  lastCheckpointSeq: number | null;
  failures: AuditArchiveWorkerFailure[];
}

export interface AuditArchiveRunOptions {
  maxPerPass?: number;
}

export interface AuditArchiveWorkerPort {
  databaseAvailable(): Promise<boolean>;
  provisioning(): (AuditArchiveSigningKey & { knownKeyIds: string[] }) | Promise<AuditArchiveSigningKey & { knownKeyIds: string[] }>;
  archiveDirectoryAvailable(): boolean;
  latestCheckpointKeyId(): Promise<string | null>;
  pendingCheckpoints(): Promise<number[]>;
  seal(checkpointSeq: number): Promise<{ checkpointSeq: number; created: boolean }>;
}

export interface AuditArchiveWorker {
  run(options?: AuditArchiveRunOptions): Promise<AuditArchiveRunOutcome>;
  stop(): void;
  drain(): Promise<void>;
  inFlight(): boolean;
}

function decline(why: AuditArchiveDecline): AuditArchiveRunOutcome {
  return { ran: false, declined: why, created: 0, planned: 0, failed: 0, lastCheckpointSeq: null, failures: [] };
}

function boundedMax(raw: unknown): number {
  const value = raw === undefined
    ? Number(process.env.AUDIT_ARCHIVE_MAX_PER_PASS)
    : Number(raw);
  if (!Number.isFinite(value)) return DEFAULT_MAX_PER_PASS;
  return Math.max(1, Math.min(AUDIT_ARCHIVE_MAX_PER_PASS, Math.trunc(value)));
}

/** Pure orchestration seam used by deterministic worker tests. */
export function createAuditArchiveWorker(port: AuditArchiveWorkerPort): AuditArchiveWorker {
  let stopping = false;
  let active: Promise<AuditArchiveRunOutcome> | null = null;

  async function pass(options: AuditArchiveRunOptions): Promise<AuditArchiveRunOutcome> {
    if (!(await port.databaseAvailable())) return decline('database-unavailable');
    let provisioning: AuditArchiveSigningKey & { knownKeyIds: string[] };
    try {
      provisioning = await port.provisioning();
    } catch {
      return decline('keyring-unavailable');
    }
    if (!port.archiveDirectoryAvailable()) return decline('archive-dir-unavailable');

    let latestKeyId: string | null;
    let pending: number[];
    try {
      [latestKeyId, pending] = await Promise.all([port.latestCheckpointKeyId(), port.pendingCheckpoints()]);
    } catch {
      return decline('database-unavailable');
    }
    if (latestKeyId && !provisioning.knownKeyIds.includes(latestKeyId)) return decline('keyring-mismatch');
    if (!pending.length) return decline('no-checkpoints');

    const maxPerPass = boundedMax(options.maxPerPass);
    const bounded = pending.slice(0, maxPerPass);
    let created = 0;
    let failed = 0;
    let lastCheckpointSeq: number | null = null;
    const failures: AuditArchiveWorkerFailure[] = [];
    for (const checkpointSeq of bounded) {
      try {
        const result = await port.seal(checkpointSeq);
        if (result.created) created++;
        lastCheckpointSeq = result.checkpointSeq;
      } catch (error) {
        failed++;
        failures.push({
          checkpointSeq,
          code: error instanceof AuditArchiveError ? error.code : 'AUDIT_ARCHIVE_INVALID',
          message: String((error as any)?.message || error).slice(0, 240),
        });
        break;
      }
    }
    return { ran: true, declined: null, created, planned: pending.length, failed, lastCheckpointSeq, failures };
  }

  return {
    run(options = {}) {
      if (stopping) return Promise.resolve(decline('shutting-down'));
      if (active) return Promise.resolve(decline('already-running'));
      const running = pass(options);
      active = running;
      void running.finally(() => {
        if (active === running) active = null;
      }).catch(() => {});
      return running;
    },
    stop() { stopping = true; },
    async drain() {
      const running = active;
      if (!running) return;
      try { await running; } catch { /* the registry records a rejected drain separately */ }
    },
    inFlight() { return active !== null; },
  };
}

function productionPort(): AuditArchiveWorkerPort {
  return {
    databaseAvailable: async () => {
      const { isDbAvailable } = await import('../lib/prisma.js');
      return isDbAvailable();
    },
    provisioning: async () => {
      const { activeAuditCheckpointKeyRecord, auditCheckpointTrustDir, loadAuditCheckpointKeyring } = await import('../lib/pki.js');
      const key = activeAuditCheckpointKeyRecord();
      const ring = loadAuditCheckpointKeyring(auditCheckpointTrustDir());
      return { keyId: key.keyId, keyFingerprint: key.keyFingerprint, knownKeyIds: ring.keys.map((candidate) => candidate.keyId) };
    },
    archiveDirectoryAvailable: () => {
      try { return fs.statSync(auditArchiveRoot()).isDirectory(); } catch { return false; }
    },
    latestCheckpointKeyId: async () => {
      const { latestAuditCheckpoint } = await import('../lib/audit-checkpoint-store.js');
      return (await latestAuditCheckpoint())?.keyId ?? null;
    },
    pendingCheckpoints: async () => {
      const [{ listAuditCheckpoints }, archives] = await Promise.all([
        import('../lib/audit-checkpoint-store.js'),
        listAuditArchiveSegments(),
      ]);
      const sealed = new Set(archives.map((record) => record.checkpointSeq));
      return listAuditCheckpoints().then((checkpoints) => checkpoints.filter((checkpoint) => !sealed.has(checkpoint.seq)).map((checkpoint) => checkpoint.seq));
    },
    seal: async (checkpointSeq) => {
      const result = await archiveAuditCheckpoint(checkpointSeq);
      return { checkpointSeq: result.record.checkpointSeq, created: result.created };
    },
  };
}

const worker = createAuditArchiveWorker(productionPort());

export function runAuditArchivePass(options: AuditArchiveRunOptions = {}): Promise<AuditArchiveRunOutcome> {
  return worker.run(options);
}

export function stopAuditArchiveWorker(): void { worker.stop(); }
export function drainAuditArchiveWorker(): Promise<void> { return worker.drain(); }
export function auditArchiveInFlight(): boolean { return worker.inFlight(); }

const intervalMs = (() => {
  const raw = Number(process.env.AUDIT_ARCHIVE_INTERVAL_MS);
  return Number.isFinite(raw) && raw > 0 ? raw : 5 * 60 * 1000;
})();

if (process.env.NODE_ENV !== 'test' && process.env.AUDIT_ARCHIVE_INTERVAL_MS !== 'off') {
  registerWorker({
    name: 'audit-archive',
    stop: stopAuditArchiveWorker,
    drain: drainAuditArchiveWorker,
    timers: scheduleWorkerTick('audit-archive', () => runAuditArchivePass().then((outcome) => {
      if (!outcome.ran) logger.debug({ declined: outcome.declined }, 'Audit archive pass did not run');
      else if (outcome.failed) logger.error({ outcome }, 'Audit archive pass reported failures');
      else if (outcome.created) logger.info({ created: outcome.created, lastCheckpointSeq: outcome.lastCheckpointSeq }, 'Audit archives written');
    }), { firstDelayMs: 2 * 60 * 1000, intervalMs }),
  });
  logger.info(`Audit archives scheduled every ${intervalMs}ms`);
}
