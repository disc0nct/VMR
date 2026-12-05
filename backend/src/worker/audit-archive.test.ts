import { describe, expect, it } from 'vitest';
import { AuditArchiveError } from '../lib/audit-archive.js';
import { createAuditArchiveWorker } from './audit-archive.js';
import type { AuditArchiveWorkerPort } from './audit-archive.js';

function port(overrides: Partial<AuditArchiveWorkerPort> = {}): AuditArchiveWorkerPort {
  return {
    databaseAvailable: async () => true,
    provisioning: () => ({ keyId: 'acp-active', keyFingerprint: 'a'.repeat(64), knownKeyIds: ['acp-active', 'acp-old'] }),
    archiveDirectoryAvailable: () => true,
    latestCheckpointKeyId: async () => 'acp-old',
    pendingCheckpoints: async () => [1, 2, 3],
    seal: async (checkpointSeq) => ({ checkpointSeq, created: true }),
    ...overrides,
  };
}

describe('audit archive worker', () => {
  it('declines honestly when the database, keyring or archive directory is unavailable', async () => {
    const noDb = createAuditArchiveWorker(port({ databaseAvailable: async () => false }));
    await expect(noDb.run()).resolves.toMatchObject({ ran: false, declined: 'database-unavailable' });

    const noKeys = createAuditArchiveWorker(port({ provisioning: () => { throw new Error('missing'); } }));
    await expect(noKeys.run()).resolves.toMatchObject({ ran: false, declined: 'keyring-unavailable' });

    const noDir = createAuditArchiveWorker(port({ archiveDirectoryAvailable: () => false }));
    await expect(noDir.run()).resolves.toMatchObject({ ran: false, declined: 'archive-dir-unavailable' });
  });

  it('refuses to extend or archive history when the newest checkpoint key is absent', async () => {
    const worker = createAuditArchiveWorker(port({ latestCheckpointKeyId: async () => 'acp-lost' }));
    await expect(worker.run()).resolves.toMatchObject({ ran: false, declined: 'keyring-mismatch' });
  });

  it('declines with no checkpoints instead of inventing an anchor', async () => {
    const worker = createAuditArchiveWorker(port({ latestCheckpointKeyId: async () => null, pendingCheckpoints: async () => [] }));
    await expect(worker.run()).resolves.toMatchObject({ ran: false, declined: 'no-checkpoints' });
  });

  it('seals a bounded number of pending checkpoints and reports the total planned', async () => {
    const sealed: number[] = [];
    const worker = createAuditArchiveWorker(port({ seal: async (checkpointSeq) => { sealed.push(checkpointSeq); return { checkpointSeq, created: true }; } }));
    const result = await worker.run({ maxPerPass: 2 });
    expect(result).toMatchObject({ ran: true, declined: null, planned: 3, created: 2, failed: 0, lastCheckpointSeq: 2 });
    expect(sealed).toEqual([1, 2]);
  });

  it('returns a named failure and stops the pass on invalid source content', async () => {
    const sealed: number[] = [];
    const worker = createAuditArchiveWorker(port({
      seal: async (checkpointSeq) => {
        sealed.push(checkpointSeq);
        throw new AuditArchiveError('AUDIT_ARCHIVE_POSTGRES_JSONB_ORDERING_DRIFT', 'ordering drift');
      },
    }));
    const result = await worker.run({ maxPerPass: 3 });
    expect(result.ran).toBe(true);
    expect(result.failed).toBe(1);
    expect(result.failures).toEqual([expect.objectContaining({ checkpointSeq: 1, code: 'AUDIT_ARCHIVE_POSTGRES_JSONB_ORDERING_DRIFT' })]);
    expect(sealed).toEqual([1]);
  });

  it('refuses overlapping runs and drain waits for the in-flight seal', async () => {
    let release!: () => void;
    const parked = new Promise<void>((resolve) => { release = resolve; });
    let started!: () => void;
    const didStart = new Promise<void>((resolve) => { started = resolve; });
    const worker = createAuditArchiveWorker(port({
      pendingCheckpoints: async () => [1],
      seal: async () => { started(); await parked; return { checkpointSeq: 1, created: true }; },
    }));
    const running = worker.run();
    await didStart;
    expect(worker.inFlight()).toBe(true);
    await expect(worker.run()).resolves.toMatchObject({ ran: false, declined: 'already-running' });
    let drained = false;
    const draining = worker.drain().then(() => { drained = true; });
    await Promise.resolve();
    expect(drained).toBe(false);
    release();
    await running;
    await draining;
    expect(drained).toBe(true);
    expect(worker.inFlight()).toBe(false);
  });

  it('stop refuses new work while an already-running pass is allowed to finish', async () => {
    const worker = createAuditArchiveWorker(port({ pendingCheckpoints: async () => [1] }));
    worker.stop();
    await expect(worker.run()).resolves.toMatchObject({ ran: false, declined: 'shutting-down' });
  });
});
