import { randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { requireDb } from '../../tests/require-db.js';
import { defaultTenantId, ensureTestUser } from '../../tests/jwt-test-helper.js';
import { prisma } from '../lib/prisma.js';
import { loadVaultKeyRing } from '../lib/secret-box.js';
import { aiThreadAad, aiThreadTitleAad, sealAiThreadText } from '../modules/ai/crypto.js';
import type { AiActor } from '../modules/ai/types.js';

const RUN_ID = randomUUID().slice(0, 8);
const USER_A = `ai-retention-user-a-${RUN_ID}`;
const USER_B = `ai-retention-user-b-${RUN_ID}`;
const TENANT_B = `ai-retention-tenant-b-${RUN_ID}`;
const MASTER_KEY = '77'.repeat(32);
const savedEnv = new Map<string, string | undefined>();

let tenantA: string;
let actorA: AiActor;
let actorB: AiActor;
let retention: any = null;

const moduleUrl = new URL('./ai-thread-retention.ts', import.meta.url);
const registryUrl = new URL('./worker-registry.ts', import.meta.url);

function setEnv(name: string, value: string | undefined): void {
  if (!savedEnv.has(name)) savedEnv.set(name, process.env[name]);
  if (value === undefined) delete process.env[name];
  else process.env[name] = value;
}

function retentionApi(): any {
  expect(retention, 'the retention worker module must exist').not.toBeNull();
  return retention;
}

async function seedThread(
  owner: AiActor,
  updatedAt: Date,
  createdAt = new Date('2020-01-01T00:00:00.000Z'),
): Promise<string> {
  const id = `ai-retention-thread-${randomUUID()}`;
  await prisma.aiThread.create({
    data: {
      id,
      tenantId: owner.tenantId,
      userId: owner.id,
      titleEnc: sealAiThreadText(`private title ${id}`, aiThreadTitleAad(owner.tenantId, owner.id, id), loadVaultKeyRing()),
      createdAt,
      updatedAt,
    },
  });
  return id;
}

async function seedMessage(threadId: string, owner: AiActor): Promise<void> {
  const id = `ai-retention-message-${randomUUID()}`;
  await prisma.aiThreadMessage.create({
    data: {
      id,
      threadId,
      role: 'user',
      textEnc: sealAiThreadText('private retention message', aiThreadAad(owner.tenantId, owner.id, threadId, id), loadVaultKeyRing()),
    },
  });
}

async function seedExpiredPlaceholder(threadId: string, owner: AiActor, expiresAt: Date): Promise<string> {
  const id = `ai-retention-placeholder-${randomUUID()}`;
  await prisma.aiThreadMessage.create({
    data: {
      id,
      threadId,
      role: 'assistant',
      textEnc: sealAiThreadText('', aiThreadAad(owner.tenantId, owner.id, threadId, id), loadVaultKeyRing()),
      provider: null,
      model: null,
      reservedAt: new Date(expiresAt.getTime() - 10 * 60 * 1_000),
      expiresAt,
    },
  });
  return id;
}

beforeAll(async () => {
  await requireDb('AI thread retention');
  tenantA = await defaultTenantId();
  await prisma.tenant.create({ data: { id: TENANT_B, name: `ai-retention-${RUN_ID}` } });
  await ensureTestUser(USER_A, 'Analyst', { tenantId: tenantA });
  await ensureTestUser(USER_B, 'Analyst', { tenantId: TENANT_B });
  actorA = { id: USER_A, email: `${USER_A}@test.local`, role: 'Analyst', tenantId: tenantA };
  actorB = { id: USER_B, email: `${USER_B}@test.local`, role: 'Analyst', tenantId: TENANT_B };
  retention = await import(moduleUrl.href).catch(() => null);
});

beforeEach(async () => {
  await prisma.aiThread.deleteMany({ where: { tenantId: { in: [tenantA, TENANT_B] } } });
  setEnv('VAULT_KEYS', `test:${MASTER_KEY}`);
  setEnv('VAULT_ACTIVE_KEY_ID', 'test');
  setEnv('VAULT_MASTER_KEY', undefined);
});

afterAll(async () => {
  await prisma.aiThread.deleteMany({ where: { tenantId: { in: [tenantA, TENANT_B] } } });
  for (const [name, value] of savedEnv) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
});

describe('AI thread retention', () => {
  it('exposes a 30-day, hourly retention contract', () => {
    const api = retentionApi();
    expect(api.AI_THREAD_RETENTION_DAYS).toBe(30);
    expect(api.AI_THREAD_RETENTION_INTERVAL_MS).toBe(60 * 60 * 1_000);
    expect(typeof api.sweepAiThreads).toBe('function');
  });

  it('deletes only updatedAt values strictly older than 30 days, cascades messages, and is idempotent', async () => {
    const api = retentionApi();
    const now = Date.parse('2026-11-29T00:00:00.000Z');
    const cutoff = now - 30 * 24 * 60 * 60 * 1_000;
    const auditsBefore = await prisma.auditEvent.count();

    // Fresh createdAt with stale activity must expire: retention follows
    // updatedAt, not row birth. The second stale row belongs to another owner
    // in another tenant, so the sweep is not accidentally owner-local.
    const staleA = await seedThread(actorA, new Date(cutoff - 1), new Date(now));
    const staleB = await seedThread(actorB, new Date(cutoff - 60_000));
    const boundary = await seedThread(actorA, new Date(cutoff));
    const fresh = await seedThread(actorA, new Date(cutoff + 1));
    await seedMessage(staleA, actorA);
    await seedMessage(staleB, actorB);
    await seedMessage(boundary, actorA);

    expect(await api.sweepAiThreads(now)).toEqual({ deleted: 2 });
    expect(await prisma.aiThread.findUnique({ where: { id: staleA } })).toBeNull();
    expect(await prisma.aiThread.findUnique({ where: { id: staleB } })).toBeNull();
    expect(await prisma.aiThreadMessage.count({ where: { threadId: { in: [staleA, staleB] } } })).toBe(0);
    expect(await prisma.aiThread.findUnique({ where: { id: boundary } })).not.toBeNull();
    expect(await prisma.aiThread.findUnique({ where: { id: fresh } })).not.toBeNull();
    expect(await prisma.aiThreadMessage.count({ where: { threadId: boundary } })).toBe(1);

    // Positive control for idempotency: the first pass really deleted rows,
    // and the second pass observes the same fixed clock with nothing left.
    expect(await api.sweepAiThreads(now)).toEqual({ deleted: 0 });
    expect(await prisma.auditEvent.count()).toBe(auditsBefore);
  });

  it('retains a thread at the exact boundary even when history is disabled', async () => {
    const api = retentionApi();
    const now = Date.parse('2026-11-29T00:00:00.000Z');
    const cutoff = now - 30 * 24 * 60 * 60 * 1_000;
    const boundary = await seedThread(actorA, new Date(cutoff));
    // No AiTenantConfig row means historyEnabled=false. Maintenance must still
    // honour the age boundary rather than treating disabled history as expiry.
    expect(await prisma.aiTenantConfig.findUnique({ where: { tenantId: tenantA } })).toBeNull();
    expect(await api.sweepAiThreads(now)).toEqual({ deleted: 0 });
    expect(await prisma.aiThread.findUnique({ where: { id: boundary } })).not.toBeNull();
  });

  it('reaps expired placeholders before deleting stale threads in one maintenance pass', async () => {
    const api = retentionApi();
    expect(api.runAiThreadMaintenance, 'maintenance pass must be exported').toBeTypeOf('function');
    const now = Date.parse('2026-11-29T00:00:00.000Z');
    const cutoff = now - 30 * 24 * 60 * 60 * 1_000;
    const stale = await seedThread(actorA, new Date(cutoff - 1));
    const fresh = await seedThread(actorA, new Date(cutoff + 1));
    const stalePlaceholder = await seedExpiredPlaceholder(stale, actorA, new Date(now - 1));
    const freshPlaceholder = await seedExpiredPlaceholder(fresh, actorA, new Date(now - 1));

    expect(await api.runAiThreadMaintenance(now)).toEqual({ reaped: 2, deleted: 1 });
    expect(await prisma.aiThreadMessage.findUnique({ where: { id: stalePlaceholder } })).toBeNull();
    expect(await prisma.aiThreadMessage.findUnique({ where: { id: freshPlaceholder } })).toBeNull();
    expect(await prisma.aiThread.findUnique({ where: { id: stale } })).toBeNull();
    expect(await prisma.aiThread.findUnique({ where: { id: fresh } })).not.toBeNull();
    expect(await api.runAiThreadMaintenance(now)).toEqual({ reaped: 0, deleted: 0 });
  });

  it('self-registers an observed hourly timer that shutdown clears', () => {
    const api = retentionApi();
    expect(api.AI_THREAD_RETENTION_INTERVAL_MS).toBe(60 * 60 * 1_000);
    const here = path.dirname(fileURLToPath(import.meta.url));
    const backendDir = path.resolve(here, '..', '..');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-ai-retention-schedule-'));
    const script = path.join(dir, 'schedule.mjs');
    const child = String.raw`
import path from 'node:path';
import { pathToFileURL } from 'node:url';
const intervals = [];
const timeouts = [];
const realInterval = globalThis.setInterval;
const realTimeout = globalThis.setTimeout;
globalThis.setInterval = (fn, ms, ...args) => { intervals.push(ms); return realInterval(fn, ms, ...args); };
globalThis.setTimeout = (fn, ms, ...args) => { timeouts.push(ms); return realTimeout(fn, ms, ...args); };
await import(pathToFileURL(process.env.VMR_RETENTION_MODULE).href);
const registry = await import(pathToFileURL(process.env.VMR_RETENTION_REGISTRY).href);
const registered = registry.registeredWorkers();
const report = await registry.shutdownWorkers({ timeoutMs: 1000 });
console.log('###RETENTION###' + JSON.stringify({ intervals, timeouts, registered, cleared: report.clearedTimers, errors: report.errors }));
process.exit(0);
`;
    fs.writeFileSync(script, child, 'utf8');
    let cwd = backendDir;
    for (let up = backendDir; ; up = path.dirname(up)) {
      if (fs.existsSync(path.join(up, 'node_modules', 'tsx'))) { cwd = up; break; }
      if (path.dirname(up) === up) break;
    }
    try {
      // Measured child startup is ~1s; 30s leaves ample room for a loaded Windows
      // lane while still turning a hung import/shutdown into a failure.
      const result = spawnSync(process.execPath, ['--import', 'tsx', script], {
        cwd,
        encoding: 'utf8',
        timeout: 30_000,
        env: {
          ...process.env,
          NODE_ENV: 'development',
          LOG_LEVEL: 'silent',
          DATABASE_URL: '',
          VMR_RETENTION_MODULE: fileURLToPath(moduleUrl),
          VMR_RETENTION_REGISTRY: fileURLToPath(registryUrl),
        },
      });
      expect(result.error).toBeUndefined();
      const marker = (result.stdout || '').split('###RETENTION###');
      expect(marker.length, result.stderr || result.stdout).toBeGreaterThan(1);
      const observed = JSON.parse(marker[1].trim());
      expect(observed.intervals).toContain(60 * 60 * 1_000);
      expect(observed.timeouts, 'the startup maintenance pass was scheduled').toContain(0);
      expect(observed.registered).toContain('ai-thread-retention');
      expect(observed.cleared).toContain('ai-thread-retention');
      expect(observed.errors).toEqual([]);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 30_000);
});
