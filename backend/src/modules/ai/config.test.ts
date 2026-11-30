import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { requireDb } from '../../../tests/require-db.js';
import { defaultTenantId, ensureTestUser } from '../../../tests/jwt-test-helper.js';
import { prisma } from '../../lib/prisma.js';
import { parseJsonField } from '../../lib/db.js';
import { verifyChainReport } from '../../lib/audit-chain.js';
import {
  DEFAULT_AI_TENANT_CONFIG,
  getAiTenantConfig,
  getEffectiveAiConfig,
  updateAiTenantConfig,
} from './config.js';
import { tenantConfigRequestSchema } from './schemas.js';
import type { AiActor, AiTenantConfig } from './types.js';

const ADMIN = 'ai-task3-config-admin';
const ANALYST = 'ai-task3-config-analyst';
const TENANT_B = 'ai-task3-config-tenant-b';
const savedDisabled = process.env.VMR_AI_DISABLED;
let tenantId: string;
let admin: AiActor;
let analyst: AiActor;

beforeAll(async () => {
  await requireDb('AI config');
  tenantId = await defaultTenantId();
  await prisma.tenant.create({ data: { id: TENANT_B, name: `ai-config-${randomUUID()}` } });
  await ensureTestUser(ADMIN, 'TenantAdmin', { tenantId: tenantId });
  await ensureTestUser(ANALYST, 'Analyst', { tenantId: tenantId });
  admin = { id: ADMIN, email: `${ADMIN}@test.local`, role: 'TenantAdmin', tenantId };
  analyst = { id: ANALYST, email: `${ANALYST}@test.local`, role: 'Analyst', tenantId };
});

beforeEach(async () => {
  await prisma.aiTenantConfig.deleteMany({ where: { tenantId: { in: [tenantId, TENANT_B] } } });
  delete process.env.VMR_AI_DISABLED;
});

afterAll(() => {
  if (savedDisabled === undefined) delete process.env.VMR_AI_DISABLED;
  else process.env.VMR_AI_DISABLED = savedDisabled;
});

describe('AI tenant feature configuration', () => {
  it('returns code defaults without creating a row on read', async () => {
    const expected: AiTenantConfig = {
      assistantEnabled: true,
      contextEnabled: true,
      navigationHelpEnabled: true,
      remediationGuidanceEnabled: true,
      actionChipsEnabled: true,
      historyEnabled: false,
      contextPolicy: 'metadata_only',
      monthlyTokenCap: null,
    };
    expect(DEFAULT_AI_TENANT_CONFIG).toEqual(expected);
    expect(await getAiTenantConfig(tenantId)).toEqual(expected);
    expect(await prisma.aiTenantConfig.count({ where: { tenantId } })).toBe(0);
  });

  it.each([
    'assistantEnabled',
    'contextEnabled',
    'navigationHelpEnabled',
    'remediationGuidanceEnabled',
    'actionChipsEnabled',
  ] as const)('defaults %s to true and persists a change', async (flag) => {
    expect((await getAiTenantConfig(tenantId))[flag]).toBe(true);
    const updated = await updateAiTenantConfig(tenantId, admin, { [flag]: false });
    expect(updated[flag]).toBe(false);
    expect((await getAiTenantConfig(tenantId))[flag]).toBe(false);
    expect((await prisma.aiTenantConfig.findUniqueOrThrow({ where: { tenantId } }))[flag]).toBe(false);
  });

  it('keeps conversation history off by default and persists an explicit tenant opt-in', async () => {
    expect((await getAiTenantConfig(tenantId)).historyEnabled).toBe(false);
    expect((await getEffectiveAiConfig(tenantId)).historyEnabled).toBe(false);
    expect((await getEffectiveAiConfig(tenantId)).features.historyEnabled).toBe(false);

    // Assert the MIGRATION's column default, not a Prisma client default: the
    // raw DDL text is read back, so this cannot pass because Prisma sent the
    // value itself. SQLite reports the integers as BigInt through Prisma.
    const columns = await prisma.$queryRawUnsafe<Array<{
      name: string;
      notnull: bigint | number;
      dflt_value: string | null;
    }>>(`PRAGMA table_info('AiTenantConfig')`);
    const historyColumn = columns.find((column) => column.name === 'historyEnabled');
    expect(historyColumn?.dflt_value).toBe('false');
    expect(Number(historyColumn?.notnull)).toBe(1);

    const updated = await updateAiTenantConfig(tenantId, admin, { historyEnabled: true });
    expect(updated.historyEnabled).toBe(true);
    expect((await getAiTenantConfig(tenantId)).historyEnabled).toBe(true);
    expect((await getEffectiveAiConfig(tenantId)).features.historyEnabled).toBe(true);

    // The capability is tenant-scoped: an opt-in in one tenant never enables another.
    expect((await getAiTenantConfig(TENANT_B)).historyEnabled).toBe(false);
    expect(await prisma.aiTenantConfig.count({ where: { tenantId: TENANT_B } })).toBe(0);

    await updateAiTenantConfig(tenantId, admin, { historyEnabled: false });
    expect((await getAiTenantConfig(tenantId)).historyEnabled).toBe(false);
  });

  it('accepts historyEnabled through the Settings update schema and rejects non-booleans', () => {
    expect(tenantConfigRequestSchema.parse({ historyEnabled: true })).toEqual({ historyEnabled: true });
    expect(tenantConfigRequestSchema.safeParse({ historyEnabled: 'yes' }).success).toBe(false);
  });

  it('persists context policy and monthly token cap, including clearing the cap', async () => {
    expect((await getAiTenantConfig(tenantId)).monthlyTokenCap).toBeNull();
    await updateAiTenantConfig(tenantId, admin, { contextPolicy: 'full', monthlyTokenCap: 12345 });
    expect(await getAiTenantConfig(tenantId)).toMatchObject({ contextPolicy: 'full', monthlyTokenCap: 12345 });
    await updateAiTenantConfig(tenantId, admin, { contextPolicy: 'off', monthlyTokenCap: null });
    expect(await getAiTenantConfig(tenantId)).toMatchObject({ contextPolicy: 'off', monthlyTokenCap: null });
  });

  it('serializes concurrent partial updates so neither change nor audit is lost', async () => {
    const auditBefore = await prisma.auditEvent.count({ where: { action: 'ai.config_updated', tenantId } });

    await Promise.all([
      updateAiTenantConfig(tenantId, admin, { assistantEnabled: false }),
      updateAiTenantConfig(tenantId, admin, { contextPolicy: 'full' }),
    ]);

    const final = await getAiTenantConfig(tenantId);
    expect(final).toMatchObject({
      assistantEnabled: false,
      contextPolicy: 'full',
      contextEnabled: true,
      monthlyTokenCap: null,
    });

    const audits = await prisma.auditEvent.findMany({
      where: { action: 'ai.config_updated', tenantId },
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
    });
    const transitions = audits.slice(auditBefore).map((event) => ({
      before: parseJsonField(event.beforeJson),
      after: parseJsonField(event.afterJson),
    }));
    expect(transitions).toHaveLength(2);
    expect(transitions[0].before).toMatchObject(DEFAULT_AI_TENANT_CONFIG);
    expect(transitions[1].before).toEqual(transitions[0].after);
    expect(transitions[1].after).toEqual(final);
    expect([
      transitions[0].after.assistantEnabled === false && transitions[0].after.contextPolicy === 'metadata_only',
      transitions[0].after.assistantEnabled === true && transitions[0].after.contextPolicy === 'full',
    ]).toContain(true);
  });

  it('keeps configuration isolated by tenant', async () => {
    await updateAiTenantConfig(tenantId, admin, { assistantEnabled: false, contextPolicy: 'full' });
    expect(await getAiTenantConfig(TENANT_B)).toEqual(DEFAULT_AI_TENANT_CONFIG);
  });

  it('allows only a matching tenant admin to update configuration', async () => {
    await expect(updateAiTenantConfig(tenantId, analyst, { assistantEnabled: false }))
      .rejects.toMatchObject({ code: 'AI_FORBIDDEN', status: 403 });
    await expect(updateAiTenantConfig(TENANT_B, admin, { assistantEnabled: false }))
      .rejects.toMatchObject({ code: 'AI_FORBIDDEN', status: 403 });
    expect(await prisma.aiTenantConfig.count({ where: { tenantId: { in: [tenantId, TENANT_B] } } })).toBe(0);
  });

  it('rejects invalid policy and token-cap values before writing', async () => {
    await expect(updateAiTenantConfig(tenantId, admin, { contextPolicy: 'everything' as never }))
      .rejects.toMatchObject({ code: 'VALIDATION', status: 400 });
    await expect(updateAiTenantConfig(tenantId, admin, { monthlyTokenCap: -1 }))
      .rejects.toMatchObject({ code: 'VALIDATION', status: 400 });
    await expect(updateAiTenantConfig(tenantId, admin, { monthlyTokenCap: 1.5 }))
      .rejects.toMatchObject({ code: 'VALIDATION', status: 400 });
    expect(await prisma.aiTenantConfig.count({ where: { tenantId } })).toBe(0);
  });

  it('computes the operator override and effective context policy without mutating storage', async () => {
    await updateAiTenantConfig(tenantId, admin, { contextEnabled: false, contextPolicy: 'full' });
    process.env.VMR_AI_DISABLED = '1';
    const before = await prisma.aiTenantConfig.findUniqueOrThrow({ where: { tenantId } });
    expect(await getEffectiveAiConfig(tenantId)).toMatchObject({
      enabled: false,
      operatorDisabled: true,
      effectiveContextPolicy: 'off',
      features: { assistantEnabled: true, contextEnabled: false },
      contextPolicy: 'full',
    });
    expect(await prisma.aiTenantConfig.findUniqueOrThrow({ where: { tenantId } })).toEqual(before);
  });

  it('refuses configuration writes in no-database demo mode', async () => {
    const configuredDb = process.env.DATABASE_URL;
    delete process.env.DATABASE_URL;
    try {
      await expect(updateAiTenantConfig(tenantId, admin, { assistantEnabled: false }))
        .rejects.toMatchObject({ code: 'DB_UNAVAILABLE', status: 503 });
    } finally {
      if (configuredDb === undefined) delete process.env.DATABASE_URL;
      else process.env.DATABASE_URL = configuredDb;
    }
  });

  it('audits before/after values and leaves the audit hash chain valid', async () => {
    await updateAiTenantConfig(tenantId, admin, { assistantEnabled: false, contextPolicy: 'off', monthlyTokenCap: 500 });
    const audit = await prisma.auditEvent.findFirstOrThrow({
      where: { action: 'ai.config_updated', tenantId },
      orderBy: { createdAt: 'desc' },
    });
    expect(parseJsonField(audit.beforeJson)).toMatchObject({ assistantEnabled: true, contextPolicy: 'metadata_only' });
    expect(parseJsonField(audit.afterJson)).toMatchObject({ assistantEnabled: false, contextPolicy: 'off', monthlyTokenCap: 500 });
    const rows = await prisma.auditEvent.findMany({ orderBy: [{ createdAt: 'asc' }, { id: 'asc' }] });
    for (const event of rows) {
      event.beforeJson = parseJsonField(event.beforeJson);
      event.afterJson = parseJsonField(event.afterJson);
      (event as any).createdAt = event.createdAt.toISOString();
    }
    expect(verifyChainReport(rows).valid).toBe(true);
  });
});
