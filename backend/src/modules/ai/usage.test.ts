import { randomUUID } from 'node:crypto';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { requireDb } from '../../../tests/require-db.js';
import { defaultTenantId, ensureTestUser } from '../../../tests/jwt-test-helper.js';
import { parseJsonField } from '../../lib/db.js';
import { prisma } from '../../lib/prisma.js';
import type { AiActor, ProviderId } from './types.js';
import {
  assertAiTokenBudget,
  deleteAiPricing,
  getAiPricing,
  getAiUsage,
  recordAiUsage,
  recordAiUsageBestEffort,
  upsertAiPricing,
} from './usage.js';

const RUN_ID = randomUUID().slice(0, 8);
const USER_A = `ai-usage-a-${RUN_ID}`;
const USER_B = `ai-usage-b-${RUN_ID}`;
const ADMIN = `ai-usage-admin-${RUN_ID}`;
const OTHER_TENANT_USER = `ai-usage-other-${RUN_ID}`;
const TENANT_B = `ai-usage-tenant-b-${RUN_ID}`;
const FROM = '2026-11-01';
const TO = '2026-11-30';

let tenantId: string;
let actorA: AiActor;
let actorB: AiActor;
let admin: AiActor;
let day: string;
let month: string;

beforeAll(async () => {
  await requireDb('AI usage');
  tenantId = await defaultTenantId();
  await prisma.tenant.create({ data: { id: TENANT_B, name: `AI usage ${RUN_ID}` } });
  await ensureTestUser(USER_A, 'Analyst', { tenantId });
  await ensureTestUser(USER_B, 'Analyst', { tenantId });
  await ensureTestUser(ADMIN, 'TenantAdmin', { tenantId });
  await ensureTestUser(OTHER_TENANT_USER, 'Analyst', { tenantId: TENANT_B });
  actorA = { id: USER_A, email: `${USER_A}@test.local`, role: 'Analyst', tenantId };
  actorB = { id: USER_B, email: `${USER_B}@test.local`, role: 'Analyst', tenantId };
  admin = { id: ADMIN, email: `${ADMIN}@test.local`, role: 'TenantAdmin', tenantId };
  const now = new Date();
  day = now.toISOString().slice(0, 10);
  month = day.slice(0, 7);
});

beforeEach(async () => {
  await prisma.aiUsageDaily.deleteMany({ where: { tenantId: { in: [tenantId, TENANT_B] } } });
  await prisma.aiModelPrice.deleteMany({ where: { tenantId: { in: [tenantId, TENANT_B] } } });
});

afterEach(() => {
  vi.restoreAllMocks();
});

afterAll(async () => {
  await prisma.aiUsageDaily.deleteMany({ where: { tenantId: { in: [tenantId, TENANT_B] } } });
  await prisma.aiModelPrice.deleteMany({ where: { tenantId: { in: [tenantId, TENANT_B] } } });
  vi.restoreAllMocks();
});

async function seedPrice(
  provider: ProviderId,
  model: string,
  promptRateMicroUsdPerMillion: number,
  completionRateMicroUsdPerMillion: number,
  tenant = tenantId,
): Promise<void> {
  await prisma.aiModelPrice.upsert({
    where: { tenantId_provider_model: { tenantId: tenant, provider, model } },
    update: { promptRateMicroUsdPerMillion, completionRateMicroUsdPerMillion },
    create: { tenantId: tenant, provider, model, promptRateMicroUsdPerMillion, completionRateMicroUsdPerMillion },
  });
}

async function seedUsage(input: {
  userId?: string;
  day?: string;
  provider?: ProviderId;
  model?: string;
  promptTokens?: number;
  completionTokens?: number;
  requests?: number;
  estimated?: boolean;
  tenant?: string;
} = {}): Promise<void> {
  const userId = input.userId ?? USER_A;
  const at = input.day ?? '2026-11-05';
  const provider = input.provider ?? 'openai';
  const model = input.model ?? 'gpt-test';
  const tenant = input.tenant ?? tenantId;
  await prisma.aiUsageDaily.upsert({
    where: {
      tenantId_userId_day_provider_model: { tenantId: tenant, userId, day: at, provider, model },
    },
    update: {
      promptTokens: input.promptTokens ?? 0,
      completionTokens: input.completionTokens ?? 0,
      requests: input.requests ?? 1,
      estimated: input.estimated ?? false,
    },
    create: {
      tenantId: tenant,
      userId,
      day: at,
      provider,
      model,
      promptTokens: input.promptTokens ?? 0,
      completionTokens: input.completionTokens ?? 0,
      requests: input.requests ?? 1,
      estimated: input.estimated ?? false,
    },
  });
}

describe('AI monthly token-cap preflight', () => {
  it('allows the exact prompt-plus-reservation boundary and rejects one token over it', async () => {
    // Seed on the CURRENT day: the budget preflight sums the current month,
    // so the helper's fixed November default would silently seed outside
    // the window (this is what rotted when the calendar left November).
    await seedUsage({ day, promptTokens: 60, completionTokens: 40, requests: 1 });
    await expect(assertAiTokenBudget(tenantId, 1_134, 10, 1_024)).resolves.toBeUndefined();
    await expect(assertAiTokenBudget(tenantId, 1_134, 11, 1_024)).rejects.toMatchObject({
      code: 'AI_TOKEN_CAP', status: 429,
    });
  });

  it('counts every user and provider in the tenant, not only the caller or key source', async () => {
    await seedUsage({ day, userId: USER_B, provider: 'anthropic', model: 'claude-test', promptTokens: 500, requests: 1 });
    await expect(assertAiTokenBudget(tenantId, 1_000, 1, 1_024)).rejects.toMatchObject({ code: 'AI_TOKEN_CAP' });
    await expect(assertAiTokenBudget(tenantId, null, 100_000, 4_096)).resolves.toBeUndefined();
  });

  it('treats a zero cap as no available prompt or output reservation', async () => {
    await expect(assertAiTokenBudget(tenantId, 0, 0, 1_024)).rejects.toMatchObject({ code: 'AI_TOKEN_CAP' });
  });
});

describe('AI usage accounting', () => {
  it('increments requests on every contribution, keeps old rows at zero, and ORs estimated', async () => {
    await recordAiUsage({ tenantId, userId: USER_A, day, provider: 'openai', model: 'gpt-test', promptTokens: 10, completionTokens: 5, estimated: false });
    let row = await prisma.aiUsageDaily.findUniqueOrThrow({
      where: { tenantId_userId_day_provider_model: { tenantId, userId: USER_A, day, provider: 'openai', model: 'gpt-test' } },
    });
    expect(row).toMatchObject({ promptTokens: 10, completionTokens: 5, requests: 1, estimated: false });

    await recordAiUsage({ tenantId, userId: USER_A, day, provider: 'openai', model: 'gpt-test', promptTokens: 7, completionTokens: 3, estimated: true });
    await recordAiUsage({ tenantId, userId: USER_A, day, provider: 'openai', model: 'gpt-test', promptTokens: 2, completionTokens: 1, estimated: false });
    row = await prisma.aiUsageDaily.findUniqueOrThrow({
      where: { tenantId_userId_day_provider_model: { tenantId, userId: USER_A, day, provider: 'openai', model: 'gpt-test' } },
    });
    expect(row).toMatchObject({ promptTokens: 19, completionTokens: 9, requests: 3, estimated: true });

    const historical = await prisma.aiUsageDaily.create({
      data: { tenantId, userId: USER_B, day: '2026-10-31', provider: 'openai', model: 'old-model', promptTokens: 1, completionTokens: 1 },
    });
    expect(historical.requests).toBe(0);
  });

  it('keeps telemetry failure best-effort and reports the metric without throwing into a streamed answer', async () => {
    const spy = vi.spyOn(prisma.aiUsageDaily, 'upsert').mockRejectedValue(new Error('database unavailable'));
    const onFailure = vi.fn();
    await expect(recordAiUsageBestEffort({
      tenantId, userId: USER_A, day, provider: 'openai', model: 'gpt-test',
      promptTokens: 10, completionTokens: 5, estimated: false,
    }, onFailure)).resolves.toBeUndefined();
    expect(onFailure).toHaveBeenCalledTimes(1);
    spy.mockRestore();
  });

  it('does not let a throwing failure metric erase the streamed answer', async () => {
    vi.spyOn(prisma.aiUsageDaily, 'upsert').mockRejectedValue(new Error('telemetry unavailable'));
    await expect(recordAiUsageBestEffort({
      tenantId, userId: USER_A, day, provider: 'openai', model: 'gpt-test',
      promptTokens: 1, completionTokens: 1, estimated: false,
    }, () => { throw new Error('metrics unavailable'); })).resolves.toBeUndefined();
  });
});

describe('AI usage and cost view', () => {
  it('computes the prompt and completion split in integer micro-USD', async () => {
    await seedPrice('openai', 'gpt-priced', 3_000_000, 15_000_000);
    await seedUsage({ provider: 'openai', model: 'gpt-priced', promptTokens: 2, completionTokens: 3, requests: 1 });

    const usage = await getAiUsage(actorA, '2026-11-01', '2026-11-30');
    expect(usage.totals).toMatchObject({
      promptTokens: 2, completionTokens: 3, requests: 1,
      costMicroUsd: 51, pricedRequests: 1, unpricedRequests: 0, estimatedRequests: 0,
    });
    expect(usage.byDay).toEqual([expect.objectContaining({ day: '2026-11-05', costMicroUsd: 51, unpricedRequests: 0 })]);
    expect(usage.byModel).toEqual([expect.objectContaining({ provider: 'openai', model: 'gpt-priced', costMicroUsd: 51, unpricedRequests: 0 })]);
    expect(usage.byUser).toEqual([]);
    expect(usage.prices).toEqual([expect.objectContaining({
      provider: 'openai', model: 'gpt-priced',
      promptRateMicroUsdPerMillion: 3_000_000, completionRateMicroUsdPerMillion: 15_000_000,
    })]);
  });

  it('rounds half a micro-USD up and a fraction below it down', async () => {
    await seedPrice('openai', 'half-up', 500_000, 0);
    await seedPrice('openai', 'below-half', 499_999, 0);
    await seedUsage({ provider: 'openai', model: 'half-up', promptTokens: 1, completionTokens: 0, requests: 1 });
    await seedUsage({ provider: 'openai', model: 'below-half', promptTokens: 1, completionTokens: 0, requests: 1 });

    const usage = await getAiUsage(actorA, '2026-11-01', '2026-11-30');
    expect(usage.totals.costMicroUsd).toBe(1);
    expect(usage.byModel.find((row) => row.model === 'half-up')?.costMicroUsd).toBe(1);
    expect(usage.byModel.find((row) => row.model === 'below-half')?.costMicroUsd).toBe(0);
  });

  it('never treats a missing price as free: cost is null and requests are unpriced', async () => {
    await seedPrice('openai', 'gpt-priced', 3_000_000, 15_000_000);
    await seedUsage({ provider: 'openai', model: 'gpt-priced', promptTokens: 2, completionTokens: 3, requests: 1 });
    await seedUsage({ provider: 'anthropic', model: 'claude-unpriced', promptTokens: 100, completionTokens: 50, requests: 2 });

    const usage = await getAiUsage(actorA, '2026-11-01', '2026-11-30');
    expect(usage.totals).toMatchObject({
      promptTokens: 102, completionTokens: 53, requests: 3,
      costMicroUsd: 51, pricedRequests: 1, unpricedRequests: 2,
    });
    expect(usage.byDay).toEqual([expect.objectContaining({ costMicroUsd: 51, unpricedRequests: 2 })]);
    const unpriced = usage.byModel.find((row) => row.model === 'claude-unpriced');
    expect(unpriced).toMatchObject({ costMicroUsd: null, unpricedRequests: 2 });
    const priced = usage.byModel.find((row) => row.model === 'gpt-priced');
    expect(priced).toMatchObject({ costMicroUsd: 51, unpricedRequests: 0 });
    expect(usage.byModel[0].model).toBe('claude-unpriced');
  });

  it('treats an explicit zero rate as priced at zero', async () => {
    await seedPrice('openai', 'free-model', 0, 0);
    await seedUsage({ provider: 'openai', model: 'free-model', promptTokens: 50, completionTokens: 20, requests: 1 });

    const usage = await getAiUsage(actorA, '2026-11-01', '2026-11-30');
    expect(usage.totals).toMatchObject({ costMicroUsd: 0, pricedRequests: 1, unpricedRequests: 0 });
    expect(usage.byModel[0]).toMatchObject({ costMicroUsd: 0, unpricedRequests: 0 });
  });

  it('folds day/model/user groups, carries estimated requests and resolves labels', async () => {
    await seedPrice('openai', 'gpt-a', 1_000_000, 2_000_000);
    await seedUsage({ userId: USER_A, day: '2026-11-05', provider: 'openai', model: 'gpt-a', promptTokens: 10, completionTokens: 5, requests: 2 });
    await seedUsage({ userId: USER_B, day: '2026-11-06', provider: 'openai', model: 'gpt-a', promptTokens: 20, completionTokens: 10, requests: 2, estimated: true });
    await seedUsage({ userId: USER_A, day: '2026-11-06', provider: 'anthropic', model: 'claude-b', promptTokens: 5, completionTokens: 0, requests: 1 });

    const tenantView = await getAiUsage(admin, '2026-11-05', '2026-11-06');
    expect(tenantView.scope).toBe('tenant');
    expect(tenantView.totals).toMatchObject({
      promptTokens: 35, completionTokens: 15, requests: 5,
      costMicroUsd: 60, pricedRequests: 4, unpricedRequests: 1, estimatedRequests: 2,
    });
    expect(tenantView.byDay.map((row) => row.day)).toEqual(['2026-11-05', '2026-11-06']);
    expect(tenantView.byDay[0]).toMatchObject({ costMicroUsd: 20, unpricedRequests: 0, requests: 2 });
    expect(tenantView.byDay[1]).toMatchObject({ costMicroUsd: 40, unpricedRequests: 1, requests: 3 });
    expect(tenantView.byModel.map((row) => row.model)).toEqual(['gpt-a', 'claude-b']);
    expect(tenantView.byModel[0]).toMatchObject({ costMicroUsd: 60, requests: 4, estimated: true, unpricedRequests: 0 });
    expect(tenantView.byModel[1]).toMatchObject({ costMicroUsd: null, requests: 1, estimated: false, unpricedRequests: 1 });
    expect(tenantView.byUser).toHaveLength(2);
    expect(tenantView.byUser.find((row) => row.userId === USER_A)).toMatchObject({
      userLabel: actorA.email, requests: 3, costMicroUsd: 20, unpricedRequests: 1,
    });
    expect(tenantView.byUser.find((row) => row.userId === USER_B)).toMatchObject({
      userLabel: actorB.email, requests: 2, costMicroUsd: 40, unpricedRequests: 0,
    });

    const ownView = await getAiUsage(actorA, '2026-11-05', '2026-11-06');
    expect(ownView.scope).toBe('user');
    expect(ownView.byUser).toEqual([]);
    expect(ownView.totals).toMatchObject({ promptTokens: 15, completionTokens: 5, requests: 3, costMicroUsd: 20, unpricedRequests: 1 });
  });

  it('uses the current UTC month start and today as defaults and includes both boundaries', async () => {
    await seedUsage({ userId: USER_A, day: `${month}-01`, promptTokens: 1, requests: 1 });
    await seedUsage({ userId: USER_A, day, promptTokens: 2, requests: 1 });

    const usage = await getAiUsage(actorA);
    expect(usage.from).toBe(`${month}-01`);
    expect(usage.to).toBe(day);
    expect(usage.totals.requests).toBe(2);
  });

  it('defaults a to-only range to the first of that month, not the current month', async () => {
    await seedUsage({ userId: USER_A, day: '2026-10-15', promptTokens: 3, requests: 1 });
    const usage = await getAiUsage(actorA, undefined, '2026-10-31');
    expect(usage.from).toBe('2026-10-01');
    expect(usage.to).toBe('2026-10-31');
    expect(usage.totals.promptTokens).toBe(3);
  });

  it('rejects malformed, impossible, reversed and over-366-day ranges', async () => {
    for (const [from, to] of [
      ['2026-1-01', '2026-01-02'],
      ['2026-02-30', '2026-03-01'],
      ['2026-13-01', '2026-12-01'],
      ['2026-12-01', '2026-11-01'],
      ['2025-01-01', '2026-01-02'],
    ]) {
      await expect(getAiUsage(actorA, from, to)).rejects.toMatchObject({ code: 'VALIDATION', status: 400 });
    }
  });

  it('returns a null label when a usage row has no matching user in the tenant', async () => {
    await seedUsage({ userId: OTHER_TENANT_USER, day: '2026-11-07', promptTokens: 1, requests: 1 });
    const usage = await getAiUsage(admin, '2026-11-07', '2026-11-07');
    expect(usage.byUser).toEqual([expect.objectContaining({ userId: OTHER_TENANT_USER, userLabel: null })]);
  });

  it('keeps pricing admin-only, tenant-scoped, audited and idempotent', async () => {
    await expect(getAiPricing(actorA)).rejects.toMatchObject({ code: 'AI_FORBIDDEN', status: 403 });
    await expect(upsertAiPricing(actorA, {
      provider: 'openai', model: 'gpt-admin', promptUsdPerMillion: 3, completionUsdPerMillion: 15,
    })).rejects.toMatchObject({ code: 'AI_FORBIDDEN', status: 403 });
    await expect(deleteAiPricing(actorA, { provider: 'openai', model: 'gpt-admin' }))
      .rejects.toMatchObject({ code: 'AI_FORBIDDEN', status: 403 });

    const first = await upsertAiPricing(admin, {
      provider: 'openai', model: 'gpt-admin', promptUsdPerMillion: 3, completionUsdPerMillion: 15,
    });
    expect(first).toMatchObject({
      provider: 'openai', model: 'gpt-admin',
      promptRateMicroUsdPerMillion: 3_000_000, completionRateMicroUsdPerMillion: 15_000_000,
    });
    const second = await upsertAiPricing(admin, {
      provider: 'openai', model: 'gpt-admin', promptUsdPerMillion: 1.5, completionUsdPerMillion: 2.5,
    });
    expect(second).toMatchObject({ promptRateMicroUsdPerMillion: 1_500_000, completionRateMicroUsdPerMillion: 2_500_000 });
    expect(await prisma.aiModelPrice.count({ where: { tenantId } })).toBe(1);

    const listed = await getAiPricing(admin);
    expect(listed).toHaveLength(1);
    expect(listed[0]).toMatchObject({ model: 'gpt-admin', promptRateMicroUsdPerMillion: 1_500_000 });
    const usage = await getAiUsage(admin, FROM, TO);
    expect(usage.prices).toEqual(listed);

    await prisma.aiModelPrice.create({
      data: {
        tenantId: TENANT_B, provider: 'openai', model: 'gpt-admin',
        promptRateMicroUsdPerMillion: 1, completionRateMicroUsdPerMillion: 1,
      },
    });
    expect(await getAiPricing(admin)).toHaveLength(1);

    const audits = await prisma.auditEvent.findMany({
      where: { tenantId, action: { in: ['ai.pricing_updated', 'ai.pricing_deleted'] } },
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
    });
    expect(audits.filter((event) => event.action === 'ai.pricing_updated').length).toBeGreaterThanOrEqual(2);
    const after = parseJsonField(audits.find((event) => event.action === 'ai.pricing_updated')!.afterJson);
    expect(after).toEqual({
      provider: 'openai', model: 'gpt-admin',
      promptRateMicroUsdPerMillion: 3_000_000, completionRateMicroUsdPerMillion: 15_000_000,
    });

    await deleteAiPricing(admin, { provider: 'openai', model: 'gpt-admin' });
    expect(await getAiPricing(admin)).toEqual([]);
    await expect(deleteAiPricing(admin, { provider: 'openai', model: 'gpt-admin' })).resolves.toBeUndefined();
    const deleted = await prisma.auditEvent.findFirstOrThrow({
      where: { tenantId, action: 'ai.pricing_deleted', targetType: 'ai-model-price' },
    });
    expect(parseJsonField(deleted.beforeJson)).toEqual({ provider: 'openai', model: 'gpt-admin' });
    expect(await prisma.aiModelPrice.count({ where: { tenantId: TENANT_B } })).toBe(1);
  });

  it('rejects rates above $2000 or with more than six decimal places', async () => {
    await expect(upsertAiPricing(admin, {
      provider: 'openai', model: 'too-expensive', promptUsdPerMillion: 2000.000001, completionUsdPerMillion: 0,
    })).rejects.toMatchObject({ code: 'VALIDATION', status: 400 });
    await expect(upsertAiPricing(admin, {
      provider: 'openai', model: 'too-precise', promptUsdPerMillion: 1.0000001, completionUsdPerMillion: 0,
    })).rejects.toMatchObject({ code: 'VALIDATION', status: 400 });
  });
});
