import type { AiModelPrice as AiModelPriceRow } from '@prisma/client';
import pino from 'pino';
import { withDb, withDbWrite, withDurableWrite } from '../../lib/db.js';
import { prisma } from '../../lib/prisma.js';
import { VmrError } from '../../lib/errors.js';
import { AiError } from './errors.js';
import { isProviderId } from './providers.js';
import type { AiActor } from './types.js';

const logger = pino({ level: process.env.LOG_LEVEL || 'info' });
const ADMIN_ROLES = new Set(['TenantAdmin', 'SuperAdmin']);
const DAY_MS = 24 * 60 * 60 * 1_000;
const MICRO_USD_PER_MILLION = 1_000_000n;

export const AI_USAGE_MAX_RANGE_DAYS = 366;
export const AI_MODEL_RATE_MAX_USD_PER_MILLION = 2000;
const AI_MODEL_RATE_MAX_MICRO_USD_PER_MILLION = 2_000_000_000;

export interface AiUsageContribution {
  tenantId: string;
  userId: string;
  day: string;
  provider: string;
  model: string;
  promptTokens: number;
  completionTokens: number;
  estimated: boolean;
}

export interface AiUsageTotals {
  promptTokens: number;
  completionTokens: number;
  requests: number;
  costMicroUsd: number;
  pricedRequests: number;
  unpricedRequests: number;
  estimatedRequests: number;
}

export interface AiUsageDay {
  day: string;
  promptTokens: number;
  completionTokens: number;
  requests: number;
  costMicroUsd: number;
  unpricedRequests: number;
}

export interface AiUsageModel {
  provider: string;
  model: string;
  promptTokens: number;
  completionTokens: number;
  requests: number;
  costMicroUsd: number | null;
  unpricedRequests: number;
  estimated: boolean;
}

export interface AiUsageUser {
  userId: string;
  userLabel: string | null;
  promptTokens: number;
  completionTokens: number;
  requests: number;
  costMicroUsd: number;
  unpricedRequests: number;
}

export interface AiUsagePrice {
  provider: string;
  model: string;
  promptRateMicroUsdPerMillion: number;
  completionRateMicroUsdPerMillion: number;
  updatedAt: string;
}

export interface AiUsageView {
  from: string;
  to: string;
  scope: 'user' | 'tenant';
  totals: AiUsageTotals;
  byDay: AiUsageDay[];
  byModel: AiUsageModel[];
  byUser: AiUsageUser[];
  prices: AiUsagePrice[];
}

export interface AiPricingInput {
  provider: string;
  model: string;
  promptUsdPerMillion: number;
  completionUsdPerMillion: number;
}

export interface AiPricingDeleteInput {
  provider: string;
  model: string;
}

interface UsageGroup {
  provider: string;
  model: string;
  day?: string;
  userId?: string;
  promptTokens: number;
  completionTokens: number;
  requests: number;
  estimated: boolean;
}

interface DayAccumulator {
  promptTokens: number;
  completionTokens: number;
  requests: number;
  costMicroUsd: bigint;
  unpricedRequests: number;
}

interface ModelAccumulator {
  promptTokens: number;
  completionTokens: number;
  requests: number;
  costMicroUsd: bigint;
  unpricedRequests: number;
  estimated: boolean;
  priced: boolean;
}

interface UserAccumulator {
  promptTokens: number;
  completionTokens: number;
  requests: number;
  costMicroUsd: bigint;
  unpricedRequests: number;
}

function utcDay(now = new Date()): string {
  return now.toISOString().slice(0, 10);
}

function count(value: unknown, name: string): number {
  if (!Number.isSafeInteger(value) || (value as number) < 0) {
    throw new VmrError('VALIDATION', `${name} must be a non-negative safe integer`);
  }
  return value as number;
}

function parseUtcDay(value: string, name: string): { day: string; ms: number } {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
  if (!match) throw new VmrError('VALIDATION', `${name} must be a UTC date in YYYY-MM-DD form`);
  const year = Number(match[1]);
  const month = Number(match[2]);
  const dayOfMonth = Number(match[3]);
  const ms = Date.UTC(year, month - 1, dayOfMonth);
  const parsed = new Date(ms);
  if (
    parsed.getUTCFullYear() !== year ||
    parsed.getUTCMonth() !== month - 1 ||
    parsed.getUTCDate() !== dayOfMonth
  ) {
    throw new VmrError('VALIDATION', `${name} is not a valid calendar date`);
  }
  return { day: value, ms };
}

function usageRange(fromRaw: string | undefined, toRaw: string | undefined): { from: string; to: string } {
  const today = utcDay();
  const toValue = toRaw ?? today;
  const to = parseUtcDay(toValue, 'to');
  // A to-only range defaults to the first of THAT month, not the current one;
  // otherwise ?to=<a past month> would be rejected as reversed.
  const fromValue = fromRaw ?? `${toValue.slice(0, 7)}-01`;
  const from = parseUtcDay(fromValue, 'from');
  if (from.ms > to.ms) throw new VmrError('VALIDATION', 'from must not be after to');
  if ((to.ms - from.ms) / DAY_MS + 1 > AI_USAGE_MAX_RANGE_DAYS) {
    throw new VmrError('VALIDATION', `Usage ranges are limited to ${AI_USAGE_MAX_RANGE_DAYS} days`);
  }
  return { from: from.day, to: to.day };
}

function priceKey(provider: string, model: string): string {
  return `${provider}\u0000${model}`;
}

function priceView(row: AiModelPriceRow): AiUsagePrice {
  return {
    provider: row.provider,
    model: row.model,
    promptRateMicroUsdPerMillion: row.promptRateMicroUsdPerMillion,
    completionRateMicroUsdPerMillion: row.completionRateMicroUsdPerMillion,
    updatedAt: row.updatedAt.toISOString(),
  };
}

function auditPrice(row: AiModelPriceRow | null): Record<string, unknown> | null {
  if (!row) return null;
  return {
    provider: row.provider,
    model: row.model,
    promptRateMicroUsdPerMillion: row.promptRateMicroUsdPerMillion,
    completionRateMicroUsdPerMillion: row.completionRateMicroUsdPerMillion,
  };
}

/** Integer micro-USD; rounds once after the complete prompt+completion product. */
function costMicroUsd(promptTokens: number, completionTokens: number, price: AiModelPriceRow): bigint {
  const raw =
    BigInt(promptTokens) * BigInt(price.promptRateMicroUsdPerMillion) +
    BigInt(completionTokens) * BigInt(price.completionRateMicroUsdPerMillion);
  return (raw + 500_000n) / MICRO_USD_PER_MILLION;
}

function groupOf(row: any): UsageGroup {
  return {
    provider: String(row.provider),
    model: String(row.model),
    ...(row.day !== undefined ? { day: String(row.day) } : {}),
    ...(row.userId !== undefined ? { userId: String(row.userId) } : {}),
    promptTokens: Number(row._sum?.promptTokens ?? 0),
    completionTokens: Number(row._sum?.completionTokens ?? 0),
    requests: Number(row._sum?.requests ?? 0),
    estimated: row.estimated === true,
  };
}

/**
 * Soft tenant-wide preflight. The cap is deliberately not a reservation: up to
 * the bounded in-flight concurrency may overshoot while requests are streaming.
 */
export async function assertAiTokenBudget(
  tenantId: string,
  monthlyTokenCap: number | null,
  promptTokens: number,
  maxOutputTokens: number,
): Promise<void> {
  const prompt = count(promptTokens, 'Prompt tokens');
  const reserve = count(maxOutputTokens, 'Output token reservation');
  if (monthlyTokenCap === null) return;
  const cap = count(monthlyTokenCap, 'Monthly token cap');
  const month = utcDay().slice(0, 7);
  const aggregate = await withDb(
    () => prisma.aiUsageDaily.aggregate({
      where: { tenantId, day: { startsWith: month } },
      _sum: { promptTokens: true, completionTokens: true },
    }),
    () => ({ _sum: { promptTokens: 0, completionTokens: 0 } }),
  );
  const used = (aggregate._sum.promptTokens ?? 0) + (aggregate._sum.completionTokens ?? 0);
  if (used + prompt + reserve > cap) {
    throw new AiError('AI_TOKEN_CAP', 'The tenant monthly AI token cap has been reached.');
  }
}

/** Atomic increments; omitting `estimated` on a false contribution preserves an existing true. */
export async function recordAiUsage(input: AiUsageContribution): Promise<void> {
  const promptTokens = count(input.promptTokens, 'Prompt tokens');
  const completionTokens = count(input.completionTokens, 'Completion tokens');
  const data = {
    promptTokens: { increment: promptTokens },
    completionTokens: { increment: completionTokens },
    requests: { increment: 1 },
    ...(input.estimated ? { estimated: true } : {}),
  };
  await withDbWrite(
    () => prisma.aiUsageDaily.upsert({
      where: {
        tenantId_userId_day_provider_model: {
          tenantId: input.tenantId,
          userId: input.userId,
          day: input.day,
          provider: input.provider,
          model: input.model,
        },
      },
      update: data,
      create: {
        tenantId: input.tenantId,
        userId: input.userId,
        day: input.day,
        provider: input.provider,
        model: input.model,
        promptTokens,
        completionTokens,
        requests: 1,
        estimated: input.estimated,
      },
    }),
    () => undefined,
  );
}

let telemetryFailures = 0;
export function getAiTelemetryFailureCount(): number {
  return telemetryFailures;
}

/** Telemetry can never erase an answer that has already crossed the SSE boundary. */
export async function recordAiUsageBestEffort(
  input: AiUsageContribution,
  onFailure: () => void = () => { telemetryFailures += 1; },
): Promise<void> {
  try {
    await recordAiUsage(input);
  } catch {
    try { onFailure(); } catch { /* metrics must not replace the streamed answer either */ }
    logger.warn('[ai] usage telemetry write failed; streamed answer retained');
  }
}

/** Aggregate-only view. It never reads prompts, answers, thread text or credentials. */
export async function getAiUsage(
  actor: AiActor,
  fromRaw?: string,
  toRaw?: string,
): Promise<AiUsageView> {
  const range = usageRange(fromRaw, toRaw);
  const tenantScope = ADMIN_ROLES.has(actor.role);
  const where = {
    tenantId: actor.tenantId,
    day: { gte: range.from, lte: range.to },
    ...(tenantScope ? {} : { userId: actor.id }),
  };

  const [dayRowsRaw, userRowsRaw, priceRows] = await Promise.all([
    withDb(
      () => prisma.aiUsageDaily.groupBy({
        by: ['day', 'provider', 'model', 'estimated'],
        where,
        _sum: { promptTokens: true, completionTokens: true, requests: true },
      }),
      () => [],
    ),
    tenantScope
      ? withDb(
          () => prisma.aiUsageDaily.groupBy({
            by: ['userId', 'provider', 'model', 'estimated'],
            where,
            _sum: { promptTokens: true, completionTokens: true, requests: true },
          }),
          () => [],
        )
      : Promise.resolve([]),
    withDb(
      () => prisma.aiModelPrice.findMany({
        where: { tenantId: actor.tenantId },
        orderBy: [{ provider: 'asc' }, { model: 'asc' }],
      }),
      () => [],
    ),
  ]);
  const dayGroups = dayRowsRaw.map(groupOf);
  const userGroups = userRowsRaw.map(groupOf);
  const prices = priceRows.map(priceView);
  const priceMap = new Map(priceRows.map((row) => [priceKey(row.provider, row.model), row]));

  const userIds = [...new Set(userGroups.map((group) => group.userId).filter((id): id is string => Boolean(id)))];
  const users = tenantScope && userIds.length > 0
    ? await withDb(
        () => prisma.user.findMany({
          where: { tenantId: actor.tenantId, id: { in: userIds } },
          select: { id: true, email: true },
        }),
        () => [],
      )
    : [];
  const labels = new Map(users.map((user) => [user.id, user.email]));

  const totals = {
    promptTokens: 0,
    completionTokens: 0,
    requests: 0,
    costMicroUsd: 0n,
    pricedRequests: 0,
    unpricedRequests: 0,
    estimatedRequests: 0,
  };
  const days = new Map<string, DayAccumulator>();
  const models = new Map<string, ModelAccumulator>();
  const perUser = new Map<string, UserAccumulator>();

  for (const group of dayGroups) {
    const price = priceMap.get(priceKey(group.provider, group.model));
    const requests = group.requests;
    totals.promptTokens += group.promptTokens;
    totals.completionTokens += group.completionTokens;
    totals.requests += requests;
    if (group.estimated) totals.estimatedRequests += requests;
    if (price) {
      const cost = costMicroUsd(group.promptTokens, group.completionTokens, price);
      totals.costMicroUsd += cost;
      totals.pricedRequests += requests;
    } else {
      totals.unpricedRequests += requests;
    }

    const day = days.get(group.day!) ?? {
      promptTokens: 0, completionTokens: 0, requests: 0, costMicroUsd: 0n, unpricedRequests: 0,
    };
    day.promptTokens += group.promptTokens;
    day.completionTokens += group.completionTokens;
    day.requests += requests;
    if (price) day.costMicroUsd += costMicroUsd(group.promptTokens, group.completionTokens, price);
    else day.unpricedRequests += requests;
    days.set(group.day!, day);

    const key = priceKey(group.provider, group.model);
    const model = models.get(key) ?? {
      promptTokens: 0, completionTokens: 0, requests: 0,
      costMicroUsd: 0n, unpricedRequests: 0, estimated: false, priced: Boolean(price),
    };
    model.promptTokens += group.promptTokens;
    model.completionTokens += group.completionTokens;
    model.requests += requests;
    model.estimated ||= group.estimated;
    if (price) model.costMicroUsd += costMicroUsd(group.promptTokens, group.completionTokens, price);
    else model.unpricedRequests += requests;
    models.set(key, model);
  }

  for (const group of userGroups) {
    if (!group.userId) continue;
    const price = priceMap.get(priceKey(group.provider, group.model));
    const user = perUser.get(group.userId) ?? {
      promptTokens: 0, completionTokens: 0, requests: 0, costMicroUsd: 0n, unpricedRequests: 0,
    };
    user.promptTokens += group.promptTokens;
    user.completionTokens += group.completionTokens;
    user.requests += group.requests;
    if (price) user.costMicroUsd += costMicroUsd(group.promptTokens, group.completionTokens, price);
    else user.unpricedRequests += group.requests;
    perUser.set(group.userId, user);
  }

  return {
    from: range.from,
    to: range.to,
    scope: tenantScope ? 'tenant' : 'user',
    totals: {
      promptTokens: totals.promptTokens,
      completionTokens: totals.completionTokens,
      requests: totals.requests,
      costMicroUsd: Number(totals.costMicroUsd),
      pricedRequests: totals.pricedRequests,
      unpricedRequests: totals.unpricedRequests,
      estimatedRequests: totals.estimatedRequests,
    },
    byDay: [...days.entries()]
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([day, value]) => ({
        day,
        promptTokens: value.promptTokens,
        completionTokens: value.completionTokens,
        requests: value.requests,
        costMicroUsd: Number(value.costMicroUsd),
        unpricedRequests: value.unpricedRequests,
      })),
    byModel: [...models.entries()]
      .map(([key, value]) => {
        const [provider, model] = key.split('\u0000');
        return {
          provider,
          model,
          promptTokens: value.promptTokens,
          completionTokens: value.completionTokens,
          requests: value.requests,
          costMicroUsd: value.priced ? Number(value.costMicroUsd) : null,
          unpricedRequests: value.unpricedRequests,
          estimated: value.estimated,
        };
      })
      .sort((left, right) =>
        (right.promptTokens + right.completionTokens) - (left.promptTokens + left.completionTokens) ||
        left.provider.localeCompare(right.provider) ||
        left.model.localeCompare(right.model),
      ),
    byUser: tenantScope
      ? [...perUser.entries()]
          .map(([userId, value]) => ({
            userId,
            userLabel: labels.get(userId) ?? null,
            promptTokens: value.promptTokens,
            completionTokens: value.completionTokens,
            requests: value.requests,
            costMicroUsd: Number(value.costMicroUsd),
            unpricedRequests: value.unpricedRequests,
          }))
          .sort((left, right) =>
            (right.promptTokens + right.completionTokens) - (left.promptTokens + left.completionTokens) ||
            left.userId.localeCompare(right.userId),
          )
      : [],
    prices,
  };
}

function requirePricingAdmin(actor: AiActor): void {
  if (!ADMIN_ROLES.has(actor.role)) {
    throw new AiError('AI_FORBIDDEN', 'Only tenant administrators can manage AI pricing.');
  }
}

function normalizePricingTarget(input: { provider: string; model: string }): { provider: string; model: string } {
  if (!isProviderId(input.provider)) throw new VmrError('VALIDATION', 'provider is invalid');
  const model = typeof input.model === 'string' ? input.model.trim() : '';
  if (!model || model.length > 200 || /[\u0000-\u001f\u007f]/.test(model)) {
    throw new VmrError('VALIDATION', 'model must be a non-empty safe string of at most 200 characters');
  }
  return { provider: input.provider, model };
}

function microRate(value: number, name: string): number {
  if (
    !Number.isFinite(value) || value < 0 || value > AI_MODEL_RATE_MAX_USD_PER_MILLION ||
    Number(value.toFixed(6)) !== value
  ) {
    throw new VmrError('VALIDATION', `${name} must be a rate from 0 to ${AI_MODEL_RATE_MAX_USD_PER_MILLION} with at most 6 decimal places`);
  }
  const micro = Math.round(value * 1_000_000);
  if (!Number.isSafeInteger(micro) || micro > AI_MODEL_RATE_MAX_MICRO_USD_PER_MILLION) {
    throw new VmrError('VALIDATION', `${name} is outside the supported micro-USD range`);
  }
  return micro;
}

/** Admin-only, tenant-scoped list. */
export async function getAiPricing(actor: AiActor): Promise<AiUsagePrice[]> {
  requirePricingAdmin(actor);
  const rows = await withDb(
    () => prisma.aiModelPrice.findMany({
      where: { tenantId: actor.tenantId },
      orderBy: [{ provider: 'asc' }, { model: 'asc' }],
    }),
    () => [],
  );
  return rows.map(priceView);
}

/** Admin-only, audited upsert of one tenant/provider/model rate. */
export async function upsertAiPricing(actor: AiActor, input: AiPricingInput): Promise<AiUsagePrice> {
  requirePricingAdmin(actor);
  const target = normalizePricingTarget(input);
  const promptRateMicroUsdPerMillion = microRate(input.promptUsdPerMillion, 'promptUsdPerMillion');
  const completionRateMicroUsdPerMillion = microRate(input.completionUsdPerMillion, 'completionUsdPerMillion');
  let before: AiModelPriceRow | null = null;

  const row = await withDurableWrite<AiModelPriceRow>(
    async (tx: any) => {
      const where = {
        tenantId_provider_model: {
          tenantId: actor.tenantId,
          provider: target.provider,
          model: target.model,
        },
      };
      before = await tx.aiModelPrice.findUnique({ where });
      return tx.aiModelPrice.upsert({
        where,
        update: {
          promptRateMicroUsdPerMillion,
          completionRateMicroUsdPerMillion,
          updatedBy: actor.id,
        },
        create: {
          tenantId: actor.tenantId,
          provider: target.provider,
          model: target.model,
          promptRateMicroUsdPerMillion,
          completionRateMicroUsdPerMillion,
          updatedBy: actor.id,
        },
      });
    },
    (_tx: any, value: AiModelPriceRow) => ({
      action: 'ai.pricing_updated',
      targetType: 'ai-model-price',
      targetId: `${target.provider}:${target.model}`,
      actorId: actor.id,
      tenantId: actor.tenantId,
      beforeJson: auditPrice(before),
      afterJson: auditPrice(value),
    }),
    async () => { throw new VmrError('DB_UNAVAILABLE', 'AI pricing requires a durable database'); },
    { op: 'ai:pricing:upsert' },
  );
  return priceView(row);
}

/** Admin-only, idempotent, tenant-scoped delete. Unknown rows are a successful 204. */
export async function deleteAiPricing(actor: AiActor, input: AiPricingDeleteInput): Promise<void> {
  requirePricingAdmin(actor);
  const target = normalizePricingTarget(input);
  await withDurableWrite<boolean>(
    async (tx: any) => {
      const where = {
        tenantId_provider_model: {
          tenantId: actor.tenantId,
          provider: target.provider,
          model: target.model,
        },
      };
      const existing = await tx.aiModelPrice.findUnique({ where });
      if (!existing) return false;
      const removed = await tx.aiModelPrice.deleteMany({
        where: { tenantId: actor.tenantId, provider: target.provider, model: target.model },
      });
      return removed.count === 1;
    },
    (_tx: any, removed: boolean) => removed ? {
      action: 'ai.pricing_deleted',
      targetType: 'ai-model-price',
      targetId: `${target.provider}:${target.model}`,
      actorId: actor.id,
      tenantId: actor.tenantId,
      beforeJson: { provider: target.provider, model: target.model },
      afterJson: null,
    } : null,
    async () => { throw new VmrError('DB_UNAVAILABLE', 'AI pricing requires a durable database'); },
    { op: 'ai:pricing:delete' },
  );
}
