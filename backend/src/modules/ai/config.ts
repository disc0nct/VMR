import { prisma } from '../../lib/prisma.js';
import { isSqliteUrl, withDb, withDurableWrite } from '../../lib/db.js';
import { VmrError } from '../../lib/errors.js';
import { AiError } from './errors.js';
import type {
  AiActor,
  AiContextPolicy,
  AiFeatureFlags,
  AiTenantConfig,
  AiTenantConfigInput,
  EffectiveAiTenantConfig,
} from './types.js';

export const DEFAULT_AI_TENANT_CONFIG: AiTenantConfig = {
  assistantEnabled: true,
  contextEnabled: true,
  navigationHelpEnabled: true,
  remediationGuidanceEnabled: true,
  actionChipsEnabled: true,
  historyEnabled: false,
  contextPolicy: 'metadata_only',
  monthlyTokenCap: null,
};

const FLAGS = [
  'assistantEnabled',
  'contextEnabled',
  'navigationHelpEnabled',
  'remediationGuidanceEnabled',
  'actionChipsEnabled',
  'historyEnabled',
] as const;
const POLICIES = new Set<AiContextPolicy>(['off', 'metadata_only', 'full']);

function isAdmin(actor: AiActor): boolean {
  return actor.role === 'TenantAdmin' || actor.role === 'SuperAdmin';
}

function authorize(tenantId: string, actor: AiActor): void {
  if (!actor.id || actor.tenantId !== tenantId) {
    throw new AiError('AI_FORBIDDEN', 'You cannot manage AI configuration for another tenant.');
  }
  if (!isAdmin(actor)) {
    throw new AiError('AI_FORBIDDEN', 'Only tenant administrators can change AI configuration.');
  }
}

type AiConfigRow = Omit<AiTenantConfig, 'contextPolicy'> & { contextPolicy: string };

function configOf(row: AiConfigRow | null): AiTenantConfig {
  if (!row) return { ...DEFAULT_AI_TENANT_CONFIG };
  if (!POLICIES.has(row.contextPolicy as AiContextPolicy)) {
    throw new VmrError('VALIDATION', 'Stored AI context policy is invalid');
  }
  return {
    assistantEnabled: row.assistantEnabled,
    contextEnabled: row.contextEnabled,
    navigationHelpEnabled: row.navigationHelpEnabled,
    remediationGuidanceEnabled: row.remediationGuidanceEnabled,
    actionChipsEnabled: row.actionChipsEnabled,
    historyEnabled: row.historyEnabled,
    contextPolicy: row.contextPolicy as AiContextPolicy,
    monthlyTokenCap: row.monthlyTokenCap,
  };
}

function validateInput(input: AiTenantConfigInput): void {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new VmrError('VALIDATION', 'AI configuration must be an object');
  }
  for (const key of Object.keys(input)) {
    if (![...FLAGS, 'contextPolicy', 'monthlyTokenCap'].includes(key)) {
      throw new VmrError('VALIDATION', `Unknown AI configuration field: ${key}`);
    }
  }
  for (const flag of FLAGS) {
    if (input[flag] !== undefined && typeof input[flag] !== 'boolean') {
      throw new VmrError('VALIDATION', `${flag} must be a boolean`);
    }
  }
  if (input.contextPolicy !== undefined && !POLICIES.has(input.contextPolicy)) {
    throw new VmrError('VALIDATION', 'contextPolicy must be off, metadata_only, or full');
  }
  if (
    input.monthlyTokenCap !== undefined && input.monthlyTokenCap !== null &&
    (!Number.isSafeInteger(input.monthlyTokenCap) || input.monthlyTokenCap < 0 || input.monthlyTokenCap > 2_147_483_647)
  ) {
    throw new VmrError('VALIDATION', 'monthlyTokenCap must be null or a non-negative 32-bit integer');
  }
}

/** Same-process ordering for SQLite and single-instance deployments. */
const tenantUpdateQueues = new Map<string, Promise<void>>();

function withTenantConfigQueue<T>(tenantId: string, work: () => Promise<T>): Promise<T> {
  const previous = tenantUpdateQueues.get(tenantId) ?? Promise.resolve();
  let release!: () => void;
  const turn = new Promise<void>((resolve) => { release = resolve; });
  const queued = previous.catch(() => undefined).then(() => turn);
  tenantUpdateQueues.set(tenantId, queued);
  return previous.catch(() => undefined).then(work).finally(() => {
    release();
    if (tenantUpdateQueues.get(tenantId) === queued) tenantUpdateQueues.delete(tenantId);
  });
}

/** Apply only fields the caller supplied; an omitted field keeps the transactional current value. */
function mergeConfig(current: AiTenantConfig, input: AiTenantConfigInput): AiTenantConfig {
  const next: AiTenantConfig = { ...current };
  for (const flag of FLAGS) {
    if (input[flag] !== undefined) next[flag] = input[flag]!;
  }
  if (input.contextPolicy !== undefined) next.contextPolicy = input.contextPolicy;
  if (input.monthlyTokenCap !== undefined) next.monthlyTokenCap = input.monthlyTokenCap;
  return next;
}

/** Read-only defaults: a missing config row is never created by a GET. */
export async function getAiTenantConfig(tenantId: string): Promise<AiTenantConfig> {
  return withDb(
    async () => configOf(await prisma.aiTenantConfig.findUnique({ where: { tenantId } })),
    () => ({ ...DEFAULT_AI_TENANT_CONFIG }),
  );
}

/** The server-enforced view used by routes and prompt/context policy gates. */
export async function getEffectiveAiConfig(tenantId: string): Promise<EffectiveAiTenantConfig> {
  const config = await getAiTenantConfig(tenantId);
  const operatorDisabled = process.env.VMR_AI_DISABLED === '1';
  const features: AiFeatureFlags = {
    assistantEnabled: config.assistantEnabled,
    contextEnabled: config.contextEnabled,
    navigationHelpEnabled: config.navigationHelpEnabled,
    remediationGuidanceEnabled: config.remediationGuidanceEnabled,
    actionChipsEnabled: config.actionChipsEnabled,
    historyEnabled: config.historyEnabled,
  };
  return {
    ...config,
    features,
    enabled: !operatorDisabled && config.assistantEnabled,
    operatorDisabled,
    effectiveContextPolicy: config.contextEnabled ? config.contextPolicy : 'off',
  };
}

/** Partial, admin-only update; the config and its metadata-only audit commit together. */
export async function updateAiTenantConfig(
  tenantId: string,
  actor: AiActor,
  input: AiTenantConfigInput,
): Promise<AiTenantConfig> {
  authorize(tenantId, actor);
  validateInput(input);

  return withTenantConfigQueue(tenantId, () => {
    let transactionalBefore: AiTenantConfig = { ...DEFAULT_AI_TENANT_CONFIG };
    return withDurableWrite(
      async (tx: any) => {
        // PostgreSQL: serialise every instance on this tenant inside the same
        // transaction. SQLite and same-process callers are serialised by the queue.
        if (!isSqliteUrl()) {
          await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${`vmr_ai_config:${tenantId}`}))`;
        }
        const row = await tx.aiTenantConfig.findUnique({ where: { tenantId } });
        transactionalBefore = configOf(row);
        const after = mergeConfig(transactionalBefore, input);
        const updated = await tx.aiTenantConfig.upsert({
          where: { tenantId },
          update: after,
          create: { tenantId, ...after },
        });
        return configOf(updated);
      },
      (_tx: any, value: AiTenantConfig) => ({
        action: 'ai.config_updated',
        targetType: 'ai-tenant-config',
        targetId: tenantId,
        actorId: actor.id,
        tenantId,
        beforeJson: transactionalBefore,
        afterJson: value,
      }),
      async () => { throw new VmrError('DB_UNAVAILABLE', 'AI configuration requires a durable database'); },
      { op: 'ai:config:update' },
    );
  });
}
