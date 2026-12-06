import { randomUUID } from 'node:crypto';
import type { AiCredential as AiCredentialRow } from '@prisma/client';
import { prisma } from '../../lib/prisma.js';
import { hasConfiguredDatabase, withDb, withDurableWrite } from '../../lib/db.js';
import { VmrError } from '../../lib/errors.js';
import { loadVaultKeyRing } from '../../lib/secret-box.js';
import { AiError } from './errors.js';
import { getProviderPreset, isProviderId } from './providers.js';
import { aiCredentialAad, openAiCredential, sealAiCredential } from './crypto.js';
import type {
  AiActor,
  CredentialInput,
  CredentialMetadata,
  CredentialScope,
  NetworkMode,
  ProviderId,
  ResolvedCredential,
} from './types.js';

type Scope = CredentialScope;
type AuditCredentialMetadata = Omit<CredentialMetadata, 'baseUrl' | 'baseUrlHost'>;
const WRITE_ROLES = new Set(['Analyst', 'Operator', 'TenantAdmin', 'SuperAdmin']);
const ADMIN_ROLES = new Set(['TenantAdmin', 'SuperAdmin']);

function isAdmin(actor: AiActor): boolean {
  return ADMIN_ROLES.has(actor.role);
}

function authorize(tenantId: string, actor: AiActor, scope: Scope): void {
  if (!actor.id || actor.tenantId !== tenantId || !WRITE_ROLES.has(actor.role)) {
    throw new AiError('AI_FORBIDDEN', 'You cannot manage AI credentials for this tenant.');
  }
  if (scope === 'tenant-default' && !isAdmin(actor)) {
    throw new AiError('AI_FORBIDDEN', 'Only tenant administrators can manage the team credential.');
  }
}

function scopeUserId(actor: AiActor, scope: Scope): string | null {
  return scope === 'me' ? actor.id : null;
}

function scopeKeyFor(tenantId: string, userId: string | null): string {
  return userId === null ? `tenant:${tenantId}` : `user:${tenantId}:${userId}`;
}

function normalizeModel(value: string): string {
  const model = typeof value === 'string' ? value.trim() : '';
  if (!model || model.length > 200 || /[\0\r\n]/.test(model)) {
    throw new VmrError('VALIDATION', 'model must be a non-empty string of at most 200 characters');
  }
  return model;
}

function normalizeBaseUrl(value: string | null | undefined): string | null {
  if (value == null || !value.trim()) return null;
  const raw = value.trim();
  if (raw.length > 2048) throw new VmrError('VALIDATION', 'baseUrl is too long');
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new VmrError('VALIDATION', 'baseUrl must be an absolute http(s) URL');
  }
  if (
    (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') ||
    parsed.username || parsed.password || parsed.search || parsed.hash
  ) {
    throw new VmrError('VALIDATION', 'baseUrl must be an absolute http(s) URL without credentials, query, or fragment');
  }
  return parsed.toString();
}

function normalizeNetworkMode(value: NetworkMode | undefined): NetworkMode | null {
  if (value === undefined) return null;
  if (value !== 'cloud' && value !== 'local') throw new VmrError('VALIDATION', 'networkMode must be cloud or local');
  return value;
}

function inferredNetworkMode(baseUrl: string, presetMode?: NetworkMode): NetworkMode {
  return presetMode ?? (new URL(baseUrl).protocol === 'http:' ? 'local' : 'cloud');
}

function baseUrlHost(baseUrl: string | null | undefined): string | undefined {
  if (!baseUrl) return undefined;
  try { return new URL(baseUrl).host; } catch { return undefined; }
}

function metadataOf(
  row: AiCredentialRow,
  scope: Scope,
  actor: AiActor,
  team: AiCredentialRow | null = null,
): CredentialMetadata {
  const provider = storedProvider(row);
  const preset = getProviderPreset(provider);
  const baseUrl = row.baseUrl ?? preset.defaultBaseUrl;
  if (row.networkMode !== null && row.networkMode !== 'cloud' && row.networkMode !== 'local') throw credentialUnreadable();
  let networkMode: NetworkMode = row.networkMode ?? (baseUrl ? inferredNetworkMode(baseUrl, preset.networkMode) : preset.networkMode ?? 'cloud');
  if (scope === 'me' && (provider === 'custom' || preset.networkMode === 'local')) {
    const inherited = team?.enabled && team.userId === null && storedProvider(team) === provider && team.baseUrl ? team : null;
    if (inherited) {
      let inheritedUrl: string;
      try { inheritedUrl = normalizeBaseUrl(inherited.baseUrl)!; }
      catch { throw credentialUnreadable(); }
      if (inherited.networkMode !== null && inherited.networkMode !== 'cloud' && inherited.networkMode !== 'local') throw credentialUnreadable();
      networkMode = inherited.networkMode ?? inferredNetworkMode(inheritedUrl, preset.networkMode);
    }
  }
  const metadata: CredentialMetadata = {
    id: row.id,
    keyRef: row.keyRef,
    scope,
    provider,
    model: row.model,
    networkMode,
    last4: row.labelLast4 ?? undefined,
    source: scope === 'me' ? 'user' : 'tenant',
    enabled: row.enabled,
  };
  if (scope === 'tenant-default' && isAdmin(actor)) {
    metadata.baseUrl = row.baseUrl ?? undefined;
    metadata.baseUrlHost = baseUrlHost(row.baseUrl);
  }
  return metadata;
}

/** Audit has a stricter secret-free boundary than admin-facing credential metadata. */
function auditMetadataOf(
  row: AiCredentialRow,
  scope: Scope,
  actor: AiActor,
  team: AiCredentialRow | null = null,
): AuditCredentialMetadata {
  const metadata = metadataOf(row, scope, actor, team);
  return {
    id: metadata.id,
    keyRef: metadata.keyRef,
    scope: metadata.scope,
    provider: metadata.provider,
    model: metadata.model,
    networkMode: metadata.networkMode,
    last4: metadata.last4,
    source: metadata.source,
    enabled: metadata.enabled,
  };
}

function credentialStorageError(): VmrError {
  return new VmrError('AI_KEY_STORAGE_UNAVAILABLE', 'AI credential key storage is unavailable; the credential was not changed');
}

function credentialUnreadable(): AiError {
  return new AiError('AI_CREDENTIAL_UNREADABLE', 'The stored AI credential could not be read safely');
}

function loadRingForSeal() {
  try { return loadVaultKeyRing(); } catch { throw credentialStorageError(); }
}

function openStoredSecret(row: AiCredentialRow): string {
  if (!row.secretEnc) throw credentialUnreadable();
  let ring;
  try { ring = loadVaultKeyRing(); } catch { throw credentialUnreadable(); }
  try {
    return openAiCredential(row.secretEnc, aiCredentialAad(row.tenantId, row.scopeKey, row.provider as ProviderId), ring);
  } catch { throw credentialUnreadable(); }
}

function sealValidated(plaintext: string, tenantId: string, scopeKey: string, provider: ProviderId, ring: ReturnType<typeof loadVaultKeyRing>): string {
  const aad = aiCredentialAad(tenantId, scopeKey, provider);
  let ciphertext: string;
  try {
    ciphertext = sealAiCredential(plaintext, aad, ring);
    openAiCredential(ciphertext, aad, ring);
    return ciphertext;
  } catch { throw credentialStorageError(); }
}

function envCredential(tenantId: string, userId: string): ResolvedCredential {
  const providerValue = process.env.VMR_AI_PROVIDER?.trim();
  const model = process.env.VMR_AI_MODEL?.trim();
  if (!providerValue || !isProviderId(providerValue) || !model) {
    throw new AiError('AI_NOT_CONFIGURED', 'No AI credential is configured for this user or tenant');
  }
  const preset = getProviderPreset(providerValue);
  let baseUrl: string;
  try { baseUrl = normalizeBaseUrl(process.env.VMR_AI_BASE_URL) ?? preset.defaultBaseUrl ?? ''; }
  catch { throw new AiError('AI_NOT_CONFIGURED', 'The environment AI endpoint is invalid'); }
  if (!baseUrl) throw new AiError('AI_NOT_CONFIGURED', 'The environment AI provider requires a base URL');
  const configuredMode = process.env.VMR_AI_NETWORK_MODE?.trim();
  if (configuredMode && configuredMode !== 'cloud' && configuredMode !== 'local') {
    throw new AiError('AI_NOT_CONFIGURED', 'The environment AI network mode is invalid');
  }
  const networkMode = (configuredMode as NetworkMode | undefined) ?? inferredNetworkMode(baseUrl, preset.networkMode);
  const apiKey = process.env.VMR_AI_API_KEY?.trim() || undefined;
  if (networkMode === 'cloud' && !apiKey) {
    throw new AiError('AI_NOT_CONFIGURED', 'The environment AI provider requires an API key');
  }
  return {
    source: 'env', provider: providerValue, model, baseUrl, networkMode, apiKey,
    last4: apiKey ? apiKey.slice(-4) : undefined,
    cacheIdentity: `${tenantId}:${userId}:${providerValue}:${baseUrl}`,
  };
}

function storedProvider(row: AiCredentialRow): ProviderId {
  if (!isProviderId(row.provider)) throw credentialUnreadable();
  return row.provider;
}

function resolveStoredCredential(
  row: AiCredentialRow,
  team: AiCredentialRow | null,
  options?: { allowEmptyModel?: boolean },
): ResolvedCredential {
  const provider = storedProvider(row);
  const preset = getProviderPreset(provider);
  // Model-less rows exist for discovery-first setup (key saved, model not yet
  // picked). Only the models route may resolve one (allowEmptyModel); chat
  // resolution skips such rows instead (see resolveAiCredential).
  if (!options?.allowEmptyModel && !row.model.trim()) throw credentialUnreadable();
  // A personal URL is forbidden at write time and refused here too, so a
  // corrupted/malicious row can never be combined with a tenant default key.
  if (row.userId !== null && row.baseUrl !== null) throw credentialUnreadable();

  let baseUrl = row.baseUrl ?? preset.defaultBaseUrl;
  let inheritedNetworkMode: NetworkMode | null = null;
  if (row.userId !== null && (provider === 'custom' || preset.networkMode === 'local')) {
    const inherited = team?.enabled && team.userId === null && storedProvider(team) === provider && team.baseUrl
      ? team
      : null;
    if (inherited) {
      baseUrl = inherited.baseUrl!;
      if (inherited.networkMode !== null && inherited.networkMode !== 'cloud' && inherited.networkMode !== 'local') {
        throw credentialUnreadable();
      }
      inheritedNetworkMode = inherited.networkMode;
    } else {
      baseUrl = preset.defaultBaseUrl;
    }
  }
  if (!baseUrl) throw credentialUnreadable();
  let normalized: string;
  try { normalized = normalizeBaseUrl(baseUrl)!; } catch { throw credentialUnreadable(); }
  const networkMode = row.networkMode ?? inheritedNetworkMode ?? inferredNetworkMode(normalized, preset.networkMode);
  if (networkMode !== 'cloud' && networkMode !== 'local') throw credentialUnreadable();

  let apiKey: string | undefined;
  if (row.secretEnc !== null) {
    apiKey = openStoredSecret(row);
    if (!apiKey) throw credentialUnreadable();
  } else if (networkMode === 'cloud') {
    throw credentialUnreadable();
  }
  return {
    source: row.userId === null ? 'tenant' : 'user',
    provider,
    model: row.model,
    baseUrl: normalized,
    networkMode,
    apiKey,
    last4: row.labelLast4 ?? (apiKey ? apiKey.slice(-4) : undefined),
    keyRef: row.keyRef,
  };
}

/** Resolve enabled personal -> enabled team -> deployment environment, as one key/endpoint unit. */
export async function resolveAiCredential(tenantId: string, userId: string): Promise<ResolvedCredential> {
  const state = await withDb<{
    kind: 'db'; userTenantId: string | null; personal: AiCredentialRow | null; team: AiCredentialRow | null;
  } | { kind: 'demo' }>(
    async () => {
      const [user, personal, team] = await Promise.all([
        prisma.user.findUnique({ where: { id: userId }, select: { tenantId: true } }),
        prisma.aiCredential.findFirst({ where: { tenantId, userId, enabled: true } }),
        prisma.aiCredential.findFirst({ where: { tenantId, userId: null, enabled: true } }),
      ]);
      return { kind: 'db' as const, userTenantId: user?.tenantId ?? null, personal, team };
    },
    () => ({ kind: 'demo' as const }),
  );
  if (state.kind === 'demo') return envCredential(tenantId, userId);
  if (!state.userTenantId || state.userTenantId !== tenantId) {
    throw new AiError('AI_FORBIDDEN', 'You cannot resolve an AI credential for another tenant');
  }
  // A model-less saved row is a discovery-in-progress credential, not a chat
  // credential: skip it like an absent row so a saved-but-unfinished personal
  // key can never shadow a working team/env credential (or vice versa).
  if (state.personal?.model.trim()) return resolveStoredCredential(state.personal, state.team);
  if (state.team?.model.trim()) return resolveStoredCredential(state.team, null);
  return envCredential(tenantId, userId);
}

/** Resolve one exact saved row for save-and-test, including a disabled row. */
export async function resolveAiCredentialForScope(
  actor: AiActor,
  scope: CredentialScope,
  options?: { allowEmptyModel?: boolean },
): Promise<ResolvedCredential> {
  authorize(actor.tenantId, actor, scope);
  const state = await withDb<{
    kind: 'db'; userTenantId: string | null; row: AiCredentialRow | null; team: AiCredentialRow | null;
  } | { kind: 'demo' }>(
    async () => {
      const [user, row, team] = await Promise.all([
        prisma.user.findUnique({ where: { id: actor.id }, select: { tenantId: true } }),
        scope === 'me'
          ? prisma.aiCredential.findUnique({ where: { scopeKey: scopeKeyFor(actor.tenantId, actor.id) } })
          : prisma.aiCredential.findFirst({ where: { tenantId: actor.tenantId, userId: null } }),
        scope === 'me'
          ? prisma.aiCredential.findFirst({ where: { tenantId: actor.tenantId, userId: null } })
          : Promise.resolve(null),
      ]);
      return { kind: 'db' as const, userTenantId: user?.tenantId ?? null, row, team };
    },
    () => ({ kind: 'demo' as const }),
  );
  if (state.kind === 'demo' || !state.row) {
    throw new AiError('AI_NOT_CONFIGURED', 'No saved AI credential exists for the selected scope.');
  }
  if (!state.userTenantId || state.userTenantId !== actor.tenantId) {
    throw new AiError('AI_FORBIDDEN', 'You cannot resolve an AI credential for another tenant');
  }
  return resolveStoredCredential(state.row, state.team, options);
}

/** Browser metadata only: mine plus the team row, with team endpoint host restricted to admins. */
export async function listAiCredentials(tenantId: string, actor: AiActor): Promise<{
  mine: CredentialMetadata | null;
  tenantDefault: CredentialMetadata | null;
}> {
  authorize(tenantId, actor, 'me');
  return withDb(
    async () => {
      const [mine, tenantDefault] = await Promise.all([
        prisma.aiCredential.findUnique({ where: { scopeKey: scopeKeyFor(tenantId, actor.id) } }),
        prisma.aiCredential.findUnique({ where: { scopeKey: scopeKeyFor(tenantId, null) } }),
      ]);
      return {
        mine: mine ? metadataOf(mine, 'me', actor, tenantDefault) : null,
        tenantDefault: tenantDefault ? metadataOf(tenantDefault, 'tenant-default', actor) : null,
      };
    },
    () => ({ mine: null, tenantDefault: null }),
  );
}

/** Seal/validate first, then commit the scoped credential and metadata-only audit together. */
export async function upsertAiCredential(
  tenantId: string,
  actor: AiActor,
  scope: Scope,
  input: CredentialInput,
): Promise<CredentialMetadata> {
  authorize(tenantId, actor, scope);
  if (!hasConfiguredDatabase()) throw new VmrError('DB_UNAVAILABLE', 'AI credentials require a durable database');
  if (!input || typeof input !== 'object' || !isProviderId(input.provider)) {
    throw new VmrError('VALIDATION', 'provider is not supported');
  }
  const provider = input.provider;
  const preset = getProviderPreset(provider);
  // Empty/omitted model = discovery-first save (see credentialRequestSchema):
  // resolved against `existing` below — create stores "", update preserves.
  const requestedModel = typeof input.model === 'string' ? input.model.trim() : '';
  const requestedBaseUrl = normalizeBaseUrl(input.baseUrl);
  const requestedNetworkMode = normalizeNetworkMode(input.networkMode);
  if (scope === 'me' && (requestedBaseUrl !== null || requestedNetworkMode !== null)) {
    throw new AiError('AI_FORBIDDEN', 'Personal credentials inherit endpoints; only tenant admins can set a team endpoint');
  }
  if (input.clearBaseUrl !== undefined && typeof input.clearBaseUrl !== 'boolean') {
    throw new VmrError('VALIDATION', 'clearBaseUrl must be a boolean');
  }
  if (input.clearBaseUrl === true && requestedBaseUrl !== null) {
    throw new VmrError('VALIDATION', 'clearBaseUrl cannot be combined with baseUrl');
  }
  if (scope === 'me' && input.clearBaseUrl === true) {
    throw new AiError('AI_FORBIDDEN', 'Personal credentials inherit endpoints; only tenant admins can set a team endpoint');
  }
  if (provider === 'custom' && input.clearBaseUrl === true) {
    throw new VmrError('VALIDATION', 'A custom team provider endpoint cannot be cleared');
  }
  if (input.enabled !== undefined && typeof input.enabled !== 'boolean') {
    throw new VmrError('VALIDATION', 'enabled must be a boolean');
  }
  if (input.apiKey !== undefined && typeof input.apiKey !== 'string') {
    throw new VmrError('VALIDATION', 'apiKey must be a string');
  }
  const apiKey = input.apiKey?.trim() ?? '';
  if (apiKey.length > 8192) throw new VmrError('VALIDATION', 'apiKey is too long');
  const userId = scopeUserId(actor, scope);
  const scopeKey = scopeKeyFor(tenantId, userId);

  const existing = await withDb<AiCredentialRow | null>(
    () => prisma.aiCredential.findUnique({ where: { scopeKey } }),
    () => null,
  );
  if (existing && (existing.tenantId !== tenantId || existing.userId !== userId)) throw credentialUnreadable();
  const model = requestedModel ? normalizeModel(requestedModel) : existing?.model ?? '';
  const baseUrl = scope === 'tenant-default'
    ? input.clearBaseUrl === true
      ? preset.defaultBaseUrl ?? null
      : requestedBaseUrl ?? (existing && existing.provider !== provider
        ? preset.defaultBaseUrl ?? null
        : existing?.baseUrl ?? null)
    : null;
  if (provider === 'custom' && scope === 'tenant-default' && !baseUrl) {
    throw new VmrError('VALIDATION', 'A custom team provider requires a baseUrl');
  }

  let team: AiCredentialRow | null = null;
  let inheritedNetworkMode: NetworkMode | null = null;
  if (scope === 'me' && (provider === 'custom' || preset.networkMode === 'local')) {
    team = await withDb<AiCredentialRow | null>(
      () => prisma.aiCredential.findFirst({ where: { tenantId, userId: null, provider, enabled: true } }),
      () => null,
    );
    if (provider === 'custom' && !team?.baseUrl) {
      throw new VmrError('VALIDATION', 'A personal custom provider requires an enabled matching team endpoint');
    }
    if (team?.baseUrl) {
      try { normalizeBaseUrl(team.baseUrl); }
      catch { throw new VmrError('VALIDATION', 'The inherited team endpoint is invalid'); }
      if (team.networkMode !== null && team.networkMode !== 'cloud' && team.networkMode !== 'local') {
        throw new VmrError('VALIDATION', 'The inherited team network mode is invalid');
      }
      inheritedNetworkMode = team.networkMode;
    }
  }

  const ring = loadRingForSeal();
  let secretEnc = existing?.secretEnc ?? null;
  let labelLast4 = existing?.labelLast4 ?? null;
  let changedSecret = false;
  if (apiKey) {
    secretEnc = sealValidated(apiKey, tenantId, scopeKey, provider, ring);
    labelLast4 = apiKey.slice(-4);
    changedSecret = true;
  } else if (secretEnc) {
    // Blank means preserve, but a provider change must decrypt with the old AAD
    // and re-seal under the new one. Existing ciphertext is still authenticated.
    const plaintext = openStoredSecret(existing!);
    if (existing!.provider !== provider) {
      secretEnc = sealValidated(plaintext, tenantId, scopeKey, provider, ring);
      changedSecret = true;
    }
  } else {
    const networkMode = requestedNetworkMode ?? inheritedNetworkMode ?? preset.networkMode ??
      (baseUrl ? inferredNetworkMode(baseUrl) : 'cloud');
    if (networkMode === 'cloud') {
      throw new VmrError('VALIDATION', 'A cloud provider requires a non-empty API key');
    }
  }

  const networkMode = scope === 'tenant-default'
    ? requestedNetworkMode ?? preset.networkMode ?? (baseUrl ? inferredNetworkMode(baseUrl) : null)
    : null;
  const keyRef = existing?.keyRef ?? `ai_${randomUUID().replace(/-/g, '')}`;
  const enabled = input.enabled ?? existing?.enabled ?? true;
  const data = {
    tenantId, userId, scopeKey, provider, model, baseUrl, networkMode,
    secretEnc, keyRef, labelLast4, enabled,
  };
  const beforeMetadata = existing ? auditMetadataOf(existing, scope, actor, team) : null;

  const row = await withDurableWrite(
    (tx: any) => tx.aiCredential.upsert({
      where: { scopeKey },
      update: data,
      create: data,
    }),
    (_tx: any, value: AiCredentialRow) => ({
      action: 'ai.credential_saved',
      targetType: 'ai-credential',
      targetId: value.keyRef,
      actorId: actor.id,
      tenantId,
      beforeJson: beforeMetadata,
      afterJson: { ...auditMetadataOf(value, scope, actor, team), changedSecret },
    }),
    async () => { throw new VmrError('DB_UNAVAILABLE', 'AI credentials require a durable database'); },
    { op: 'ai:credential:upsert' },
  );
  return metadataOf(row, scope, actor, team);
}

/** Idempotent scoped delete; a real deletion and its secret-free audit are one commit. */
export async function deleteAiCredential(tenantId: string, actor: AiActor, scope: Scope): Promise<void> {
  authorize(tenantId, actor, scope);
  if (!hasConfiguredDatabase()) throw new VmrError('DB_UNAVAILABLE', 'AI credentials require a durable database');
  const userId = scopeUserId(actor, scope);
  const scopeKey = scopeKeyFor(tenantId, userId);
  const state = await withDb<{ existing: AiCredentialRow | null; team: AiCredentialRow | null }>(
    async () => ({
      existing: await prisma.aiCredential.findUnique({ where: { scopeKey } }),
      team: await prisma.aiCredential.findUnique({ where: { scopeKey: scopeKeyFor(tenantId, null) } }),
    }),
    () => ({ existing: null, team: null }),
  );
  const { existing, team } = state;
  if (!existing) return;
  if (existing.tenantId !== tenantId || existing.userId !== userId) throw credentialUnreadable();
  const beforeMetadata = auditMetadataOf(existing, scope, actor, team);

  await withDurableWrite(
    async (tx: any) => {
      const removed = await tx.aiCredential.deleteMany({ where: { id: existing.id, tenantId, scopeKey } });
      return { removed: removed.count === 1 };
    },
    (_tx: any, value: { removed: boolean }) => value.removed ? ({
      action: 'ai.credential_deleted',
      targetType: 'ai-credential',
      targetId: existing.keyRef,
      actorId: actor.id,
      tenantId,
      beforeJson: beforeMetadata,
      afterJson: null,
    }) : null,
    async () => { throw new VmrError('DB_UNAVAILABLE', 'AI credentials require a durable database'); },
    { op: 'ai:credential:delete' },
  );
}
