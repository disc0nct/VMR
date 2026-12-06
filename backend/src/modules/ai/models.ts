import { __hasPinnedTransportForTests } from '../../lib/public-destination.js';
import { ANTHROPIC_VERSION } from './anthropic.js';
import { requestAiUrl } from './egress.js';
import { AiError } from './errors.js';
import { getProviderPreset } from './providers.js';
import { fixtureTransportIfEnabled } from './test-fixture.js';
import type { AiEgressPolicy, AiModelInfo, ResolvedCredential } from './types.js';

const CACHE_TTL_MS = 5 * 60_000;
const MAX_CACHE_ENTRIES = 256;
const MAX_ANTHROPIC_PAGES = 20;
const MAX_MODELS = 2_000;
const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f]/;
const NON_CHAT_MODEL = /(?:embed|moderation|whisper|transcri|tts|text[-_ ]?to[-_ ]?speech|speech[-_ ]?to[-_ ]?text|rerank|ranker|classif|dall[-_ ]?e|image[-_ ]?generation)/i;

interface CacheEntry {
  expiresAt: number;
  models: AiModelInfo[];
}

const modelCache = new Map<string, CacheEntry>();

function record(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}

function boundedText(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const text = value.trim();
  if (!text || text.length > 200 || CONTROL_CHARACTERS.test(text)) return undefined;
  return text;
}

function positiveInteger(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0 ? value : undefined;
}

function firstPositive(...values: unknown[]): number | undefined {
  for (const value of values) {
    const parsed = positiveInteger(value);
    if (parsed !== undefined) return parsed;
  }
  return undefined;
}

function isObviousNonChat(value: Record<string, unknown>, id: string, label: string): boolean {
  const explicitType = boundedText(value.type)?.toLowerCase();
  if (explicitType && !['model', 'chat', 'chat.completion', 'chat_model', 'chat-completion'].includes(explicitType)) return true;
  return NON_CHAT_MODEL.test(`${id} ${label}`);
}

function normalizeModel(value: unknown): AiModelInfo | null {
  const item = record(value);
  if (!item) return null;
  const id = boundedText(item.id) ?? boundedText(item.name);
  if (!id) return null;
  const label = boundedText(item.display_name) ?? boundedText(item.name) ?? id;
  if (isObviousNonChat(item, id, label)) return null;
  const limit = record(item.limit);
  const model: AiModelInfo = { id, label };
  const contextWindow = firstPositive(limit?.context, item.context_window, item.contextWindow, item.context_length);
  const maxOutput = firstPositive(limit?.output, item.max_output, item.maxOutput, item.max_tokens, item.output_limit);
  if (contextWindow !== undefined) model.contextWindow = contextWindow;
  if (maxOutput !== undefined) model.maxOutput = maxOutput;
  if (item.deprecated === true) model.deprecated = true;
  return model;
}

function normalizeModels(values: unknown[]): AiModelInfo[] {
  const seen = new Set<string>();
  const models: AiModelInfo[] = [];
  for (const value of values) {
    const model = normalizeModel(value);
    if (!model || seen.has(model.id)) continue;
    seen.add(model.id);
    models.push(model);
    if (models.length >= MAX_MODELS) break;
  }
  return models;
}

function cacheKey(credential: ResolvedCredential): string {
  const identity = credential.keyRef
    ? `keyRef:${credential.keyRef}`
    : `identity:${credential.cacheIdentity ?? `${credential.source}:${credential.provider}:${credential.baseUrl}`}`;
  return `${identity}|provider:${credential.provider}|baseUrl:${credential.baseUrl}`;
}

function pruneCache(now: number): void {
  for (const [key, entry] of modelCache) if (entry.expiresAt <= now) modelCache.delete(key);
}

function cachedModels(key: string): AiModelInfo[] | undefined {
  const now = Date.now();
  pruneCache(now);
  const entry = modelCache.get(key);
  if (!entry) return undefined;
  modelCache.delete(key);
  modelCache.set(key, entry);
  return entry.models.map((model) => ({ ...model }));
}

function cacheModels(key: string, models: AiModelInfo[]): void {
  const now = Date.now();
  pruneCache(now);
  while (modelCache.size >= MAX_CACHE_ENTRIES) {
    const oldest = modelCache.keys().next().value as string | undefined;
    if (oldest === undefined) break;
    modelCache.delete(oldest);
  }
  modelCache.set(key, { expiresAt: now + CACHE_TTL_MS, models: models.map((model) => ({ ...model })) });
}

function modelListUrl(credential: ResolvedCredential, afterId?: string): string {
  const url = new URL('models', `${credential.baseUrl.replace(/\/+$/, '')}/`);
  if (getProviderPreset(credential.provider).modelListFormat === 'anthropic') {
    url.searchParams.set('limit', '100');
    if (afterId !== undefined) url.searchParams.set('after_id', afterId);
  }
  return url.toString();
}

function requestHeaders(credential: ResolvedCredential): Headers {
  const headers = new Headers({ accept: 'application/json' });
  if (getProviderPreset(credential.provider).modelListFormat === 'anthropic') {
    headers.set('anthropic-version', ANTHROPIC_VERSION);
    if (credential.apiKey) headers.set('x-api-key', credential.apiKey);
  } else if (credential.apiKey) {
    headers.set('authorization', `Bearer ${credential.apiKey}`);
  }
  if (credential.provider === 'opencode-go' || credential.provider === 'opencode-console') {
    headers.set('user-agent', 'vmr-ai-assistant/0.1.0');
  }
  return headers;
}

async function cancelBody(response: Response): Promise<void> {
  try { await response.body?.cancel(); } catch { /* the capped stream may already be errored */ }
}

async function readPayload(
  response: Response,
  maxResponseBytes: number,
  signal?: AbortSignal,
): Promise<unknown> {
  const declared = Number(response.headers.get('content-length'));
  if (Number.isSafeInteger(declared) && declared > maxResponseBytes) {
    await cancelBody(response);
    throw new AiError('AI_UPSTREAM_TOO_LARGE', 'The AI provider response exceeded the configured byte cap.');
  }
  let bytes: ArrayBuffer;
  try {
    bytes = await response.arrayBuffer();
  } catch (error) {
    if (error instanceof AiError) throw error;
    if (signal?.aborted) {
      throw signal.reason?.name === 'TimeoutError'
        ? new AiError('AI_PROVIDER_TIMEOUT', 'The AI provider timed out.')
        : new AiError('AI_PROVIDER_UNAVAILABLE', 'The AI request was aborted.');
    }
    throw new AiError('AI_PROVIDER_UNAVAILABLE', 'The AI provider model list could not be read.');
  }
  if (bytes.byteLength > maxResponseBytes) {
    throw new AiError('AI_UPSTREAM_TOO_LARGE', 'The AI provider response exceeded the configured byte cap.');
  }
  try {
    return JSON.parse(new TextDecoder().decode(bytes)) as unknown;
  } catch {
    throw new AiError('AI_UPSTREAM_INVALID', 'The AI provider returned an invalid model list.');
  }
}

async function requestPage(
  credential: ResolvedCredential,
  egress: AiEgressPolicy,
  signal: AbortSignal | undefined,
  afterId?: string,
): Promise<Record<string, unknown> | null> {
  const url = modelListUrl(credential, afterId);
  const init: RequestInit = { method: 'GET', headers: requestHeaders(credential), signal };
  const fixture = fixtureTransportIfEnabled();
  if (!fixture && process.env.NODE_ENV === 'test' && !__hasPinnedTransportForTests()) {
    throw new AiError('AI_TEST_TRANSPORT_REQUIRED', 'AI tests require an explicit fixture transport.');
  }
  const response = fixture
    ? await fixture(url, init, egress, credential.networkMode, credential.provider)
    : await requestAiUrl(
      url,
      init,
      egress,
      credential.networkMode,
      credential.provider,
      true,
    );
  const custom = getProviderPreset(credential.provider).modelListFormat === 'custom';
  if (!response.ok) {
    const status = response.status;
    await cancelBody(response);
    if (custom && [404, 405, 501].includes(status)) return null;
    if (status === 401 || status === 403) {
      throw new AiError('AI_PROVIDER_AUTH', 'The AI provider rejected the configured credential.');
    }
    if (status === 429) {
      throw new AiError('AI_PROVIDER_RATE_LIMIT', 'The AI provider rate limit was reached.');
    }
    throw new AiError('AI_PROVIDER_UNAVAILABLE', 'The AI provider model list could not be retrieved.');
  }

  try {
    const payload = await readPayload(response, egress.maxResponseBytes, signal);
    const value = record(payload);
    if (!value || !Array.isArray(value.data)) {
      throw new AiError('AI_UPSTREAM_INVALID', 'The AI provider returned an invalid model list.');
    }
    return value;
  } catch (error) {
    if (custom && error instanceof AiError && error.code === 'AI_UPSTREAM_INVALID') return null;
    throw error;
  }
}

async function fetchModels(
  credential: ResolvedCredential,
  egress: AiEgressPolicy,
  signal?: AbortSignal,
): Promise<AiModelInfo[]> {
  const format = getProviderPreset(credential.provider).modelListFormat;
  if (format !== 'anthropic') {
    const page = await requestPage(credential, egress, signal);
    return page ? normalizeModels(page.data as unknown[]) : [];
  }

  const models: AiModelInfo[] = [];
  const seenIds = new Set<string>();
  const cursors = new Set<string>();
  let afterId: string | undefined;
  for (let pageNumber = 0; pageNumber < MAX_ANTHROPIC_PAGES; pageNumber += 1) {
    const page = await requestPage(credential, egress, signal, afterId);
    if (!page) break;
    for (const model of normalizeModels(page.data as unknown[])) {
      if (seenIds.has(model.id)) continue;
      seenIds.add(model.id);
      models.push(model);
      if (models.length >= MAX_MODELS) return models;
    }
    if (page.has_more !== true) break;
    const nextCursor = boundedText(page.last_id);
    if (!nextCursor || cursors.has(nextCursor)) {
      throw new AiError('AI_UPSTREAM_INVALID', 'The AI provider returned invalid model-list pagination.');
    }
    cursors.add(nextCursor);
    afterId = nextCursor;
  }
  return models;
}

/** Discover chat models through the same pinned, host-bound transport used for chat. */
export async function listAiModels(
  credential: ResolvedCredential,
  egress: AiEgressPolicy,
  signal?: AbortSignal,
  options?: { force?: boolean },
): Promise<AiModelInfo[]> {
  const key = cacheKey(credential);
  const cached = options?.force ? undefined : cachedModels(key);
  if (cached) return cached;
  const models = await fetchModels(credential, egress, signal);
  cacheModels(key, models);
  return models.map((model) => ({ ...model }));
}
