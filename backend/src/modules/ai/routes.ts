import { randomBytes, randomUUID } from 'node:crypto';
import express, { type Response } from 'express';
import { z } from 'zod';
import type { AuthRequest } from '../../middleware/auth.js';
import { authRequired } from '../../middleware/auth.js';
import { asyncHandler } from '../../middleware/async-handler.js';
import { AiError } from './errors.js';
import { getEffectiveAiConfig, updateAiTenantConfig } from './config.js';
import {
  deleteAiCredential,
  listAiCredentials,
  resolveAiCredential,
  resolveAiCredentialForScope,
  upsertAiCredential,
} from './credentials.js';
import { resolveAiContext, type ResolvedContext } from './context.js';
import { listAiModels } from './models.js';
import { buildContextEnvelope, buildSystemPrompt } from './prompt.js';
import { streamChat, type ProviderTransport } from './openai.js';
import { estimateTokens, promptText } from './sse.js';
import {
  AI_CONCURRENCY_DEFAULT_LEASE_MS,
  aiRateLimitHeaders,
  consumeAiRequestLimit,
  acquireAiConcurrency,
  type AiConcurrencyGate,
} from './rate-limit.js';
import {
  chatRequestSchema,
  contextPreviewQuerySchema,
  credentialRequestSchema,
  modelDiscoveryQuerySchema,
  pricingDeleteSchema,
  pricingRequestSchema,
  tenantConfigRequestSchema,
  testRequestSchema,
  usageQuerySchema,
  type AiChatRequest,
} from './schemas.js';
import {
  assertAiTokenBudget,
  deleteAiPricing,
  getAiPricing,
  getAiUsage,
  recordAiUsageBestEffort,
  upsertAiPricing,
} from './usage.js';
import {
  AI_THREAD_RESERVATION_MIN_LEASE_MS,
  appendAiThreadUserMessage,
  completeAiThreadAssistantMessage,
  createAiThread,
  deleteAiThread,
  deleteAiThreadAssistantPlaceholder,
  getAiThread,
  listAiThreads,
  reserveAiThreadModeTurn,
  type AiThreadModeReservation,
  type AiThreadTurnReservation,
} from './threads.js';
import type { AiActor, AiEgressPolicy, EffectiveAiTenantConfig, ResolvedCredential } from './types.js';

const AI_ROLES = new Set(['Analyst', 'Operator', 'TenantAdmin', 'SuperAdmin']);
const ADMIN_ROLES = new Set(['TenantAdmin', 'SuperAdmin']);
const DEFAULT_MAX_TOKENS = 1024;
const DEFAULT_TIMEOUT_MS = 120_000;
const DEFAULT_RESPONSE_BYTES = 256 * 1024;
const HEARTBEAT_MS = 15_000;
const DEFAULT_DRAIN_TIMEOUT_MS = 15_000;
const CONCURRENCY_CLEANUP_MARGIN_MS = 1_000;
const AI_THREAD_POST_PROVIDER_GRACE_MS = 60_000;

/** The browser may suggest only the first prompt that becomes the sealed title. */
const threadCreateRequestSchema = z.object({
  firstPrompt: z.string().trim().min(1).max(4000).optional(),
}).strict();
/** A list cursor is a bounded thread id; invalid/foreign ids are a 400, not 404. */
const threadListQuerySchema = z.object({
  cursor: z.string().min(1).max(128).refine(
    (value) => !/[\u0000\r\n]/.test(value),
    'cursor contains control characters',
  ).optional(),
}).strict();

export interface AiRouterOptions {
  transport?: ProviderTransport;
  heartbeatMs?: number;
  drainTimeoutMs?: number;
  onTelemetryFailure?: () => void;
  /** Test/embedding seam for proving the derived lease reaches admission. */
  concurrencyGate?: Pick<AiConcurrencyGate, 'acquire'>;
}

function actorOf(req: AuthRequest): AiActor {
  if (!req.user) throw new AiError('AI_FORBIDDEN', 'Authentication is required for AI routes.');
  return req.user;
}

function requireAiRole(req: AuthRequest, res: Response, next: express.NextFunction): void {
  if (!req.user) {
    res.status(401).json({ error: 'Missing token', code: 'AUTH_REQUIRED' });
    return;
  }
  if (!AI_ROLES.has(req.user.role)) {
    res.status(403).json({ error: 'Your role cannot use the AI assistant.', code: 'AI_FORBIDDEN' });
    return;
  }
  next();
}

function requireAiAdmin(req: AuthRequest, res: Response, next: express.NextFunction): void {
  if (!req.user || !ADMIN_ROLES.has(req.user.role)) {
    res.status(403).json({ error: 'Only tenant administrators can manage team AI settings.', code: 'AI_FORBIDDEN' });
    return;
  }
  next();
}

/** Close the PUBLIC_READ GET hole without re-authenticating a principal the global gate already verified. */
const aiAuthentication = asyncHandler(async (req: AuthRequest, res, next) => {
  if (!req.user) await authRequired(req, res, () => undefined);
  if (!req.user) return;
  requireAiRole(req, res, next);
});

function listEnv(name: string): string[] {
  return (process.env[name] ?? '').split(',').map((value) => value.trim()).filter(Boolean);
}

function positiveEnv(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return fallback;
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value <= 0 || value > 2_147_483_647) {
    throw new AiError('AI_EGRESS_DENIED', 'The AI egress limit configuration is invalid.', 500);
  }
  return value;
}

function egressPolicy(): AiEgressPolicy {
  return {
    cloudHostAllowlist: listEnv('VMR_AI_EGRESS_ALLOWLIST'),
    localOrigins: listEnv('VMR_AI_LOCAL_ORIGINS'),
    allowLocalEgress: process.env.VMR_AI_ALLOW_LOCAL_EGRESS === '1',
    timeoutMs: positiveEnv('VMR_AI_TIMEOUT_MS', DEFAULT_TIMEOUT_MS),
    maxResponseBytes: positiveEnv('VMR_AI_MAX_RESPONSE_BYTES', DEFAULT_RESPONSE_BYTES),
  };
}

function vaultKeySource(): 'ring' | 'master' | 'lab' {
  if (process.env.VAULT_KEYS?.trim()) return 'ring';
  if (process.env.VAULT_MASTER_KEY?.trim()) return 'master';
  return 'lab';
}

async function configPayload(actor: AiActor): Promise<Record<string, unknown>> {
  const config = await getEffectiveAiConfig(actor.tenantId);
  let resolvedProvider: { provider: string; model: string; source: ResolvedCredential['source'] } | null = null;
  try {
    const credential = await resolveAiCredential(actor.tenantId, actor.id);
    resolvedProvider = { provider: credential.provider, model: credential.model, source: credential.source };
  } catch (error) {
    if (!(error instanceof AiError) || error.code !== 'AI_NOT_CONFIGURED') throw error;
  }
  return {
    enabled: config.enabled,
    operatorDisabled: config.operatorDisabled,
    features: config.features,
    contextPolicy: config.contextPolicy,
    monthlyTokenCap: config.monthlyTokenCap,
    keySource: vaultKeySource(),
    resolvedProvider,
  };
}

function waitForDrain(
  res: Response,
  signal: AbortSignal,
  drainTimeoutMs: number,
  onTimeout?: () => void,
): Promise<void> {
  if (signal.aborted || res.destroyed || res.writableEnded) return Promise.reject(new AiError('AI_PROVIDER_UNAVAILABLE', 'The AI request was aborted.'));
  return new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      cleanup();
      try { onTimeout?.(); } finally {
        reject(new AiError('AI_PROVIDER_UNAVAILABLE', 'The AI response stream timed out.'));
      }
    }, drainTimeoutMs);
    timer.unref?.();
    const cleanup = () => {
      clearTimeout(timer);
      res.removeListener('drain', onDrain);
      res.removeListener('close', onClose);
      signal.removeEventListener('abort', onAbort);
    };
    const onDrain = () => { cleanup(); resolve(); };
    const onClose = () => { cleanup(); reject(new AiError('AI_PROVIDER_UNAVAILABLE', 'The AI request was aborted.')); };
    const onAbort = () => { cleanup(); reject(new AiError('AI_PROVIDER_UNAVAILABLE', 'The AI request was aborted.')); };
    res.once('drain', onDrain);
    res.once('close', onClose);
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

/** A single backpressure-aware normalized SSE write boundary. */
export async function writeAiSseEvent(
  res: Response,
  event: 'meta' | 'delta' | 'done' | 'error',
  data: unknown,
  signal: AbortSignal,
  drainTimeoutMs: number = DEFAULT_DRAIN_TIMEOUT_MS,
  onTimeout?: () => void,
): Promise<void> {
  if (signal.aborted || res.destroyed || res.writableEnded) throw new AiError('AI_PROVIDER_UNAVAILABLE', 'The AI request was aborted.');
  const frame = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  if (!res.write(frame)) await waitForDrain(res, signal, drainTimeoutMs, onTimeout);
}

function effectiveFeatures(config: EffectiveAiTenantConfig) {
  return {
    navigationHelpEnabled: config.features.navigationHelpEnabled,
    remediationGuidanceEnabled: config.features.remediationGuidanceEnabled,
  };
}

async function runCompletion(
  req: AuthRequest,
  res: Response,
  kind: 'chat' | 'test',
  options: AiRouterOptions,
): Promise<void> {
  const actor = actorOf(req);
  const config = await getEffectiveAiConfig(actor.tenantId);
  if (!config.enabled) throw new AiError('AI_DISABLED', 'The AI assistant is disabled for this tenant.');

  // Operator egress configuration is validated before any concurrency slot is
  // held, and this exact policy is reused for the provider call below.
  const policy = egressPolicy();
  const drainTimeoutMs = Number.isSafeInteger(options.drainTimeoutMs) && (options.drainTimeoutMs ?? 0) > 0
    ? options.drainTimeoutMs!
    : DEFAULT_DRAIN_TIMEOUT_MS;
  const leaseMs = Math.max(
    AI_CONCURRENCY_DEFAULT_LEASE_MS,
    policy.timeoutMs + drainTimeoutMs + CONCURRENCY_CLEANUP_MARGIN_MS,
  );
  const reservationLeaseMs = Math.max(
    AI_THREAD_RESERVATION_MIN_LEASE_MS,
    policy.timeoutMs + drainTimeoutMs + AI_THREAD_POST_PROVIDER_GRACE_MS,
  );

  const limit = await consumeAiRequestLimit(kind, actor.id, actor.tenantId);
  if (!limit.allowed) {
    for (const [name, value] of Object.entries(aiRateLimitHeaders(limit))) res.set(name, value);
    throw new AiError('AI_RATE_LIMITED', 'Too many AI requests; retry shortly.');
  }

  const lease = options.concurrencyGate
    ? await options.concurrencyGate.acquire(actor.id, actor.tenantId, leaseMs)
    : await acquireAiConcurrency(actor.id, actor.tenantId, leaseMs);
  const upstreamAbort = new AbortController();
  const onClose = () => {
    if (!res.writableEnded) upstreamAbort.abort(new Error('client disconnected'));
  };
  res.on('close', onClose);
  const onDrainTimeout = () => {
    upstreamAbort.abort(new Error('downstream drain timeout'));
    if (!res.destroyed) res.destroy();
  };
  const writeEvent = (event: 'meta' | 'delta' | 'done' | 'error', data: unknown) =>
    writeAiSseEvent(res, event, data, upstreamAbort.signal, drainTimeoutMs, onDrainTimeout);
  let heartbeat: ReturnType<typeof setInterval> | undefined;
  let completed = false;
  let reservation: AiThreadTurnReservation | AiThreadModeReservation | null = null;
  let reservationThreadId: string | null = null;
  let assistantCompleted = false;
  const cleanupReservation = async (): Promise<void> => {
    if (!reservation || !reservationThreadId || assistantCompleted) return;
    try {
      await deleteAiThreadAssistantPlaceholder(actor, reservationThreadId, reservation.assistantId);
      reservation = null;
    } catch {
      // The user row remains durable. A cleanup failure leaves only an
      // invisible, capacity-consuming placeholder for the lease reaper.
      console.warn('[ai] thread assistant reservation cleanup failed');
    }
  };

  try {
    const testBody = kind === 'test' ? testRequestSchema.parse(req.body ?? {}) : null;
    const body: AiChatRequest = kind === 'chat'
      ? chatRequestSchema.parse(req.body)
      : { ...(testBody ?? {}), message: 'Reply with a short confirmation that the AI provider connection works.', includeContext: false };
    const credential = testBody?.credentialScope
      ? await resolveAiCredentialForScope(actor, testBody.credentialScope)
      : await resolveAiCredential(actor.tenantId, actor.id);
    let context: ResolvedContext | null = null;
    if (kind === 'chat' && body.includeContext && body.context && config.effectiveContextPolicy !== 'off') {
      context = await resolveAiContext(actor, body.context, config.effectiveContextPolicy);
    }

    const systemParts = [buildSystemPrompt(actor.role, kind === 'chat' ? body.pagePath : undefined, effectiveFeatures(config))];
    if (context) systemParts.push(buildContextEnvelope(context, randomBytes(24).toString('base64url')));

    // A mode turn resolves its prompt and bounded history from the owner thread
    // under the store's row lock. The client message/history are deliberately
    // ignored, and no new user row is created. If the token cap then refuses the
    // request, the outer finally releases this short-lived reservation.
    let modeReservation: AiThreadModeReservation | null = null;
    if (kind === 'chat' && body.threadMode) {
      reservationThreadId = body.threadId!;
      modeReservation = await reserveAiThreadModeTurn(
        actor,
        body.threadId!,
        body.threadMode,
        reservationLeaseMs,
      );
      reservation = modeReservation;
    }

    const messages = [
      ...(modeReservation
        ? modeReservation.history
        : kind === 'chat' ? body.history ?? [] : []),
      { role: 'user' as const, content: modeReservation ? modeReservation.userText : body.message! },
    ];
    const chatRequest = {
      system: systemParts.join('\n\n'),
      messages,
      maxTokens: DEFAULT_MAX_TOKENS,
      signal: upstreamAbort.signal,
      sessionId: body.sessionId,
    };
    await assertAiTokenBudget(
      actor.tenantId,
      config.monthlyTokenCap,
      estimateTokens(promptText(chatRequest)),
      DEFAULT_MAX_TOKENS,
    );
    // Ownership, history capability, capacity and the durable user+assistant
    // reservation all succeed before SSE headers or provider work. The
    // transaction is closed here; no database transaction spans streamChat.
    if (body.threadId && !modeReservation) {
      reservationThreadId = body.threadId;
      reservation = await appendAiThreadUserMessage(actor, body.threadId, body.message!, reservationLeaseMs);
    }
    res.status(200);
    res.set({
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    });
    res.flushHeaders?.();

    const heartbeatMs = options.heartbeatMs ?? HEARTBEAT_MS;
    heartbeat = setInterval(() => {
      if (!res.destroyed && !res.writableEnded && !res.writableNeedDrain) res.write(': heartbeat\n\n');
    }, heartbeatMs);
    heartbeat.unref?.();

    try {
      await writeEvent('meta', {
        provider: credential.provider,
        model: credential.model,
        source: credential.source,
        contextPolicy: context?.policy ?? 'off',
        context: context ? { type: context.pointer.type, id: context.pointer.id, label: context.label } : null,
        contextPreview: context?.preview ?? null,
        requestId: randomUUID(),
      });

      let usage = {
        promptTokens: estimateTokens(promptText(chatRequest)),
        completionTokens: 0,
        estimated: true,
      };
      let outputChars = 0;
      let assistantText = '';
      let finishReason = 'stop';
      for await (const chunk of streamChat(chatRequest, credential, policy, options.transport)) {
        if (upstreamAbort.signal.aborted) throw new AiError('AI_PROVIDER_UNAVAILABLE', 'The AI request was aborted.');
        if (chunk.type === 'text') {
          outputChars += chunk.text.length;
          assistantText += chunk.text;
          await writeEvent('delta', { text: chunk.text });
        } else if (chunk.type === 'usage') {
          usage = { promptTokens: chunk.promptTokens, completionTokens: chunk.completionTokens, estimated: chunk.estimated };
        } else {
          finishReason = chunk.reason;
        }
      }
      if (usage.estimated && usage.completionTokens === 0 && outputChars > 0) {
        usage = { ...usage, completionTokens: Math.ceil(outputChars / 4) };
      }
      // Commit the durable answer before any best-effort telemetry delay. The
      // reservation lease includes post-provider grace for this transaction.
      let persisted = false;
      if (body.threadId) {
        try {
          await completeAiThreadAssistantMessage(actor, body.threadId, reservation!.assistantId, assistantText, {
            provider: credential.provider,
            model: credential.model,
            source: credential.source,
            contextPolicy: context?.policy ?? 'off',
            contextType: context?.pointer.type ?? null,
            contextId: context?.pointer.id ?? null,
            contextLabel: context?.label ?? null,
            usagePrompt: usage.promptTokens,
            usageCompletion: usage.completionTokens,
            contextPreview: context?.preview ?? null,
          });
          assistantCompleted = true;
          persisted = true;
        } catch {
          // The answer has already reached the browser. A post-stream storage
          // failure must not replace it with an error or claim it was saved.
          await cleanupReservation();
          console.warn('[ai] thread assistant persistence failed; streamed answer retained');
        }
      }
      await recordAiUsageBestEffort({
        tenantId: actor.tenantId,
        userId: actor.id,
        day: new Date().toISOString().slice(0, 10),
        provider: credential.provider,
        model: credential.model,
        ...usage,
      }, options.onTelemetryFailure);
      await writeEvent('done', {
        usage,
        finishReason,
        ...(body.threadId ? { persisted } : {}),
      });
      completed = true;
      res.end();
    } catch (error) {
      await cleanupReservation();
      // A client disconnect is not a provider failure and there is no peer left
      // to notify. Suppress the global error funnel after headers in this case.
      if (upstreamAbort.signal.aborted || res.destroyed) return;
      const safe = error instanceof AiError
        ? error
        : new AiError('AI_PROVIDER_UNAVAILABLE', 'The AI provider could not complete the request.');
      try {
        await writeEvent('error', { code: safe.code, message: safe.message });
        completed = true;
        res.end();
      } catch {
        if (!res.destroyed) res.destroy();
      }
    }
  } finally {
    if (heartbeat) clearInterval(heartbeat);
    res.removeListener('close', onClose);
    if (!completed && !upstreamAbort.signal.aborted) upstreamAbort.abort(new Error('request finished'));
    await cleanupReservation();
    await lease.release();
  }
}

export function createAiRouter(options: AiRouterOptions = {}): express.Router {
  const router = express.Router();
  // This must precede authentication so 401/403/400/429/upstream failures are
  // just as non-cacheable as a successful model-list response.
  router.use('/models', (_req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });
  // A context preview reveals record labels and grounding links, so no
  // outcome may be cached: this also precedes authentication for the same
  // reason as /models (401/403/400/429/404).
  router.use('/context-preview', (_req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });
  // Thread metadata and message text are owner-private; no outcome may be
  // cached, including an authentication or ownership refusal.
  router.use('/threads', (_req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });
  // Usage is aggregate-only but still tenant/owner-private; pricing is
  // admin-private. Both must be non-cacheable on every outcome, including 401.
  router.use('/usage', (_req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });
  router.use('/pricing', (_req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });
  router.use(aiAuthentication);

  router.get('/config', asyncHandler(async (req: AuthRequest, res) => {
    res.json(await configPayload(actorOf(req)));
  }));
  router.put('/config', requireAiAdmin, asyncHandler(async (req: AuthRequest, res) => {
    const actor = actorOf(req);
    res.json(await updateAiTenantConfig(actor.tenantId, actor, tenantConfigRequestSchema.parse(req.body)));
  }));

  router.get('/threads', asyncHandler(async (req: AuthRequest, res) => {
    const query = threadListQuerySchema.parse(req.query);
    res.json(await listAiThreads(actorOf(req), query.cursor));
  }));
  router.post('/threads', asyncHandler(async (req: AuthRequest, res) => {
    const actor = actorOf(req);
    const body = threadCreateRequestSchema.parse(req.body ?? {});
    res.status(201).json({ thread: await createAiThread(actor, body.firstPrompt) });
  }));
  router.get('/threads/:id', asyncHandler(async (req: AuthRequest, res) => {
    res.json({ thread: await getAiThread(actorOf(req), req.params.id) });
  }));
  router.delete('/threads/:id', asyncHandler(async (req: AuthRequest, res) => {
    await deleteAiThread(actorOf(req), req.params.id, { onlyIfEmpty: req.query.ifEmpty === '1' });
    res.status(204).end();
  }));

  router.get('/credentials', asyncHandler(async (req: AuthRequest, res) => {
    const actor = actorOf(req);
    res.json(await listAiCredentials(actor.tenantId, actor));
  }));
  router.put('/credentials/me', asyncHandler(async (req: AuthRequest, res) => {
    const actor = actorOf(req);
    res.json(await upsertAiCredential(actor.tenantId, actor, 'me', credentialRequestSchema.parse(req.body)));
  }));
  router.delete('/credentials/me', asyncHandler(async (req: AuthRequest, res) => {
    const actor = actorOf(req);
    await deleteAiCredential(actor.tenantId, actor, 'me');
    res.status(204).end();
  }));
  router.put('/credentials/tenant-default', requireAiAdmin, asyncHandler(async (req: AuthRequest, res) => {
    const actor = actorOf(req);
    res.json(await upsertAiCredential(actor.tenantId, actor, 'tenant-default', credentialRequestSchema.parse(req.body)));
  }));
  router.delete('/credentials/tenant-default', requireAiAdmin, asyncHandler(async (req: AuthRequest, res) => {
    const actor = actorOf(req);
    await deleteAiCredential(actor.tenantId, actor, 'tenant-default');
    res.status(204).end();
  }));

  router.get('/models', asyncHandler(async (req: AuthRequest, res) => {
    const actor = actorOf(req);
    const query = modelDiscoveryQuerySchema.parse(req.query);
    const limit = await consumeAiRequestLimit('models', actor.id, actor.tenantId);
    if (!limit.allowed) {
      for (const [name, value] of Object.entries(aiRateLimitHeaders(limit))) res.set(name, value);
      throw new AiError('AI_RATE_LIMITED', 'Too many model-discovery requests; retry shortly.');
    }
    const controller = new AbortController();
    const onClose = () => controller.abort(new Error('client disconnected'));
    res.once('close', onClose);
    try {
      const credential = query.scope === 'auto'
        ? await resolveAiCredential(actor.tenantId, actor.id)
        // Discovery-first rows (key saved, model not yet picked) must resolve
        // here even though chat resolution skips them.
        : await resolveAiCredentialForScope(actor, query.scope, { allowEmptyModel: true });
      const models = await listAiModels(credential, egressPolicy(), controller.signal, { force: query.refresh === '1' });
      res.json({ models });
    } finally {
      res.removeListener('close', onClose);
    }
  }));
  router.get('/context-preview', asyncHandler(async (req: AuthRequest, res) => {
    const actor = actorOf(req);
    const query = contextPreviewQuerySchema.parse(req.query);
    // Read-only anyway, but sharing the model-discovery bucket keeps a page
    // pointer change from becoming a free unbounded database read channel.
    const limit = await consumeAiRequestLimit('models', actor.id, actor.tenantId);
    if (!limit.allowed) {
      for (const [name, value] of Object.entries(aiRateLimitHeaders(limit))) res.set(name, value);
      throw new AiError('AI_RATE_LIMITED', 'Too many context-preview requests; retry shortly.');
    }
    const config = await getEffectiveAiConfig(actor.tenantId);
    const resolved = await resolveAiContext(actor, query, config.effectiveContextPolicy);
    // A null resolution means either `off` or no configured database (demo
    // mode). Chat meta reports `off` with no context in both cases, and the
    // preview must not claim a non-off policy whose context it cannot show.
    const preview = resolved?.preview ?? {
      pointer: query,
      label: 'No context available',
      policy: 'off',
      truncated: false,
      fields: [],
      grounding: [],
    };
    res.set('Cache-Control', 'no-store').json({ preview });
  }));
  router.post('/test', asyncHandler((req, res) => runCompletion(req, res, 'test', options)));
  router.post('/chat', asyncHandler((req, res) => runCompletion(req, res, 'chat', options)));
  router.get('/usage', asyncHandler(async (req: AuthRequest, res) => {
    const query = usageQuerySchema.parse(req.query);
    res.json(await getAiUsage(actorOf(req), query.from, query.to));
  }));
  // Both the route gate and the service guard enforce admin-only pricing; the
  // service guard is authoritative for direct callers and must not be removed.
  router.get('/pricing', requireAiAdmin, asyncHandler(async (req: AuthRequest, res) => {
    res.json({ prices: await getAiPricing(actorOf(req)) });
  }));
  router.put('/pricing', requireAiAdmin, asyncHandler(async (req: AuthRequest, res) => {
    const body = pricingRequestSchema.parse(req.body);
    res.json(await upsertAiPricing(actorOf(req), body));
  }));
  router.delete('/pricing', requireAiAdmin, asyncHandler(async (req: AuthRequest, res) => {
    const body = pricingDeleteSchema.parse(req.body);
    await deleteAiPricing(actorOf(req), body);
    res.status(204).end();
  }));
  return router;
}

export const aiRouter = createAiRouter();
