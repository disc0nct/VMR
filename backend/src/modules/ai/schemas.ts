import { z } from 'zod';
import { PROVIDER_PRESETS } from './providers.js';
import type { ProviderId } from './types.js';

const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f]/;
const PROVIDER_IDS = PROVIDER_PRESETS.map((preset) => preset.id) as [ProviderId, ...ProviderId[]];

function safeBaseUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return (url.protocol === 'https:' || url.protocol === 'http:') &&
      !url.username && !url.password && !url.search && !url.hash;
  } catch {
    return false;
  }
}

const messageSchema = z.string().trim().min(1, 'Message is required').max(4000);
const historySchema = z.array(z.object({
  role: z.enum(['user', 'assistant']),
  content: z.string().min(1).max(4000),
}).strict()).max(20);
const contextIdSchema = z.string().min(1).max(512).refine(
  (value) => !CONTROL_CHARACTERS.test(value),
  'Context id contains control characters',
);
const contextSchema = z.discriminatedUnion('type', [
  z.object({ type: z.literal('finding'), id: contextIdSchema }).strict(),
  z.object({ type: z.literal('device'), id: contextIdSchema }).strict(),
  // Page context: `id` carries the allowlisted console route (see
  // PAGE_CONTEXT_PATHS in context.ts); the server resolves tenant-scoped
  // aggregates for that page. The client supplies only the route key -
  // never record data - exactly as with finding/device pointers.
  z.object({ type: z.literal('page'), id: contextIdSchema }).strict(),
]);
const pagePathSchema = z.string().min(1).max(512).refine(
  (value) => !CONTROL_CHARACTERS.test(value),
  'Page path contains control characters',
);
const sessionIdSchema = z.string().min(1).max(128).refine(
  (value) => !CONTROL_CHARACTERS.test(value),
  'Session id contains control characters',
);
const threadIdSchema = z.string().min(1).max(128).refine(
  (value) => !/[\u0000\r\n]/.test(value),
  'Thread id contains control characters',
);
const threadModeSchema = z.enum(['retry', 'regenerate']);
const modelSchema = z.string().trim().min(1).max(200).refine(
  (value) => !CONTROL_CHARACTERS.test(value),
  'Model contains control characters',
);
const dollarsPerMillionSchema = z.number().finite().min(0).max(2000).refine(
  (value) => Number(value.toFixed(6)) === value,
  'Rate must have at most 6 decimal places',
);

/** The browser may send a pointer and conversation text, never record data or a system prompt. */
export const chatRequestSchema = z.object({
  // A mode turn reads the prompt and history from the owner thread, so the
  // client message is optional there and ignored by the route. A normal send
  // still requires it.
  message: messageSchema.optional(),
  history: historySchema.optional(),
  context: contextSchema.optional(),
  includeContext: z.boolean().optional().default(true),
  pagePath: pagePathSchema.optional(),
  sessionId: sessionIdSchema.optional(),
  threadId: threadIdSchema.optional(),
  threadMode: threadModeSchema.optional(),
}).strict().superRefine((value, context) => {
  if (value.threadMode !== undefined && value.threadId === undefined) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      path: ['threadId'],
      message: 'threadId is required with threadMode',
    });
  }
  if (value.threadMode === undefined && value.message === undefined) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      path: ['message'],
      message: 'Message is required',
    });
  }
});

export const testRequestSchema = z.object({
  sessionId: sessionIdSchema.optional(),
  credentialScope: z.enum(['me', 'tenant-default']).optional(),
}).strict();

/** Model discovery never accepts a browser-supplied provider URL or key. */
export const modelDiscoveryQuerySchema = z.object({
  scope: z.enum(['auto', 'me', 'tenant-default']).default('auto'),
  refresh: z.literal('1').optional(),
}).strict();

/** The preview route accepts only the same bounded pointer the chat route accepts. */
export const contextPreviewQuerySchema = z.object({
  type: z.enum(['finding', 'device', 'page']),
  id: contextIdSchema,
}).strict();

export const credentialRequestSchema = z.object({
  provider: z.enum(PROVIDER_IDS),
  // Model may be empty/omitted on a FIRST save: the credential is persisted
  // with its key so scope-local model discovery can resolve it, the operator
  // picks a model from the discovered list, and saves again. On update an
  // empty model PRESERVES the stored one (see upsertAiCredential) — clearing
  // the field never blanks a working credential. Chat resolution skips
  // model-less rows, so a discovery-only row is never used to answer.
  model: z.string().trim().max(200).refine((value) => !CONTROL_CHARACTERS.test(value), 'Model contains control characters').optional(),
  baseUrl: z.preprocess(
    (value) => typeof value === 'string' && !value.trim() ? undefined : value,
    z.string().trim().max(2048).refine(safeBaseUrl, 'baseUrl must be an absolute HTTP(S) URL without credentials, query, or fragment').optional(),
  ),
  clearBaseUrl: z.boolean().optional(),
  networkMode: z.enum(['cloud', 'local']).optional(),
  apiKey: z.string().max(8192).refine((value) => !CONTROL_CHARACTERS.test(value), 'API key contains control characters').optional(),
  enabled: z.boolean().optional(),
}).strict().superRefine((value, context) => {
  if (value.clearBaseUrl === true && value.baseUrl !== undefined) {
    context.addIssue({ code: z.ZodIssueCode.custom, message: 'clearBaseUrl cannot be combined with baseUrl' });
  }
});

export const tenantConfigRequestSchema = z.object({
  assistantEnabled: z.boolean().optional(),
  contextEnabled: z.boolean().optional(),
  navigationHelpEnabled: z.boolean().optional(),
  remediationGuidanceEnabled: z.boolean().optional(),
  actionChipsEnabled: z.boolean().optional(),
  historyEnabled: z.boolean().optional(),
  contextPolicy: z.enum(['off', 'metadata_only', 'full']).optional(),
  monthlyTokenCap: z.number().int().min(0).max(2_147_483_647).nullable().optional(),
}).strict();

export const usageQuerySchema = z.object({
  from: z.string().regex(/^\d{4}-\d{2}-\d{2}$/, 'from must be YYYY-MM-DD').optional(),
  to: z.string().regex(/^\d{4}-\d{2}-\d{2}$/, 'to must be YYYY-MM-DD').optional(),
}).strict();

export const pricingRequestSchema = z.object({
  provider: z.enum(PROVIDER_IDS),
  model: modelSchema,
  promptUsdPerMillion: dollarsPerMillionSchema,
  completionUsdPerMillion: dollarsPerMillionSchema,
}).strict();

export const pricingDeleteSchema = z.object({
  provider: z.enum(PROVIDER_IDS),
  model: modelSchema,
}).strict();

export type AiChatRequest = z.infer<typeof chatRequestSchema>;
export type AiTestRequest = z.infer<typeof testRequestSchema>;
export type AiModelDiscoveryQuery = z.infer<typeof modelDiscoveryQuerySchema>;
export type AiContextPreviewQuery = z.infer<typeof contextPreviewQuerySchema>;
export type AiCredentialRequest = z.infer<typeof credentialRequestSchema>;
export type AiTenantConfigRequest = z.infer<typeof tenantConfigRequestSchema>;
export type AiUsageQuery = z.infer<typeof usageQuerySchema>;
export type AiPricingRequest = z.infer<typeof pricingRequestSchema>;
export type AiPricingDeleteRequest = z.infer<typeof pricingDeleteSchema>;
