export type AiThreadMode = "retry" | "regenerate";

/** Saved-thread errors where repeating the mode turn cannot succeed. */
export const AI_TERMINAL_THREAD_ERROR_CODES = [
  "AI_THREAD_TURN_STATE",
  "AI_THREAD_TURN_IN_PROGRESS",
  "AI_THREAD_LIMIT",
] as const;

export type AiTerminalThreadErrorCode = typeof AI_TERMINAL_THREAD_ERROR_CODES[number];

export function isAiTerminalThreadErrorCode(code: string): code is AiTerminalThreadErrorCode {
  return (AI_TERMINAL_THREAD_ERROR_CODES as readonly string[]).includes(code);
}

export interface AiChatRequest {
  /** Required for a normal turn; omitted when threadMode reads the stored turn. */
  message?: string;
  history?: { role: "user" | "assistant"; content: string }[];
  context?: { type: "finding" | "device" | "page"; id: string };
  includeContext?: boolean;
  pagePath?: string;
  sessionId?: string;
  /** Owner-scoped durable thread; omitted for memory-only chat. */
  threadId?: string;
  /** Saved-thread retry/regenerate; the server ignores client message/history. */
  threadMode?: AiThreadMode;
}

export type AiContextPointerType = "finding" | "device" | "page";

export interface AiGroundingLink {
  kind: "finding" | "device" | "evidence" | "task" | "page";
  id: string;
  label: string;
  href: string;
}

/** Field-name and display-label manifest of the context sent for one turn. */
export interface AiContextPreview {
  pointer: { type: "finding" | "device" | "page"; id: string };
  label: string;
  policy: AiContextPolicy;
  truncated: boolean;
  fields: string[];
  grounding: AiGroundingLink[];
}

export interface AiMeta {
  provider: string;
  model: string;
  source: "user" | "tenant" | "env";
  contextPolicy: "off" | "metadata_only" | "full";
  context: { type: "finding" | "device" | "page"; id: string; label: string } | null;
  /** Exactly the preview resolved for this turn; null when no context was sent. */
  contextPreview: AiContextPreview | null;
  requestId: string;
}

export interface AiDone {
  usage: { promptTokens: number; completionTokens: number; estimated: boolean };
  finishReason: string;
  /** Present only for a thread request; false keeps the streamed answer but reports the storage failure. */
  persisted?: boolean;
}

export type AiStreamEvent =
  | { type: "meta"; data: AiMeta }
  | { type: "delta"; data: { text: string } }
  | { type: "done"; data: AiDone }
  | { type: "error"; data: { code: string; message: string } };

/** Same-tab notification after a durable AI config/credential mutation. */
export const AI_CONFIG_CHANGED_EVENT = "vmr-ai-config-change";

/** Frontend-only request to open the persistent assistant panel. */
export const AI_OPEN_EVENT = "vmr-ai-open";

export function notifyAiConfigChanged(): void {
  if (typeof window !== "undefined" && typeof window.dispatchEvent === "function") {
    window.dispatchEvent(new Event(AI_CONFIG_CHANGED_EVENT));
  }
}

export function notifyAiOpen(): void {
  if (typeof window !== "undefined" && typeof window.dispatchEvent === "function") {
    window.dispatchEvent(new Event(AI_OPEN_EVENT));
  }
}

export const AI_PROVIDER_IDS = [
  "openai", "anthropic", "gemini", "ollama", "vllm", "lmstudio",
  "openrouter", "nvidia", "opencode-go", "opencode-console", "custom",
] as const;
export type AiProviderId = typeof AI_PROVIDER_IDS[number];
export type AiNetworkMode = "cloud" | "local";
export type AiCredentialScope = "me" | "tenant-default";
export type AiContextPolicy = "off" | "metadata_only" | "full";

export interface AiFeatureFlags {
  assistantEnabled: boolean;
  contextEnabled: boolean;
  navigationHelpEnabled: boolean;
  remediationGuidanceEnabled: boolean;
  actionChipsEnabled: boolean;
  /** Tenant capability for owner-only durable threads; default false and still requires per-conversation opt-in. */
  historyEnabled: boolean;
}

export interface AiThreadMetadata {
  id: string;
  title: string;
  createdAt: string;
  updatedAt: string;
  messageCount: number;
}

export interface AiThreadMessage {
  id: string;
  role: "user" | "assistant";
  text: string;
  provider: string | null;
  model: string | null;
  source: AiMeta["source"] | null;
  contextPolicy: AiContextPolicy | null;
  contextType: "finding" | "device" | "page" | null;
  contextId: string | null;
  contextLabel: string | null;
  usagePrompt: number | null;
  usageCompletion: number | null;
  contextPreview: AiContextPreview | null;
  createdAt: string;
}

export interface AiThreadDetail extends AiThreadMetadata {
  messages: AiThreadMessage[];
  /** True when the server omitted older messages within its detail budget/ceiling. */
  truncated: boolean;
}

export interface AiThreadPage {
  threads: AiThreadMetadata[];
  nextCursor: string | null;
}

export interface AiResolvedProvider {
  provider: AiProviderId;
  model: string;
  source: "user" | "tenant" | "env";
}

export interface AiConfig {
  enabled: boolean;
  operatorDisabled: boolean;
  features: AiFeatureFlags;
  contextPolicy: AiContextPolicy;
  monthlyTokenCap: number | null;
  keySource: "ring" | "master" | "lab";
  resolvedProvider: AiResolvedProvider | null;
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

export interface AiPricingRow {
  provider: string;
  model: string;
  promptRateMicroUsdPerMillion: number;
  completionRateMicroUsdPerMillion: number;
  updatedAt: string;
}

export interface AiUsageView {
  from: string;
  to: string;
  scope: "user" | "tenant";
  totals: AiUsageTotals;
  byDay: AiUsageDay[];
  byModel: AiUsageModel[];
  byUser: AiUsageUser[];
  prices: AiPricingRow[];
}

export interface AiCredentialMetadata {
  id: string;
  keyRef: string;
  scope: "me" | "tenant-default";
  provider: AiProviderId;
  model: string;
  /** Full stored team endpoint; present only for TenantAdmin/SuperAdmin. */
  baseUrl?: string;
  baseUrlHost?: string;
  networkMode: AiNetworkMode;
  last4?: string;
  source: "user" | "tenant" | "env";
  enabled: boolean;
}

export interface AiCredentials {
  mine: AiCredentialMetadata | null;
  tenantDefault: AiCredentialMetadata | null;
}

export interface AiModelInfo {
  id: string;
  label: string;
  contextWindow?: number;
  maxOutput?: number;
  deprecated?: boolean;
}

export interface AiModelsResponse {
  models: AiModelInfo[];
}

export interface AiCredentialInput {
  provider: AiProviderId;
  model: string;
  baseUrl?: string;
  clearBaseUrl?: boolean;
  networkMode?: AiNetworkMode;
  apiKey?: string;
  enabled: boolean;
}

export interface AiTestRequest {
  sessionId?: string;
  credentialScope?: AiCredentialScope;
}

export type AiTenantConfigInput = Partial<AiFeatureFlags & {
  contextPolicy: AiContextPolicy;
  monthlyTokenCap: number | null;
}>;

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function isText(value: unknown): value is string {
  return typeof value === "string";
}

function isProvider(value: unknown): value is AiProviderId {
  return typeof value === "string" && (AI_PROVIDER_IDS as readonly string[]).includes(value);
}

function isPolicy(value: unknown): value is AiContextPolicy {
  return value === "off" || value === "metadata_only" || value === "full";
}

function isGroundingKind(value: unknown): value is AiGroundingLink["kind"] {
  return value === "finding" || value === "device" || value === "evidence" || value === "task" || value === "page";
}

/** Only console-internal paths may become anchors, even if a manifest is malformed. */
function isInternalHref(value: unknown): value is string {
  return isText(value) && value.startsWith("/") && !value.startsWith("//") &&
    !value.includes("\\") && !/[\u0000-\u001f\u007f]/.test(value);
}

function isGroundingLink(value: unknown): value is AiGroundingLink {
  return isRecord(value) &&
    isGroundingKind(value.kind) &&
    isText(value.id) &&
    isText(value.label) &&
    isInternalHref(value.href);
}

export function isAiContextPreview(value: unknown): value is AiContextPreview {
  return isRecord(value) &&
    isRecord(value.pointer) &&
    (value.pointer.type === "finding" || value.pointer.type === "device" || value.pointer.type === "page") &&
    isText(value.pointer.id) &&
    isText(value.label) &&
    isPolicy(value.policy) &&
    typeof value.truncated === "boolean" &&
    Array.isArray(value.fields) && value.fields.every(isText) &&
    Array.isArray(value.grounding) && value.grounding.every(isGroundingLink);
}

function isTimestamp(value: unknown): value is string {
  return isText(value) && Number.isFinite(Date.parse(value));
}

function isNullableText(value: unknown): value is string | null {
  return value === null || isText(value);
}

function isNullableTokenCount(value: unknown): value is number | null {
  return value === null || isTokenCount(value);
}

export function isAiThreadMetadata(value: unknown): value is AiThreadMetadata {
  return isRecord(value) &&
    isText(value.id) && value.id.length > 0 &&
    isText(value.title) &&
    isTimestamp(value.createdAt) && isTimestamp(value.updatedAt) &&
    isTokenCount(value.messageCount);
}

export function isAiThreadMessage(value: unknown): value is AiThreadMessage {
  return isRecord(value) &&
    isText(value.id) && value.id.length > 0 &&
    (value.role === "user" || value.role === "assistant") &&
    isText(value.text) &&
    isNullableText(value.provider) && isNullableText(value.model) &&
    (value.source === null || value.source === "user" || value.source === "tenant" || value.source === "env") &&
    (value.contextPolicy === null || isPolicy(value.contextPolicy)) &&
    (value.contextType === null || value.contextType === "finding" || value.contextType === "device" || value.contextType === "page") &&
    isNullableText(value.contextId) && isNullableText(value.contextLabel) &&
    isNullableTokenCount(value.usagePrompt) && isNullableTokenCount(value.usageCompletion) &&
    (value.contextPreview === null || isAiContextPreview(value.contextPreview)) &&
    isTimestamp(value.createdAt);
}

export function isAiThreadDetail(value: unknown): value is AiThreadDetail {
  return isRecord(value) && isAiThreadMetadata(value) &&
    typeof value.truncated === "boolean" &&
    Array.isArray(value.messages) && value.messages.every(isAiThreadMessage);
}

export function isAiThreadPage(value: unknown): value is AiThreadPage {
  return isRecord(value) &&
    Array.isArray(value.threads) && value.threads.every(isAiThreadMetadata) &&
    (value.nextCursor === null || (isText(value.nextCursor) && value.nextCursor.length > 0));
}

function isFeatures(value: unknown): value is AiFeatureFlags {
  return isRecord(value) &&
    typeof value.assistantEnabled === "boolean" &&
    typeof value.contextEnabled === "boolean" &&
    typeof value.navigationHelpEnabled === "boolean" &&
    typeof value.remediationGuidanceEnabled === "boolean" &&
    typeof value.actionChipsEnabled === "boolean" &&
    typeof value.historyEnabled === "boolean";
}

function isResolvedProvider(value: unknown): value is AiResolvedProvider | null {
  if (value === null) return true;
  return isRecord(value) && isProvider(value.provider) && isText(value.model) &&
    (value.source === "user" || value.source === "tenant" || value.source === "env");
}

export function isAiConfig(value: unknown): value is AiConfig {
  return isRecord(value) &&
    typeof value.enabled === "boolean" &&
    typeof value.operatorDisabled === "boolean" &&
    isFeatures(value.features) &&
    isPolicy(value.contextPolicy) &&
    (value.monthlyTokenCap === null || (Number.isSafeInteger(value.monthlyTokenCap) && (value.monthlyTokenCap as number) >= 0 && (value.monthlyTokenCap as number) <= 2_147_483_647)) &&
    (value.keySource === "ring" || value.keySource === "master" || value.keySource === "lab") &&
    isResolvedProvider(value.resolvedProvider);
}

export function isAiCredentialMetadata(value: unknown): value is AiCredentialMetadata {
  return isRecord(value) &&
    isText(value.id) && isText(value.keyRef) &&
    (value.scope === "me" || value.scope === "tenant-default") &&
    isProvider(value.provider) && isText(value.model) &&
    (value.networkMode === "cloud" || value.networkMode === "local") &&
    (value.source === "user" || value.source === "tenant" || value.source === "env") &&
    typeof value.enabled === "boolean" &&
    (value.last4 === undefined || isText(value.last4)) &&
    (value.baseUrl === undefined || isText(value.baseUrl)) &&
    (value.baseUrlHost === undefined || isText(value.baseUrlHost));
}

function isAiModelInfo(value: unknown): value is AiModelInfo {
  return isRecord(value) &&
    isText(value.id) && isText(value.label) &&
    (value.contextWindow === undefined || (Number.isSafeInteger(value.contextWindow) && (value.contextWindow as number) > 0)) &&
    (value.maxOutput === undefined || (Number.isSafeInteger(value.maxOutput) && (value.maxOutput as number) > 0)) &&
    (value.deprecated === undefined || typeof value.deprecated === "boolean");
}

export function isAiModelsResponse(value: unknown): value is AiModelsResponse {
  return isRecord(value) && Array.isArray(value.models) && value.models.every(isAiModelInfo);
}

export function isAiCredentials(value: unknown): value is AiCredentials {
  return isRecord(value) &&
    (value.mine === null || isAiCredentialMetadata(value.mine)) &&
    (value.tenantDefault === null || isAiCredentialMetadata(value.tenantDefault));
}

export function isAiTenantConfig(value: unknown): value is AiFeatureFlags & {
  contextPolicy: AiContextPolicy;
  monthlyTokenCap: number | null;
} {
  return isRecord(value) && isFeatures(value) && isPolicy(value.contextPolicy) &&
    (value.monthlyTokenCap === null || (Number.isSafeInteger(value.monthlyTokenCap) && (value.monthlyTokenCap as number) >= 0 && (value.monthlyTokenCap as number) <= 2_147_483_647));
}

function isTokenCount(value: unknown): value is number {
  return Number.isSafeInteger(value) && (value as number) >= 0;
}

function isNonEmptyText(value: unknown): value is string {
  return isText(value) && value.trim().length > 0;
}

function isUsageDayText(value: unknown): value is string {
  if (!isText(value) || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const ms = Date.parse(`${value}T00:00:00.000Z`);
  return Number.isFinite(ms) && new Date(ms).toISOString().slice(0, 10) === value;
}

function isMicroUsd(value: unknown): value is number {
  return Number.isSafeInteger(value) && (value as number) >= 0;
}

function isUsageTotals(value: unknown): value is AiUsageTotals {
  return isRecord(value) &&
    isTokenCount(value.promptTokens) && isTokenCount(value.completionTokens) &&
    isTokenCount(value.requests) && isMicroUsd(value.costMicroUsd) &&
    isTokenCount(value.pricedRequests) && isTokenCount(value.unpricedRequests) &&
    isTokenCount(value.estimatedRequests);
}

function isUsageDay(value: unknown): value is AiUsageDay {
  return isRecord(value) && isUsageDayText(value.day) &&
    isTokenCount(value.promptTokens) && isTokenCount(value.completionTokens) &&
    isTokenCount(value.requests) && isMicroUsd(value.costMicroUsd) &&
    isTokenCount(value.unpricedRequests);
}

function isUsageModel(value: unknown): value is AiUsageModel {
  return isRecord(value) && isNonEmptyText(value.provider) && isNonEmptyText(value.model) &&
    isTokenCount(value.promptTokens) && isTokenCount(value.completionTokens) &&
    isTokenCount(value.requests) &&
    (value.costMicroUsd === null || isMicroUsd(value.costMicroUsd)) &&
    isTokenCount(value.unpricedRequests) && typeof value.estimated === "boolean";
}

function isUsageUser(value: unknown): value is AiUsageUser {
  return isRecord(value) && isNonEmptyText(value.userId) &&
    (value.userLabel === null || isText(value.userLabel)) &&
    isTokenCount(value.promptTokens) && isTokenCount(value.completionTokens) &&
    isTokenCount(value.requests) && isMicroUsd(value.costMicroUsd) &&
    isTokenCount(value.unpricedRequests);
}

function isPricingRow(value: unknown): value is AiPricingRow {
  return isRecord(value) && isNonEmptyText(value.provider) && isNonEmptyText(value.model) &&
    isMicroUsd(value.promptRateMicroUsdPerMillion) &&
    isMicroUsd(value.completionRateMicroUsdPerMillion) &&
    isTimestamp(value.updatedAt);
}

export function isAiUsage(value: unknown): value is AiUsageView {
  return isRecord(value) &&
    isUsageDayText(value.from) && isUsageDayText(value.to) &&
    (value.scope === "user" || value.scope === "tenant") &&
    isUsageTotals(value.totals) &&
    Array.isArray(value.byDay) && value.byDay.every(isUsageDay) &&
    Array.isArray(value.byModel) && value.byModel.every(isUsageModel) &&
    Array.isArray(value.byUser) && value.byUser.every(isUsageUser) &&
    Array.isArray(value.prices) && value.prices.every(isPricingRow);
}
