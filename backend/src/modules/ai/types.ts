export type ProviderId =
  | 'openai'
  | 'anthropic'
  | 'gemini'
  | 'ollama'
  | 'vllm'
  | 'lmstudio'
  | 'openrouter'
  | 'nvidia'
  | 'opencode-go'
  | 'opencode-console'
  | 'custom';

export type RequestProfile = 'openai' | 'openai-compatible' | 'anthropic';
export type ModelListFormat = 'openai-compatible' | 'anthropic' | 'custom';
export type NetworkMode = 'cloud' | 'local';
export type CredentialScope = 'me' | 'tenant-default';
export type AiContextPolicy = 'off' | 'metadata_only' | 'full';

/** A deterministic console link derived server-side from the resolved record. */
export interface AiGroundingLink {
  kind: 'finding' | 'device' | 'evidence' | 'task' | 'page';
  id: string;
  label: string;
  href: string;
}

/** Field-name and display-label manifest of the context sent for one turn. */
export interface AiContextPreview {
  pointer: { type: 'finding' | 'device' | 'page'; id: string };
  label: string;
  policy: AiContextPolicy;
  truncated: boolean;
  fields: string[];
  grounding: AiGroundingLink[];
}

/** The authenticated req.user shape used by AI-local authorization checks. */
export interface AiActor {
  id: string;
  email: string;
  role: string;
  tenantId: string;
}

export interface AiFeatureFlags {
  assistantEnabled: boolean;
  contextEnabled: boolean;
  navigationHelpEnabled: boolean;
  remediationGuidanceEnabled: boolean;
  actionChipsEnabled: boolean;
  /**
   * Durable conversation history. Off by default and independent of the chat
   * flags above: even when a tenant enables it, a user must opt in per thread.
   */
  historyEnabled: boolean;
}

export interface AiTenantConfig extends AiFeatureFlags {
  contextPolicy: AiContextPolicy;
  monthlyTokenCap: number | null;
}

export type AiTenantConfigInput = Partial<AiTenantConfig>;

export interface EffectiveAiTenantConfig extends AiTenantConfig {
  enabled: boolean;
  operatorDisabled: boolean;
  effectiveContextPolicy: AiContextPolicy;
  features: AiFeatureFlags;
}

export interface ResolvedCredential {
  source: 'user' | 'tenant' | 'env';
  provider: ProviderId;
  model: string;
  baseUrl: string;
  networkMode: NetworkMode;
  apiKey?: string;
  last4?: string;
  /** Stable non-secret row identity used to cache provider model discovery. */
  keyRef?: string;
  /** Non-secret caller/provider/endpoint identity for deployment-env fallback. */
  cacheIdentity?: string;
}

export interface CredentialInput {
  provider: ProviderId;
  /** Empty/omitted: first save stores "" for discovery; update preserves the stored model. */
  model?: string;
  baseUrl?: string;
  /** Explicitly restore the provider preset; omission preserves a stored team URL. */
  clearBaseUrl?: boolean;
  networkMode?: NetworkMode;
  apiKey?: string;
  enabled?: boolean;
}

export interface CredentialMetadata {
  id: string;
  keyRef: string;
  scope: 'me' | 'tenant-default';
  provider: ProviderId;
  model: string;
  /** Full stored team endpoint; admin-only and never returned for personal rows. */
  baseUrl?: string;
  baseUrlHost?: string;
  networkMode: NetworkMode;
  last4?: string;
  source: 'user' | 'tenant' | 'env';
  /** Non-secret stored state; the console must not guess this from resolution order. */
  enabled: boolean;
}

export interface ProviderPreset {
  id: ProviderId;
  label: string;
  requestProfile: RequestProfile;
  modelListFormat: ModelListFormat;
  defaultBaseUrl?: string;
  networkMode?: NetworkMode;
  includeUsage: boolean;
}

export interface AiModelInfo {
  id: string;
  label: string;
  contextWindow?: number;
  maxOutput?: number;
  deprecated?: boolean;
}

export interface AiEgressPolicy {
  cloudHostAllowlist?: string[];
  localOrigins: string[];
  allowLocalEgress: boolean;
  timeoutMs: number;
  maxResponseBytes: number;
}
