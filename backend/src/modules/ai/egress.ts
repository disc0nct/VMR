import {
  PublicDestinationError,
  requestPinnedLocalUrlStream,
  requestPinnedPublicUrlStream,
} from '../../lib/public-destination.js';
import { AiError } from './errors.js';
import { PROVIDER_PRESETS } from './providers.js';
import type { AiEgressPolicy, NetworkMode, ProviderId } from './types.js';

/**
 * Phase 0 deliberately uses the pinned DIRECT transport. It does not inherit
 * HTTPS_PROXY and never falls back to an unvalidated proxy. Proxy-aware pinned
 * egress requires a separate design that validates the proxy address as well
 * as the provider address.
 */

function selectedFixedCloudHost(provider: ProviderId): string | null {
  const preset = PROVIDER_PRESETS.find((candidate) => candidate.id === provider);
  if (!preset || preset.id === 'custom' || preset.networkMode !== 'cloud' || !preset.defaultBaseUrl) return null;
  return new URL(preset.defaultBaseUrl).hostname.toLowerCase();
}

function urlHostname(url: URL): string {
  return url.hostname.replace(/^\[/, '').replace(/\]$/, '').toLowerCase();
}

function decodedPath(pathname: string): string {
  let decoded = pathname;
  // Every changing decode shortens the string, so the original URL length is a
  // strict upper bound on rounds. Decode until stable instead of allowing a
  // third (or later) encoding layer to hide an authority separator.
  for (let i = 0; i < pathname.length; i += 1) {
    const next = decodeURIComponent(decoded);
    if (next === decoded) return decoded;
    decoded = next;
  }
  return decoded;
}

function parseAiUrl(raw: string, networkMode: NetworkMode, allowQuery = false): URL {
  if (typeof raw !== 'string' || raw !== raw.trim() || raw.length === 0 || raw.length > 2_048 || raw.includes('\\')) {
    throw new AiError('AI_EGRESS_DENIED', 'The AI endpoint URL is invalid.');
  }

  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new AiError('AI_EGRESS_DENIED', 'The AI endpoint URL is invalid.');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new AiError('AI_EGRESS_DENIED', 'The AI endpoint must use HTTP(S).');
  }
  if (networkMode === 'cloud' && url.protocol !== 'https:') {
    throw new AiError('AI_EGRESS_DENIED', 'Public AI endpoints must use HTTPS.');
  }
  if (url.username || url.password || !url.hostname || (!allowQuery && url.href.includes('?')) || url.href.includes('#')) {
    throw new AiError('AI_EGRESS_DENIED', 'The AI endpoint URL contains credentials, a query or a fragment.');
  }

  let path: string;
  try {
    path = decodedPath(url.pathname);
  } catch {
    throw new AiError('AI_EGRESS_DENIED', 'The AI endpoint path is invalid.');
  }
  if (path.includes('//') || path.includes('@') || path.includes('\\')) {
    throw new AiError('AI_EGRESS_DENIED', 'The AI endpoint path contains an ambiguous authority separator.');
  }
  return url;
}

function allowlistedCloudHost(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const host = value.trim().toLowerCase().replace(/^\[/, '').replace(/\]$/, '');
  if (!host || /[/?#@\\]/.test(host)) return null;
  return host;
}

function localOrigin(value: unknown): string | null {
  if (typeof value !== 'string' || value !== value.trim() || !value || value.includes('\\')) return null;
  try {
    const url = new URL(value);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    if (url.username || url.password || url.pathname !== '/' || url.href.includes('?') || url.href.includes('#')) return null;
    return url.origin;
  } catch {
    return null;
  }
}

function assertPolicy(policy: AiEgressPolicy): void {
  if (!Number.isInteger(policy.timeoutMs) || policy.timeoutMs <= 0 || policy.timeoutMs > 2_147_483_647) {
    throw new AiError('AI_EGRESS_DENIED', 'The AI egress timeout is invalid.', 500);
  }
  if (!Number.isSafeInteger(policy.maxResponseBytes) || policy.maxResponseBytes < 0) {
    throw new AiError('AI_EGRESS_DENIED', 'The AI response byte cap is invalid.', 500);
  }
}

function authorize(url: URL, policy: AiEgressPolicy, networkMode: NetworkMode, provider: ProviderId): void {
  if (networkMode === 'local') {
    if (!policy.allowLocalEgress) {
      throw new AiError('AI_LOCAL_EGRESS_DISABLED', 'Local AI egress is disabled by the operator.');
    }
    const origins = new Set((Array.isArray(policy.localOrigins) ? policy.localOrigins : []).map(localOrigin).filter((origin): origin is string => origin !== null));
    if (!origins.has(url.origin)) {
      throw new AiError('AI_EGRESS_DENIED', 'The local AI origin is not allowlisted.');
    }
    return;
  }

  if (networkMode !== 'cloud') {
    throw new AiError('AI_EGRESS_DENIED', 'The AI network mode is invalid.');
  }
  const hostname = urlHostname(url);
  const operatorHosts = new Set(
    (Array.isArray(policy.cloudHostAllowlist) ? policy.cloudHostAllowlist : [])
      .map(allowlistedCloudHost)
      .filter((host): host is string => host !== null),
  );
  // Only the SELECTED preset contributes an implicit host. `custom` contributes
  // none, so a custom credential cannot borrow another preset's trust.
  const fixedHost = selectedFixedCloudHost(provider);
  if (hostname !== fixedHost && !operatorHosts.has(hostname)) {
    throw new AiError('AI_EGRESS_DENIED', 'The public AI host is not allowlisted.');
  }
}

function requestHeaders(init: RequestInit): Record<string, string> {
  const headers = new Headers(init.headers);
  // The validated URL is the sole authority for Host. A caller-supplied Host
  // header could make the pinned socket present a different virtual host.
  headers.delete('host');
  return Object.fromEntries(headers.entries());
}

function mapDestinationError(error: PublicDestinationError, signal: AbortSignal): AiError {
  if (signal.aborted && signal.reason?.name === 'TimeoutError') {
    return new AiError('AI_PROVIDER_TIMEOUT', 'The AI provider timed out.');
  }
  if (error.code === 'SSRF_REDIRECT_BLOCKED' || error.code === 'SSRF_DIAL_ADDRESS_CHANGED') {
    return new AiError('AI_EGRESS_DENIED', 'The AI request was refused by the egress guard.', error.status);
  }
  if (error.code === 'SSRF_URL_INVALID' || error.code === 'SSRF_TARGET_NOT_PUBLIC' || error.code === 'SSRF_RESOLVE_FAILED') {
    return new AiError('AI_EGRESS_DENIED', 'The AI endpoint failed egress validation.', error.status);
  }
  return new AiError('AI_PROVIDER_UNAVAILABLE', 'The AI provider could not be reached.');
}

function mapStreamError(error: unknown, signal: AbortSignal): AiError {
  if (error instanceof AiError) return error;
  if (signal.aborted) {
    if (signal.reason?.name === 'TimeoutError') {
      return new AiError('AI_PROVIDER_TIMEOUT', 'The AI provider timed out.');
    }
    return new AiError('AI_PROVIDER_UNAVAILABLE', 'The AI request was aborted.');
  }
  if (error instanceof PublicDestinationError) return mapDestinationError(error, signal);
  if (error instanceof Error && error.name === 'TimeoutError') {
    return new AiError('AI_PROVIDER_TIMEOUT', 'The AI provider timed out.');
  }
  return new AiError('AI_PROVIDER_UNAVAILABLE', 'The AI provider response stream failed.');
}

/** Enforce the cap on bytes actually read, not merely on Content-Length. */
function capResponse(response: Response, maxResponseBytes: number, signal: AbortSignal): Response {
  if (!response.body) return response;
  const reader = response.body.getReader();
  let controller: ReadableStreamDefaultController<Uint8Array>;
  let total = 0;
  let settled = false;
  let cancellation: Promise<void> | undefined;
  const cancelSource = (reason?: unknown): Promise<void> => {
    cancellation ??= reader.cancel(reason).then(
      () => undefined,
      () => undefined,
    );
    return cancellation;
  };
  const cleanup = () => signal.removeEventListener('abort', onAbort);
  const fail = async (error: AiError) => {
    if (settled) return;
    settled = true;
    cleanup();
    await cancelSource(error);
    try {
      controller.error(error);
    } catch {
      /* consumer already closed */
    }
  };
  const onAbort = () => {
    void fail(mapStreamError(signal.reason, signal));
  };

  const body = new ReadableStream<Uint8Array>({
    start(streamController) {
      controller = streamController;
      if (signal.aborted) onAbort();
      else signal.addEventListener('abort', onAbort, { once: true });
    },
    async pull(streamController) {
      if (settled) return;
      try {
        const next = await reader.read();
        if (settled) return;
        if (next.done) {
          settled = true;
          cleanup();
          streamController.close();
          return;
        }
        total += next.value.byteLength;
        if (total > maxResponseBytes) {
          await fail(new AiError('AI_UPSTREAM_TOO_LARGE', 'The AI provider response exceeded the configured byte cap.'));
          return;
        }
        streamController.enqueue(next.value);
      } catch (error) {
        await fail(mapStreamError(error, signal));
      }
    },
    async cancel(reason) {
      if (!settled) {
        settled = true;
        cleanup();
      }
      await cancelSource(reason);
    },
  });

  return new Response(body, {
    status: response.status,
    statusText: response.statusText,
    headers: response.headers,
  });
}

/**
 * Send one AI request through the pinned direct dialer. Cloud requests are
 * HTTPS-only and public-only; local requests require the operator switch and
 * an exact origin. DNS is resolved at call time and no redirect is followed.
 */
export async function requestAiUrl(
  url: string,
  init: RequestInit,
  policy: AiEgressPolicy,
  networkMode: NetworkMode,
  provider: ProviderId,
  /** Internal callers such as Anthropic pagination may opt into a fixed, non-authority query. */
  allowQuery = false,
): Promise<Response> {
  assertPolicy(policy);
  const parsed = parseAiUrl(url, networkMode, allowQuery);
  authorize(parsed, policy, networkMode, provider);

  const timeout = AbortSignal.timeout(policy.timeoutMs);
  const signal = init.signal ? AbortSignal.any([init.signal, timeout]) : timeout;
  try {
    const response = networkMode === 'local'
      ? await requestPinnedLocalUrlStream(parsed.toString(), {
          method: init.method,
          headers: requestHeaders(init),
          body: init.body,
          signal,
          timeoutMs: policy.timeoutMs,
        })
      : await requestPinnedPublicUrlStream(parsed.toString(), {
          method: init.method,
          headers: requestHeaders(init),
          body: init.body,
          signal,
          timeoutMs: policy.timeoutMs,
        });
    return capResponse(response, policy.maxResponseBytes, signal);
  } catch (error) {
    if (error instanceof AiError) throw error;
    if (signal.aborted) throw mapStreamError(signal.reason, signal);
    if (error instanceof PublicDestinationError) throw mapDestinationError(error, signal);
    throw new AiError('AI_PROVIDER_UNAVAILABLE', 'The AI provider could not be reached.');
  }
}
