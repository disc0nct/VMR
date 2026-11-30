import { requestAiUrl } from './egress.js';
import { AiError, readSanitizedAiProviderError } from './errors.js';
import type { AiEgressPolicy, NetworkMode, ProviderId, ResolvedCredential } from './types.js';

export interface ChatMessage {
  role: 'user' | 'assistant';
  content: string;
}

export interface ChatRequest {
  system: string;
  messages: ChatMessage[];
  maxTokens: number;
  signal: AbortSignal;
  sessionId?: string;
}

export type ChatChunk =
  | { type: 'text'; text: string }
  | { type: 'usage'; promptTokens: number; completionTokens: number; estimated: boolean }
  | { type: 'finish'; reason: string };

export type ProviderTransport = (
  url: string,
  init: RequestInit,
  egress: AiEgressPolicy,
  networkMode: NetworkMode,
  provider: ProviderId,
) => Promise<Response>;

export interface SseEvent {
  event: string;
  data: unknown;
}

export const AI_SSE_MAX_BYTES = 256 * 1024;

function streamError(error: unknown, signal: AbortSignal): AiError {
  if (error instanceof AiError) return error;
  if (signal.aborted) {
    if (signal.reason?.name === 'TimeoutError') {
      return new AiError('AI_PROVIDER_TIMEOUT', 'The AI provider timed out.');
    }
    return new AiError('AI_PROVIDER_UNAVAILABLE', 'The AI request was aborted.');
  }
  if (error instanceof Error && error.name === 'TimeoutError') {
    return new AiError('AI_PROVIDER_TIMEOUT', 'The AI provider timed out.');
  }
  return new AiError('AI_PROVIDER_UNAVAILABLE', 'The AI provider response stream failed.');
}

/**
 * Incremental SSE parser for provider responses. It accepts arbitrary byte
 * boundaries (including a split CRLF or UTF-8 sequence), joins multi-line data,
 * and caps the complete raw response at 256 KB even for injected transports
 * that do not pass through the egress byte cap.
 */
export async function* parseSse(
  body: ReadableStream<Uint8Array> | null,
  options: { signal: AbortSignal; maxBytes?: number } = { signal: new AbortController().signal },
): AsyncGenerator<SseEvent> {
  const signal = options.signal;
  const maxBytes = options.maxBytes ?? AI_SSE_MAX_BYTES;
  if (!body) throw new AiError('AI_UPSTREAM_INVALID', 'The AI provider returned no response stream.');
  if (signal.aborted) {
    try {
      await body.cancel(signal.reason);
    } catch {
      // The abort error is authoritative even if the source is already closed.
    }
    throw streamError(signal.reason, signal);
  }

  const reader = body.getReader();
  const decoder = new TextDecoder();
  let line = '';
  let skipLf = false;
  let totalBytes = 0;
  let eventName = 'message';
  let dataLines: string[] = [];
  let sawData = false;
  let cancellation: Promise<void> | null = null;

  const cancel = (reason?: unknown): Promise<void> => {
    cancellation ??= reader.cancel(reason).then(
      () => undefined,
      () => undefined,
    );
    return cancellation;
  };

  const parseEvent = (): SseEvent | null => {
    const data = dataLines.join('\n');
    const event = eventName || 'message';
    eventName = 'message';
    dataLines = [];
    if (!sawData) return null;
    sawData = false;
    if (data.trim() === '[DONE]') return { event, data: '[DONE]' };
    try {
      return { event, data: JSON.parse(data) as unknown };
    } catch {
      throw new AiError('AI_UPSTREAM_INVALID', 'The AI provider returned malformed streaming data.');
    }
  };

  const consumeLine = (line: string): SseEvent | null => {
    if (line === '') return parseEvent();
    if (line.startsWith(':')) return null;
    const colon = line.indexOf(':');
    const field = colon === -1 ? line : line.slice(0, colon);
    let value = colon === -1 ? '' : line.slice(colon + 1);
    if (value.startsWith(' ')) value = value.slice(1);
    if (field === 'event') eventName = value;
    else if (field === 'data') {
      sawData = true;
      dataLines.push(value);
    }
    return null;
  };

  function* consumeText(text: string): Generator<string> {
    let start = 0;
    for (let index = 0; index < text.length; index += 1) {
      const char = text[index];
      if (skipLf) {
        skipLf = false;
        if (char === '\n') {
          start = index + 1;
          continue;
        }
      }
      if (char !== '\r' && char !== '\n') continue;
      line += text.slice(start, index);
      start = index + 1;
      if (char === '\r') skipLf = true;
      const complete = line;
      line = '';
      yield complete;
    }
    line += text.slice(start);
  }

  const onAbort = () => {
    void cancel(signal.reason);
  };
  signal.addEventListener('abort', onAbort, { once: true });

  try {
    while (true) {
      if (signal.aborted) throw streamError(signal.reason, signal);
      const next = await reader.read();
      if (signal.aborted) throw streamError(signal.reason, signal);
      if (next.done) break;
      totalBytes += next.value.byteLength;
      if (totalBytes > maxBytes) {
        throw new AiError('AI_UPSTREAM_TOO_LARGE', 'The AI provider response exceeded the configured byte cap.');
      }
      for (const completeLine of consumeText(decoder.decode(next.value, { stream: true }))) {
        if (signal.aborted) throw streamError(signal.reason, signal);
        const event = consumeLine(completeLine);
        if (event) yield event;
      }
    }
    for (const completeLine of consumeText(decoder.decode())) {
      if (signal.aborted) throw streamError(signal.reason, signal);
      const event = consumeLine(completeLine);
      if (event) yield event;
    }
    if (line.length > 0) {
      if (signal.aborted) throw streamError(signal.reason, signal);
      const event = consumeLine(line);
      line = '';
      if (event) yield event;
    }
    if (signal.aborted) throw streamError(signal.reason, signal);
  } catch (error) {
    await cancel(error);
    throw streamError(error, signal);
  } finally {
    signal.removeEventListener('abort', onAbort);
    await cancel();
  }
}

/** Round up UTF-16 code units so absent metering does not undercount surrogate pairs. */
export function estimateTokens(text: string): number {
  return Math.ceil(text.length / 4);
}

export function promptText(request: ChatRequest): string {
  return [request.system, ...request.messages.map((message) => message.content)].join('\n');
}

export function recordValue(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}

export function tokenCountValue(value: unknown): number | null {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null;
}

function awaitWithSignal<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) return Promise.reject(signal.reason);
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => {
      signal.removeEventListener('abort', onAbort);
      reject(signal.reason);
    };
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      (value) => {
        signal.removeEventListener('abort', onAbort);
        resolve(value);
      },
      (error: unknown) => {
        signal.removeEventListener('abort', onAbort);
        reject(error);
      },
    );
  });
}

export async function requestProviderResponse(
  url: string,
  init: RequestInit,
  requestSignal: AbortSignal,
  credential: ResolvedCredential,
  egress: AiEgressPolicy,
  transport?: ProviderTransport,
): Promise<{ response: Response; signal: AbortSignal }> {
  const timeout = AbortSignal.timeout(egress.timeoutMs);
  const signal = AbortSignal.any([requestSignal, timeout]);
  const send = transport ?? defaultTransport;
  let response: Response;
  try {
    if (signal.aborted) throw signal.reason;
    response = await awaitWithSignal(
      send(url, { ...init, signal }, egress, credential.networkMode, credential.provider),
      signal,
    );
  } catch (error) {
    throw streamError(error, signal);
  }

  if (!response.ok) {
    let diagnostic = '';
    try {
      diagnostic = await awaitWithSignal(readSanitizedAiProviderError(response.body), signal);
    } catch (error) {
      if (signal.aborted) throw streamError(error, signal);
      // Classification never depends on a malformed or stalled error body.
    }
    if (response.status === 401 || response.status === 403) {
      throw new AiError('AI_PROVIDER_AUTH', 'The AI provider rejected the configured credential.');
    }
    if (response.status === 429) {
      throw new AiError('AI_PROVIDER_RATE_LIMIT', 'The AI provider rate limit was reached.');
    }
    if (/\b(?:content[_-]?filter|refusal|safety)\b/i.test(diagnostic)) {
      throw new AiError('AI_CONTENT_FILTERED', 'The AI provider filtered this response.');
    }
    throw new AiError('AI_PROVIDER_UNAVAILABLE', 'The AI provider could not complete the request.');
  }
  return { response, signal };
}

async function defaultTransport(
  url: string,
  init: RequestInit,
  egress: AiEgressPolicy,
  networkMode: NetworkMode,
  provider: ProviderId,
): Promise<Response> {
  if (process.env.NODE_ENV === 'test') {
    throw new AiError('AI_TEST_TRANSPORT_REQUIRED', 'AI tests require an explicit fixture transport.');
  }
  return requestAiUrl(url, init, egress, networkMode, provider);
}
