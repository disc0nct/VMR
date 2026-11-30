import { AiError } from './errors.js';
import {
  AI_SSE_MAX_BYTES,
  estimateTokens,
  parseSse,
  promptText,
  recordValue,
  requestProviderResponse,
  tokenCountValue,
  type ChatChunk,
  type ChatRequest,
  type ProviderTransport,
} from './sse.js';
import type { AiEgressPolicy, ResolvedCredential } from './types.js';

export type { ChatChunk, ChatMessage, ChatRequest, ProviderTransport } from './sse.js';

export const ANTHROPIC_VERSION = '2026-10-21';

function endpoint(baseUrl: string): string {
  return new URL('messages', `${baseUrl.replace(/\/+$/, '')}/`).toString();
}

function finishReason(value: unknown): string | null {
  if (value === 'end_turn' || value === 'stop_sequence') return 'stop';
  if (value === 'max_tokens') return 'length';
  if (value === 'refusal') return 'refusal';
  return typeof value === 'string' && value.length > 0 ? value : null;
}

export async function* streamAnthropicChat(
  request: ChatRequest,
  credential: ResolvedCredential,
  egress: AiEgressPolicy,
  transport?: ProviderTransport,
): AsyncGenerator<ChatChunk> {
  const headers = new Headers({
    'content-type': 'application/json',
    accept: 'text/event-stream',
    'anthropic-version': ANTHROPIC_VERSION,
  });
  if (credential.apiKey) headers.set('x-api-key', credential.apiKey);

  const { response, signal } = await requestProviderResponse(
    endpoint(credential.baseUrl),
    {
      method: 'POST',
      headers,
      body: JSON.stringify({
        model: credential.model,
        system: request.system,
        messages: request.messages,
        max_tokens: request.maxTokens,
        stream: true,
      }),
    },
    request.signal,
    credential,
    egress,
    transport,
  );

  let output = '';
  let reason = 'stop';
  let promptTokens: number | null = null;
  let completionTokens: number | null = null;

  for await (const frame of parseSse(response.body, {
    signal,
    maxBytes: Math.min(AI_SSE_MAX_BYTES, egress.maxResponseBytes),
  })) {
    if (frame.event === 'error') {
      throw new AiError('AI_PROVIDER_UNAVAILABLE', 'The AI provider reported a streaming error.');
    }
    const payload = recordValue(frame.data);
    if (!payload) continue;

    if (frame.event === 'message_start') {
      const message = recordValue(payload.message);
      const usage = recordValue(message?.usage);
      promptTokens = tokenCountValue(usage?.input_tokens) ?? promptTokens;
    } else if (frame.event === 'content_block_delta') {
      const delta = recordValue(payload.delta);
      if (delta?.type === 'text_delta' && typeof delta.text === 'string' && delta.text.length > 0) {
        output += delta.text;
        yield { type: 'text', text: delta.text };
      }
    } else if (frame.event === 'message_delta') {
      const usage = recordValue(payload.usage);
      completionTokens = tokenCountValue(usage?.output_tokens) ?? completionTokens;
      const nextReason = finishReason(recordValue(payload.delta)?.stop_reason);
      if (nextReason === 'refusal') {
        throw new AiError('AI_CONTENT_FILTERED', 'The AI provider refused this request.');
      }
      if (nextReason) reason = nextReason;
    } else if (frame.event === 'message_stop') {
      break;
    }
  }

  yield {
    type: 'usage',
    promptTokens: promptTokens ?? estimateTokens(promptText(request)),
    completionTokens: completionTokens ?? estimateTokens(output),
    estimated: promptTokens === null || completionTokens === null,
  };
  yield { type: 'finish', reason };
}
