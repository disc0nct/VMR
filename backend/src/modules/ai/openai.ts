import { AiError } from './errors.js';
import { getProviderPreset } from './providers.js';
import { streamAnthropicChat } from './anthropic.js';
import { fixtureTransportIfEnabled } from './test-fixture.js';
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

export function streamChat(
  request: ChatRequest,
  credential: ResolvedCredential,
  egress: AiEgressPolicy,
  transport?: ProviderTransport,
): AsyncIterable<ChatChunk> {
  const preset = getProviderPreset(credential.provider);
  const fixture = transport ? null : fixtureTransportIfEnabled();
  // The browser fixture speaks the OpenAI-compatible protocol for every saved
  // provider. Explicit unit-test transports still select the real adapter.
  if (fixture) return streamOpenAiChat(request, credential, egress, fixture);
  return preset.requestProfile === 'anthropic'
    ? streamAnthropicChat(request, credential, egress, transport)
    : streamOpenAiChat(request, credential, egress, transport);
}

function endpoint(baseUrl: string, path: string): string {
  return new URL(path, `${baseUrl.replace(/\/+$/, '')}/`).toString();
}

export async function* streamOpenAiChat(
  request: ChatRequest,
  credential: ResolvedCredential,
  egress: AiEgressPolicy,
  transport?: ProviderTransport,
): AsyncGenerator<ChatChunk> {
  const preset = getProviderPreset(credential.provider);
  const headers = new Headers({
    'content-type': 'application/json',
    accept: 'text/event-stream',
  });
  if (credential.apiKey) headers.set('authorization', `Bearer ${credential.apiKey}`);
  if (credential.provider === 'opencode-go' || credential.provider === 'opencode-console') {
    headers.set('user-agent', 'vmr-ai-assistant/0.1.0');
    if (request.sessionId) headers.set('x-opencode-session', request.sessionId);
  }

  const body: Record<string, unknown> = {
    model: credential.model,
    messages: [{ role: 'system', content: request.system }, ...request.messages],
    stream: true,
  };
  if (preset.requestProfile === 'openai') body.max_completion_tokens = request.maxTokens;
  else body.max_tokens = request.maxTokens;
  if (preset.includeUsage) body.stream_options = { include_usage: true };

  const { response, signal } = await requestProviderResponse(
    endpoint(credential.baseUrl, 'chat/completions'),
    { method: 'POST', headers, body: JSON.stringify(body) },
    request.signal,
    credential,
    egress,
    transport,
  );

  let output = '';
  let finishReason = 'stop';
  let promptTokens: number | null = null;
  let completionTokens: number | null = null;

  for await (const frame of parseSse(response.body, {
    signal,
    maxBytes: Math.min(AI_SSE_MAX_BYTES, egress.maxResponseBytes),
  })) {
    if (frame.event !== 'message') continue;
    if (frame.data === '[DONE]') break;
    const payload = recordValue(frame.data);
    if (!payload) continue;
    const error = recordValue(payload.error);
    if (error) {
      throw new AiError('AI_PROVIDER_UNAVAILABLE', 'The AI provider reported a streaming error.');
    }
    const usage = recordValue(payload.usage);
    if (usage) {
      promptTokens = tokenCountValue(usage.prompt_tokens) ?? promptTokens;
      completionTokens = tokenCountValue(usage.completion_tokens) ?? completionTokens;
    }
    const choices = Array.isArray(payload.choices) ? payload.choices : [];
    for (const value of choices) {
      const choice = recordValue(value);
      if (!choice) continue;
      const delta = recordValue(choice.delta);
      if (delta && typeof delta.refusal === 'string' && delta.refusal.length > 0) {
        throw new AiError('AI_CONTENT_FILTERED', 'The AI provider refused this request.');
      }
      if (delta && typeof delta.content === 'string' && delta.content.length > 0) {
        output += delta.content;
        yield { type: 'text', text: delta.content };
      }
      if (typeof choice.finish_reason === 'string' && choice.finish_reason.length > 0) {
        if (choice.finish_reason === 'content_filter' || choice.finish_reason === 'refusal') {
          throw new AiError('AI_CONTENT_FILTERED', 'The AI provider filtered this response.');
        }
        finishReason = choice.finish_reason;
      }
    }
  }

  const estimatedPrompt = promptTokens === null;
  const estimatedCompletion = completionTokens === null;
  yield {
    type: 'usage',
    promptTokens: promptTokens ?? estimateTokens(promptText(request)),
    completionTokens: completionTokens ?? estimateTokens(output),
    estimated: estimatedPrompt || estimatedCompletion,
  };
  yield { type: 'finish', reason: finishReason };
}
