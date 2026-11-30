import { describe, expect, it, vi } from 'vitest';
import { streamAnthropicChat, type ChatChunk, type ProviderTransport } from './anthropic.js';
import type { AiEgressPolicy, ResolvedCredential } from './types.js';

const encoder = new TextEncoder();

function policy(overrides: Partial<AiEgressPolicy> = {}): AiEgressPolicy {
  return {
    cloudHostAllowlist: [],
    localOrigins: [],
    allowLocalEgress: false,
    timeoutMs: 1_000,
    maxResponseBytes: 256 * 1024,
    ...overrides,
  };
}

function credential(overrides: Partial<ResolvedCredential> = {}): ResolvedCredential {
  return {
    source: 'user',
    provider: 'anthropic',
    model: 'claude-test',
    baseUrl: 'https://api.anthropic.com/v1',
    networkMode: 'cloud',
    apiKey: 'anthropic-fixture-key',
    ...overrides,
  };
}

function request(overrides: Partial<Parameters<typeof streamAnthropicChat>[0]> = {}): Parameters<typeof streamAnthropicChat>[0] {
  return {
    system: 'System guidance',
    messages: [
      { role: 'user', content: 'Hello' },
      { role: 'assistant', content: 'Hi' },
      { role: 'user', content: 'Help' },
    ],
    maxTokens: 321,
    signal: new AbortController().signal,
    ...overrides,
  };
}

function sse(...frames: string[]): Response {
  return new Response(new ReadableStream<Uint8Array>({
    start(controller) {
      for (const frame of frames) controller.enqueue(encoder.encode(frame));
      controller.close();
    },
  }), { status: 200, headers: { 'content-type': 'text/event-stream' } });
}

function event(name: string, value: unknown): string {
  return `event: ${name}\ndata: ${JSON.stringify(value)}\n\n`;
}

async function collect(iterable: AsyncIterable<ChatChunk>): Promise<ChatChunk[]> {
  const chunks: ChatChunk[] = [];
  for await (const chunk of iterable) chunks.push(chunk);
  return chunks;
}

describe('Anthropic streaming adapter', () => {
  it('sends top-level system, x-api-key, the pinned version and no tools', async () => {
    const transport = vi.fn<ProviderTransport>(async () => sse(
      event('message_start', { type: 'message_start', message: { usage: { input_tokens: 7, output_tokens: 1 } } }),
      event('message_stop', { type: 'message_stop' }),
    ));

    await collect(streamAnthropicChat(request(), credential(), policy(), transport));

    expect(transport).toHaveBeenCalledTimes(1);
    const [url, init, egress, networkMode, provider] = transport.mock.calls[0]!;
    const headers = new Headers(init.headers);
    const body = JSON.parse(String(init.body));
    expect(url).toBe('https://api.anthropic.com/v1/messages');
    expect(headers.get('content-type')).toBe('application/json');
    expect(headers.get('x-api-key')).toBe('anthropic-fixture-key');
    expect(headers.get('anthropic-version')).toBe('2026-10-21');
    expect(headers.has('authorization')).toBe(false);
    expect(egress).toEqual(policy());
    expect(networkMode).toBe('cloud');
    expect(provider).toBe('anthropic');
    expect(body).toEqual({
      model: 'claude-test',
      system: 'System guidance',
      messages: request().messages,
      max_tokens: 321,
      stream: true,
    });
    expect(body).not.toHaveProperty('tools');
    expect(body).not.toHaveProperty('functions');
    expect(body).not.toHaveProperty('tool_choice');
  });

  it('normalizes message_start input usage, text deltas and cumulative output usage', async () => {
    const transport = vi.fn<ProviderTransport>(async () => sse(
      event('ping', { type: 'ping' }),
      event('message_start', { type: 'message_start', message: { usage: { input_tokens: 19, output_tokens: 1 } } }),
      event('content_block_start', { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } }),
      event('content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'Hello ' } }),
      event('content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'input_json_delta', partial_json: '{"command":"ignored"}' } }),
      event('content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'world' } }),
      event('content_block_stop', { type: 'content_block_stop', index: 0 }),
      event('message_delta', { type: 'message_delta', delta: { stop_reason: null }, usage: { output_tokens: 3 } }),
      event('vendor.future', { type: 'vendor.future', value: { content: 'ignored' } }),
      event('message_delta', { type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 8 } }),
      event('message_stop', { type: 'message_stop' }),
      event('content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'late' } }),
    ));

    await expect(collect(streamAnthropicChat(request(), credential(), policy(), transport))).resolves.toEqual([
      { type: 'text', text: 'Hello ' },
      { type: 'text', text: 'world' },
      { type: 'usage', promptTokens: 19, completionTokens: 8, estimated: false },
      { type: 'finish', reason: 'stop' },
    ]);
  });

  it('maps max_tokens stop reasons without emitting tool data', async () => {
    const transport = vi.fn<ProviderTransport>(async () => sse(
      event('message_start', { type: 'message_start', message: { usage: { input_tokens: 2 } } }),
      event('content_block_delta', { type: 'content_block_delta', delta: { type: 'text_delta', text: 'partial' } }),
      event('message_delta', { type: 'message_delta', delta: { stop_reason: 'max_tokens' }, usage: { output_tokens: 5 } }),
      event('message_stop', { type: 'message_stop' }),
    ));

    await expect(collect(streamAnthropicChat(request(), credential(), policy(), transport))).resolves.toEqual([
      { type: 'text', text: 'partial' },
      { type: 'usage', promptTokens: 2, completionTokens: 5, estimated: false },
      { type: 'finish', reason: 'length' },
    ]);
  });

  it('maps a refusal stop reason to a sanitised content-filter error', async () => {
    const transport = vi.fn<ProviderTransport>(async () => sse(
      event('message_start', { type: 'message_start', message: { usage: { input_tokens: 2 } } }),
      event('message_delta', { type: 'message_delta', delta: { stop_reason: 'refusal' }, usage: { output_tokens: 1 } }),
      event('message_stop', { type: 'message_stop' }),
    ));

    const pending = collect(streamAnthropicChat(request(), credential(), policy(), transport));
    await expect(pending).rejects.toMatchObject({
      name: 'AiError',
      code: 'AI_CONTENT_FILTERED',
      status: 422,
    });
  });

  it('maps an in-stream error to a sanitised provider error and stops before later frames', async () => {
    const transport = vi.fn<ProviderTransport>(async () => sse(
      event('message_start', { type: 'message_start', message: { usage: { input_tokens: 2 } } }),
      event('error', { type: 'error', error: { type: 'overloaded_error', message: 'provider secret sentinel' } }),
      event('content_block_delta', { type: 'content_block_delta', delta: { type: 'text_delta', text: 'late' } }),
    ));

    const pending = collect(streamAnthropicChat(request(), credential(), policy(), transport));
    await expect(pending).rejects.toMatchObject({
      name: 'AiError',
      code: 'AI_PROVIDER_UNAVAILABLE',
    });
    await expect(pending).rejects.not.toThrow('provider secret sentinel');
    expect(transport).toHaveBeenCalledTimes(1);
  });

  it('enforces a configured response cap stricter than 256 KB on fixture streams', async () => {
    const transport = vi.fn<ProviderTransport>(async () => sse(
      event('content_block_delta', { type: 'content_block_delta', delta: { type: 'text_delta', text: 'x'.repeat(200) } }),
      event('message_stop', { type: 'message_stop' }),
    ));

    await expect(collect(streamAnthropicChat(request(), credential(), policy({ maxResponseBytes: 64 }), transport))).rejects.toMatchObject({
      name: 'AiError',
      code: 'AI_UPSTREAM_TOO_LARGE',
    });
  });

  it('omits x-api-key when no credential key is present', async () => {
    const transport = vi.fn<ProviderTransport>(async () => sse(event('message_stop', { type: 'message_stop' })));

    await collect(streamAnthropicChat(request(), credential({ apiKey: undefined }), policy(), transport));

    expect(new Headers(transport.mock.calls[0]?.[1].headers).has('x-api-key')).toBe(false);
  });
});
