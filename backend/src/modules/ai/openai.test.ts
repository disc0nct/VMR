import { afterEach, describe, expect, it, vi } from 'vitest';
import { __setPinnedTransportForTests, type ConnectFn, type DnsAnswer, type Resolver } from '../../lib/public-destination.js';
import { streamChat, streamOpenAiChat, type ChatChunk, type ProviderTransport } from './openai.js';
import type { AiEgressPolicy, ResolvedCredential } from './types.js';

const encoder = new TextEncoder();
const PUBLIC_V4 = '93.184.216.34';
const DONE = 'data: [DONE]\n\n';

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
    provider: 'openai',
    model: 'gpt-test',
    baseUrl: 'https://api.openai.com/v1',
    networkMode: 'cloud',
    apiKey: 'fixture-key',
    ...overrides,
  };
}

function request(overrides: Partial<Parameters<typeof streamChat>[0]> = {}): Parameters<typeof streamChat>[0] {
  return {
    system: 'Be concise.',
    messages: [{ role: 'user', content: 'Hello' }],
    maxTokens: 128,
    signal: new AbortController().signal,
    ...overrides,
  };
}

function streamOf(...chunks: string[]): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(encoder.encode(chunk));
      controller.close();
    },
  });
}

function sse(...frames: string[]): Response {
  return new Response(streamOf(...frames), {
    status: 200,
    headers: { 'content-type': 'text/event-stream' },
  });
}

function data(value: unknown): string {
  return `data: ${JSON.stringify(value)}\n\n`;
}

async function collect(iterable: AsyncIterable<ChatChunk>): Promise<ChatChunk[]> {
  const chunks: ChatChunk[] = [];
  for await (const chunk of iterable) chunks.push(chunk);
  return chunks;
}

afterEach(() => {
  __setPinnedTransportForTests(null);
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

describe('OpenAI-compatible streaming adapter', () => {
  it('uses max_completion_tokens, bearer auth, usage streaming and the fifth selected-provider transport argument', async () => {
    const transport = vi.fn<ProviderTransport>(async () => sse(DONE));

    const chunks = await collect(streamChat(request(), credential(), policy(), transport));

    expect(chunks).toEqual([
      { type: 'usage', promptTokens: 5, completionTokens: 0, estimated: true },
      { type: 'finish', reason: 'stop' },
    ]);
    expect(transport).toHaveBeenCalledTimes(1);
    const [url, init, egress, networkMode, provider] = transport.mock.calls[0]!;
    expect(url).toBe('https://api.openai.com/v1/chat/completions');
    expect(init.method).toBe('POST');
    expect(new Headers(init.headers).get('authorization')).toBe('Bearer fixture-key');
    expect(new Headers(init.headers).get('content-type')).toBe('application/json');
    expect(egress).toEqual(policy());
    expect(networkMode).toBe('cloud');
    expect(provider).toBe('openai');
    expect(JSON.parse(String(init.body))).toEqual({
      model: 'gpt-test',
      messages: [
        { role: 'system', content: 'Be concise.' },
        { role: 'user', content: 'Hello' },
      ],
      max_completion_tokens: 128,
      stream: true,
      stream_options: { include_usage: true },
    });
  });

  it('uses max_tokens and omits Authorization for a keyless compatible provider', async () => {
    const transport = vi.fn<ProviderTransport>(async () => sse(DONE));

    await collect(streamChat(request(), credential({
      provider: 'custom',
      baseUrl: 'https://models.example/v1',
      apiKey: undefined,
    }), policy({ cloudHostAllowlist: ['models.example'] }), transport));

    const [url, init, , networkMode, provider] = transport.mock.calls[0]!;
    expect(url).toBe('https://models.example/v1/chat/completions');
    expect(new Headers(init.headers).has('authorization')).toBe(false);
    expect(networkMode).toBe('cloud');
    expect(provider).toBe('custom');
    expect(JSON.parse(String(init.body))).toEqual({
      model: 'gpt-test',
      messages: [
        { role: 'system', content: 'Be concise.' },
        { role: 'user', content: 'Hello' },
      ],
      max_tokens: 128,
      stream: true,
      stream_options: { include_usage: true },
    });
  });

  it('normalizes text, ignores tool/function deltas, and emits final usage before the finish chunk', async () => {
    const transport = vi.fn<ProviderTransport>(async () => sse(
      data({ choices: [{ delta: { role: 'assistant', tool_calls: [{ function: { name: 'dispatch_task', arguments: '{}' } }] } }] }),
      data({ choices: [{ delta: { content: 'Hel' } }] }),
      data({ choices: [{ delta: { function_call: { name: 'dispatch_task', arguments: '{}' }, content: 'lo' } }] }),
      data({ choices: [{ delta: {}, finish_reason: 'stop' }] }),
      data({ choices: [], usage: { prompt_tokens: 12, completion_tokens: 2, total_tokens: 14 } }),
      DONE,
      data({ choices: [{ delta: { content: 'late' } }] }),
    ));

    await expect(collect(streamChat(request(), credential(), policy(), transport))).resolves.toEqual([
      { type: 'text', text: 'Hel' },
      { type: 'text', text: 'lo' },
      { type: 'usage', promptTokens: 12, completionTokens: 2, estimated: false },
      { type: 'finish', reason: 'stop' },
    ]);
  });

  it('marks character-based usage as estimated when the provider omits it', async () => {
    const transport = vi.fn<ProviderTransport>(async () => sse(
      data({ choices: [{ delta: { content: '123456789' } }] }),
      data({ choices: [{ delta: {}, finish_reason: 'length' }] }),
      DONE,
    ));

    await expect(collect(streamChat(request({ maxTokens: 9 }), credential(), policy(), transport))).resolves.toEqual([
      { type: 'text', text: '123456789' },
      { type: 'usage', promptTokens: 5, completionTokens: 3, estimated: true },
      { type: 'finish', reason: 'length' },
    ]);
  });

  it.each([
    ['content_filter finish', data({ choices: [{ delta: {}, finish_reason: 'content_filter' }] })],
    ['refusal delta', data({ choices: [{ delta: { refusal: 'provider refusal sentinel' } }] })],
    ['refusal finish', data({ choices: [{ delta: {}, finish_reason: 'refusal' }] })],
  ])('maps %s to a sanitised content-filter error', async (_label, frame) => {
    const transport = vi.fn<ProviderTransport>(async () => sse(frame));

    const pending = collect(streamChat(request(), credential(), policy(), transport));
    await expect(pending).rejects.toMatchObject({
      name: 'AiError',
      code: 'AI_CONTENT_FILTERED',
      status: 422,
    });
    await expect(pending).rejects.not.toThrow('provider refusal sentinel');
  });

  it.each([
    [401, 'AI_PROVIDER_AUTH'],
    [429, 'AI_PROVIDER_RATE_LIMIT'],
    [503, 'AI_PROVIDER_UNAVAILABLE'],
  ])('maps HTTP %i to %s without retrying or exposing the body', async (status, code) => {
    const transport = vi.fn<ProviderTransport>(async () => new Response('provider secret sentinel', { status }));

    const pending = collect(streamChat(request(), credential(), policy(), transport));
    await expect(pending).rejects.toMatchObject({ name: 'AiError', code });
    await expect(pending).rejects.not.toThrow('provider secret sentinel');
    expect(transport).toHaveBeenCalledTimes(1);
  });

  it('reads only a bounded sanitized error diagnostic and maps an explicit content filter', async () => {
    const cancel = vi.fn();
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoder.encode(`content_filter: api_key=sk-provider-secret-sentinel ${'x'.repeat(20_000)}`));
      },
      cancel,
    });
    const transport = vi.fn<ProviderTransport>(async () => new Response(body, { status: 400 }));
    const pending = collect(streamChat(request(), credential(), policy(), transport));
    await expect(pending).rejects.toMatchObject({ name: 'AiError', code: 'AI_CONTENT_FILTERED', status: 422 });
    await expect(pending).rejects.not.toThrow('sk-provider-secret-sentinel');
    expect(cancel).toHaveBeenCalledTimes(1);
  });

  it('joins bounded error-body chunks before sanitization and classification', async () => {
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoder.encode('content_'));
        controller.enqueue(encoder.encode('filter: api_key=sk-split-provider-secret-sentinel'));
        controller.enqueue(encoder.encode('safe-tail'));
        controller.close();
      },
    });
    const transport = vi.fn<ProviderTransport>(async () => new Response(body, { status: 400 }));
    const pending = collect(streamChat(request(), credential(), policy(), transport));
    await expect(pending).rejects.toMatchObject({ code: 'AI_CONTENT_FILTERED', status: 422 });
    await expect(pending).rejects.not.toThrow('sk-split-provider-secret-sentinel');
  });

  it('enforces a configured response cap stricter than 256 KB on fixture streams', async () => {
    const transport = vi.fn<ProviderTransport>(async () => sse(
      data({ choices: [{ delta: { content: 'x'.repeat(200) } }] }),
      DONE,
    ));

    await expect(collect(streamChat(request(), credential(), policy({ maxResponseBytes: 64 }), transport))).rejects.toMatchObject({
      name: 'AiError',
      code: 'AI_UPSTREAM_TOO_LARGE',
    });
  });

  it('maps a stalled response header wait to the egress timeout without retrying', async () => {
    const transport = vi.fn<ProviderTransport>(async () => new Promise<Response>(() => undefined));

    const pending = collect(streamChat(request(), credential(), policy({ timeoutMs: 20 }), transport));
    await expect(pending).rejects.toMatchObject({
      name: 'AiError',
      code: 'AI_PROVIDER_TIMEOUT',
    });
    expect(transport).toHaveBeenCalledTimes(1);
  });

  it('aborts an in-flight fixture stream once and maps caller cancellation', async () => {
    const controller = new AbortController();
    const cancel = vi.fn();
    const transport = vi.fn<ProviderTransport>(async () => new Response(new ReadableStream<Uint8Array>({
      pull() {
        return new Promise<void>(() => undefined);
      },
      cancel,
    })));

    const pending = collect(streamChat(request({ signal: controller.signal }), credential(), policy(), transport));
    await vi.waitFor(() => expect(transport).toHaveBeenCalledTimes(1));
    controller.abort();

    await expect(pending).rejects.toMatchObject({
      name: 'AiError',
      code: 'AI_PROVIDER_UNAVAILABLE',
    });
    expect(cancel).toHaveBeenCalledTimes(1);
    expect(transport).toHaveBeenCalledTimes(1);
    expect(transport.mock.calls[0]?.[1].signal?.aborted).toBe(true);
  });

  it('applies the egress timeout to a stalled fixture stream without retrying', async () => {
    const cancel = vi.fn();
    const transport = vi.fn<ProviderTransport>(async () => new Response(new ReadableStream<Uint8Array>({
      pull() {
        return new Promise<void>(() => undefined);
      },
      cancel,
    })));

    const pending = collect(streamChat(request(), credential(), policy({ timeoutMs: 20 }), transport));
    await expect(pending).rejects.toMatchObject({
      name: 'AiError',
      code: 'AI_PROVIDER_TIMEOUT',
    });
    expect(cancel).toHaveBeenCalledTimes(1);
    expect(transport).toHaveBeenCalledTimes(1);
  });

  it('ignores unknown OpenAI event names while preserving normal message frames', async () => {
    const transport = vi.fn<ProviderTransport>(async () => sse(
      'event: vendor.debug\ndata: {"choices":[{"delta":{"content":"ignored"}}]}\n\n',
      data({ choices: [{ delta: { content: 'kept' } }] }),
      DONE,
    ));

    await expect(collect(streamChat(request(), credential(), policy(), transport))).resolves.toEqual([
      { type: 'text', text: 'kept' },
      { type: 'usage', promptTokens: 5, completionTokens: 1, estimated: true },
      { type: 'finish', reason: 'stop' },
    ]);
  });

  it('refuses the default transport under NODE_ENV=test but accepts an explicit fixture', async () => {
    vi.stubEnv('NODE_ENV', 'test');

    await expect(collect(streamChat(request(), credential(), policy()))).rejects.toMatchObject({
      name: 'AiError',
      code: 'AI_TEST_TRANSPORT_REQUIRED',
    });

    const transport = vi.fn<ProviderTransport>(async () => sse(DONE));
    await expect(collect(streamChat(request(), credential(), policy(), transport))).resolves.toHaveLength(2);
    expect(transport).toHaveBeenCalledTimes(1);
  });

  it('routes the default transport through requestAiUrl and its pinned dialer', async () => {
    vi.stubEnv('NODE_ENV', 'development');
    const resolver = vi.fn<Resolver>(async () => [{ address: PUBLIC_V4, family: 4 }]);
    const connect = vi.fn<ConnectFn>(async (destination) => ({
      peerAddress: destination.address,
      response: sse(data({ choices: [{ delta: { content: 'pinned' } }] }), DONE),
    }));
    __setPinnedTransportForTests({ resolver, connect });

    await expect(collect(streamChat(request(), credential(), policy()))).resolves.toContainEqual({
      type: 'text',
      text: 'pinned',
    });
    expect(connect).toHaveBeenCalledTimes(1);
    expect(connect.mock.calls[0]?.[0]).toMatchObject({
      hostname: 'api.openai.com',
      address: PUBLIC_V4,
      url: 'https://api.openai.com/v1/chat/completions',
    });
  });

  it('sends OpenCode user/session headers without adding tools or functions', async () => {
    const transport = vi.fn<ProviderTransport>(async () => sse(DONE));

    await collect(streamChat(request({ sessionId: 'browser-session' }), credential({
      provider: 'opencode-go',
      baseUrl: 'https://opencode.ai/inference/go/openai/v1',
    }), policy(), transport));

    const [url, init, , , provider] = transport.mock.calls[0]!;
    const headers = new Headers(init.headers);
    const body = JSON.parse(String(init.body));
    expect(url).toBe('https://opencode.ai/inference/go/openai/v1/chat/completions');
    expect(provider).toBe('opencode-go');
    expect(headers.get('user-agent')).toBe('vmr-ai-assistant/0.1.0');
    expect(headers.get('x-opencode-session')).toBe('browser-session');
    expect(body).not.toHaveProperty('tools');
    expect(body).not.toHaveProperty('functions');
    expect(body).not.toHaveProperty('tool_choice');
    expect(body).not.toHaveProperty('temperature');
  });

  it('dispatches Anthropic credentials to the Anthropic adapter', async () => {
    const transport = vi.fn<ProviderTransport>(async () => sse(
      'event: message_start\ndata: {"type":"message_start","message":{"usage":{"input_tokens":4}}}\n\n',
      'event: message_stop\ndata: {"type":"message_stop"}\n\n',
    ));

    await expect(collect(streamChat(request(), credential({
      provider: 'anthropic',
      baseUrl: 'https://api.anthropic.com/v1',
    }), policy(), transport))).resolves.toEqual([
      { type: 'usage', promptTokens: 4, completionTokens: 0, estimated: true },
      { type: 'finish', reason: 'stop' },
    ]);
    expect(transport.mock.calls[0]?.[0]).toBe('https://api.anthropic.com/v1/messages');
    expect(transport.mock.calls[0]?.[4]).toBe('anthropic');
  });

  it('exposes an OpenAI-only generator for callers that already selected the profile', async () => {
    const transport = vi.fn<ProviderTransport>(async () => sse(DONE));
    await expect(collect(streamOpenAiChat(request(), credential(), policy(), transport))).resolves.toHaveLength(2);
  });
});

describe('guarded in-process provider fixture', () => {
  it('streams scripted OpenAI text and usage without dialing the pinned network transport', async () => {
    vi.stubEnv('NODE_ENV', 'test');
    vi.stubEnv('VMR_TEST_AI_FIXTURE', '1');
    const resolver = vi.fn<Resolver>(async () => [{ address: PUBLIC_V4, family: 4 } as DnsAnswer]);
    const connect = vi.fn<ConnectFn>();
    __setPinnedTransportForTests({ resolver, connect });

    await expect(collect(streamChat(request(), credential(), policy()))).resolves.toEqual([
      { type: 'text', text: 'Fixture answer: ' },
      { type: 'text', text: 'review the selected finding, ' },
      { type: 'text', text: 'verify the package version, ' },
      { type: 'text', text: 'then confirm the fix.' },
      { type: 'usage', promptTokens: 42, completionTokens: 18, estimated: false },
      { type: 'finish', reason: 'stop' },
    ]);
    expect(resolver).not.toHaveBeenCalled();
    expect(connect).not.toHaveBeenCalled();
  });

  it('keeps an explicitly injected transport ahead of the enabled fixture', async () => {
    vi.stubEnv('NODE_ENV', 'test');
    vi.stubEnv('VMR_TEST_AI_FIXTURE', '1');
    const transport = vi.fn<ProviderTransport>(async () => sse(DONE));

    await expect(collect(streamChat(request(), credential(), policy(), transport))).resolves.toEqual([
      { type: 'usage', promptTokens: 5, completionTokens: 0, estimated: true },
      { type: 'finish', reason: 'stop' },
    ]);
    expect(transport).toHaveBeenCalledTimes(1);
  });

  it('requires the exact opt-in value instead of treating any truthy string as enabled', async () => {
    vi.stubEnv('NODE_ENV', 'test');
    vi.stubEnv('VMR_TEST_AI_FIXTURE', 'true');

    await expect(collect(streamChat(request(), credential(), policy()))).rejects.toMatchObject({
      name: 'AiError',
      code: 'AI_TEST_TRANSPORT_REQUIRED',
    });
  });

  it('refuses the fixture in production before any provider transport can run', async () => {
    vi.stubEnv('NODE_ENV', 'production');
    vi.stubEnv('VMR_TEST_AI_FIXTURE', '1');
    const resolver = vi.fn<Resolver>(async () => [{ address: PUBLIC_V4, family: 4 } as DnsAnswer]);
    const connect = vi.fn<ConnectFn>();
    __setPinnedTransportForTests({ resolver, connect });

    let refusal: unknown;
    try {
      collect(streamChat(request(), credential(), policy()));
    } catch (error) {
      refusal = error;
    }
    expect(refusal).toMatchObject({
      name: 'AiError',
      code: 'AI_TEST_TRANSPORT_REQUIRED',
      message: 'The AI test fixture is refused in production.',
    });
    expect(resolver).not.toHaveBeenCalled();
    expect(connect).not.toHaveBeenCalled();
  });

  it('cancels the scripted slow stream before its first token', async () => {
    vi.stubEnv('NODE_ENV', 'test');
    vi.stubEnv('VMR_TEST_AI_FIXTURE', '1');
    const controller = new AbortController();
    const pending = collect(streamChat(request({
      signal: controller.signal,
      messages: [{ role: 'user', content: '[vmr-fixture:slow] Keep streaming so Stop can be verified.' }],
    }), credential(), policy()));
    const rejected = pending.then(
      () => null,
      (error: unknown) => error,
    );

    await new Promise((resolve) => setTimeout(resolve, 100));
    controller.abort();
    expect(await rejected).toMatchObject({
      name: 'AiError',
      code: 'AI_PROVIDER_UNAVAILABLE',
    });
  });

  it('maps the scripted provider failure to a sanitized stable error', async () => {
    vi.stubEnv('NODE_ENV', 'test');
    vi.stubEnv('VMR_TEST_AI_FIXTURE', '1');
    const secret = 'sk-fixture-provider-secret-1234567890';
    const pending = collect(streamChat(request({
      messages: [{ role: 'user', content: `[vmr-fixture:error] ${secret}` }],
    }), credential(), policy()));

    await expect(pending).rejects.toMatchObject({
      name: 'AiError',
      code: 'AI_PROVIDER_UNAVAILABLE',
      message: 'The AI provider could not complete the request.',
    });
    await expect(pending).rejects.not.toThrow(secret);
  });

  it('holds after the first text frame until an explicit release request arrives', async () => {
    vi.stubEnv('NODE_ENV', 'test');
    vi.stubEnv('VMR_TEST_AI_FIXTURE', '1');
    const iterator = streamChat(request({
      messages: [{ role: 'user', content: '[vmr-fixture:held:growth-proof] Observe the held stream.' }],
    }), credential(), policy({ timeoutMs: 5_000 }))[Symbol.asyncIterator]();

    try {
      const first = await iterator.next();
      expect(first.done).toBe(false);
      expect(first.value).toEqual({ type: 'text', text: 'Held fixture answer: ' });

      let secondSettled = false;
      const secondPending = iterator.next().then((value) => {
        secondSettled = true;
        return value;
      });
      await new Promise((resolve) => setTimeout(resolve, 50));
      expect(secondSettled).toBe(false);

      await expect(collect(streamChat(request({
        messages: [{ role: 'user', content: '[vmr-fixture:release:growth-proof]' }],
      }), credential(), policy({ timeoutMs: 5_000 })))).resolves.toHaveLength(2);
      await expect(secondPending).resolves.toMatchObject({
        done: false,
        value: { type: 'text', text: 'the first frame is visible. ' },
      });

      const rest: ChatChunk[] = [];
      while (true) {
        const next = await iterator.next();
        if (next.done) break;
        rest.push(next.value);
      }
      expect(rest).toEqual([
        { type: 'text', text: 'Release observed; growth is deterministic.' },
        { type: 'usage', promptTokens: 42, completionTokens: 18, estimated: false },
        { type: 'finish', reason: 'stop' },
      ]);
    } finally {
      await iterator.return?.();
    }
  });

  it('cancels a held stream promptly when its request is aborted', async () => {
    vi.stubEnv('NODE_ENV', 'test');
    vi.stubEnv('VMR_TEST_AI_FIXTURE', '1');
    const controller = new AbortController();
    const iterator = streamChat(request({
      signal: controller.signal,
      messages: [{ role: 'user', content: '[vmr-fixture:held:cancel-proof] Observe the held stream.' }],
    }), credential(), policy({ timeoutMs: 5_000 }))[Symbol.asyncIterator]();

    try {
      const first = await iterator.next();
      expect(first.value).toEqual({ type: 'text', text: 'Held fixture answer: ' });
      const rejected = iterator.next().then(
        () => null,
        (error: unknown) => error,
      );
      controller.abort();
      expect(await rejected).toMatchObject({
        name: 'AiError',
        code: 'AI_PROVIDER_UNAVAILABLE',
      });
    } finally {
      await iterator.return?.();
    }
  });

  it('reflects the server-owned prompt feature sections for browser toggle assertions', async () => {
    vi.stubEnv('NODE_ENV', 'test');
    vi.stubEnv('VMR_TEST_AI_FIXTURE', '1');

    await expect(collect(streamChat(request({
      system: '## VMR navigation reference\nFindings',
      messages: [{ role: 'user', content: '[vmr-fixture:features] Report the active prompt features.' }],
    }), credential(), policy()))).resolves.toEqual([
      { type: 'text', text: 'Fixture features: navigation=on; remediation=off. ' },
      { type: 'text', text: 'The selected finding remains read-only.' },
      { type: 'usage', promptTokens: 42, completionTokens: 18, estimated: false },
      { type: 'finish', reason: 'stop' },
    ]);
  });
});
