import dnsPromises from 'node:dns/promises';
import net from 'node:net';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  __setPinnedTransportForTests,
  type ConnectFn,
  type DnsAnswer,
  type Resolver,
} from '../../lib/public-destination.js';
import { ANTHROPIC_VERSION } from './anthropic.js';
import { listAiModels } from './models.js';
import type { AiEgressPolicy, ResolvedCredential } from './types.js';

const PUBLIC_V4 = '93.184.216.34';
const encoder = new TextEncoder();

function policy(overrides: Partial<AiEgressPolicy> = {}): AiEgressPolicy {
  return {
    cloudHostAllowlist: [],
    localOrigins: [],
    allowLocalEgress: false,
    timeoutMs: 1_000,
    maxResponseBytes: 64 * 1024,
    ...overrides,
  };
}

function credential(overrides: Partial<ResolvedCredential> = {}): ResolvedCredential {
  return {
    source: 'user',
    provider: 'openai',
    model: 'saved-model',
    baseUrl: 'https://api.openai.com/v1',
    networkMode: 'cloud',
    apiKey: 'sk-model-list-sentinel',
    keyRef: 'ai_model_list_fixture',
    ...overrides,
  };
}

function json(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), { status, headers: { 'content-type': 'application/json' } });
}

function installTransport(response: (url: string) => Response | Promise<Response>) {
  const resolver = vi.fn<Resolver>(async () => [{ address: PUBLIC_V4, family: 4 } as DnsAnswer]);
  const connect = vi.fn<ConnectFn>(async (destination) => ({
    peerAddress: destination.address,
    response: await response(destination.url),
  }));
  __setPinnedTransportForTests({ resolver, connect });
  return { resolver, connect };
}

afterEach(() => {
  __setPinnedTransportForTests(null);
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

describe('provider model discovery', () => {
  it('normalizes NVIDIA OpenAI-compatible metadata, filters non-chat entries, and sends Bearer auth', async () => {
    const { connect } = installTransport(() => json({ data: [
      {
        id: 'meta/llama-3.1-8b-instruct',
        name: 'Meta Llama 3.1 8B Instruct',
        display_name: 'Meta Llama 3.1 8B Instruct',
        limit: { context: 131_072, output: 4_096 },
      },
      { id: 'nvidia/nv-embedqa-e5-v5', display_name: 'NV Embed QA' },
      { id: 'nvidia/omni-moderation-latest', display_name: 'Omni Moderation' },
      { id: 'meta/llama-3.1-8b-instruct', display_name: 'Duplicate' },
      { id: 'meta/legacy-chat', display_name: 'Legacy Chat', deprecated: true },
      { id: 'vendor/not-a-number', limit: { context: '131072', output: 0 } },
    ] }));

    await expect(listAiModels(credential({
      provider: 'nvidia',
      baseUrl: 'https://integrate.api.nvidia.com/v1',
    }), policy())).resolves.toEqual([
      {
        id: 'meta/llama-3.1-8b-instruct',
        label: 'Meta Llama 3.1 8B Instruct',
        contextWindow: 131_072,
        maxOutput: 4_096,
      },
      { id: 'meta/legacy-chat', label: 'Legacy Chat', deprecated: true },
      { id: 'vendor/not-a-number', label: 'vendor/not-a-number' },
    ]);
    expect(connect).toHaveBeenCalledTimes(1);
    expect(connect.mock.calls[0]![0].url).toBe('https://integrate.api.nvidia.com/v1/models');
    const init = connect.mock.calls[0]![1];
    expect(init.method).toBe('GET');
    expect(new Headers(init.headers).get('authorization')).toBe('Bearer sk-model-list-sentinel');
    expect(new Headers(init.headers).get('accept')).toBe('application/json');
  });

  it('follows Anthropic after_id pagination with the normal version and key headers', async () => {
    const { connect } = installTransport((url) => {
      if (url.includes('after_id=claude-first')) {
        return json({ data: [{ id: 'claude-second', display_name: 'Claude Second', type: 'model' }], has_more: false });
      }
      return json({
        data: [{ id: 'claude-first', display_name: 'Claude First', type: 'model' }],
        has_more: true,
        last_id: 'claude-first',
      });
    });

    await expect(listAiModels(credential({
      provider: 'anthropic',
      baseUrl: 'https://api.anthropic.com/v1',
      apiKey: 'anthropic-model-sentinel',
      keyRef: 'ai_anthropic_pages',
    }), policy())).resolves.toEqual([
      { id: 'claude-first', label: 'Claude First' },
      { id: 'claude-second', label: 'Claude Second' },
    ]);
    expect(connect).toHaveBeenCalledTimes(2);
    expect(connect.mock.calls[1]![0].url).toBe('https://api.anthropic.com/v1/models?limit=100&after_id=claude-first');
    for (const [, init] of connect.mock.calls) {
      expect(new Headers(init.headers).get('x-api-key')).toBe('anthropic-model-sentinel');
      expect(new Headers(init.headers).get('anthropic-version')).toBe(ANTHROPIC_VERSION);
    }
  });

  it('bounds Anthropic pagination even when the provider keeps offering another page', async () => {
    const { connect } = installTransport((url) => {
      const after = new URL(url).searchParams.get('after_id');
      const index = after ? Number(after) : 0;
      return json({
        data: [{ id: `claude-${index}`, display_name: `Claude ${index}` }],
        has_more: true,
        last_id: String(index + 1),
      });
    });

    const models = await listAiModels(credential({
      provider: 'anthropic',
      baseUrl: 'https://api.anthropic.com/v1',
      keyRef: 'ai_anthropic_bounded',
    }), policy());
    expect(models).toHaveLength(20);
    expect(connect).toHaveBeenCalledTimes(20);
  });

  it('returns a typed empty fallback for custom unsupported lists and non-JSON custom pages', async () => {
    const unsupported = installTransport(() => json({ error: 'not found' }, 404));
    await expect(listAiModels(credential({
      provider: 'custom',
      baseUrl: 'https://models.example/v1',
      keyRef: 'ai_custom_unsupported',
    }), policy({ cloudHostAllowlist: ['models.example'] }))).resolves.toEqual([]);
    expect(unsupported.connect).toHaveBeenCalledTimes(1);

    installTransport(() => new Response('<html>not a model API</html>', { status: 200, headers: { 'content-type': 'text/html' } }));
    await expect(listAiModels(credential({
      provider: 'custom',
      baseUrl: 'https://models.example/v1',
      keyRef: 'ai_custom_html',
    }), policy({ cloudHostAllowlist: ['models.example'] }))).resolves.toEqual([]);
  });

  it.each([
    [401, 'AI_PROVIDER_AUTH'],
    [403, 'AI_PROVIDER_AUTH'],
    [429, 'AI_PROVIDER_RATE_LIMIT'],
    [500, 'AI_PROVIDER_UNAVAILABLE'],
  ])('maps provider HTTP %i to %s without returning the raw body', async (status, code) => {
    installTransport(() => new Response('provider-secret-body', { status }));
    await expect(listAiModels(credential({ keyRef: `ai_http_${status}` }), policy()))
      .rejects.toMatchObject({ code });
  });

  it('rejects malformed non-custom model payloads instead of treating them as an empty list', async () => {
    installTransport(() => json({ models: [] }));
    await expect(listAiModels(credential({ keyRef: 'ai_bad_shape' }), policy()))
      .rejects.toMatchObject({ code: 'AI_UPSTREAM_INVALID' });
  });

  it('enforces the configured response byte cap and cancels the oversized body', async () => {
    let cancelled = false;
    installTransport(() => new Response(new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoder.encode('ab'));
        controller.enqueue(encoder.encode('cde'));
      },
      cancel() { cancelled = true; },
    }), { status: 200 }));

    await expect(listAiModels(credential({ keyRef: 'ai_too_large' }), policy({ maxResponseBytes: 4 })))
      .rejects.toMatchObject({ code: 'AI_UPSTREAM_TOO_LARGE' });
    expect(cancelled).toBe(true);
  });

  it('aborts a stalled provider lookup when the caller disconnects', async () => {
    let started!: () => void;
    const didStart = new Promise<void>((resolve) => { started = resolve; });
    const resolver = vi.fn<Resolver>(() => {
      started();
      return new Promise<DnsAnswer[]>(() => undefined);
    });
    const connect = vi.fn<ConnectFn>();
    __setPinnedTransportForTests({ resolver, connect });
    const controller = new AbortController();
    const pending = listAiModels(credential({ keyRef: 'ai_abort' }), policy(), controller.signal);
    await didStart;
    controller.abort();
    await expect(pending).rejects.toMatchObject({ code: 'AI_PROVIDER_UNAVAILABLE' });
    expect(connect).not.toHaveBeenCalled();
  }, 2_000);

  it('never lets an NVIDIA credential borrow another fixed cloud host', async () => {
    const { resolver, connect } = installTransport(() => json({ data: [] }));
    await expect(listAiModels(credential({
      provider: 'nvidia',
      baseUrl: 'https://api.openai.com/v1',
      keyRef: 'ai_wrong_host',
    }), policy())).rejects.toMatchObject({ code: 'AI_EGRESS_DENIED' });
    expect(resolver).not.toHaveBeenCalled();
    expect(connect).not.toHaveBeenCalled();
  });
});

describe('model discovery cache', () => {
  it('caches for five minutes by non-secret keyRef/provider/endpoint, never by plaintext key', async () => {
    let now = 10_000;
    vi.spyOn(Date, 'now').mockImplementation(() => now);
    const { connect } = installTransport(() => json({ data: [{ id: 'gpt-cache', display_name: 'GPT Cache' }] }));
    const first = credential({ keyRef: 'ai_cache_identity', apiKey: 'first-plaintext-key' });

    await expect(listAiModels(first, policy())).resolves.toEqual([{ id: 'gpt-cache', label: 'GPT Cache' }]);
    await expect(listAiModels({ ...first, apiKey: 'different-plaintext-key' }, policy())).resolves.toEqual([{ id: 'gpt-cache', label: 'GPT Cache' }]);
    expect(connect).toHaveBeenCalledTimes(1);

    now += 299_999;
    await listAiModels(first, policy());
    expect(connect).toHaveBeenCalledTimes(1);
    now += 1;
    await listAiModels(first, policy());
    expect(connect).toHaveBeenCalledTimes(2);

    await listAiModels({ ...first, keyRef: 'ai_cache_other_row' }, policy());
    await listAiModels({ ...first, baseUrl: 'https://api.openai.com/v2' }, policy());
    expect(connect).toHaveBeenCalledTimes(4);
  });

  it('bypasses the five-minute success cache only when force refresh is requested', async () => {
    let calls = 0;
    const { connect } = installTransport(() => {
      calls += 1;
      return json({ data: [{ id: `gpt-force-${calls}` }] });
    });
    const entry = credential({ keyRef: 'ai_force_refresh' });
    await expect(listAiModels(entry, policy())).resolves.toEqual([{ id: 'gpt-force-1', label: 'gpt-force-1' }]);
    await expect(listAiModels(entry, policy())).resolves.toEqual([{ id: 'gpt-force-1', label: 'gpt-force-1' }]);
    expect(connect).toHaveBeenCalledTimes(1);
    await expect(listAiModels(entry, policy(), undefined, { force: true }))
      .resolves.toEqual([{ id: 'gpt-force-2', label: 'gpt-force-2' }]);
    expect(connect).toHaveBeenCalledTimes(2);
  });

  it('isolates env fallback cache entries by caller/provider/endpoint identity', async () => {
    const { connect } = installTransport(() => json({ data: [{ id: 'gpt-env' }] }));
    const env = credential({
      source: 'env',
      keyRef: undefined,
      cacheIdentity: 'tenant-a:user-a:openai:https://api.openai.com/v1',
      apiKey: 'env-key-a',
    });
    await listAiModels(env, policy());
    await listAiModels({ ...env, apiKey: 'env-key-a-rotated' }, policy());
    expect(connect).toHaveBeenCalledTimes(1);
    await listAiModels({ ...env, cacheIdentity: 'tenant-a:user-b:openai:https://api.openai.com/v1' }, policy());
    await listAiModels({ ...env, cacheIdentity: 'tenant-a:user-a:openai:https://api.openai.com/v2' }, policy());
    expect(connect).toHaveBeenCalledTimes(3);
  });

  it('does not cache provider failures', async () => {
    let calls = 0;
    const { connect } = installTransport(() => {
      calls += 1;
      return calls === 1 ? json({ error: 'temporary' }, 500) : json({ data: [{ id: 'recovered' }] });
    });
    const entry = credential({ keyRef: 'ai_failure_not_cached' });
    await expect(listAiModels(entry, policy())).rejects.toMatchObject({ code: 'AI_PROVIDER_UNAVAILABLE' });
    await expect(listAiModels(entry, policy())).resolves.toEqual([{ id: 'recovered', label: 'recovered' }]);
    expect(connect).toHaveBeenCalledTimes(2);
  });
});

describe('guarded in-process model-list fixture', () => {
  it('returns OpenAI-compatible model JSON without dialing the pinned network transport', async () => {
    vi.stubEnv('NODE_ENV', 'test');
    vi.stubEnv('VMR_TEST_AI_FIXTURE', '1');
    const resolver = vi.fn<Resolver>(async () => [{ address: PUBLIC_V4, family: 4 } as DnsAnswer]);
    const connect = vi.fn<ConnectFn>();
    __setPinnedTransportForTests({ resolver, connect });

    await expect(listAiModels(credential({
      provider: 'nvidia',
      baseUrl: 'https://integrate.api.nvidia.com/v1',
      keyRef: 'ai_fixture_model_list',
    }), policy())).resolves.toEqual([
      { id: 'fixture-chat-small', label: 'Fixture Chat Small', contextWindow: 8_192, maxOutput: 1_024 },
      { id: 'fixture-chat-large', label: 'Fixture Chat Large', contextWindow: 32_768, maxOutput: 4_096, deprecated: true },
    ]);
    expect(resolver).not.toHaveBeenCalled();
    expect(connect).not.toHaveBeenCalled();
  });

  it('requires the exact opt-in value instead of treating any truthy string as enabled', async () => {
    vi.stubEnv('NODE_ENV', 'test');
    vi.stubEnv('VMR_TEST_AI_FIXTURE', 'true');
    const { connect } = installTransport(() => json({ data: [{ id: 'network-model' }] }));

    await expect(listAiModels(credential({ keyRef: 'ai_fixture_not_opt_in' }), policy()))
      .resolves.toEqual([{ id: 'network-model', label: 'network-model' }]);
    expect(connect).toHaveBeenCalledTimes(1);
  });

  it('refuses default model discovery in tests before DNS or socket work when neither fixture nor seam is active', async () => {
    vi.stubEnv('NODE_ENV', 'test');
    vi.stubEnv('VMR_TEST_AI_FIXTURE', '');
    const lookup = vi.spyOn(dnsPromises, 'lookup').mockResolvedValue([
      { address: PUBLIC_V4, family: 4 },
    ] as any);
    const connect = vi.spyOn(net, 'connect').mockImplementation((() => {
      throw new Error('a socket must never open');
    }) as any);

    await expect(listAiModels(credential({ keyRef: 'ai_test_egress_guard' }), policy()))
      .rejects.toMatchObject({
        code: 'AI_TEST_TRANSPORT_REQUIRED',
        message: 'AI tests require an explicit fixture transport.',
      });
    expect(lookup, 'the test guard must run before DNS').not.toHaveBeenCalled();
    expect(connect, 'the test guard must run before a socket').not.toHaveBeenCalled();
  });

  it.each([
    ['empty object', () => ({})],
    ['resolver only', () => ({ resolver: vi.fn<Resolver>(async () => [{ address: PUBLIC_V4, family: 4 }]) })],
    ['connect only', () => ({ connect: vi.fn<ConnectFn>() })],
  ])('refuses an incomplete pinned seam (%s) before DNS or socket work', async (_label, buildOverride) => {
    vi.stubEnv('NODE_ENV', 'test');
    vi.stubEnv('VMR_TEST_AI_FIXTURE', '');
    const lookup = vi.spyOn(dnsPromises, 'lookup').mockResolvedValue([
      { address: PUBLIC_V4, family: 4 },
    ] as any);
    const connect = vi.spyOn(net, 'connect').mockImplementation((() => {
      throw new Error('a socket must never open');
    }) as any);
    __setPinnedTransportForTests(buildOverride() as any);

    await expect(listAiModels(credential({ keyRef: `ai_incomplete_seam_${_label.replace(/\s/g, '_')}` }), policy()))
      .rejects.toMatchObject({
        code: 'AI_TEST_TRANSPORT_REQUIRED',
        message: 'AI tests require an explicit fixture transport.',
      });
    expect(lookup, 'the test guard must run before DNS').not.toHaveBeenCalled();
    expect(connect, 'the test guard must run before a socket').not.toHaveBeenCalled();
    __setPinnedTransportForTests(null);
  });

  it('keeps an explicitly injected pinned transport working in tests', async () => {
    vi.stubEnv('NODE_ENV', 'test');
    vi.stubEnv('VMR_TEST_AI_FIXTURE', '');
    const { connect } = installTransport(() => json({ data: [{ id: 'injected-model' }] }));

    await expect(listAiModels(credential({ keyRef: 'ai_injected_transport' }), policy()))
      .resolves.toEqual([{ id: 'injected-model', label: 'injected-model' }]);
    expect(connect).toHaveBeenCalledTimes(1);
  });

  it('refuses the fixture in production before model discovery can run', async () => {
    vi.stubEnv('NODE_ENV', 'production');
    vi.stubEnv('VMR_TEST_AI_FIXTURE', '1');
    const resolver = vi.fn<Resolver>(async () => [{ address: PUBLIC_V4, family: 4 } as DnsAnswer]);
    const connect = vi.fn<ConnectFn>();
    __setPinnedTransportForTests({ resolver, connect });

    await expect(listAiModels(credential({ keyRef: 'ai_fixture_production' }), policy()))
      .rejects.toMatchObject({
        code: 'AI_TEST_TRANSPORT_REQUIRED',
        message: 'The AI test fixture is refused in production.',
      });
    expect(resolver).not.toHaveBeenCalled();
    expect(connect).not.toHaveBeenCalled();
  });
});
