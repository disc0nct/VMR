import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  __setPinnedTransportForTests,
  inspectPublicTarget,
  type ConnectFn,
  type DnsAnswer,
  type Resolver,
} from '../../lib/public-destination.js';
import { AiError } from './errors.js';
import { requestAiUrl } from './egress.js';
import type { AiEgressPolicy } from './types.js';

const PUBLIC_V4 = '93.184.216.34';
const encoder = new TextEncoder();

function policy(overrides: Partial<AiEgressPolicy> = {}): AiEgressPolicy {
  return {
    cloudHostAllowlist: [],
    localOrigins: [],
    allowLocalEgress: false,
    timeoutMs: 1_000,
    maxResponseBytes: 1_024,
    ...overrides,
  };
}

function installTransport(
  response: Response | (() => Response) = () => new Response('{"ok":true}', { status: 200 }),
  answer: DnsAnswer = { address: PUBLIC_V4, family: 4 },
) {
  const resolver = vi.fn<Resolver>(async () => [answer]);
  const connect = vi.fn<ConnectFn>(async (destination) => ({
    peerAddress: destination.address,
    response: typeof response === 'function' ? response() : response,
  }));
  __setPinnedTransportForTests({ resolver, connect });
  return { resolver, connect };
}

function streamOf(...chunks: string[]): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(encoder.encode(chunk));
      controller.close();
    },
  });
}

afterEach(() => {
  __setPinnedTransportForTests(null);
});

describe('AI cloud egress', () => {
  it('requires HTTPS and positively delivers an allowlisted preset over its pinned address', async () => {
    const { resolver, connect } = installTransport();
    const rules = policy();

    await expect(requestAiUrl('http://api.openai.com/v1/chat/completions', { method: 'POST' }, rules, 'cloud', 'openai')).rejects.toMatchObject({
      name: 'AiError',
      code: 'AI_EGRESS_DENIED',
    });
    expect(connect).not.toHaveBeenCalled();

    const response = await requestAiUrl('https://api.openai.com/v1/chat/completions', { method: 'POST' }, rules, 'cloud', 'openai');
    expect(response.status).toBe(200);
    expect(await response.text()).toBe('{"ok":true}');
    expect(resolver).toHaveBeenCalledTimes(1);
    expect(connect).toHaveBeenCalledTimes(1);
    expect(connect.mock.calls[0]![0]).toMatchObject({
      hostname: 'api.openai.com',
      address: PUBLIC_V4,
      url: 'https://api.openai.com/v1/chat/completions',
    });
  });

  it('authorizes only the NVIDIA NIM fixed host for the NVIDIA preset', async () => {
    const { resolver, connect } = installTransport();
    const response = await requestAiUrl('https://integrate.api.nvidia.com/v1/models', {}, policy(), 'cloud', 'nvidia');
    expect(await response.text()).toBe('{"ok":true}');
    expect(connect.mock.calls[0]![0]).toMatchObject({ hostname: 'integrate.api.nvidia.com', url: 'https://integrate.api.nvidia.com/v1/models' });
    resolver.mockClear();
    connect.mockClear();

    await expect(requestAiUrl('https://api.openai.com/v1/models', {}, policy(), 'cloud', 'nvidia'))
      .rejects.toMatchObject({ code: 'AI_EGRESS_DENIED' });
    expect(resolver).not.toHaveBeenCalled();
    expect(connect).not.toHaveBeenCalled();
  });

  it('refuses another preset host when the selected provider has a different fixed host', async () => {
    const { resolver, connect } = installTransport();
    const rules = policy();
    const positive = await requestAiUrl('https://api.openai.com/v1/chat/completions', {}, rules, 'cloud', 'openai');
    expect(await positive.text()).toBe('{"ok":true}');
    resolver.mockClear();
    connect.mockClear();

    await expect(
      requestAiUrl('https://api.anthropic.com/v1/messages', {}, rules, 'cloud', 'openai'),
    ).rejects.toMatchObject({ code: 'AI_EGRESS_DENIED' });
    expect(resolver).not.toHaveBeenCalled();
    expect(connect).not.toHaveBeenCalled();
  });

  it('gives custom no implicit trust in a preset host', async () => {
    const { resolver, connect } = installTransport();
    const customRules = policy({ cloudHostAllowlist: ['models.example'] });
    const positive = await requestAiUrl('https://models.example/v1/chat/completions', {}, customRules, 'cloud', 'custom');
    expect(await positive.text()).toBe('{"ok":true}');
    resolver.mockClear();
    connect.mockClear();

    await expect(
      requestAiUrl('https://api.openai.com/v1/chat/completions', {}, policy(), 'cloud', 'custom'),
    ).rejects.toMatchObject({ code: 'AI_EGRESS_DENIED' });
    expect(resolver).not.toHaveBeenCalled();
    expect(connect).not.toHaveBeenCalled();
  });

  it('rejects credentials, query strings, fragments and encoded path-authority tricks before dialing', async () => {
    const { connect } = installTransport();
    const rules = policy();
    const valid = await requestAiUrl('https://api.openai.com/v1/chat/completions', {}, rules, 'cloud', 'openai');
    expect(await valid.text()).toBe('{"ok":true}');
    connect.mockClear();

    const refused = [
      'https://user:pass@api.openai.com/v1/chat/completions',
      'https://api.openai.com@evil.example/v1/chat/completions',
      'https://api.openai.com/v1/chat/completions?key=secret',
      'https://api.openai.com/v1/chat/completions?',
      'https://api.openai.com/v1/chat/completions#fragment',
      'https://api.openai.com/v1/chat/completions#',
      'https://api.openai.com//evil.example/v1/chat/completions',
      'https://api.openai.com/v1/%2f%2fevil.example',
      'https://api.openai.com/v1/%252f%252fevil.example',
      'https://api.openai.com/v1/%25252f%25252fevil.example',
      'https://api.openai.com/v1/%25252f%2fevil.example',
      'https://api.openai.com/v1/%2f%25252fevil.example',
      'https://api.openai.com/v1/@evil.example',
      'https://api.openai.com/v1/%40evil.example',
      'https://api.openai.com/v1/%252540evil.example',
      'https://api.openai.com\\@evil.example/v1',
    ];
    for (const url of refused) {
      await expect(requestAiUrl(url, {}, rules, 'cloud', 'openai'), url).rejects.toMatchObject({ code: 'AI_EGRESS_DENIED' });
    }
    expect(connect).not.toHaveBeenCalled();
  });

  it('keeps a joined endpoint on the validated origin and refuses an authority-relative join', async () => {
    const { connect } = installTransport();
    const rules = policy();
    const base = 'https://api.openai.com/v1/';
    const joined = new URL('chat/completions', base);

    const response = await requestAiUrl(joined.toString(), {}, rules, 'cloud', 'openai');
    expect(await response.text()).toBe('{"ok":true}');
    expect(connect.mock.calls[0]![0].url).toBe('https://api.openai.com/v1/chat/completions');
    expect(connect.mock.calls[0]![0].hostname).toBe('api.openai.com');
    connect.mockClear();

    const escaped = new URL('//evil.example/v1/chat/completions', base);
    await expect(requestAiUrl(escaped.toString(), {}, rules, 'cloud', 'openai')).rejects.toMatchObject({ code: 'AI_EGRESS_DENIED' });
    expect(connect).not.toHaveBeenCalled();
  });

  it('refuses a custom cloud host unless the operator allowlists that exact host', async () => {
    const { resolver, connect } = installTransport();
    const url = 'https://models.example/v1/chat/completions';

    await expect(requestAiUrl(url, {}, policy(), 'cloud', 'custom')).rejects.toMatchObject({ code: 'AI_EGRESS_DENIED' });
    expect(resolver).not.toHaveBeenCalled();
    expect(connect).not.toHaveBeenCalled();

    const response = await requestAiUrl(url, {}, policy({ cloudHostAllowlist: ['MODELS.EXAMPLE'] }), 'cloud', 'custom');
    expect(await response.text()).toBe('{"ok":true}');
    expect(connect.mock.calls[0]![0].hostname).toBe('models.example');

    connect.mockClear();
    await expect(
      requestAiUrl('https://models.example.evil/v1/chat/completions', {}, policy({ cloudHostAllowlist: ['models.example'] }), 'cloud', 'custom'),
    ).rejects.toMatchObject({ code: 'AI_EGRESS_DENIED' });
    expect(connect).not.toHaveBeenCalled();
  });

  it('blocks metadata and link-local literals in cloud mode even if an operator lists them', async () => {
    const { connect } = installTransport();
    const rules = policy({ cloudHostAllowlist: ['169.254.169.254', 'fe80::1'] });

    await expect(requestAiUrl('https://169.254.169.254/latest/meta-data/', {}, rules, 'cloud', 'openai')).rejects.toMatchObject({
      code: 'AI_EGRESS_DENIED',
    });
    await expect(requestAiUrl('https://[fe80::1]/latest/meta-data/', {}, rules, 'cloud', 'openai')).rejects.toMatchObject({
      code: 'AI_EGRESS_DENIED',
    });
    expect(connect).not.toHaveBeenCalled();

    const positive = await requestAiUrl('https://api.openai.com/v1/chat/completions', {}, rules, 'cloud', 'openai');
    expect(await positive.text()).toBe('{"ok":true}');
    expect(connect).toHaveBeenCalledTimes(1);
  });

  it('re-resolves at call time and blocks a host that was public at save time but private now', async () => {
    const resolver = vi
      .fn<Resolver>()
      .mockResolvedValueOnce([{ address: PUBLIC_V4, family: 4 }])
      .mockResolvedValueOnce([{ address: '127.0.0.1', family: 4 }])
      .mockResolvedValue([{ address: PUBLIC_V4, family: 4 }]);
    const connect = vi.fn<ConnectFn>(async (destination) => ({
      peerAddress: destination.address,
      response: new Response('ok', { status: 200 }),
    }));
    __setPinnedTransportForTests({ resolver, connect });
    const url = 'https://api.openai.com/v1/chat/completions';

    expect((await inspectPublicTarget(url, { resolver })).private).toBe(false);
    await expect(requestAiUrl(url, {}, policy(), 'cloud', 'openai')).rejects.toMatchObject({ code: 'AI_EGRESS_DENIED' });
    expect(connect).not.toHaveBeenCalled();

    const positive = await requestAiUrl(url, {}, policy(), 'cloud', 'openai');
    expect(await positive.text()).toBe('ok');
    expect(connect).toHaveBeenCalledTimes(1);
    expect(connect.mock.calls[0]![0].address).toBe(PUBLIC_V4);
  });

  it('never follows a redirect response', async () => {
    const { connect } = installTransport();
    const positive = await requestAiUrl('https://api.openai.com/v1/chat/completions', {}, policy(), 'cloud', 'openai');
    expect(await positive.text()).toBe('{"ok":true}');
    connect.mockClear();

    const redirectConnect = vi.fn<ConnectFn>(async (destination) => ({
      peerAddress: destination.address,
      response: new Response(null, {
        status: 302,
        headers: { location: 'http://169.254.169.254/latest/meta-data/' },
      }),
    }));
    __setPinnedTransportForTests({
      resolver: async () => [{ address: PUBLIC_V4, family: 4 }],
      connect: redirectConnect,
    });

    await expect(requestAiUrl('https://api.openai.com/v1/chat/completions', {}, policy(), 'cloud', 'openai')).rejects.toMatchObject({
      code: 'AI_EGRESS_DENIED',
    });
    expect(redirectConnect).toHaveBeenCalledTimes(1);
  });
});

describe('AI local egress', () => {
  it('requires both the operator switch and an exact scheme/host/port origin', async () => {
    const { resolver, connect } = installTransport();
    const url = 'http://127.0.0.1:11434/v1/chat/completions';

    await expect(requestAiUrl(url, {}, policy({ localOrigins: ['http://127.0.0.1:11434'] }), 'local', 'ollama')).rejects.toMatchObject({
      code: 'AI_LOCAL_EGRESS_DISABLED',
    });
    await expect(requestAiUrl(url, {}, policy({ allowLocalEgress: true }), 'local', 'ollama')).rejects.toMatchObject({
      code: 'AI_EGRESS_DENIED',
    });
    await expect(
      requestAiUrl(url, {}, policy({ allowLocalEgress: true, localOrigins: ['http://127.0.0.1:11435'] }), 'local', 'ollama'),
    ).rejects.toMatchObject({ code: 'AI_EGRESS_DENIED' });
    await expect(
      requestAiUrl(url, {}, policy({ allowLocalEgress: true, localOrigins: ['https://127.0.0.1:11434'] }), 'local', 'ollama'),
    ).rejects.toMatchObject({ code: 'AI_EGRESS_DENIED' });
    expect(resolver).not.toHaveBeenCalled();
    expect(connect).not.toHaveBeenCalled();

    const positive = await requestAiUrl(
      url,
      {},
      policy({ allowLocalEgress: true, localOrigins: ['http://127.0.0.1:11434'] }),
      'local',
      'ollama',
    );
    expect(await positive.text()).toBe('{"ok":true}');
    expect(connect.mock.calls[0]![0]).toMatchObject({ address: '127.0.0.1', port: 11434 });
  });

  it('resolves and pins an allowlisted local hostname again on every request', async () => {
    const answers: DnsAnswer[] = [
      { address: '10.0.0.5', family: 4 },
      { address: '10.0.0.6', family: 4 },
    ];
    let resolution = 0;
    const resolver = vi.fn<Resolver>(async () => [answers[resolution++]!]);
    const connect = vi.fn<ConnectFn>(async (destination) => ({
      peerAddress: destination.address,
      response: new Response('ok', { status: 200 }),
    }));
    __setPinnedTransportForTests({ resolver, connect });
    const rules = policy({ allowLocalEgress: true, localOrigins: ['http://model.internal:8000'] });
    const url = 'http://model.internal:8000/v1/chat/completions';

    expect(await (await requestAiUrl(url, {}, rules, 'local', 'ollama')).text()).toBe('ok');
    expect(await (await requestAiUrl(url, {}, rules, 'local', 'ollama')).text()).toBe('ok');
    expect(resolver).toHaveBeenCalledTimes(2);
    expect(connect.mock.calls.map(([destination]) => destination.address)).toEqual(['10.0.0.5', '10.0.0.6']);
  });

  it('blocks metadata and link-local targets even when their exact local origin is allowlisted', async () => {
    const { connect } = installTransport();
    const rules = policy({
      allowLocalEgress: true,
      localOrigins: ['http://169.254.169.254', 'http://[fe80::1]', 'http://127.0.0.1:11434'],
    });

    await expect(requestAiUrl('http://169.254.169.254/latest/meta-data/', {}, rules, 'local', 'ollama')).rejects.toMatchObject({
      code: 'AI_EGRESS_DENIED',
    });
    await expect(requestAiUrl('http://[fe80::1]/latest/meta-data/', {}, rules, 'local', 'ollama')).rejects.toMatchObject({
      code: 'AI_EGRESS_DENIED',
    });
    expect(connect).not.toHaveBeenCalled();

    const positive = await requestAiUrl('http://127.0.0.1:11434/v1/chat/completions', {}, rules, 'local', 'ollama');
    expect(await positive.text()).toBe('{"ok":true}');
    expect(connect).toHaveBeenCalledTimes(1);
  });

  it('refuses a local hostname whose current DNS answer is link-local', async () => {
    const resolver: Resolver = vi.fn(async () => [{ address: '169.254.169.254', family: 4 }]);
    const connect = vi.fn<ConnectFn>();
    __setPinnedTransportForTests({ resolver, connect });
    const rules = policy({
      allowLocalEgress: true,
      localOrigins: ['http://metadata.internal', 'http://127.0.0.1:11434'],
    });

    await expect(
      requestAiUrl('http://metadata.internal/latest/meta-data/', {}, rules, 'local', 'ollama'),
    ).rejects.toMatchObject({ code: 'AI_EGRESS_DENIED' });
    expect(connect).not.toHaveBeenCalled();

    // POSITIVE CONTROL: local egress itself still works for an exact allowlisted
    // loopback origin, so the refusal above cannot be a disabled transport.
    const positiveConnect = vi.fn<ConnectFn>(async (destination) => ({
      peerAddress: destination.address,
      response: new Response('ok', { status: 200 }),
    }));
    __setPinnedTransportForTests({ resolver, connect: positiveConnect });
    const positive = await requestAiUrl('http://127.0.0.1:11434/v1/chat/completions', {}, rules, 'local', 'ollama');
    expect(await positive.text()).toBe('ok');
    expect(positiveConnect).toHaveBeenCalledTimes(1);
  });
});

describe('AI response streaming controls', () => {
  it('passes a response at the byte cap and rejects one that crosses it', async () => {
    installTransport(() => new Response(streamOf('ab', 'cd'), { status: 200 }));
    const atCap = await requestAiUrl('https://api.openai.com/v1/chat/completions', {}, policy({ maxResponseBytes: 4 }), 'cloud', 'openai');
    expect(await atCap.text()).toBe('abcd');

    let cancelled = false;
    const oversized = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoder.encode('ab'));
        controller.enqueue(encoder.encode('cde'));
      },
      cancel() {
        cancelled = true;
      },
    });
    installTransport(() => new Response(oversized, { status: 200 }));
    const response = await requestAiUrl('https://api.openai.com/v1/chat/completions', {}, policy({ maxResponseBytes: 4 }), 'cloud', 'openai');
    const failure = await response.text().then(
      () => null,
      (error: unknown) => error,
    );
    expect(failure).toBeInstanceOf(AiError);
    expect(failure).toMatchObject({ code: 'AI_UPSTREAM_TOO_LARGE' });
    expect(cancelled).toBe(true);
  });

  it('aborts the pinned request when the client disconnects', async () => {
    const controller = new AbortController();
    let transportSignal: AbortSignal | undefined;
    let sourceCancelled = false;
    const connect = vi.fn<ConnectFn>(async (destination, init) => {
      transportSignal = init.signal;
      return {
        peerAddress: destination.address,
        response: new Response(
          new ReadableStream<Uint8Array>({
            start(streamController) {
              streamController.enqueue(encoder.encode('first'));
            },
            cancel() {
              sourceCancelled = true;
            },
          }),
          { status: 200 },
        ),
      };
    });
    __setPinnedTransportForTests({ resolver: async () => [{ address: PUBLIC_V4, family: 4 }], connect });

    const response = await requestAiUrl(
      'https://api.openai.com/v1/chat/completions',
      { signal: controller.signal },
      policy(),
      'cloud',
      'openai',
    );
    const body = response.text();
    controller.abort();
    await expect(body).rejects.toBeInstanceOf(AiError);
    expect(transportSignal?.aborted).toBe(true);
    expect(sourceCancelled).toBe(true);
  });

  it('times out a DNS lookup that never resolves', async () => {
    const resolver = vi.fn<Resolver>(() => new Promise<DnsAnswer[]>(() => undefined));
    const connect = vi.fn<ConnectFn>();
    __setPinnedTransportForTests({ resolver, connect });

    await expect(
      requestAiUrl('https://api.openai.com/v1/chat/completions', {}, policy({ timeoutMs: 25 }), 'cloud', 'openai'),
    ).rejects.toMatchObject({ code: 'AI_PROVIDER_TIMEOUT' });
    expect(resolver).toHaveBeenCalledTimes(1);
    expect(connect).not.toHaveBeenCalled();
  }, 2_000);

  it('aborts a DNS lookup when the caller disconnects', async () => {
    let markStarted = () => {};
    const started = new Promise<void>((resolve) => {
      markStarted = resolve;
    });
    const resolver = vi.fn<Resolver>(() => {
      markStarted();
      return new Promise<DnsAnswer[]>(() => undefined);
    });
    const connect = vi.fn<ConnectFn>();
    __setPinnedTransportForTests({ resolver, connect });
    const controller = new AbortController();

    const pending = requestAiUrl(
      'https://api.openai.com/v1/chat/completions',
      { signal: controller.signal },
      policy(),
      'cloud',
      'openai',
    );
    await started;
    controller.abort();
    await expect(pending).rejects.toMatchObject({ name: 'AiError', code: 'AI_PROVIDER_UNAVAILABLE' });
    expect(connect).not.toHaveBeenCalled();
  }, 2_000);

  it('enforces the configured timeout without retrying the provider request', async () => {
    const connect = vi.fn<ConnectFn>(async (_destination, init) => {
      await new Promise<void>((_resolve, reject) => {
        if (!init.signal) return reject(new Error('missing signal'));
        if (init.signal.aborted) return reject(init.signal.reason);
        init.signal.addEventListener('abort', () => reject(init.signal?.reason), { once: true });
      });
      throw new Error('unreachable');
    });
    __setPinnedTransportForTests({ resolver: async () => [{ address: PUBLIC_V4, family: 4 }], connect });

    await expect(
      requestAiUrl('https://api.openai.com/v1/chat/completions', {}, policy({ timeoutMs: 25 }), 'cloud', 'openai'),
    ).rejects.toMatchObject({ code: 'AI_PROVIDER_TIMEOUT' });
    expect(connect).toHaveBeenCalledTimes(1);
  });
});
