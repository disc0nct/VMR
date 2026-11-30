import http from 'node:http';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  __setPinnedTransportForTests,
  dialPinnedDestinationStream,
  PublicDestinationError,
  requestPinnedPublicUrlStream,
  type ConnectFn,
  type DnsAnswer,
  type PublicDestination,
  type Resolver,
} from './public-destination.js';

const PUBLIC_V4 = '93.184.216.34';
const encoder = new TextEncoder();

function installTransport(response: Response | (() => Response), answer = PUBLIC_V4) {
  const resolver = vi.fn<Resolver>(async () => [{ address: answer, family: 4 }]);
  const connect = vi.fn<ConnectFn>(async (destination) => ({
    peerAddress: destination.address,
    response: typeof response === 'function' ? response() : response,
  }));
  __setPinnedTransportForTests({ resolver, connect });
  return { resolver, connect };
}

afterEach(() => {
  __setPinnedTransportForTests(null);
});

describe('pinned public streaming requests', () => {
  it('returns a web Response whose body streams while the first public answer stays pinned', async () => {
    const { resolver, connect } = installTransport(
      () =>
        new Response(
          new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(encoder.encode('data: first\n\n'));
              controller.enqueue(encoder.encode('data: second\n\n'));
              controller.close();
            },
          }),
          { status: 200, headers: { 'content-type': 'text/event-stream' } },
        ),
    );

    const response = await requestPinnedPublicUrlStream('https://example.test/v1/chat/completions', {
      method: 'POST',
      headers: { authorization: 'Bearer fixture' },
      body: '{"model":"fixture"}',
    });
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toBe('text/event-stream');
    expect(await response.text()).toBe('data: first\n\ndata: second\n\n');
    expect(resolver).toHaveBeenCalledTimes(1);
    expect(connect).toHaveBeenCalledTimes(1);
    expect(connect.mock.calls[0]![0]).toMatchObject({
      hostname: 'example.test',
      address: PUBLIC_V4,
      servername: 'example.test',
      url: 'https://example.test/v1/chat/completions',
    });
    expect(connect.mock.calls[0]![1]).toMatchObject({
      method: 'POST',
      headers: { authorization: 'Bearer fixture' },
      body: '{"model":"fixture"}',
    });
  });

  it('refuses a private answer before connecting, with a successful public request as positive control', async () => {
    const { connect } = installTransport(() => new Response('ok', { status: 200 }));
    const positive = await requestPinnedPublicUrlStream('https://example.test/stream');
    expect(await positive.text()).toBe('ok');
    expect(connect).toHaveBeenCalledTimes(1);
    connect.mockClear();

    __setPinnedTransportForTests({
      resolver: async () => [{ address: '127.0.0.1', family: 4 }],
      connect,
    });
    await expect(requestPinnedPublicUrlStream('https://example.test/stream')).rejects.toMatchObject({
      code: 'SSRF_TARGET_NOT_PUBLIC',
    });
    expect(connect).not.toHaveBeenCalled();
  });

  it('rechecks the connected peer before exposing the response body', async () => {
    const connect: ConnectFn = vi.fn(async () => ({
      peerAddress: '127.0.0.1',
      response: new Response('internal', { status: 200 }),
    }));
    __setPinnedTransportForTests({ resolver: async () => [{ address: PUBLIC_V4, family: 4 }], connect });

    await expect(requestPinnedPublicUrlStream('https://example.test/stream')).rejects.toMatchObject({
      code: 'SSRF_DIAL_ADDRESS_CHANGED',
    });
    expect(connect).toHaveBeenCalledTimes(1);
  });

  it('refuses a redirect instead of following its Location target', async () => {
    const { connect } = installTransport(() => new Response('ok', { status: 200 }));
    const positive = await requestPinnedPublicUrlStream('https://example.test/stream');
    expect(await positive.text()).toBe('ok');
    connect.mockClear();

    const redirectConnect = vi.fn<ConnectFn>(async (destination) => ({
      peerAddress: destination.address,
      response: new Response(null, { status: 307, headers: { location: 'http://169.254.169.254/latest/meta-data/' } }),
    }));
    __setPinnedTransportForTests({
      resolver: async () => [{ address: PUBLIC_V4, family: 4 }],
      connect: redirectConnect,
    });
    await expect(requestPinnedPublicUrlStream('https://example.test/stream')).rejects.toMatchObject({
      code: 'SSRF_REDIRECT_BLOCKED',
    });
    expect(redirectConnect).toHaveBeenCalledTimes(1);
  });

  it('times out before a DNS lookup that never resolves', async () => {
    const resolver = vi.fn<Resolver>(() => new Promise<DnsAnswer[]>(() => undefined));
    const connect = vi.fn<ConnectFn>();
    __setPinnedTransportForTests({ resolver, connect });

    await expect(
      requestPinnedPublicUrlStream('https://example.test/stream', { timeoutMs: 25 }),
    ).rejects.toMatchObject({ name: 'PublicDestinationError', code: 'SSRF_DIAL_FAILED' });
    expect(resolver).toHaveBeenCalledTimes(1);
    expect(connect).not.toHaveBeenCalled();
  }, 2_000);

  it('aborts before a DNS lookup when the caller disconnects', async () => {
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

    const pending = requestPinnedPublicUrlStream('https://example.test/stream', { signal: controller.signal });
    await started;
    controller.abort();
    await expect(pending).rejects.toMatchObject({ name: 'PublicDestinationError', code: 'SSRF_DIAL_FAILED' });
    expect(connect).not.toHaveBeenCalled();
  }, 2_000);

  it('cancels the source and aborts the transport when the consumer disconnects', async () => {
    let sourceCancelled = false;
    let transportSignal: AbortSignal | undefined;
    const connect: ConnectFn = vi.fn(async (destination, init) => {
      transportSignal = init.signal;
      return {
        peerAddress: destination.address,
        response: new Response(
          new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(encoder.encode('first'));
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

    const response = await requestPinnedPublicUrlStream('https://example.test/stream');
    await response.body!.cancel();
    expect(sourceCancelled).toBe(true);
    expect(transportSignal?.aborted).toBe(true);
  });
});

describe('the real pinned streaming dial', () => {
  it('streams response chunks before the upstream body completes', async () => {
    let release = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const seen: { host?: string } = {};
    const server = http.createServer(async (_req, res) => {
      seen.host = _req.headers.host;
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.write('first');
      await gate;
      res.end('second');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const port = (server.address() as { port: number }).port;
    const destination: PublicDestination = {
      url: `http://pinned-stream.invalid:${port}/stream`,
      protocol: 'http:',
      hostname: 'pinned-stream.invalid',
      address: '127.0.0.1',
      family: 4,
      port,
      hostHeader: 'pinned-stream.invalid',
      servername: '',
    };

    try {
      const response = await dialPinnedDestinationStream(destination, { timeoutMs: 2_000 });
      const reader = response.body!.getReader();
      const first = await reader.read();
      expect(first.done).toBe(false);
      expect(new TextDecoder().decode(first.value)).toBe('first');
      release();
      const second = await reader.read();
      expect(second.done).toBe(false);
      expect(new TextDecoder().decode(second.value)).toBe('second');
      expect((await reader.read()).done).toBe(true);
      expect(seen.host).toBe(`pinned-stream.invalid:${port}`);
    } finally {
      release();
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  }, 10_000);

  it('does not dial a real redirect target', async () => {
    let redirectRequests = 0;
    let targetRequests = 0;
    const server = http.createServer((req, res) => {
      if (req.url === '/redirect') {
        redirectRequests += 1;
        res.writeHead(302, { location: '/target' });
        res.end();
        return;
      }
      targetRequests += 1;
      res.end('must not be read');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const port = (server.address() as { port: number }).port;
    const destination: PublicDestination = {
      url: `http://pinned-stream.invalid:${port}/redirect`,
      protocol: 'http:',
      hostname: 'pinned-stream.invalid',
      address: '127.0.0.1',
      family: 4,
      port,
      hostHeader: 'pinned-stream.invalid',
      servername: '',
    };

    try {
      await expect(dialPinnedDestinationStream(destination, { timeoutMs: 2_000 })).rejects.toBeInstanceOf(PublicDestinationError);
      expect(redirectRequests, 'the fixture must prove the redirect response was actually received').toBe(1);
      expect(targetRequests).toBe(0);
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  }, 10_000);
});
