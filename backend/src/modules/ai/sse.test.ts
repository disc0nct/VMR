import { describe, expect, it } from 'vitest';
import { AI_SSE_MAX_BYTES, estimateTokens, parseSse } from './sse.js';
import { readSanitizedAiProviderError } from './errors.js';

const encoder = new TextEncoder();

function bodyOf(...chunks: Uint8Array[]): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(chunk);
      controller.close();
    },
  });
}

function byteSplit(text: string): ReadableStream<Uint8Array> {
  const bytes = encoder.encode(text);
  return bodyOf(...Array.from(bytes, (byte) => Uint8Array.of(byte)));
}

async function collect(body: ReadableStream<Uint8Array>) {
  const events = [];
  for await (const event of parseSse(body)) events.push(event);
  return events;
}

describe('stream token estimation', () => {
  it('rounds UTF-16 code units up to a conservative four-character token estimate', () => {
    expect(estimateTokens('')).toBe(0);
    expect(estimateTokens('1234')).toBe(1);
    expect(estimateTokens('12345')).toBe(2);
    expect(estimateTokens('😀😀😀😀😀')).toBe(3);
  });
});

describe('provider error-body sanitization', () => {
  it('bounds the read to 8 KiB, cancels the remainder, and scrubs credential-shaped content', async () => {
    const sentinel = 'sk-provider-error-sentinel-1234567890';
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzZWNyZXQifQ.signature-value';
    let cancelled = false;
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoder.encode(`provider said api_key=${sentinel} Bearer ${jwt} ${'x'.repeat(20_000)}`));
      },
      cancel() { cancelled = true; },
    });
    const safe = await readSanitizedAiProviderError(body);
    expect(safe.length).toBeGreaterThan(0);
    expect(Buffer.byteLength(safe, 'utf8')).toBeLessThanOrEqual(8192);
    expect(safe).not.toContain(sentinel);
    expect(safe).not.toContain(jwt);
    expect(safe).toContain('[redacted]');
    expect(cancelled).toBe(true);
  });
});

describe('upstream SSE parser', () => {
  it('decodes byte-split UTF-8 frames and ignores comments and id/retry fields', async () => {
    const body = byteSplit([
      ': heartbeat\r\n',
      'id: 7\r\n',
      'retry: 1000\r\n',
      'event: message\r\n',
      'data: {"text":"café ☕"}\r\n',
      '\r\n',
      'event: ping\n',
      'data: {"type":"ping"}\n',
      '\n',
    ].join(''));

    await expect(collect(body)).resolves.toEqual([
      { event: 'message', data: { text: 'café ☕' } },
      { event: 'ping', data: { type: 'ping' } },
    ]);
  });

  it('joins multi-line data before parsing JSON', async () => {
    const body = bodyOf(encoder.encode([
      'data: {"choices":\n',
      'data: [{"delta":{"content":"ok"}}]}\n',
      'unknown-field: ignored\n',
      '\n',
    ].join('')));

    await expect(collect(body)).resolves.toEqual([
      { event: 'message', data: { choices: [{ delta: { content: 'ok' } }] } },
    ]);
  });

  it('preserves the OpenAI DONE sentinel as data', async () => {
    await expect(collect(bodyOf(encoder.encode('data: [DONE]\n\n')))).resolves.toEqual([
      { event: 'message', data: '[DONE]' },
    ]);
  });

  it('yields unknown named events without discarding them', async () => {
    const body = bodyOf(encoder.encode('event: vendor.debug\ndata: {"detail":"safe"}\n\n'));

    await expect(collect(body)).resolves.toEqual([
      { event: 'vendor.debug', data: { detail: 'safe' } },
    ]);
  });

  it('rejects malformed JSON only after a valid frame proves the parser is active', async () => {
    const iterator = parseSse(bodyOf(encoder.encode([
      'data: {"ok":true}\n\n',
      'data: {"secret":\n\n',
    ].join(''))));

    await expect(iterator.next()).resolves.toMatchObject({
      done: false,
      value: { event: 'message', data: { ok: true } },
    });
    await expect(iterator.next()).rejects.toMatchObject({
      name: 'AiError',
      code: 'AI_UPSTREAM_INVALID',
    });
    await iterator.return(undefined);
  });

  it('does not yield a buffered second frame after the caller aborts', async () => {
    const controller = new AbortController();
    const iterator = parseSse(bodyOf(encoder.encode('data: {"n":1}\n\ndata: {"n":2}\n\n')), {
      signal: controller.signal,
    });

    await expect(iterator.next()).resolves.toMatchObject({ value: { data: { n: 1 } } });
    controller.abort();
    await expect(iterator.next()).rejects.toMatchObject({
      name: 'AiError',
      code: 'AI_PROVIDER_UNAVAILABLE',
    });
    await iterator.return(undefined);
  });

  it('accepts exactly 256 KB and refuses one byte more without buffering past the cap', async () => {
    const prefix = 'data: "';
    const suffix = '"\n\n';
    const acceptedPayload = 'x'.repeat(AI_SSE_MAX_BYTES - prefix.length - suffix.length);
    const accepted = await collect(bodyOf(encoder.encode(`${prefix}${acceptedPayload}${suffix}`)));

    expect(accepted).toHaveLength(1);
    expect(accepted[0]?.data).toBe(acceptedPayload);

    const oversized = `${prefix}${acceptedPayload}x${suffix}`;
    await expect(collect(bodyOf(encoder.encode(oversized)))).rejects.toMatchObject({
      name: 'AiError',
      code: 'AI_UPSTREAM_TOO_LARGE',
    });
  });
});
