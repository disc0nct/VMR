import { randomUUID } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { AiEgressPolicy } from './types.js';
import { aiFixtureTransport, fixtureTransportIfEnabled } from './test-fixture.js';

const FIXTURE_URL = 'https://api.openai.com/v1/chat/completions';
const EGRESS: AiEgressPolicy = {
  cloudHostAllowlist: [],
  localOrigins: [],
  allowLocalEgress: false,
  timeoutMs: 5_000,
  maxResponseBytes: 256 * 1024,
};

function request(content: string): RequestInit {
  return {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      model: 'fixture-chat-small',
      stream: true,
      messages: [{ role: 'user', content }],
    }),
    signal: new AbortController().signal,
  };
}

function call(content: string): Promise<Response> {
  return aiFixtureTransport(FIXTURE_URL, request(content), EGRESS, 'cloud', 'openai');
}

function key(): string {
  return randomUUID().replaceAll('-', '');
}

afterEach(() => {
  vi.unstubAllEnvs();
});

describe('fail-once fixture scenario', () => {
  it('fails the first call for a key and succeeds on the second and third', async () => {
    const marker = `[vmr-fixture:fail-once:${key()}] stored retry prompt`;

    const first = await call(marker);
    expect(first.status).toBe(500);
    expect(first.headers.get('content-type')).toContain('application/json');
    expect(await first.json()).toMatchObject({
      error: { type: 'fixture_error' },
    });

    for (const attempt of [2, 3]) {
      const response = await call(marker);
      expect(response.status, `attempt ${attempt}`).toBe(200);
      expect(response.headers.get('content-type')).toContain('text/event-stream');
      const text = await response.text();
      expect(text).toContain('Fixture answer:');
      expect(text).toContain('data: [DONE]');
    }
  }, 10_000);

  it('keeps independent keys independent', async () => {
    const firstKey = key();
    const secondKey = key();
    const firstMarker = `[vmr-fixture:fail-once:${firstKey}] first key`;
    const secondMarker = `[vmr-fixture:fail-once:${secondKey}] second key`;

    expect((await call(firstMarker)).status).toBe(500);
    expect((await call(secondMarker)).status).toBe(500);
    expect((await call(firstMarker)).status).toBe(200);
    expect((await call(secondMarker)).status).toBe(200);
  }, 10_000);

  it('leaves a prompt without the marker on the normal success path', async () => {
    const response = await call('ordinary fixture prompt');
    expect(response.status).toBe(200);
    expect(await response.text()).toContain('Fixture answer:');
  });

  it('keeps the fixture behind the exact test-only gate and refuses production', () => {
    vi.stubEnv('NODE_ENV', 'test');
    vi.stubEnv('VMR_TEST_AI_FIXTURE', '');
    expect(fixtureTransportIfEnabled()).toBeNull();

    vi.stubEnv('VMR_TEST_AI_FIXTURE', 'true');
    expect(fixtureTransportIfEnabled()).toBeNull();

    vi.stubEnv('VMR_TEST_AI_FIXTURE', '1');
    expect(fixtureTransportIfEnabled()).toBe(aiFixtureTransport);

    vi.stubEnv('NODE_ENV', 'production');
    let refusal: unknown;
    try {
      fixtureTransportIfEnabled();
    } catch (error) {
      refusal = error;
    }
    expect(refusal).toMatchObject({
      name: 'AiError',
      code: 'AI_TEST_TRANSPORT_REQUIRED',
      message: 'The AI test fixture is refused in production.',
    });
  });
});
