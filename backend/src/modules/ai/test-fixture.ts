import { AiError } from './errors.js';
import type { ProviderTransport } from './sse.js';

const encoder = new TextEncoder();
const SUCCESS_FIRST_FRAME_MS = 100;
const SUCCESS_FRAME_GAP_MS = 100;
const SLOW_FIRST_FRAME_MS = 1_500;
const SLOW_FRAME_GAP_MS = 700;
const HELD_FRAME_GAP_MS = 1_000;
const ERROR_DELAY_MS = 120;
const MODEL_DELAY_MS = 40;
const FAIL_ONCE_KEY_CAP = 200;

const SUCCESS_TEXT = [
  'Fixture answer: ',
  'review the selected finding, ',
  'verify the package version, ',
  'then confirm the fix.',
];

const SLOW_TEXT = [
  'Slow fixture answer: ',
  'the selected finding is still being reviewed. ',
  'Check the installed package version, ',
  'compare it with the fixed version, ',
  'and confirm the provider guidance before acting. ',
  'This stream intentionally remains open ',
  'so the Stop control can cancel it ',
  'without accepting any late tokens.',
];

const HELD_TEXT = [
  'Held fixture answer: ',
  'the first frame is visible. ',
  'Release observed; growth is deterministic.',
];

interface HeldGate {
  release: () => void;
}

const heldGates = new Map<string, HeldGate>();
/** Insertion order is the eviction order; only explicit fail-once keys enter it. */
const failedOnceKeys = new Set<string>();

/** A bounded, abortable gate used only by the explicit held-stream fixture scenario. */
function waitForHeldRelease(key: string, signal: AbortSignal): Promise<void> {
  if (signal.aborted) return Promise.reject(abortReason(signal));
  return new Promise<void>((resolve, reject) => {
    let settled = false;
    let gate: HeldGate;
    const cleanup = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal.removeEventListener('abort', onAbort);
      if (heldGates.get(key) === gate) heldGates.delete(key);
    };
    const succeed = () => { cleanup(); resolve(); };
    const fail = (error: unknown) => { cleanup(); reject(error); };
    const onAbort = () => fail(abortReason(signal));
    const timer = setTimeout(() => fail(new DOMException('The held AI fixture stream timed out.', 'TimeoutError')), 30_000);
    timer.unref?.();
    gate = { release: succeed };
    heldGates.set(key, gate);
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

function releaseHeldStream(key: string): boolean {
  const gate = heldGates.get(key);
  if (!gate) return false;
  gate.release();
  return true;
}

function abortReason(signal: AbortSignal): unknown {
  return signal.reason ?? new DOMException('The operation was aborted.', 'AbortError');
}

function wait(ms: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted) return Promise.reject(abortReason(signal));
  return new Promise<void>((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      signal.removeEventListener('abort', onAbort);
      reject(abortReason(signal));
    };
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

function record(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}

/** First request for a key returns the provider error; later requests succeed. */
function claimFailOnceFailure(key: string): boolean {
  if (failedOnceKeys.has(key)) return false;
  failedOnceKeys.add(key);
  if (failedOnceKeys.size > FAIL_ONCE_KEY_CAP) {
    const oldest = failedOnceKeys.values().next().value;
    if (oldest !== undefined) failedOnceKeys.delete(oldest);
  }
  return true;
}

/** Scenario selectors are deliberately prompt-local so one process can serve every browser case. */
function chatScenario(init: RequestInit): 'success' | 'slow' | 'error' | 'features' | 'held' | 'release' | 'fail-once' {
  if (typeof init.body !== 'string') return 'success';
  try {
    const payload = record(JSON.parse(init.body) as unknown);
    const messages = Array.isArray(payload?.messages) ? payload.messages : [];
    const last = record(messages[messages.length - 1]);
    const content = typeof last?.content === 'string' ? last.content : '';
    if (/\[vmr-fixture:fail-once:[A-Za-z0-9_-]{1,80}\]/.test(content)) return 'fail-once';
    if (content.includes('[vmr-fixture:error]')) return 'error';
    if (content.includes('[vmr-fixture:slow]')) return 'slow';
    if (content.includes('[vmr-fixture:features]')) return 'features';
    if (/\[vmr-fixture:held:[A-Za-z0-9_-]{1,80}\]/.test(content)) return 'held';
    if (/\[vmr-fixture:release:[A-Za-z0-9_-]{1,80}\]/.test(content)) return 'release';
  } catch {
    // The production adapter validates provider requests; an unreadable fixture
    // request simply receives the normal scripted answer.
  }
  return 'success';
}

function streamMarkerKey(init: RequestInit, kind: 'held' | 'release' | 'fail-once'): string | null {
  if (typeof init.body !== 'string') return null;
  try {
    const payload = record(JSON.parse(init.body) as unknown);
    const messages = Array.isArray(payload?.messages) ? payload.messages : [];
    const last = record(messages[messages.length - 1]);
    const content = typeof last?.content === 'string' ? last.content : '';
    return content.match(new RegExp(`\\[vmr-fixture:${kind}:([A-Za-z0-9_-]{1,80})\\]`))?.[1] ?? null;
  } catch {
    return null;
  }
}

function requestModel(init: RequestInit): string {
  if (typeof init.body !== 'string') return 'fixture-chat-small';
  try {
    const payload = record(JSON.parse(init.body) as unknown);
    return typeof payload?.model === 'string' && payload.model ? payload.model : 'fixture-chat-small';
  } catch {
    return 'fixture-chat-small';
  }
}

function featureText(init: RequestInit): string[] {
  let system = '';
  if (typeof init.body === 'string') {
    try {
      const payload = record(JSON.parse(init.body) as unknown);
      const messages = Array.isArray(payload?.messages) ? payload.messages : [];
      const systemMessage = record(messages[0]);
      if (systemMessage?.role === 'system' && typeof systemMessage.content === 'string') system = systemMessage.content;
    } catch {
      // A malformed fixture request reports both features off rather than
      // inventing server-owned prompt state.
    }
  }
  const navigation = system.includes('## VMR navigation reference') ? 'on' : 'off';
  const remediation = system.includes('## VMR remediation workflow reference') ? 'on' : 'off';
  return [
    `Fixture features: navigation=${navigation}; remediation=${remediation}. `,
    'The selected finding remains read-only.',
  ];
}

function frame(payload: unknown): string {
  return `data: ${JSON.stringify(payload)}\n\n`;
}

/** The same 500 shape every provider-error fixture scenario uses. */
function providerErrorResponse(): Response {
  return new Response(JSON.stringify({
    error: {
      message: 'Fixture provider failed with api_key=sk-fixture-provider-secret-1234567890',
      type: 'fixture_error',
    },
  }), {
    status: 500,
    headers: { 'content-type': 'application/json' },
  });
}

function chatFrames(model: string, text: readonly string[]): string[] {
  const created = Math.floor(Date.now() / 1_000);
  const frames = [frame({
    id: 'chatcmpl-vmr-fixture',
    object: 'chat.completion.chunk',
    created,
    model,
    choices: [{ index: 0, delta: { role: 'assistant', content: '' }, finish_reason: null }],
  })];
  for (const chunk of text) {
    frames.push(frame({
      id: 'chatcmpl-vmr-fixture',
      object: 'chat.completion.chunk',
      created,
      model,
      choices: [{ index: 0, delta: { content: chunk }, finish_reason: null }],
    }));
  }
  frames.push(frame({
    id: 'chatcmpl-vmr-fixture',
    object: 'chat.completion.chunk',
    created,
    model,
    choices: [{ index: 0, delta: {}, finish_reason: 'stop' }],
  }));
  frames.push(frame({
    id: 'chatcmpl-vmr-fixture',
    object: 'chat.completion.chunk',
    created,
    model,
    choices: [],
    usage: { prompt_tokens: 42, completion_tokens: 18, total_tokens: 60 },
  }));
  frames.push('data: [DONE]\n\n');
  return frames;
}

function streamedChat(
  model: string,
  text: readonly string[],
  firstDelayMs: number,
  gapMs: number,
  signal: AbortSignal,
  holdAfterFirst?: { key: string },
): Response {
  const frames = chatFrames(model, text);
  const streamAbort = new AbortController();
  const onAbort = () => streamAbort.abort(abortReason(signal));
  if (signal.aborted) onAbort();
  else signal.addEventListener('abort', onAbort, { once: true });

  let index = 0;
  let settled = false;
  const cleanup = () => {
    if (settled) return;
    settled = true;
    signal.removeEventListener('abort', onAbort);
  };

  const body = new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        if (holdAfterFirst && index === 2) {
          await waitForHeldRelease(holdAfterFirst.key, streamAbort.signal);
        } else {
          const delayMs = holdAfterFirst && index === 3 ? HELD_FRAME_GAP_MS : gapMs;
          await wait(index === 0 ? firstDelayMs : delayMs, streamAbort.signal);
        }
        controller.enqueue(encoder.encode(frames[index]!));
        index += 1;
        if (index === frames.length) {
          cleanup();
          controller.close();
        }
      } catch (error) {
        cleanup();
        controller.error(error);
      }
    },
    cancel(reason) {
      cleanup();
      streamAbort.abort(reason);
    },
  });

  return new Response(body, {
    status: 200,
    headers: {
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache',
    },
  });
}

function modelList(): Response {
  return new Response(JSON.stringify({
    object: 'list',
    data: [
      {
        id: 'fixture-chat-small',
        object: 'model',
        created: 1_764_000_000,
        owned_by: 'vmr-fixture',
        display_name: 'Fixture Chat Small',
        limit: { context: 8_192, output: 1_024 },
      },
      {
        id: 'fixture-chat-large',
        object: 'model',
        created: 1_764_000_000,
        owned_by: 'vmr-fixture',
        display_name: 'Fixture Chat Large',
        deprecated: true,
        limit: { context: 32_768, output: 4_096 },
      },
      {
        id: 'fixture-embedding',
        object: 'model',
        created: 1_764_000_000,
        owned_by: 'vmr-fixture',
        display_name: 'Fixture Embedding',
      },
    ],
  }), {
    status: 200,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
  });
}

/** The only network-free provider transport. It never imports or calls the egress dialer. */
export const aiFixtureTransport: ProviderTransport = async (url, init, _egress, _networkMode, _provider) => {
  const signal = init.signal ?? new AbortController().signal;
  if (signal.aborted) throw abortReason(signal);
  const path = new URL(url).pathname.replace(/\/+$/, '');
  if (/(^|\/)models$/.test(path)) {
    await wait(MODEL_DELAY_MS, signal);
    return modelList();
  }

  const scenario = chatScenario(init);
  if (scenario === 'fail-once') {
    const key = streamMarkerKey(init, 'fail-once');
    if (key && claimFailOnceFailure(key)) {
      await wait(ERROR_DELAY_MS, signal);
      return providerErrorResponse();
    }
    return streamedChat(requestModel(init), SUCCESS_TEXT, SUCCESS_FIRST_FRAME_MS, SUCCESS_FRAME_GAP_MS, signal);
  }
  if (scenario === 'error') {
    await wait(ERROR_DELAY_MS, signal);
    return providerErrorResponse();
  }

  if (scenario === 'features') {
    return streamedChat(requestModel(init), featureText(init), SUCCESS_FIRST_FRAME_MS, SUCCESS_FRAME_GAP_MS, signal);
  }
  if (scenario === 'held') {
    const key = streamMarkerKey(init, 'held');
    if (key) return streamedChat(requestModel(init), HELD_TEXT, SUCCESS_FIRST_FRAME_MS, SUCCESS_FRAME_GAP_MS, signal, { key });
  }
  if (scenario === 'release') {
    const key = streamMarkerKey(init, 'release');
    if (key) releaseHeldStream(key);
    // Release immediately; the held response owns the visible cadence so the
    // browser can observe and screenshot a genuinely partial answer.
    return new Response('', { status: 200, headers: { 'content-type': 'text/event-stream' } });
  }
  return scenario === 'slow'
    ? streamedChat(requestModel(init), SLOW_TEXT, SLOW_FIRST_FRAME_MS, SLOW_FRAME_GAP_MS, signal)
    : streamedChat(requestModel(init), SUCCESS_TEXT, SUCCESS_FIRST_FRAME_MS, SUCCESS_FRAME_GAP_MS, signal);
};

/** Exact opt-in only; an accidental production flag is a hard refusal, never a fallback. */
export function fixtureTransportIfEnabled(): ProviderTransport | null {
  if (process.env.VMR_TEST_AI_FIXTURE !== '1') return null;
  if (process.env.NODE_ENV === 'production') {
    throw new AiError('AI_TEST_TRANSPORT_REQUIRED', 'The AI test fixture is refused in production.');
  }
  return aiFixtureTransport;
}
