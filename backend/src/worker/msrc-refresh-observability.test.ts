import { afterEach, describe, expect, it, vi } from 'vitest';

const scheduled = vi.hoisted(() => ({ tick: null as null | (() => unknown) }));
vi.mock('./worker-registry.js', () => ({
  registerWorker: vi.fn(),
  scheduleWorkerTick: vi.fn((_name: string, tick: () => unknown) => {
    scheduled.tick = tick;
    return { clear: () => {}, armed: () => 0 };
  }),
}));

const previousNodeEnv = process.env.NODE_ENV;
const previousDisabled = process.env.MSRC_DISABLED;
const previousDatabase = process.env.DATABASE_URL;

afterEach(() => {
  vi.resetModules();
  scheduled.tick = null;
  if (previousNodeEnv === undefined) delete process.env.NODE_ENV;
  else process.env.NODE_ENV = previousNodeEnv;
  if (previousDisabled === undefined) delete process.env.MSRC_DISABLED;
  else process.env.MSRC_DISABLED = previousDisabled;
  if (previousDatabase === undefined) delete process.env.DATABASE_URL;
  else process.env.DATABASE_URL = previousDatabase;
});

describe('MSRC worker telemetry seam', () => {
  it('returns the real async tick to the registry instead of fire-and-forgetting it', async () => {
    process.env.NODE_ENV = 'development';
    delete process.env.MSRC_DISABLED;
    delete process.env.DATABASE_URL; // the tick takes its honest no-database arm; no egress
    await import('./msrc-refresh.js');
    expect(scheduled.tick, 'MSRC did not register a scheduled tick').toBeTypeOf('function');

    const result = scheduled.tick!();
    expect(result, 'the scheduled callback discarded the async tick promise').toBeInstanceOf(Promise);
    await result;
  }, 10_000);
});
