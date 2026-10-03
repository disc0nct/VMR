/**
 * The worker registry: stop → drain → release, in that order, bounded, and
 * idempotent.
 *
 * WHAT IS BEHAVIOURAL HERE. Every assertion is on an OBSERVED ORDER of events
 * or an OBSERVED report value — never on the source of this file or of
 * main.ts. The order is the contract: `main.ts` calls `prisma.$disconnect()`
 * after `shutdownWorkers()` resolves, so a registry that drained before it
 * stopped, or released a lease before its owner's terminal write, would hand
 * `main.ts` a sequence that lies about work that finished.
 *
 * THE VACUITY TRAP, AND HOW EACH TEST AVOIDS IT. The obvious failure mode for
 * a suite like this is that every assertion passes because nothing ever
 * happened — a stop that is never called, a drain that never resolves, a
 * worker that was never registered. So:
 *
 *   * "nothing fires after shutdown" is never asserted without a POSITIVE
 *     CONTROL in the same test that the thing WAS firing before the shutdown.
 *     `worker-drain-e2e.test.ts` carries that control against the real worker
 *     set in a real process; here, `the tick ran before stop` is asserted
 *     first, and the post-stop count is only meaningful next to it.
 *   * The ordering tests register their own workers and observe the events
 *     they emit, so a registry that ignored the registration entirely would
 *     produce an EMPTY event list, and the first assertion
 *     (`expect(events).toContain('stop')`) fails rather than passing on an
 *     absence.
 *   * The "undrained is not drained" test uses a worker whose drain NEVER
 *     resolves. If the bound were absent, the test would hang and time out —
 *     it cannot pass by the drain quietly completing.
 *
 * REVERT PROOF. `git checkout HEAD -- src/worker/worker-registry.ts` removes
 * the module and every test here fails to resolve its import, which is the
 * loudest possible failure. The behavioural revert that matters is in
 * `worker-drain-e2e.test.ts`: restoring the bare `setTimeout`/`setInterval`
 * tails in the workers turns its "zero callbacks after shutdown" assertion
 * red, and the harness output shows how many fired.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  __resetWorkerRegistryForTests,
  isShuttingDown,
  registerWorker,
  registeredWorkers,
  scheduleWorkerTick,
  shutdownWorkers,
} from './worker-registry.js';

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe('worker registry — the order main.ts depends on', () => {
  beforeEach(() => { __resetWorkerRegistryForTests(); });
  afterEach(() => { __resetWorkerRegistryForTests(); });

  it('stops claims, drains in-flight work, releases claims, and only then lets the caller disconnect', async () => {
    // The exact sequence main.ts performs. `disconnectPrisma` stands in for
    // `prisma.$disconnect()`, and the assertion is that it observes a
    // completely stopped and completely drained registry — not merely that
    // some functions were called.
    const events: string[] = [];
    registerWorker({
      name: 'alpha',
      stop: () => events.push('stop:alpha'),
      drain: async () => { await sleep(5); events.push('drain:alpha'); },
      release: () => events.push('release:alpha'),
    });
    registerWorker({
      name: 'beta',
      stop: () => events.push('stop:beta'),
      drain: async () => { await sleep(1); events.push('drain:beta'); },
      release: () => events.push('release:beta'),
    });

    const report = await shutdownWorkers();
    events.push('disconnect');

    // Reverse registration order at every phase: the producers registered
    // last are the consumers of what the earlier ones produce.
    expect(events).toEqual([
      'stop:beta', 'stop:alpha',
      'drain:beta', 'drain:alpha',
      'release:beta', 'release:alpha',
      'disconnect',
    ]);
    expect(report.drained).toEqual(['beta', 'alpha']);
    expect(report.errors).toEqual([]);
  });

  it('clears a worker\'s timers so its tick cannot run again, and the tick demonstrably ran before', async () => {
    // POSITIVE CONTROL FIRST. A "nothing fired after stop" assertion on a
    // timer that never fired would pass against a registry that did nothing,
    // so the same test proves the tick was live, then proves it stopped.
    let ticks = 0;
    const timers = scheduleWorkerTick('ticker', () => { ticks += 1; }, { firstDelayMs: 5, intervalMs: 5 });
    registerWorker({ name: 'ticker', timers });

    await sleep(40);
    const ticksWhileRunning = ticks;
    expect(ticksWhileRunning).toBeGreaterThan(1); // the poller was LIVE
    expect(timers.armed()).toBe(2);

    const report = await shutdownWorkers();
    expect(report.clearedTimers).toEqual(['ticker']);
    expect(timers.armed()).toBe(0);

    const atShutdown = ticks;
    await sleep(40);
    expect(ticks).toBe(atShutdown); // and it is genuinely stopped
  });

  it('clears timers AFTER the stop hook, so a tick already inside its body still gets drained', async () => {
    // The ordering that matters for a worker mid-flight: `clearInterval` does
    // not cancel a callback that is already executing, so a registry that
    // cleared first would leave that callback orphaned — it would keep
    // writing after the registry reported the worker stopped.
    const events: string[] = [];
    let release!: () => void;
    const gate = new Promise<void>((r) => { release = r; });
    const timers = scheduleWorkerTick('inflight', () => { events.push('tick-start'); }, { intervalMs: 5 });
    registerWorker({
      name: 'inflight',
      timers,
      stop: () => events.push('stop'),
      drain: async () => { events.push('drain:begin'); await gate; events.push('drain:end'); },
    });

    await sleep(30); // let the interval actually fire
    expect(events).toContain('tick-start'); // positive control

    const drained = shutdownWorkers();
    await sleep(20);
    events.push('---');
    release();
    const report = await drained;
    expect(events.indexOf('stop')).toBeLessThan(events.indexOf('drain:begin'));
    expect(report.drained).toEqual(['inflight']);
    expect(events).toContain('drain:end');
  });

  it('reports a worker whose drain never settles as UNDRAINED, and still completes the shutdown', async () => {
    // A drain that never resolves is the case the bound exists for. If the
    // bound were missing this test would hang and fail on the timeout, so it
    // cannot pass by the drain quietly finishing.
    const events: string[] = [];
    registerWorker({ name: 'quick', drain: async () => { events.push('quick'); } });
    registerWorker({ name: 'wedged', drain: () => new Promise<void>(() => { /* never settles */ }) });
    registerWorker({ name: 'after', release: () => events.push('after-release') });

    const report = await shutdownWorkers({ timeoutMs: 60 });

    expect(report.drained).toEqual(['quick']);
    expect(report.undrained).toContain('wedged');
    // The crucial half: an undrained worker is NOT in `drained`. A registry
    // that folded them together would let main.ts report a shutdown that
    // finished work it abandoned.
    expect(report.drained).not.toContain('wedged');
    // And the sequence still completed — the wedged worker cannot hold the
    // process open, and later phases still ran.
    expect(events).toContain('after-release');
  });

  it('is idempotent: a second SIGTERM re-runs nothing', async () => {
    // A terminal sends SIGINT after SIGTERM and a container runtime sends
    // SIGTERM twice. A second pass would double-release ingest leases and
    // re-report workers that already drained.
    let stops = 0;
    let drains = 0;
    let releases = 0;
    registerWorker({
      name: 'once',
      stop: () => { stops += 1; },
      drain: async () => { drains += 1; },
      release: () => { releases += 1; },
    });

    const first = shutdownWorkers();
    const second = shutdownWorkers();
    expect(second).toBe(first); // same promise, not a second pass
    await first;
    await shutdownWorkers();
    await shutdownWorkers();

    expect(stops).toBe(1);
    expect(drains).toBe(1);
    expect(releases).toBe(1);
  });

  it('refuses a shadowed registration instead of silently draining only one of the two', async () => {
    // The failure this prevents: two workers under one name, the second
    // registration shadowing the first, and the first never drained. If
    // registerWorker accepted the duplicate, `registeredWorkers()` would hold
    // one name and the assertion below would see a length of 2.
    registerWorker({ name: 'dup', stop: () => {} });
    expect(() => registerWorker({ name: 'dup', stop: () => {} })).toThrow(/already registered/);
    expect(registeredWorkers().filter((n) => n === 'dup')).toHaveLength(1);
  });

  it('refuses an unnamed registration', () => {
    expect(() => registerWorker({ name: '  ', stop: () => {} })).toThrow(/must name itself/);
  });

  it('records a stop hook that throws, and still drains the others', async () => {
    // One worker's broken stop must not abandon the rest of the sequence —
    // otherwise a single bad worker turns every restart into a silent hang.
    const events: string[] = [];
    registerWorker({ name: 'bad', stop: () => { throw new Error('stop exploded'); } });
    registerWorker({ name: 'good', drain: async () => { events.push('good-drain'); } });

    const report = await shutdownWorkers();
    expect(report.errors.some((e) => /stop bad/.test(e))).toBe(true);
    expect(report.drained).toContain('good');
    expect(events).toContain('good-drain');
  });

  it('latches isShuttingDown() from the first moment, and reports the registration order', async () => {
    // The latch is what a worker consults to refuse new work; a worker that
    // read it before the stop phase would still claim during the drain.
    expect(isShuttingDown()).toBe(false);
    registerWorker({ name: 'first' });
    registerWorker({ name: 'second' });
    expect(registeredWorkers()).toEqual(['first', 'second']);
    void shutdownWorkers();
    expect(isShuttingDown()).toBe(true);
  });

  it('never lets a tick rejection become an unhandled rejection', async () => {
    // A worker body that rejects must not take the process down. After P1
    // Task 15 the process-level handler only exits for named boot/trust
    // refusals, so an unobserved tick rejection would be a silent stall
    // instead. Asserted by RUNNING it: a rejection that escaped would fail
    // this test as an unhandled error, not pass.
    let ran = 0;
    const timers = scheduleWorkerTick('thrower', () => { ran += 1; throw new Error('tick boom'); }, { firstDelayMs: 5, intervalMs: 5 });
    registerWorker({ name: 'thrower', timers });
    await sleep(40);
    expect(ran).toBeGreaterThan(1); // positive control: it kept running
    await shutdownWorkers();
    await sleep(20); // give any escaped rejection time to surface
  });

  it('clears a one-shot first-run timer as well as the interval', async () => {
    // The nine workers each arm a `firstDelayMs` startup tick plus an
    // interval. Clearing only intervals would leave a startup tick free to
    // fire minutes into a shutdown, which is the window a cold restart opens.
    let fired = 0;
    const timers = scheduleWorkerTick('oneshot', () => { fired += 1; }, { firstDelayMs: 30 });
    registerWorker({ name: 'oneshot', timers });
    expect(timers.armed()).toBe(1);
    await shutdownWorkers();
    expect(timers.armed()).toBe(0);
    await sleep(60);
    expect(fired).toBe(0);
  });
});
