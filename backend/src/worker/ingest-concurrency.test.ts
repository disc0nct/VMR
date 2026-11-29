import { describe, expect, it, afterEach, beforeEach } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  enqueueIngestJob,
  startIngestWorker,
  stopIngestWorker,
  runIngestTick,
} from './ingest-queue.js';

/**
 * fix32 — the parallel ingest batch, as a BEHAVIOUR.
 *
 * WHY THIS FILE REPLACED A SOURCE-TEXT ASSERTION.
 *
 * The previous guard was:
 *
 *     const t = fs.readFileSync(path.resolve(__dirname, '../worker/ingest-queue.ts'), 'utf8');
 *     expect(t).toMatch(/Promise\.all/);
 *     expect(t).toMatch(/INGEST_CONCURRENCY/);
 *
 * and it was **proven unable to fail**: the parallel dispatch at `ingest-queue.ts:646` was
 * rewritten as a serial loop, `tsc` still exited 0, and the test still passed. Two reasons, both
 * structural rather than a matter of luck:
 *
 *   - `/Promise\.all/` is satisfied by **`Promise.allSettled`** at `ingest-queue.ts:779`, inside
 *     `drainIngestWorker` — a *different function*. The assertion survives the batch becoming
 *     serial for as long as the drain exists.
 *   - `/INGEST_CONCURRENCY/` first matches a **comment** at `ingest-queue.ts:643`.
 *
 * Nothing else covered it either: every call site in `ingest-queue.test.ts` and
 * `ingest-multi-process.test.ts` uses `concurrency: 1`, and the one `2` asserts the *opposite*
 * property (per-device claim serialisation, not batch parallelism).
 *
 * WHAT IS CLAIMED, AND WHY ONE TICK IS THE WHOLE TEST.
 *
 * The claim is that `runIngestTickInner` dispatches its batch of **independent devices
 * concurrently** — an `await Promise.all` over the batch, not a `for` loop that awaits each.
 *
 * **THE FIRST DRAFT OF THIS TEST ALSO COULD NOT FAIL, and the reason is worth recording.** It
 * started the real polling worker and waited for N processors to overlap. That PASSES against a
 * serial batch: the worker re-ticks, so a serial batch still overlaps **across ticks** — job 1
 * parks, the next tick starts job 2, the one after that starts job 3, and all three are briefly
 * "in flight" at once. The test measured the wrong thing.
 *
 * So this drives **exactly one tick**. There is no second tick to borrow concurrency from, so
 * overlap is only possible if the batch itself is parallel. The worker is started solely to inject
 * the processor through the documented `process` seam, then **stopped** (`stopIngestWorker`
 * clears `ingestProcessor`, `ingest-queue.ts:760`) so no timer can fire a rival tick.
 *
 * THE POSITIVE CONTROL IS IN THE SAME TEST BODY: the gate opens only when all N processors have
 * been entered, so "the worker did nothing", "only one job was claimed", and "the batch ran
 * serially" each answer differently from "the batch ran in parallel". A test that merely asserted
 * the processors were *called* would pass against a serial loop — which is the mistake being
 * replaced.
 */

let queueDir = '';
let prevQueueDir: string | undefined;

beforeEach(() => {
  // Isolate the tick from the operator/CI queue directory: this test asserts
  // about the jobs IT enqueued, and a leftover pending job from an earlier run
  // otherwise occupies one of the concurrency slots (measured: 199 stale files).
  queueDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-ingest-conc-'));
  prevQueueDir = process.env.VMR_INGEST_QUEUE_DIR;
  process.env.VMR_INGEST_QUEUE_DIR = queueDir;
});

afterEach(() => {
  try { stopIngestWorker(); } catch { /* already stopped */ }
  if (prevQueueDir === undefined) delete process.env.VMR_INGEST_QUEUE_DIR;
  else process.env.VMR_INGEST_QUEUE_DIR = prevQueueDir;
  try { fs.rmSync(queueDir, { recursive: true, force: true }); } catch { /* best effort */ }
});

describe('fix32 ingest concurrency — one tick dispatches its batch in PARALLEL', () => {
  it('has N independent jobs inside the processor simultaneously', async () => {
    const N = 3;
    // uid()-style tag: these are real jobs in this test's isolated queue
    // directory, and a suite must never collide with another lane's fixtures.
    const tag = `par${Date.now().toString(36)}${Math.random().toString(36).slice(2, 7)}`;

    let inFlight = 0;
    let peak = 0;
    const started: string[] = [];
    let release!: () => void;
    let allArrived = false;
    const gate = new Promise<void>((res) => { release = res; });

    const processor = async (job: { id: string }) => {
      started.push(job.id);
      inFlight += 1;
      if (inFlight > peak) peak = inFlight;
      if (started.length >= N) {
        allArrived = true;
        release();
      }
      await gate;
      inFlight -= 1;
    };

    for (let i = 0; i < N; i += 1) {
      await enqueueIngestJob(`dev_${tag}_${i}`, { agent: { inventory: {} } } as any);
    }

    // Inject the processor through the documented seam. The poll interval is set
    // far beyond the test's own budget so the timer cannot fire a rival tick
    // while this one runs.
    //
    // `stopIngestWorker()` is deliberately NOT called here: it sets the P2
    // Task 24 one-way `ingestStopping` latch, and `runIngestTick` short-circuits
    // to `EMPTY_TICK` on it (`ingest-queue.ts:620`). A first draft stopped the
    // worker to "guarantee" a single tick and therefore measured **zero**
    // processors — green for the wrong reason until the latch was found. The
    // latch is cleared only inside `startIngestWorker` (`:710`), which is why
    // starting here and stopping in `afterEach` is the correct order.
    startIngestWorker({ concurrency: N, pollMs: 600_000, process: processor as any });

    // ONE tick. `now` is pushed forward so nothing is deferred by nextRunAt.
    const tick = runIngestTick({ now: Date.now() + 60_000 });

    // Drain a COUNT of macrotask boundaries, never a duration. Under a parallel
    // batch this resolves within a few; under a serial batch the first processor
    // parks on `gate` and no later one is ever entered, so it always runs out.
    for (let i = 0; i < 100 && !allArrived; i += 1) {
      await new Promise((r) => setTimeout(r, 10));
    }

    // Unpark BEFORE asserting, so a failure cannot leave parked promises and held
    // leases outliving the test.
    release();
    await tick.catch(() => { /* the tick's own outcome is not this test's subject */ });

    expect(
      allArrived,
      `only ${started.length}/${N} processors were entered within ONE tick — ` +
      `ingest-queue.ts:646 is not dispatching the batch with Promise.all ` +
      `(entered: ${started.join(',') || 'none'}; peak simultaneous: ${peak})`,
    ).toBe(true);
    expect(
      peak,
      `peak simultaneous processors was ${peak}, not greater than 1 — the batch ran ` +
      `serially even though ${started.length} job(s) were reached`,
    ).toBeGreaterThan(1);
    expect(started.length, 'a processor was never entered at all').toBe(N);
  }, 30000);
});
