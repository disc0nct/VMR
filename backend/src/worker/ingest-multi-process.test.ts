/**
 * Cross-process ownership of the async ingest queue.
 *
 * THE DEFECTS THIS LOCKS. The queue is a shared directory, so two backend
 * processes pointed at the same one each run the same poll loop and every file
 * in it is last-writer-wins. The only claim that existed was a process-local
 * `Set`, and every cross-process failure below follows from that:
 *
 *  1. A replica BOOTING requeues a job another process is still ingesting. Its
 *     crash-recovery replay reads a `processing` record and concludes "the owner
 *     died", because a shared `Set` cannot tell it otherwise. The new process
 *     then claims the job on its next poll and runs the whole inventory
 *     pipeline for the same ~23MB payload a second time — while the first
 *     process is still writing its results. The journal ends up with two
 *     `claimed` lines and two terminal lines for one job.
 *  2. A job whose owner really did die is stranded in `processing` forever as
 *     long as no process happens to restart: only worker START replayed, a
 *     running worker never did.
 *  3. A displaced owner that finishes late still journalled its outcome and
 *     wrote its state, so one job ended with two terminal events (the status
 *     endpoint answers from the last journal line, so a completed job is
 *     reported dead) and a payload reappeared that the journal had sealed.
 *
 * Every case is asserted on OBSERVABLE BEHAVIOUR under contention: how many
 * times a job body was actually processed, what the durable journal ends up
 * saying, and what a second worker does to a job the first one is holding. No
 * test here asserts that a lock file exists — the lock is the mechanism, the
 * processed-once outcome and the journal are the contract.
 *
 * Nothing here boots the application or opens a database: the queue's ownership
 * contract has nothing to do with either, and a test that booted `main.ts` to
 * check a filesystem claim would be slower, cold-start-flaky and would prove
 * less. Two independent module instances model two workers (a cache-busting
 * query gives each its own module state — which is the state that used to be
 * the only claim), and the last case uses two real OS processes, because "no
 * shared memory at all" is a property one process cannot demonstrate.
 *
 * REVERT PROOF. Setting VMR_INGEST_LEASE=off restores exactly the pre-lease
 * behaviour and turns the first three cases and the OS-process case red; the
 * two guard rails (a heartbeat that keeps a live owner, and the ownership check
 * that silences a displaced owner) are proven by mutating them, because they
 * describe the fix rather than the absence of it.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { ingestLeaseTtlMs } from './ingest-lease.js';

type Q = any;

const ENV_KEYS = [
  'VMR_INGEST_QUEUE_DIR',
  'VMR_INGEST_LEASE',
  'VMR_INGEST_LEASE_TTL_MS',
  'VMR_INGEST_LEASE_HEARTBEAT_MS',
  'VMR_INGEST_RETRY_BASE_MS',
] as const;

// Snapshot the ambient environment ONCE, at module load. Restoring from a
// per-call snapshot instead would delete variables the file never set — which
// silently turned the VMR_INGEST_LEASE=off revert proof back on for every test
// after the first, i.e. it would have made the proof meaningless.
const ambientEnv: Record<string, string | undefined> = {};
for (const key of ENV_KEYS) ambientEnv[key] = process.env[key];

let dir = '';
const started: Q[] = [];

function setEnv(key: string, value: string | undefined): void {
  if (value === undefined) delete process.env[key];
  else process.env[key] = value;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function waitFor(cond: () => boolean, timeoutMs: number, label: string): Promise<void> {
  const start = Date.now();
  while (!cond()) {
    if (Date.now() - start > timeoutMs) throw new Error('timed out waiting for ' + label);
    await sleep(15);
  }
}

function deferred<T = void>() {
  let resolve!: (v: T) => void;
  const promise = new Promise<T>((res) => { resolve = res; });
  return { promise, resolve };
}

// Independent module instances. The module registry caches by resolved URL, so
// the query string is what makes these three rather than one. The specifiers are
// held in variables so the type checker does not try to resolve a
// query-suffixed module path.
const INSTANCE_URLS = {
  a: './ingest-queue.js?inst=t25a' as string,
  b: './ingest-queue.js?inst=t25b' as string,
  c: './ingest-queue.js?inst=t25c' as string,
};
const instances: Record<string, Q> = {};
async function worker(tag: 'a' | 'b' | 'c'): Promise<Q> {
  if (instances[tag]) return instances[tag];
  const mod: Q = await import(INSTANCE_URLS[tag]);
  instances[tag] = mod;
  return mod;
}

/** Boot a worker the way a process does: replay, GC, then poll. */
function boot(mod: Q, process_: (job: any) => Promise<unknown>): void {
  mod.startIngestWorker({ concurrency: 1, pollMs: 600_000, process: process_ });
  started.push(mod);
}

function eventsFor(mod: Q, jobId: string): string[] {
  return mod.readJournalEntries(jobId).map((e: any) => e.event);
}

/** Journal events that seal a job's outcome. More than one is a corrupt trail. */
function terminalEvents(mod: Q, jobId: string): string[] {
  return eventsFor(mod, jobId).filter((e) => e === 'done' || e === 'dead');
}

const claimCount = (mod: Q, jobId: string) => eventsFor(mod, jobId).filter((e) => e === 'claimed').length;

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-ingest-mp-'));
  setEnv('VMR_INGEST_QUEUE_DIR', dir);
  // Leases ON: this file is about the leased path, and a stray
  // VMR_INGEST_LEASE=off in the ambient environment would silently turn the
  // whole file into a no-op. An explicit ambient value still wins, because that
  // switch is how the pre-lease behaviour is reproduced for the RED proof.
  if (ambientEnv.VMR_INGEST_LEASE === undefined) setEnv('VMR_INGEST_LEASE', 'on');
  setEnv('VMR_INGEST_LEASE_TTL_MS', '60000');
  setEnv('VMR_INGEST_LEASE_HEARTBEAT_MS', '15000');
});

afterEach(() => {
  while (started.length) {
    const mod = started.pop();
    try { mod.stopIngestWorker(); } catch {}
  }
  for (const key of ENV_KEYS) setEnv(key, ambientEnv[key]);
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
});

describe('ingest queue ownership across processes', () => {
  it('does not let a booting worker requeue or re-run a job another worker is ingesting', async () => {
    const A = await worker('a');
    const B = await worker('b');
    const gate = deferred();
    let aRuns = 0;
    let bRuns = 0;
    boot(A, async () => { aRuns++; await gate.promise; return { ok: true }; });

    const deviceId = 'dev_ing_mp_' + Math.random().toString(36).slice(2, 8);
    const jobId = await A.enqueueIngestJob(deviceId, { hostname: 'mp-host' });
    const aTick = A.runIngestTick();
    await waitFor(() => aRuns === 1, 5000, 'worker A to start the job');
    expect(A.getIngestJob(jobId)?.status).toBe('processing');

    // A SECOND REPLICA BOOTS while A is mid-ingest. Its crash-recovery replay
    // runs over the same directory and finds a `processing` record. With only a
    // process-local claim available, "processing" means exactly one thing — the
    // owner died — so the new process requeues a job that is very much alive
    // and then runs it again on its next poll. That is the duplicate inventory
    // ingest, and it is also what defeats the same-device serialisation the
    // in-process claim exists to provide.
    boot(B, async () => { bRuns++; return { ok: true }; });
    expect(B.replayJournal()).toBe(0);
    expect(A.getIngestJob(jobId)?.status).toBe('processing');
    expect(eventsFor(A, jobId)).not.toContain('requeued');

    const bTick = await B.runIngestTick();
    expect(bTick.claimed).toBe(0);
    expect(bRuns).toBe(0);

    gate.resolve();
    await aTick;
    await waitFor(() => terminalEvents(A, jobId).length > 0, 5000, 'the job to reach a terminal state');

    // One body, one claim, one terminal event.
    expect(aRuns).toBe(1);
    expect(bRuns).toBe(0);
    expect(claimCount(A, jobId)).toBe(1);
    expect(terminalEvents(A, jobId)).toEqual(['done']);
  }, 30000);

  it('reclaims a job whose owner stopped renewing, so a dead worker cannot strand it', async () => {
    const A = await worker('a');
    const B = await worker('b');
    let aRuns = 0;
    let bRuns = 0;
    // A claims the job and never comes back: the state a killed process leaves.
    boot(A, async () => { aRuns++; return new Promise(() => {}); });
    boot(B, async () => { bRuns++; return { ok: true }; });

    const deviceId = 'dev_ing_mp_' + Math.random().toString(36).slice(2, 8);
    const jobId = await A.enqueueIngestJob(deviceId, { hostname: 'mp-host' });
    A.runIngestTick();
    await waitFor(() => aRuns === 1, 5000, 'worker A to claim the job');
    expect(A.getIngestJob(jobId)?.status).toBe('processing');

    // A running worker never requeued an abandoned job: only worker START did, so
    // with the process that owned the job gone the inventory for that host was
    // never ingested again until something happened to restart. B polls with a
    // clock past the lease deadline, which is what the passage of time looks like
    // from B's side.
    const afterExpiry = Date.now() + 10 * ingestLeaseTtlMs();
    const recovery = await B.runIngestTick({ now: afterExpiry });
    expect(recovery.requeued).toBe(1);
    expect(A.getIngestJob(jobId)?.status).toBe('pending');
    expect(eventsFor(A, jobId)).toContain('requeued');

    // Recovery lands on the NEXT poll, by design: the batch was chosen before
    // the sweep ran.
    const takeOver = await B.runIngestTick({ now: afterExpiry });
    expect(takeOver.claimed).toBe(1);
    expect(bRuns).toBe(1);
    expect(claimCount(A, jobId)).toBe(2);
    expect(terminalEvents(A, jobId)).toEqual(['done']);
    expect(A.getIngestJob(jobId)).toBeNull();
  }, 30000);

  it('silences the displaced owner so one job cannot end with two outcomes', async () => {
    const A = await worker('a');
    const B = await worker('b');
    const gate = deferred();
    let aRuns = 0;
    let bRuns = 0;
    // A is the slow owner: it is still inside the processor when B takes over.
    boot(A, async () => { aRuns++; await gate.promise; return { ok: true }; });
    boot(B, async () => { bRuns++; return { ok: true }; });

    const deviceId = 'dev_ing_mp_' + Math.random().toString(36).slice(2, 8);
    const jobId = await A.enqueueIngestJob(deviceId, { hostname: 'mp-host' });
    const aTick = A.runIngestTick();
    await waitFor(() => aRuns === 1, 5000, 'worker A to start the job');

    const afterExpiry = Date.now() + 10 * ingestLeaseTtlMs();
    await B.runIngestTick({ now: afterExpiry });       // requeue: A is gone
    await B.runIngestTick({ now: afterExpiry });       // B claims and finishes
    expect(bRuns).toBe(1);
    expect(terminalEvents(A, jobId)).toEqual(['done']);
    expect(A.getIngestJob(jobId)).toBeNull();

    // A now finishes its ingest, late. The job is not A's any more, so A must
    // publish NOTHING — no journal line, no record. A second terminal event
    // makes the journal claim two outcomes for one job (and the status endpoint
    // reports the last one, so a completed job reads as dead); a state write
    // resurrects a payload the journal already sealed terminal, and the job runs
    // all over again.
    gate.resolve();
    await aTick;
    expect(aRuns).toBe(1);
    expect(terminalEvents(A, jobId)).toEqual(['done']);
    expect(eventsFor(A, jobId)).not.toContain('dead');
    expect(eventsFor(A, jobId)).not.toContain('failed');
    expect(A.getIngestJob(jobId)).toBeNull();
  }, 30000);

  it('takes the claim before yielding, so simultaneous polls cannot both win', async () => {
    // Two replicas whose poll timers fire together — the normal case, both
    // started by the same supervisor. The claim decision and the record that
    // publishes it used to be separated by an await, so whoever published last
    // simply overwrote the other and both ran the job. The claim is now taken
    // synchronously inside the tick, before its first await, so the second
    // worker finds it.
    const A = await worker('a');
    const B = await worker('b');
    let aRuns = 0;
    let bRuns = 0;
    boot(A, async () => { aRuns++; await sleep(80); return { ok: true }; });
    boot(B, async () => { bRuns++; await sleep(80); return { ok: true }; });

    const deviceId = 'dev_ing_mp_' + Math.random().toString(36).slice(2, 8);
    const jobId = await A.enqueueIngestJob(deviceId, { hostname: 'mp-host' });
    await Promise.all([A.runIngestTick(), B.runIngestTick()]);

    expect(aRuns + bRuns).toBe(1);
    expect(claimCount(A, jobId)).toBe(1);
    await waitFor(() => terminalEvents(A, jobId).length > 0, 5000, 'the job to reach a terminal state');
    expect(terminalEvents(A, jobId)).toEqual(['done']);
  }, 30000);

  it('never displaces a live owner, however long the job takes', async () => {
    // A 23MB trivy ingest can run for minutes, so the lease is a HEARTBEAT
    // deadline and not a cap on job duration. Were expiry a hard timeout, a
    // slow-but-healthy host would be ingested twice on purpose, every time.
    setEnv('VMR_INGEST_LEASE_TTL_MS', '300');
    setEnv('VMR_INGEST_LEASE_HEARTBEAT_MS', '80');
    const A = await worker('a');
    const B = await worker('b');
    let aRuns = 0;
    let bRuns = 0;
    boot(A, async () => { aRuns++; await sleep(1200); return { ok: true }; });
    boot(B, async () => { bRuns++; return { ok: true }; });

    const deviceId = 'dev_ing_mp_' + Math.random().toString(36).slice(2, 8);
    const jobId = await A.enqueueIngestJob(deviceId, { hostname: 'mp-host' });
    const aTick = A.runIngestTick();
    await waitFor(() => aRuns === 1, 5000, 'worker A to start the job');

    // Six polls across four times the TTL, from the process that did NOT take
    // the job. None may claim it and none may treat it as stranded.
    for (let i = 0; i < 6; i++) {
      const tick = await B.runIngestTick();
      expect(tick.requeued).toBe(0);
      expect(tick.claimed).toBe(0);
      expect(bRuns).toBe(0);
      await sleep(160);
    }

    await aTick;
    expect(aRuns).toBe(1);
    expect(claimCount(A, jobId)).toBe(1);
    expect(terminalEvents(A, jobId)).toEqual(['done']);
  }, 40000);

  it('processes a shared job once across two real OS processes', async () => {
    // No shared memory at all: two actual node processes, each with its own
    // module instance, against one directory. The second is started while the
    // first is mid-ingest, which is what adding a replica to a busy server
    // actually looks like.
    const A = await worker('a');
    const deviceId = 'dev_ing_mp_' + Math.random().toString(36).slice(2, 8);
    const jobId = await A.enqueueIngestJob(deviceId, { hostname: 'mp-host' });

    const first = spawnWorkerProcess('one');
    await waitFor(() => fs.existsSync(path.join(dir, 'ready-one')), 60000, 'the first worker process to boot');
    fs.writeFileSync(path.join(dir, 'go-one'), 'go');
    await waitFor(() => A.getIngestJob(jobId)?.status === 'processing', 10000, 'the first worker process to claim the job');

    const second = spawnWorkerProcess('two');
    await waitFor(() => fs.existsSync(path.join(dir, 'ready-two')), 60000, 'the second worker process to boot');
    fs.writeFileSync(path.join(dir, 'go-two'), 'go');
    await sleep(300);
    // Let the first worker finish its (much longer) ingest.
    fs.writeFileSync(path.join(dir, 'release-one'), 'go');

    const results = await Promise.all([first.result, second.result]);
    const total = results.reduce((n, r) => n + r.processed, 0);
    expect(new Set(results.map((r) => r.pid)).size).toBe(2);
    expect(total).toBe(1);
    expect(claimCount(A, jobId)).toBe(1);
    expect(terminalEvents(A, jobId)).toEqual(['done']);
  }, 120000);
});

/**
 * A real child process running the queue worker, gated by files in the shared
 * directory so the test controls exactly when it boots, starts polling and
 * finishes. The first process is told to park inside its processor until
 * `release-<tag>` exists, which is what holds the job in flight while the second
 * process starts.
 */
function spawnWorkerProcess(tag: string): { result: Promise<{ pid: number; processed: number }> } {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const moduleUrl = pathToFileURL(path.join(here, 'ingest-queue.ts')).href;
  // tsx resolves --import from the cwd, so run from the nearest directory that
  // actually has it rather than assuming the checkout layout.
  let cwd = here;
  for (let up = here; ; up = path.dirname(up)) {
    if (fs.existsSync(path.join(up, 'node_modules', 'tsx'))) { cwd = up; break; }
    if (path.dirname(up) === up) break;
  }
  const script = path.join(dir, `worker-${tag}.mjs`);
  const gate = path.join(dir, `release-${tag}`);
  fs.writeFileSync(
    script,
    [
      `import fs from 'node:fs';`,
      `import { startIngestWorker, stopIngestWorker } from ${JSON.stringify(moduleUrl)};`,
      'const here = process.env.VMR_CHILD_DIR;',
      'const gate = process.env.VMR_CHILD_GATE;',
      'const tag = process.env.VMR_CHILD_TAG;',
      'const exists = (f) => { try { return fs.existsSync(f); } catch { return false; } };',
      'let processed = 0;',
      'startIngestWorker({ concurrency: 1, pollMs: 40, process: async () => {',
      '  processed++;',
      '  if (gate) { while (!exists(gate)) await new Promise((r) => setTimeout(r, 20)); }',
      '  else { await new Promise((r) => setTimeout(r, 60)); }',
      '  return { ok: true };',
      '} });',
      'fs.writeFileSync(here + "/ready-" + tag, "ready");',
      'while (!exists(here + "/go-" + tag)) await new Promise((r) => setTimeout(r, 20));',
      'await new Promise((r) => setTimeout(r, 2500));',
      'stopIngestWorker();',
      "process.stdout.write('VMRRESULT' + JSON.stringify({ processed, pid: process.pid }) + '\\n');",
    ].join('\n'),
    'utf8',
  );

  const result = new Promise<{ pid: number; processed: number }>((resolve, reject) => {
    const child = spawn(process.execPath, ['--import', 'tsx', script], {
      cwd,
      env: {
        ...process.env,
        // Stop the module's import-time self-scheduling: this child drives its
        // own polling window, exactly as the vitest process does.
        NODE_ENV: 'test',
        VMR_CHILD_DIR: dir,
        VMR_CHILD_TAG: tag,
        ...(tag === 'one' ? { VMR_CHILD_GATE: gate } : {}),
        VMR_INGEST_QUEUE_DIR: dir,
        VMR_INGEST_LEASE: process.env.VMR_INGEST_LEASE || 'on',
        VMR_INGEST_LEASE_TTL_MS: '60000',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    const timer = setTimeout(() => { try { child.kill('SIGKILL'); } catch {} }, 90000);
    child.stdout.on('data', (d) => { out += String(d); });
    child.stderr.on('data', (d) => { out += String(d); });
    child.on('error', (e) => { clearTimeout(timer); reject(e); });
    child.on('close', () => {
      clearTimeout(timer);
      const line = out.split(/\r?\n/).find((l) => l.startsWith('VMRRESULT'));
      if (!line) { reject(new Error('worker process ' + tag + ' produced no result line:\n' + out.slice(-2000))); return; }
      resolve(JSON.parse(line.slice('VMRRESULT'.length)));
    });
  });
  return { result };
}
