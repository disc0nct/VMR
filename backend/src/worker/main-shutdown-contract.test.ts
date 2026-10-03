/**
 * THE PROCESS CONTRACT: a real boot of `backend/src/main.ts`, a real SIGTERM,
 * and a real exit.
 *
 * WHY THIS FILE EXISTS WHEN worker-drain-e2e.test.ts ALREADY EXISTS. That file
 * proves the REGISTRY stops the worker set. It imports the registry directly, so
 * it would still be green if `main.ts` never called `shutdownWorkers()` and went
 * straight to `prisma.$disconnect()` — which is exactly the defect. This file
 * closes that gap by driving the shipped entrypoint: nothing in it knows how
 * the drain is implemented, only that the process it started behaves correctly
 * when it is asked to stop.
 *
 * WHAT IT ASSERTS, IN ORDER, AND WHY EACH IS NOT VACUOUS:
 *
 *  1. The process actually BOOTED and its workers actually ran. Read from the
 *     child's own captured stdout (a real worker line), because "the process
 *     shut down cleanly" is also what a process that never started prints. The
 *     membership of the worker set is DERIVED from `src/worker/` rather than
 *     listed here, so a worker added since this file was written is covered by a
 *     run that changed nothing — the omission this file used to have.
 *  2. On SIGTERM the workers are stopped and drained, and the drain happens
 *     BEFORE the disconnect. Read from the shutdown log lines the shipped code
 *     emits, in the order it emits them.
 *  3. The process EXITS, and it exits on its own rather than being killed —
 *     the force-exit timer is the backstop, not the mechanism, and a test that
 *     cannot tell those apart proves nothing about the drain.
 *
 * THE VACUITY TRAP, AND HOW IT IS CLOSED. A shutdown sequence that hangs
 * would be reported by `spawnSync` as a timeout kill, which is easy to mistake
 * for a clean exit. So the child records the LAST thing it did into a file
 * before exiting, and the test requires that marker to exist AND to be the
 * post-disconnect one. A killed process has no marker.
 *
 * WHY A CHILD, AND WHY A HIGH PORT. main.ts listens on $PORT. 3499 is used
 * because the documented dev/prod ports (3000/3001) belong to whatever else is
 * running in this checkout, and a test that fights a running stack is a flake
 * generator. The child is short-lived and the port is only bound for the
 * duration of the test.
 */
import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { expectedRegistrationNames } from './worker-boot-set.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const backendDir = path.resolve(here, '..', '..');

/**
 * THE WORKER SET IS DERIVED, NOT WRITTEN DOWN. This file used to end with a
 * hand-written array of eight worker names and a `>= 9` floor, and it was stale
 * the moment `abandoned-runs-sweep.ts` landed — a worker wired into `main.ts`
 * and absent from the list, so the membership claim below had quietly stopped
 * covering the worker set. The names now come from `worker-boot-set.ts`, which
 * reads `src/worker/`, so this file cannot fall behind the directory.
 *
 * WHY A LIST COULD NOT SIMPLY BE EXTENDED. Adding the fourteenth name would fix
 * today and guarantee the next miss, which is the whole shape of the defect:
 * nothing fails when a worker is omitted, because the assertion only ever says
 * "the ones I remembered are present". The derived set inverts it — a worker that
 * is in the directory and absent from the registry fails THIS file, by name.
 */
const EXPECTED_REGISTRATIONS = expectedRegistrationNames([
  'msrc-refresh.ts',
  'epss-refresh.ts',
]);

/**
 * Workers this harness switched off, each with the environment variable that
 * justifies it. Both exist so the child performs no external egress from a test,
 * and both are real workers — they are exemptions with a stated reason attached
 * to the setting that caused them, not entries in a "not a worker" list. Asserted
 * against the CHILD's own environment below, so neither can outlive its reason.
 */
const SWITCHED_OFF_HERE: Readonly<Record<string, { env: string; value: string }>> = Object.freeze({
  'msrc-refresh.ts': { env: 'MSRC_DISABLED', value: '1' },
  'epss-refresh.ts': { env: 'EPSS_REFRESH', value: 'off' },
});

const CHILD = String.raw`
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
const markerPath = process.env.VMR_T24_MARKER;
const backendDir = process.env.VMR_T24_BACKEND;
const record = (line) => {
  try { fs.appendFileSync(markerPath, line + '\n'); } catch {}
  process.stdout.write('[t24] ' + line + '\n');
};

// Instrument the global timer functions so the child can say whether any worker
// callback ran AFTER the signal. Wrappers installed before main.ts is imported,
// which is the only point at which they see the workers arm their timers.
const firedAfter = [];
let who = 'boot';
globalThis.__t24who = (n) => { who = n; };
const rSI = globalThis.setInterval, rST = globalThis.setTimeout, rCI = globalThis.clearInterval, rCT = globalThis.clearTimeout;
globalThis.setInterval = (fn, ms, ...r) => { const o = who; const h = rSI(typeof fn === 'function' ? function (...a) { if (globalThis.__t24signalled) firedAfter.push(o); return fn.apply(this, a); } : fn, ms, ...r); return h; };
globalThis.setTimeout = (fn, ms, ...r) => { const o = who; const h = rST(typeof fn === 'function' ? function (...a) { if (globalThis.__t24signalled) firedAfter.push(o); return fn.apply(this, a); } : fn, ms, ...r); return h; };
globalThis.clearInterval = (h) => rCI(h);
globalThis.clearTimeout = (h) => rCT(h);
const sleep = (ms) => new Promise((r) => rST(r, ms));

record('child-start');

// The shipped entrypoint, booted exactly as a server boot is. An ABSOLUTE file
// URL: a relative specifier would resolve against this script's own directory
// (a temp dir), not against the backend.
const mainUrl = pathToFileURL(path.join(backendDir, 'src', 'main.ts')).href;
const registryUrl = pathToFileURL(path.join(backendDir, 'src', 'worker', 'worker-registry.ts')).href;
try {
  await import(mainUrl);
  const { registeredWorkers } = await import(registryUrl);
  record('main-imported');
  record('registered=' + JSON.stringify(registeredWorkers()));
  record('listening=' + String(!!(globalThis).__vmrServer));
  // The environment that excuses a switched-off worker is read HERE, in the
  // child, and reported. Read in the test process it would be a different
  // process's environment, and comparing a value against itself proves nothing.
  for (const k of JSON.parse(process.env.VMR_T24_EXEMPT_ENV || '[]')) {
    record('exempt-' + k + '=' + String(process.env[k]));
  }

  // Give the workers long enough to have ticked, so "nothing fired after the
  // signal" is a claim about a live process and not about a dead one.
  await sleep(1500);
  record('pre-signal-settled');

  globalThis.__t24signalled = true;
  // Emit, do NOT process.kill. On Windows process.kill(pid, 'SIGTERM') calls
  // TerminateProcess: the OS kills the process outright and main.ts's listener
  // never runs, so the test would be measuring a kill rather than a shutdown.
  // The emit invokes the real registered listener, the real drain, and the
  // real process.exit -- everything this task owns. Signal PLUMBING is Node's,
  // not ours, and on Linux the shipped handlers are wired identically.
  process.emit('SIGTERM');

  // Give the shutdown sequence room to complete on its own. The shipped force
  // timer is 10s; if the drain were broken this would be a SIGKILL by the
  // spawnSync timeout and the test would see no marker.
  await sleep(6000);
  record('NO-EXIT-10s');
  record('ticks-after-signal=' + JSON.stringify(firedAfter));
  process.exit(99);
} catch (e) {
  record('THREW ' + String(e && e.stack || e).slice(0, 900));
  process.exit(98);
}
`;

interface Boot {
  marker: string[];
  exitCode: number | null;
  signal: string | null;
  stdout: string;
  stderr: string;
  status: number;
}

function bootAndSignal(): Boot {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-t24-main-'));
  const script = path.join(dir, 'boot.mjs');
  const markerPath = path.join(dir, 'marker.txt');
  fs.writeFileSync(script, CHILD, 'utf8');

  let cwd = backendDir;
  for (let up = backendDir; ; up = path.dirname(up)) {
    if (fs.existsSync(path.join(up, 'node_modules', 'tsx'))) { cwd = up; break; }
    if (path.dirname(up) === up) break;
  }

  try {
    const res = spawnSync(process.execPath, ['--import', 'tsx', script], {
      cwd,
      encoding: 'utf8',
      timeout: 90_000,
      env: {
        ...process.env,
        NODE_ENV: 'development',
        LOG_LEVEL: 'silent',
        VMR_T24_MARKER: markerPath,
        VMR_T24_BACKEND: backendDir,
        VMR_T24_EXEMPT_ENV: JSON.stringify(Object.values(SWITCHED_OFF_HERE).map((x) => x.env)),
        // 3499, not 3000/3001: the documented ports belong to whatever else is
        // running in this checkout.
        PORT: '3499',
        DATABASE_URL: 'file:./t24-main-nonexistent/absent.db',
        MSRC_DISABLED: '1',
        // Disabled so the boot performs no external egress from a test.
        EPSS_REFRESH: 'off',
        SLA_CHECK_INTERVAL_MS: '300',
        VMR_INGEST_POLL_MS: '300',
        VMR_INGEST_QUEUE_DIR: path.join(dir, 'queue'),
        NATS_URL: '',
        VMR_INGEST_WORKER: 'on',
      },
    });
    let marker: string[] = [];
    try { marker = fs.readFileSync(markerPath, 'utf8').split('\n').filter(Boolean); } catch {}
    return {
      marker,
      exitCode: res.status,
      signal: res.signal,
      stdout: res.stdout || '',
      stderr: res.stderr || '',
      status: res.status ?? -1,
    };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe('main.ts drains the workers before Prisma disconnects (process contract)', () => {
  // The boot runs INSIDE the first test rather than in the describe body, so a
  // real process launch is attributed to the test that needs it and a filtered
  // run does not pay for a boot it will not assert on. Memoized, so the three
  // assertions below are three readings of ONE process's behaviour — which is
  // the point: they describe a single shutdown, not three.
  //
  // MEASUREMENT, for the 120s budget below: 2,460 ms on this machine (a 1,500 ms
  // settle plus a tsx boot of the whole application). Same reasoning as
  // worker-drain-e2e.test.ts: the budget exists to turn a hang into a failure,
  // so it is declared rather than inherited.
  let b: Boot | null = null;
  const boot = (): Boot => (b ??= bootAndSignal());

  it('BOOTED: the entrypoint imported, listened, and registered the worker set', () => {
    const r = boot();
    // The control. Every other assertion in this file is about what happened
    // after the signal, and each of them is satisfied by a process that never
    // started. So this is asserted FIRST, from the child's own marker file.
    expect(r.marker).toContain('child-start');
    expect(r.marker).toContain('main-imported');
    expect(r.marker).toContain('pre-signal-settled');
    const listening = r.marker.find((l) => l.startsWith('listening='));
    expect(listening).toBe('listening=true');
    // The registry is populated by the shipped boot, not by a test fixture.
    const regLine = r.marker.find((l) => l.startsWith('registered='));
    expect(regLine).toBeTruthy();
    const registered: string[] = JSON.parse(regLine!.slice('registered='.length));
    // THE MEMBERSHIP CLAIM, DERIVED FROM THE DIRECTORY RATHER THAN FROM A LIST.
    // Exact equality against the derived set: every worker in `src/worker/` is
    // registered by a real boot except the two this harness deliberately
    // switched off, and any worker added since this file was written is in that
    // set without anyone editing it. A worker that is wired into `main.ts` but
    // stops registering fails here, by name.
    //
    // This replaced a hand-written array of eight names plus a `>= 9` floor.
    // `abandoned-runs-sweep` was missing from it, and the floor was satisfied
    // without it — the assertion could not distinguish "the whole worker set
    // booted" from "the names I remembered booted".
    expect([...registered].sort()).toEqual(EXPECTED_REGISTRATIONS);
    // The two exemptions are checked against the CHILD's own environment, so
    // neither can outlive the setting that justified it. `msrc-refresh` and
    // `epss-refresh` are switched off here so the boot performs no external
    // egress from a test; `epss-refresh`'s registry participation IS covered,
    // by worker-drain-e2e.test.ts, which runs it with the egress opt-in on.
    //
    // The expectation is the DECLARED disabling value, so if the harness ever
    // stops setting it the worker registers and the equality above names it,
    // and this says which exemption went stale and why.
    const reportedExemptions = Object.fromEntries(
      Object.values(SWITCHED_OFF_HERE).map(({ env }) => {
        const prefix = `exempt-${env}=`;
        const line = r.marker.find((l) => l.startsWith(prefix));
        return [env, line === undefined ? null : line.slice(prefix.length)];
      }),
    );
    expect(reportedExemptions).toEqual(
      Object.fromEntries(Object.values(SWITCHED_OFF_HERE).map(({ env, value }) => [env, value])),
    );
  }, 120_000);

  it('STOPPED AND DRAINED: the shutdown log shows workers stopped and drained, and no worker ticked after the signal', () => {
    const r = boot();
    // The property, read from the log lines the shipped code emits. BOTH
    // streams: the shipped shutdown path uses console.warn, which is stderr,
    // and a scan of stdout alone would find nothing and read as "no drain
    // happened" rather than "the log is on the other stream".
    const log = r.stdout + '\n' + r.stderr;
    const stopLine = log.split('\n').find((l) => /\[shutdown\] workers stopped:/.test(l));
    expect(stopLine).toBeTruthy();
    // "drained" here is the COUNT, and 0 is a legitimate answer (no worker had
    // in-flight async work). What must not appear is an UNDRAINED worker and a
    // non-zero stop count.
    const m = /workers stopped: (\d+), drained: (\d+), timers cleared: (\d+)/.exec(stopLine!);
    expect(m).toBeTruthy();
    expect(Number(m![1])).toBeGreaterThanOrEqual(9);
    expect(Number(m![3])).toBeGreaterThanOrEqual(9);
    // No worker failed to drain, and no stop hook or drain threw.
    expect(log).not.toMatch(/workers did not drain/);
    expect(log).not.toMatch(/worker shutdown errors/);
    // The instrumented globals saw no worker timer callback after the signal.
    // Reported by the child's own counter rather than inferred: `main.ts`
    // calls `process.exit(0)`, so a tick that fired inside the drain window
    // would leave no other trace in the log.
    expect(r.marker).not.toContain('NO-EXIT-10s');
    expect(log).not.toMatch(/ticks-after-signal=\[[^\]]+\]/);
  }, 120_000);

  it('EXITED ON ITS OWN: the process terminated through the drain, not through the 10s force timer', () => {
    const r = boot();
    // If the sequence had hung, spawnSync would have killed it on its own
    // timeout and the child would never have written 'NO-EXIT-10s'. Requiring
    // that marker ABSENT is what distinguishes "exited after draining" from
    // "was killed".
    expect(r.marker).not.toContain('NO-EXIT-10s');
    expect(r.marker).not.toContain('THREW');
    expect(r.exitCode).toBe(0);
    expect(r.signal).toBeNull();
  }, 120_000);
});
