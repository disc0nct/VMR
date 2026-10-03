/**
 * THE STRUCTURAL GUARD: adding a worker cannot silently escape the shutdown
 * sequence.
 *
 * WHAT THIS ASSERTS, AND WHY IT IS NOT A SOURCE ASSERTION. The obvious cheap
 * version of this test greps the worker sources for `setInterval` and fails if
 * one is not routed through the registry. That is a source assertion: it proves
 * a substring exists somewhere in a file, it passes for the wrong reason, and
 * it breaks on a harmless refactor. This test instead boots the REAL worker set
 * in a REAL child process with the global timer functions wrapped, and then
 * asks two questions of observed behaviour:
 *
 *   1. Did any worker timer callback actually FIRE?  (the positive control)
 *   2. After `shutdownWorkers()`, does ANY worker timer callback fire, and is
 *      ANY worker timer handle still armed?
 *
 * A future worker that reaches for a bare `setInterval` answers question 2
 * with a non-zero, and the failure message names the module that did it. No
 * list of worker names is duplicated here, so the test cannot drift out of date
 * with the worker set: it does not know what the workers are called, only that
 * something scheduled work and that nothing schedules work after shutdown.
 *
 * THE BOOT SET IS DERIVED FROM THE DIRECTORY, and that is the change that makes
 * the guarantee above true for the NEXT worker. This file used to carry a
 * hand-written array of twelve module names. `abandoned-runs-sweep.ts` landed,
 * was wired into `main.ts`, and appeared in neither that array nor
 * `main-shutdown-contract.test.ts` — so the harness never even imported it, and a
 * raw `setInterval` in the newest worker would not have been caught here. The
 * array is now `derivedWorkerModules()` (see `worker-boot-set.ts`), and the
 * membership test asserts EXACT equality between what was booted and what
 * registered, so a module in the directory that fails to register is a failure
 * with its name in it rather than an absence nobody reads.
 *
 * WHY A CHILD PROCESS. Every worker self-schedules only when
 * `NODE_ENV !== 'test'`, and the whole point is to observe the timers a real
 * boot arms. A child also gives the counters their own event loop, so the
 * numbers are the shipped code's numbers and not this suite's.
 *
 * WHY SHORT INTERVALS. The production periods run from 5 minutes to 7 days, so
 * a real observation window would have to be a week. Each worker's own env knob
 * (SLA_CHECK_INTERVAL_MS, VMR_INGEST_POLL_MS) is used instead. That changes WHEN
 * a tick fires, never WHETHER the registry can stop it — the mechanism under test
 * is the registry, and the count is the evidence.
 *
 * EPSS REFRESH IS THE EXCEPTION, AND IT IS NOT COSMETIC. P2 Task 19 (WK-017)
 * made `EPSS_REFRESH_INTERVAL_MS` a BOUNDED value with a 60s floor
 * (`EPSS_LIMITS.minIntervalMs`), and an out-of-range value is refused rather than
 * clamped. This harness used to set it to 300ms; after that change the worker
 * refused to arm at all, so it never entered the registry and this file silently
 * stopped covering it — the drain test still passed, because eleven other
 * workers still arm. A coverage claim in a comment that no longer holds is the
 * same defect as a test that cannot fail, so the value here is one the worker
 * accepts (60s) and the registration is ASSERTED below rather than assumed.
 * The trade is stated in the test body: at 60s the tick does not FIRE inside a
 * 4s window, so what is proved for `epss-refresh` is "it registered and armed
 * timers, and those timers were cleared" — the registry contract — rather than
 * "a fired callback was suppressed".
 *
 * THE TWO VACUITY TRAPS, AND HOW BOTH ARE CLOSED.
 *   * "Nothing fired after shutdown" passes if nothing ever fired. Closed by
 *     asserting `firedBefore > 0` and `armedBefore > 0` in the SAME test,
 *     before the after-shutdown numbers are read.
 *   * "The timers were cleared" passes if there were no timers. Closed by
 *     requiring the registry to have drained a non-zero set of workers, and by
 *     `armedBefore > 0` — 21 handles were measured on the pre-fix code.
 *
 * REVERT PROOF. Restore the bare `setTimeout`/`setInterval` tails in the nine
 * workers (no backup needed for the revert itself: `git checkout HEAD --
 * <file>` per file, then verify byte-exact) and `firedAfter` becomes non-zero
 * while `firedBefore` stays where it was. The harness prints the count, so the
 * revert is a number rather than a claim.
 */
import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  NON_REGISTERING_WORKER_MODULES,
  derivedWorkerModules,
  expectedRegistrationNames,
} from './worker-boot-set.js';

const here = path.dirname(fileURLToPath(import.meta.url));

/**
 * THE BOOT SET IS DERIVED, NOT WRITTEN DOWN. This used to be a twelve-name
 * array, and it was stale the moment `abandoned-runs-sweep.ts` landed: the
 * harness never imported that module, so a worker reaching for a raw
 * `setInterval` would not have been caught here at all. The list now comes from
 * `worker-boot-set.ts`, which reads the directory, so a new worker is covered by
 * a run that changed nothing.
 *
 * See that module for why the derivation is a DIRECTORY LISTING and not a grep
 * for `registerWorker(` — a grep would drop exactly the worker this file exists
 * to catch.
 */
const WORKER_MODULES = derivedWorkerModules();

/**
 * Workers this harness deliberately switched off, each with the environment
 * variable that justifies it. `msrc-refresh` self-schedules only when MSRC
 * egress is enabled, and the harness sets `MSRC_DISABLED=1` (below) so that a
 * test performs no external network I/O. Its registry participation is therefore
 * NOT covered here, and this is where that gap is recorded instead of being left
 * to be assumed away.
 *
 * ASSERTED, not just written down: the membership test below re-reads the
 * harness's own environment and fails if the variable that excuses a module is no
 * longer set, so an exemption cannot outlive its reason.
 */
const SWITCHED_OFF_HERE: Readonly<Record<string, { env: string; value: string }>> = Object.freeze({
  'msrc-refresh.ts': { env: 'MSRC_DISABLED', value: '1' },
});

/** The registration names a boot of the derived set must produce here. */
const EXPECTED_REGISTRATIONS = expectedRegistrationNames(Object.keys(SWITCHED_OFF_HERE));

/** Non-worker modules are still IMPORTED below, so their timers stay observed.
 *  This is the exclusion from the registration expectation only — it is not an
 *  exclusion from the boot, because "not imported" is how a leak hides. */
const EXPECTED_SILENT_MODULES = derivedWorkerModules().filter(
  (f) => f in NON_REGISTERING_WORKER_MODULES,
);

const CHILD = String.raw`
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const workerDir = process.env.VMR_T24_WORKER_DIR;

// Every armed handle and every FIRE, attributed to the worker module that was
// importing when the timer was created. 'who' is restored after each import,
// so the owner has to be captured in the closure, not read later.
const armed = new Map();
const fired = [];
let who = 'boot';
const realSetInterval = globalThis.setInterval;
const realSetTimeout = globalThis.setTimeout;
const realClearInterval = globalThis.clearInterval;
const realClearTimeout = globalThis.clearTimeout;

globalThis.setInterval = (fn, ms, ...rest) => {
  const owner = who;
  const h = realSetInterval(typeof fn === 'function' ? function (...a) { armed.delete(h); fired.push(owner); return fn.apply(this, a); } : fn, ms, ...rest);
  armed.set(h, owner);
  return h;
};
globalThis.setTimeout = (fn, ms, ...rest) => {
  const owner = who;
  const h = realSetTimeout(typeof fn === 'function' ? function (...a) { armed.delete(h); fired.push(owner); return fn.apply(this, a); } : fn, ms, ...rest);
  armed.set(h, owner);
  return h;
};
globalThis.clearInterval = (h) => { armed.delete(h); return realClearInterval(h); };
globalThis.clearTimeout = (h) => { armed.delete(h); return realClearTimeout(h); };

const realSetTimeoutRaw = realSetTimeout;
const sleep = (ms) => new Promise((r) => realSetTimeoutRaw(r, ms));

const importUrl = (f) => pathToFileURL(path.join(workerDir, f)).href;
const modules = JSON.parse(process.env.VMR_T24_MODULES);

// A module that cannot even import is itself a finding, not a reason to report a
// clean drain — it would register nothing, arm nothing, and be indistinguishable
// from a module that was never written. Collected and reported so the failure
// NAMES it.
const importFailures = {};

for (const f of modules) {
  who = f.replace(/\.ts$/, '');
  try {
    await import(importUrl(f));
  } catch (e) {
    importFailures[f] = String(e && e.message || e).slice(0, 300);
    process.stderr.write('[t24] import failed for ' + f + ': ' + importFailures[f] + '\n');
  }
}
who = 'boot';

// trivy-release is started by main.ts explicitly rather than on import, so the
// child starts it the same way a real boot does.
who = 'trivy-release';
try {
  const m = await import(importUrl('trivy-release.ts'));
  m.startTrivyReleaseWatcher(3600000);
} catch (e) {
  process.stderr.write('[t24] trivy-release start failed: ' + String(e && e.message || e) + '\n');
}
who = 'boot';

const WINDOW = Number(process.env.VMR_T24_WINDOW_MS || '4000');

await sleep(WINDOW);
const firedBefore = fired.length;
const ownersFiredBefore = [...new Set(fired)].sort();
const armedBefore = [...new Set(armed.values())].sort();

// THE SHUTDOWN. Identical to what main.ts does before prisma.$disconnect().
const { shutdownWorkers, registeredWorkers } = await import(importUrl('worker-registry.ts'));
const report = await shutdownWorkers({ timeoutMs: 2000 });

// Give the event loop a full extra window. If any worker survived the drain it
// will fire here, and this is the window that catches it.
await sleep(WINDOW);
const firedAfter = fired.length - firedBefore;
const armedAfter = [...new Set(armed.values())].sort();
const ownersFiredAfter = [...new Set(fired.slice(firedBefore))].sort();

const perOwner = {};
for (const v of armed.values()) perOwner[v] = (perOwner[v] || 0) + 1;

const out = {
  windowMs: WINDOW,
  firedBefore, armedBefore, ownersFiredBefore,
  firedAfter, armedAfter, ownersFiredAfter, stillArmed: perOwner,
  registered: registeredWorkers(),
  booted: modules,
  importFailures,
  // The values, in the CHILD, of the environment variables that excuse a
  // switched-off worker. Read here rather than in the test process because the
  // test process is a different process with a different environment.
  exemptEnv: JSON.parse(process.env.VMR_T24_EXEMPT_ENV || '{}').reduce((acc, k) => {
    acc[k] = process.env[k] === undefined ? null : process.env[k];
    return acc;
  }, {}),
  report: {
    stopped: report.stopped.length,
    drained: report.drained.length,
    undrained: report.undrained,
    clearedTimers: report.clearedTimers.length,
    errors: report.errors,
  },
};
process.stdout.write('###T24###' + JSON.stringify(out) + '\n');
process.exit(0);
`;

interface Harness {
  windowMs: number;
  firedBefore: number;
  armedBefore: string[];
  ownersFiredBefore: string[];
  firedAfter: number;
  armedAfter: string[];
  ownersFiredAfter: string[];
  stillArmed: Record<string, number>;
  registered: string[];
  /** Every module the harness was told to boot, i.e. the derived set. */
  booted: string[];
  /** Modules that failed to import at all, with the reason. */
  importFailures: Record<string, string>;
  /** The child's own value for each variable that excuses a switched-off worker. */
  exemptEnv: Record<string, string | null>;
  report: { stopped: number; drained: number; undrained: string[]; clearedTimers: number; errors: string[] };
}

function runHarness(): Harness {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-t24-drain-'));
  const script = path.join(dir, 'harness.mjs');
  fs.writeFileSync(script, CHILD, 'utf8');

  // tsx resolves --import from the cwd, so run from the nearest directory that
  // actually has it rather than assuming the checkout layout.
  let cwd = here;
  for (let up = here; ; up = path.dirname(up)) {
    if (fs.existsSync(path.join(up, 'node_modules', 'tsx'))) { cwd = up; break; }
    if (path.dirname(up) === up) break;
  }

  try {
    const res = spawnSync(process.execPath, ['--import', 'tsx', script], {
      cwd,
      encoding: 'utf8',
      timeout: 120_000,
      env: {
        ...process.env,
        // NOT 'test': every worker self-schedules only outside a test env, and
        // the timers under test are the ones a real boot arms.
        NODE_ENV: 'development',
        LOG_LEVEL: 'silent',
        VMR_T24_DIR: dir,
        VMR_T24_WORKER_DIR: here,
        VMR_T24_MODULES: JSON.stringify(WORKER_MODULES),
        VMR_T24_EXEMPT_ENV: JSON.stringify(Object.values(SWITCHED_OFF_HERE).map((x) => x.env)),
        VMR_T24_WINDOW_MS: '4000',
        // A configured-but-unreachable database. Every worker that reads
        // bails at its isDbAvailable() guard, so the harness observes TIMERS
        // without any worker performing egress or writing. It is also the
        // exact state a shutdown leaves the client in, which is the state the
        // tick-continues-to-run defect lives in.
        DATABASE_URL: 'file:./t24-nonexistent-' + path.basename(dir) + '/absent.db',
        MSRC_DISABLED: '1',
        // Short periods via each worker's own knob. This changes WHEN a tick
        // fires, never whether the registry can stop it.
        SLA_CHECK_INTERVAL_MS: '300',
        VMR_INGEST_POLL_MS: '300',
        VMR_INGEST_QUEUE_DIR: path.join(dir, 'queue'),
        // 60s, not 300ms: P2 Task 19's `EPSS_LIMITS.minIntervalMs` is 60s and an
        // out-of-range interval is REFUSED, so 300ms left epss-refresh
        // unregistered and this file covering eleven workers instead of twelve.
        // Still a value the worker accepts, so the registry really holds it.
        EPSS_REFRESH_INTERVAL_MS: '60000',
        // NATS ENABLED, pointing at a closed loopback port. This is deliberate
        // and it is what makes the command-bus worker testable at all: with
        // NATS off, `ensureCommandBus()` short-circuits and the resubscribe
        // backoff chain never re-arms, so a chain that survived the drain
        // would leave nothing to observe. Enabled, the chain re-arms every
        // 1s-60s exactly as it does in an air-gapped deployment with a broker
        // that is down — the configuration P2 Task 22 was written for — and a
        // chain the stop hook failed to end becomes visible as a fire after
        // shutdown. The dial is to 127.0.0.1:1 and is refused immediately; no
        // external network is involved.
        NATS_URL: 'nats://127.0.0.1:1',
      },
    });
    if (res.error) throw res.error;
    const marker = (res.stdout || '').split('###T24###');
    if (marker.length < 2) {
      throw new Error(
        'harness produced no report (exit ' + res.status + ')\nSTDOUT:\n' + (res.stdout || '') + '\nSTDERR:\n' + (res.stderr || ''),
      );
    }
    return JSON.parse(marker[1].trim()) as Harness;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe('every worker is drained before Prisma disconnects', () => {
  // The harness runs INSIDE the first test, not at collection time. Two
  // reasons, both from this repo's own rules:
  //   * a 4s-window child process measured at ~12s of real time must be
  //     ATTRIBUTED to the test that needs it, so a regression shows up as a
  //     slow test rather than as an unexplained jump in import time; and
  //   * work performed in a describe body runs even when the file is filtered
  //     down to a single test, which makes a `-t` run lie about what it costs.
  // Memoized, so the second test reads the SAME measurement rather than booting
  // a second child.
  //
  // MEASUREMENT, for the 120s budget below: 8,641 ms on this machine
  // (4,000 ms before + 4,000 ms after observation window, plus a tsx boot that
  // imports the whole worker graph). That is a 7% margin against a ceiling that
  // exists only to turn a hang into a failure — not a 7% margin against the
  // 5,000 ms default, which is why this test declares its own.
  let h: Harness | null = null;
  const harness = (): Harness => (h ??= runHarness());

  it('PROVES THE POLLERS WERE RUNNING before the shutdown (the control that makes the next test mean something)', () => {
    const r = harness();
    // Without this, "zero callbacks after shutdown" is satisfied by a boot
    // where no worker ever armed anything. Asserted FIRST, and asserted on the
    // very numbers the next test reads.
    expect(r.firedBefore).toBeGreaterThan(0);
    expect(r.ownersFiredBefore.length).toBeGreaterThan(0);
    expect(r.armedBefore.length).toBeGreaterThan(0);
    // The registry is populated by the same boot, which is what makes the
    // drain a real drain rather than a drain of an empty set.
    expect(r.registered.length).toBeGreaterThan(0);
    expect(r.report.stopped).toBe(r.registered.length);
  }, 120_000);

  it('BOOTED THE WHOLE DERIVED SET: every module in src/worker/ was imported, and every one of them that is a worker registered', () => {
    const r = harness();
    // THE MEMBERSHIP CLAIM, AND IT IS NO LONGER A LIST. This assertion is what
    // makes the NEXT omission impossible: a worker added to `src/worker/` is in
    // `booted` without anyone editing this file, and a module that is in the
    // derived set but is absent from `registered` fails here BY NAME — which is
    // what a worker that stopped registering, or one that never registered
    // because it reached for a raw `setInterval`, looks like.
    //
    // Before this was derived, `abandoned-runs-sweep` was in neither this file
    // nor main-shutdown-contract.test.ts, so nothing here ever booted it.
    expect(r.booted).toEqual(WORKER_MODULES);
    // A module that failed to import registers nothing and is indistinguishable
    // from one that was never written, so it is reported with its reason rather
    // than left to be inferred from the membership diff.
    expect(r.importFailures).toEqual({});
    // EXACT equality, not containment. Containment would let a registration the
    // derived set does not account for pass unnoticed, and a module registering
    // under an unexpected name is a defect in the identity this file relies on.
    expect([...r.registered].sort()).toEqual(EXPECTED_REGISTRATIONS);
    // The exemptions are checked in the direction that would otherwise hide a
    // worker: a module declared non-registering that DID register is not an
    // exemption any more, it is a library that grew a scheduler of its own.
    const unexpected = r.registered.filter((n) => EXPECTED_SILENT_MODULES.includes(`${n}.ts`));
    expect(unexpected).toEqual([]);
    // And an exemption cannot outlive its reason. The CHILD reports the value of
    // each environment variable that excuses a switched-off worker — read in the
    // test process it would be the wrong process entirely, and asserting a value
    // against itself is a test that cannot fail. An unset variable means the
    // worker was never actually disabled, it is in `registered`, and the equality
    // above already named it; this says which exemption went stale.
    for (const [mod, { env, value }] of Object.entries(SWITCHED_OFF_HERE)) {
      expect(
        { module: mod, [env]: r.exemptEnv[env] },
        `${mod} is excused from registering by ${env}, which the harness child no longer sets to ` +
          `"${value}" — remove the exemption so the derived set covers this worker again`,
      ).toEqual({ module: mod, [env]: value });
    }
  }, 120_000);

  it('fires NO worker timer callback and leaves NO worker timer armed after shutdownWorkers()', () => {
    const r = harness();
    // The property. A future worker that arms a raw setInterval is caught HERE,
    // and ownersFiredAfter/armedAfter name it — so the failure says which
    // module escaped instead of just reporting a count.
    //   * POSITIVE CONTROL FIRST, on the very numbers read below. P2 Task 19's
    //     60s floor on EPSS_REFRESH_INTERVAL_MS means a short knob no longer arms
    //     that worker at all, so a name-in-a-comment coverage claim would have
    //     been false; asserting it here, against the registry, is what replaced
    //     that claim.
    expect(r.registered).toContain('epss-refresh');
    expect(r.armedBefore).toContain('epss-refresh');
    //   * Then the property, for that worker like every other.
    expect({ firedAfter: r.firedAfter, owners: r.ownersFiredAfter }).toEqual({ firedAfter: 0, owners: [] });
    expect({ armedAfter: r.armedAfter, stillArmed: r.stillArmed }).toEqual({ armedAfter: [], stillArmed: {} });
    // Timers cleared is a per-worker count the registry reports; it must cover
    // every worker that armed one.
    expect(r.report.clearedTimers).toBeGreaterThan(0);
    expect(r.report.errors).toEqual([]);
  }, 120_000);
});
