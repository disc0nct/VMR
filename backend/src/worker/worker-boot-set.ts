/**
 * THE WORKER SET, DERIVED FROM THE FILESYSTEM — the single answer to "which
 * modules in `src/worker/` are background workers", so no test has to restate
 * the list.
 *
 * WHY THIS EXISTS. `worker-drain-e2e.test.ts` and `main-shutdown-contract.test.ts`
 * each carried a hand-written list of worker names. A hand-written list of
 * workers is the one list in this repository that rots the moment somebody adds
 * a worker, and it did: `abandoned-runs-sweep.ts` shipped, is wired into
 * `main.ts`, and appeared in NEITHER list. The drain harness therefore never even
 * BOOTED it, so the guarantee it exists to give — "a worker that reaches for a
 * raw `setInterval` is caught by the drain test, not by a review" — did not hold
 * for the newest worker. Measured before the fix: the harness booted twelve
 * modules and the registry held twelve names, none of them
 * `abandoned-runs-sweep`.
 *
 * WHY THE FILESYSTEM AND NOT A LIST. Two derivations were possible and the
 * tempting one is wrong. Deriving the set by grepping each module for
 * `registerWorker(` would look like a derivation and would defeat the entire
 * purpose: a NEW worker that forgets the registry and calls the global
 * `setInterval` registers nothing, so a grep would drop it from the boot set and
 * the drain test would stay green with the defect present. The set has to come
 * from a source that does not care whether a worker registered. A directory
 * listing does not care, which is why this is a directory listing.
 *
 * WHAT A CALLER GETS. `derivedWorkerModules()` is every non-test `.ts` module in
 * `src/worker/`, sorted, and it THROWS rather than returning an empty list if the
 * directory cannot be read or contains nothing — an empty expectation would make
 * every membership assertion below vacuously true, which is the failure mode
 * this module exists to end.
 *
 * WHY THE EXCLUSIONS ARE DECLARED AND CHECKED IN BOTH DIRECTIONS. Two kinds of
 * module in that directory are legitimately not self-registering workers, and
 * both are declared in `NON_REGISTERING_WORKER_MODULES` with the reason. The
 * direction that matters is enforced by the harnesses: a derived module that is
 * NOT in that map and did not register is a HARD FAILURE, so the map can only
 * ever be too generous — and the harnesses additionally require every entry in
 * the map to have produced no registration, so an entry that stops being true
 * (a library that grew a scheduler of its own) fails rather than quietly
 * excusing a real worker.
 *
 * THE ASYMMETRY IS THE WHOLE POINT. Adding a WORKER costs nothing here: the next
 * harness run boots it, requires it to register, and requires its timers to be
 * cleared. Adding a LIBRARY costs one line, and the line is checked. Omitting a
 * worker is not expressible.
 *
 * A WORKER THAT A HARNESS SWITCHED OFF IS A DIFFERENT THING, and it is not
 * hidden in the map above. `msrc-refresh` and `epss-refresh` are real workers
 * that self-schedule only when their egress is enabled, and both harnesses
 * disable egress so that a test performs no external network I/O. A harness that
 * does that passes those modules to `expectedRegistrationNames(switchedOffHere)`
 * and states the environment variable that justifies each one, so the gap in
 * coverage is attached to the harness and to the setting that caused it rather
 * than being asserted as coverage nobody has.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/** This module's own directory. `import.meta.url`, never `process.cwd()`: the
 *  root and per-workspace vitest configs collect the same file, so a
 *  cwd-derived path has two answers for one file. */
export const WORKER_SOURCE_DIR = path.dirname(fileURLToPath(import.meta.url));

/**
 * Modules in `src/worker/` that are NOT self-registering background workers,
 * keyed by file name, valued by the reason. Read
 * `NON_REGISTERING_WORKER_MODULES` before adding an entry: every one of these is
 * a module a reader would reasonably expect to be a worker, and the reason is
 * what a future reader needs in order to know the exclusion is still true.
 */
export const NON_REGISTERING_WORKER_MODULES: Readonly<Record<string, string>> = Object.freeze({
  'command-bus.ts':
    'The local long-poll command-delivery helper. It verifies signed envelopes and calls realtime.pushCommands; it owns no timer, subscription, or worker registration.',
  'epss-config.ts':
    'Bounded, validated EPSS refresh CONFIGURATION. The scheduler is epss-refresh.ts; this file only parses and bounds the environment it reads.',
  'ingest-lease.ts':
    'The cross-process ingest lease primitive. It is CLAIMED and released by ingest-queue.ts, which is the worker that registers it.',
  'keyset-cursor.ts':
    'Stable keyset paging primitives shared by the workers that walk a mutable candidate set. No scheduler of its own.',
  'lifecycle-feed-status.ts':
    'Feed-status derivation and durable status persistence, split out of lifecycle-feed.ts so it is unit-testable. lifecycle-feed.ts is the worker.',
  'posture-release.ts':
    'The Lynis/Apotrope MIRROR: check, install, per-tool digest verification, progress and the atomic publish. It schedules NOTHING - there is no interval to clear and no registry name to take - so it is drained by not existing rather than by being switched off. Contrast trivy-release.ts, which IS in the derived set because main.ts starts its release watcher explicitly and both harnesses boot and register it.',
  'worker-boot-set.ts': 'This module. The derivation, not a worker.',
  'worker-registry.ts':
    'The registry itself. The harnesses import it directly to READ and to DRAIN; it registers nothing, which is the point of it.',
});

/**
 * Every non-test `.ts` module in `src/worker/`, sorted.
 *
 * Throws when the directory cannot be read or holds no candidate module, because
 * an empty list is not a smaller worker set — it is an expectation that can never
 * fail, and a membership assertion over it is a test that cannot fail.
 */
export function derivedWorkerModules(): string[] {
  let entries: string[];
  try {
    entries = fs.readdirSync(WORKER_SOURCE_DIR);
  } catch (e) {
    throw new Error(
      `worker-boot-set: cannot read ${WORKER_SOURCE_DIR} — a membership assertion over an empty ` +
        `worker set passes for the wrong reason, so this refuses rather than returning []`,
    );
  }
  const modules = entries
    .filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts') && !f.endsWith('.d.ts'))
    .sort();
  if (modules.length === 0) {
    throw new Error(
      `worker-boot-set: ${WORKER_SOURCE_DIR} contains no non-test .ts modules — the derived worker ` +
        `set is empty, which is the vacuous case this module exists to prevent`,
    );
  }
  return modules;
}

/** A module's registration name is its own basename, and it is not a coincidence:
 *  all fourteen self-registering workers in this directory name themselves after
 *  the file they live in. A module that chose a different name fails its
 *  membership assertion with its file named, which is the desired outcome. */
export function registrationNameFor(moduleFile: string): string {
  return moduleFile.replace(/\.ts$/, '');
}

/**
 * The registration names a boot of the derived set must produce, given the
 * modules a particular harness has deliberately switched off.
 *
 * `switchedOffHere` is a per-harness list of DERIVED module files that are
 * expected NOT to register because that harness set the environment variable
 * which disables them. It is passed in rather than hard-coded here because the
 * two harnesses disable different workers for the same reason (no egress from a
 * test) and the difference is a property of the harness's environment, not of the
 * worker set. Each harness asserts the environment variable that justifies its
 * own entry, so an entry cannot outlive the reason for it.
 */
export function expectedRegistrationNames(switchedOffHere: readonly string[] = []): string[] {
  const modules = derivedWorkerModules();
  const off = new Set(switchedOffHere.map((f) => path.basename(f)));
  for (const f of off) {
    if (!modules.includes(f)) {
      throw new Error(
        `worker-boot-set: "${f}" is listed as switched off but is not a module in ${WORKER_SOURCE_DIR}`,
      );
    }
  }
  return modules
    .filter((f) => !(f in NON_REGISTERING_WORKER_MODULES) && !off.has(f))
    .map(registrationNameFor)
    .sort();
}
