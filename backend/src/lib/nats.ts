/**
 * Task 6 Phase A — NATS command transport (additive, flag-gated).
 *
 * Spec L53: server→agent commands queued in NATS topic `commands.{device_id}`.
 * Repo reality (AGENTS.md): NATS is currently unwired — realtime is Redis
 * pub/sub + file-journal. This module adds the NATS publish path WITHOUT
 * changing any default: every function is inert unless NATS_URL is set, and
 * even then a missing/unreachable broker degrades to the existing path
 * (command-bus.ts falls back to pushCommands — see worker/command-bus.ts).
 *
 * Dependency note: the `nats` npm package is intentionally NOT a dependency
 * (checked 2026-09-18: absent from backend/package.json; root lockfile rules
 * forbid hand-edits). The client is loaded lazily via a runtime import, so
 * NATS activates only when BOTH NATS_URL is set AND the optional `nats`
 * package is installed (`npm install -w backend nats`). Otherwise every call
 * resolves false and the caller uses the Redis/in-process path.
 */
import pino from 'pino';

const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

/** Trimmed NATS_URL, or null when unset/blank (default: NATS off). */
export function natsUrl(): string | null {
  const u = (process.env.NATS_URL || '').trim();
  return u ? u : null;
}

/** True only when an operator explicitly configured a NATS server. */
export function isNatsEnabled(): boolean {
  return natsUrl() !== null;
}

/** NATS subject carrying commands for one device (spec L53). */
export function natsSubject(deviceId: string): string {
  return `commands.${deviceId}`;
}

/** Serialize one command envelope (or array) for NATS transport. */
export function serializeNatsCommand(cmd: unknown): string {
  return JSON.stringify(cmd ?? null);
}

let client: any = null;
let warnedNoPkg = false;

/**
 * How long a failed broker connection is treated as "known down" before the next
 * publish dials again. Same value and same intent as lib/redis-shared.ts, so
 * both optional transports degrade identically instead of one of them quietly
 * costing seconds per call.
 */
const NEGATIVE_CACHE_MS = 30_000;
/**
 * Bound a single dial attempt so an unroutable broker cannot stall a dispatch.
 * Without it the nats.js default let one publish block for ~20s.
 */
const NATS_CONNECT_TIMEOUT_MS = 2_000;

/**
 * The backoff state, as three pure operations rather than inline mutations.
 *
 * These are exported and unit-tested because the LATENCY cannot be: vitest's
 * module runner rejects the `Function('return import("nats")')` indirection that
 * `loadNatsPackage` uses ("A dynamic import callback was not specified"), so
 * under vitest the broker is never dialled at all and any wall-clock assertion
 * would pass vacuously. The rule is therefore locked here, and the latency is
 * evidenced out of process (see nats-negative-cache.test.ts).
 */
export interface NatsBackoff {
  /** Epoch ms before which no dial is attempted. 0 = unknown, try now. */
  negativeUntil: number;
}

const backoff: NatsBackoff = { negativeUntil: 0 };

/** True when a dial should be attempted at `now`. */
export function natsShouldDial(state: NatsBackoff, now: number): boolean {
  return !(now < state.negativeUntil);
}

/** Record a failed dial, suppressing further attempts for the TTL. */
export function natsNoteFailure(state: NatsBackoff, now: number, ttlMs: number = NEGATIVE_CACHE_MS): void {
  state.negativeUntil = now + ttlMs;
}

/** Clear the verdict after a successful connect, so a recovered broker is used. */
export function natsNoteSuccess(state: NatsBackoff): void {
  state.negativeUntil = 0;
}

// --- fan-in subscription liveness (P2 Task 22) ------------------------------
//
// The publish path and the fan-in path are DIFFERENT facts and were conflated:
// `nc.publish()` only buffers bytes, while the fan-in subscription is what
// actually turns a broker message into a woken device long-poll. A bus that
// reports a delivery has to know whether its own fan-in is alive, so that state
// is tracked here instead of inferred from "a client object exists".
let fanInSubscribed = false;
let fanInDrops = 0;

/** Bounded exponential backoff for resubscribing after a drop. */
const RESUBSCRIBE_BASE_MS = 1_000;
const RESUBSCRIBE_CAP_MS = 60_000;

/** True while this process holds a live `commands.*` fan-in subscription. */
export function natsFanInSubscribed(): boolean {
  return fanInSubscribed;
}

/** How many fan-in subscription drops this process has observed. */
export function natsFanInDrops(): number {
  return fanInDrops;
}

/**
 * Delay before resubscribe attempt `attempt` (1-based): 1s, 2s, 4s ... capped.
 * Bounded on purpose - an unbounded doubling would push the resubscribe past
 * every point where it could still help, while a fixed delay would hot-loop
 * against a broker that is down.
 */
export function resubscribeDelayMs(attempt: number): number {
  const n = Math.max(1, Math.floor(attempt) || 1);
  return Math.min(RESUBSCRIBE_BASE_MS * Math.pow(2, n - 1), RESUBSCRIBE_CAP_MS);
}
// Negative latch (mirrors redis-shared NEGATIVE_CACHE_MS thinking, but
// permanent for the process lifetime): the optional-package probe fails
// identically on every dispatch while the package is absent, so remember the
// outcome instead of re-attempting a doomed dynamic import per command.
let pkgMissing = false;

/**
 * Runtime-only load of the optional `nats` package. The Function-constructor
 * indirection keeps tsc clean when the package is absent (no static module
 * resolution) — this deliberately never throws.
 */
async function loadNatsPackage(): Promise<any | null> {
  if (pkgMissing) return null;
  try {
    const loader = Function('return import("nats")') as () => Promise<any>;
    return await loader();
  } catch {
    pkgMissing = true;
    if (!warnedNoPkg) {
      warnedNoPkg = true;
      logger.warn('[nats] NATS_URL is set but the optional `nats` package is not installed — using Redis/in-process delivery (run `npm install -w backend nats` to enable the NATS path)');
    }
    return null;
  }
}

async function getNatsConnection(): Promise<any | null> {
  const url = natsUrl();
  if (!url) return null;
  if (client) return client;
  // Negative cache, mirroring lib/redis-shared.ts.
  //
  // Measured on the live on-prem stack (2026-09-26): with NATS_URL pointing at a
  // broker that is not running, EVERY command publish spent ~2.7s inside
  // `mod.connect()` before falling back to the local path — scan trigger,
  // remediation dispatch, rollback, posture, self-update. Against a blackholed
  // address the same dial blocked for ~20s. `client = null` on failure looks
  // like caching but is not: nothing stopped the next call from dialling again.
  // The Redis transport already had exactly this guard; NATS did not, and the
  // asymmetry is what kept the cost invisible.
  if (!natsShouldDial(backoff, Date.now())) return null;
  const mod = await loadNatsPackage();
  if (!mod || typeof mod.connect !== 'function') return null;
  try {
    client = await mod.connect({ servers: url, timeout: NATS_CONNECT_TIMEOUT_MS });
    natsNoteSuccess(backoff);
    return client;
  } catch {
    logger.warn('[nats] NATS_URL set but broker unreachable — using Redis/in-process delivery');
    client = null;
    natsNoteFailure(backoff, Date.now());
    return null;
  }
}

/**
 * Publish one command payload to `commands.{deviceId}`.
 *
 * Resolves true ONLY when the broker round-tripped the payload, false when NATS
 * is off/unavailable or the write could not be confirmed.
 *
 * WHY THE FLUSH IS LOAD-BEARING (P2 Task 22). `nc.publish()` is fire-and-forget:
 * it appends to the client's outbound buffer and returns undefined. It does not
 * touch the socket, so it cannot fail for a down broker and it resolves true for
 * a broker that does not exist. A caller that read that as "delivered" reported
 * a delivery for bytes nobody ever sent. `nc.flush()` is the nats.js round trip
 * that makes the broker actually answer, and a closed/unreachable connection
 * rejects it. Where the client has no flush, this reports false rather than
 * guessing - an unconfirmed publish is not a delivery.
 *
 * Never throws.
 */
export async function natsPublish(deviceId: string, cmd: unknown): Promise<boolean> {
  const nc = await getNatsConnection();
  if (!nc || typeof nc.publish !== 'function') return false;
  try {
    const data = new TextEncoder().encode(serializeNatsCommand(cmd));
    nc.publish(natsSubject(deviceId), data);
    if (typeof nc.flush === 'function') {
      await nc.flush();
    } else {
      // No way to confirm the broker received it: refuse to call it accepted.
      return false;
    }
    return true;
  } catch {
    // A failed write means the cached connection is no longer usable - drop it
    // so the next publish re-dials instead of writing into a dead buffer.
    try { (client as any)?.close?.(); } catch { /* already gone */ }
    client = null;
    natsNoteFailure(backoff, Date.now());
    return false;
  }
}

/**
 * Subscribe to `commands.*` and route inbound payloads to `deliver`.
 * Used by the worker bootstrap (worker/command-bus.ts). Resolves true when
 * subscribed, false when NATS is unavailable. Never throws.
 *
 * A dropped subscription is recorded rather than swallowed: the loop below used
 * to end silently on broker loss and nothing re-armed it, so after one restart
 * the process published into a subject it no longer consumed while every
 * publish still reported success. Liveness is the state the bus reports on.
 */
export async function natsSubscribeCommands(
  deliver: (deviceId: string, commands: any[]) => void,
): Promise<boolean> {
  const nc = await getNatsConnection();
  if (!nc || typeof nc.subscribe !== 'function') return false;
  try {
    const sub = nc.subscribe('commands.*');
    fanInSubscribed = true;
    void (async () => {
      try {
        for await (const msg of sub) {
          try {
            const subject: string = String((msg as any)?.subject || '');
            const deviceId = subject.startsWith('commands.') ? subject.slice('commands.'.length) : '';
            if (!deviceId) continue;
            const raw = (msg as any)?.data;
            const text = typeof raw === 'string' ? raw : new TextDecoder().decode(raw);
            const parsed = JSON.parse(text);
            const commands = Array.isArray(parsed) ? parsed : [parsed];
            deliver(deviceId, commands);
          } catch {
            // Malformed NATS payload: drop, never crash the subscriber loop.
          }
        }
      } catch {
        // Subscription ended (broker down): local path keeps serving.
      } finally {
        // The subscription is gone either way. Record it so the bus stops
        // claiming the broker is feeding it and re-arms with bounded backoff.
        if (fanInSubscribed) fanInDrops += 1;
        fanInSubscribed = false;
      }
    })();
    return true;
  } catch {
    return false;
  }
}

/**
 * Test hook: install a stand-in broker connection. The `nats` package is an
 * optional dependency loaded through a `Function('return import("nats")')`
 * indirection that vitest's module runner refuses to intercept, so a test
 * cannot reach the broker-UP branch any other way.
 *
 * Honored ONLY under NODE_ENV=test/VITEST and it THROWS elsewhere: a silent
 * no-op here would leave a test believing it had a broker while the code under
 * test still saw none, which is the vacuous-pass this seam must never enable.
 */
export function __setNatsConnectionForTests(nc: any | null): void {
  if (process.env.NODE_ENV !== 'test' && !process.env.VITEST) {
    throw new Error('[nats] __setNatsConnectionForTests is a test-only seam');
  }
  client = nc;
}

/** Test hook: drop cached connection/warning state. Not used in production. */
export function __resetNatsForTests(): void {
  try { (client as any)?.close?.(); } catch { /* already gone */ }
  client = null;
  warnedNoPkg = false;
  pkgMissing = false;
  fanInSubscribed = false;
  fanInDrops = 0;
  natsNoteSuccess(backoff);
}
