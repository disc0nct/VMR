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
  const mod = await loadNatsPackage();
  if (!mod || typeof mod.connect !== 'function') return null;
  try {
    client = await mod.connect({ servers: url });
    return client;
  } catch {
    logger.warn('[nats] NATS_URL set but broker unreachable — using Redis/in-process delivery');
    client = null;
    return null;
  }
}

/**
 * Publish one command payload to `commands.{deviceId}`.
 * Resolves true when NATS accepted it, false when NATS is off/unavailable
 * (caller must use the fallback path). Never throws.
 */
export async function natsPublish(deviceId: string, cmd: unknown): Promise<boolean> {
  const nc = await getNatsConnection();
  if (!nc || typeof nc.publish !== 'function') return false;
  try {
    const data = new TextEncoder().encode(serializeNatsCommand(cmd));
    nc.publish(natsSubject(deviceId), data);
    return true;
  } catch {
    return false;
  }
}

/**
 * Subscribe to `commands.*` and route inbound payloads to `deliver`.
 * Used by the worker bootstrap (worker/command-bus.ts). Resolves true when
 * subscribed, false when NATS is unavailable. Never throws.
 */
export async function natsSubscribeCommands(
  deliver: (deviceId: string, commands: any[]) => void,
): Promise<boolean> {
  const nc = await getNatsConnection();
  if (!nc || typeof nc.subscribe !== 'function') return false;
  try {
    const sub = nc.subscribe('commands.*');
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
      }
    })();
    return true;
  } catch {
    return false;
  }
}

/** Test hook: drop cached connection/warning state. Not used in production. */
export function __resetNatsForTests(): void {
  try { (client as any)?.close?.(); } catch { /* already gone */ }
  client = null;
  warnedNoPkg = false;
  pkgMissing = false;
}
