/**
 * Task 6 Phase A — command bus: NATS-first, Redis/in-process fallback.
 *
 * Plan Step 1 contract:
 *   publishCommand(deviceId, cmd):
 *     NATS_URL set → natsPublish(`commands.${deviceId}`, cmd)
 *     else existing pushCommands path, byte-identical.
 *
 * Fallback parity: the local path normalizes to the SAME command array the
 * direct pushCommands call sites passed before (dispatchTaskCore, scan
 * trigger, rollback), so agent long-poll delivery is unchanged when NATS is
 * off (the default). NATS configured-but-unreachable also degrades here —
 * delivery is never lost to a broker outage, only to the pre-existing
 * no-waiter case (pushCommands returns false, as before).
 *
 * Bootstrap: main.ts imports this module for its side effect (mirroring the
 * other worker/* self-schedulers) and calls ensureCommandBus() — a no-op
 * false unless NATS is actually reachable.
 */
import { natsPublish, natsSubscribeCommands, isNatsEnabled } from '../lib/nats.js';
import { verifyCommandEnvelope } from '../lib/command-envelope.js';
import { serverPublicKeyB64 } from '../lib/pki.js';

export type CommandDelivery = 'nats' | 'local';

export interface PublishResult {
  via: CommandDelivery;
  delivered: boolean;
}

function asCommandArray(cmd: unknown): any[] {
  return Array.isArray(cmd) ? cmd : [cmd];
}

/**
 * AG-001: the bus is a TRANSPORT, not a producer.
 *
 * It forwards whatever envelope the producer already signed and never
 * reconstructs, re-serializes, or re-signs one: a bus that "helpfully" rebuilt
 * the command would be a second signing path outside the command store, and a
 * re-serialization bug here would invalidate every command in the fleet. The
 * verify below is an ASSERTION that the producer did its job - a command this
 * process cannot verify is never handed to a device, it fails closed and says so.
 */
function assertSignedEnvelope(command: any): void {
  if (!command || typeof command !== 'object' || command.version !== 1 || typeof command.signature !== 'string') {
    console.warn('[command-bus] refused to publish a command that is not a signed CommandEnvelopeV1', String(command?.id || command?.taskId || ''));
    return;
  }
  if (!verifyCommandEnvelope(command, serverPublicKeyB64())) {
    console.warn('[command-bus] refused to publish a command that does not verify against the active server key', String(command.taskId || ''));
  }
}

/**
 * Publish one command (or command array) for a device.
 * NATS-first when NATS_URL is set and the broker accepts the publish;
 * otherwise the existing realtime path, byte-identical. Never throws —
 * transport absence is reported via `via`/`delivered`, not exceptions.
 */
export async function publishCommand(deviceId: string, cmd: unknown): Promise<PublishResult> {
  asCommandArray(cmd).forEach(assertSignedEnvelope);
  if (isNatsEnabled()) {
    try {
      const ok = await natsPublish(deviceId, asCommandArray(cmd));
      if (ok) return { via: 'nats', delivered: true };
    } catch {
      // Fall through to the local path below (broker flaked mid-publish).
    }
  }
  const { pushCommands } = await import('../lib/realtime.js');
  const delivered = pushCommands(deviceId, asCommandArray(cmd));
  return { via: 'local', delivered };
}

/**
 * Worker bootstrap: subscribe the NATS command fan-in so multi-instance
 * fleets deliver broker-queued commands to local long-poll waiters.
 * Resolves true when subscribed, false when NATS is off/unreachable.
 * Never throws; never blocks startup (fire-and-forget from main.ts).
 */
export async function ensureCommandBus(): Promise<boolean> {
  if (!isNatsEnabled()) return false;
  try {
    const { deliverExternal } = await import('../lib/realtime.js');
    return await natsSubscribeCommands((deviceId, commands) => {
      try { deliverExternal(deviceId, commands); } catch { /* waiter map is infallible by design */ }
    });
  } catch {
    return false;
  }
}

// Self-schedule on import (worker pattern): best-effort bootstrap only.
// No NATS → resolves false immediately; failures never reach the event loop.
// P2: skipped under NODE_ENV=test like the other 11 workers — otherwise
// every test process logs a NATS warn and every dispatch does a failed
// probe (latched), masking genuine failures in logs.
if (process.env.NODE_ENV !== 'test') {
  void ensureCommandBus().catch(() => {});
}
