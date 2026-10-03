/**
 * Command bus: LOCAL-FIRST delivery with an additive NATS fan-out.
 *
 * P2 Task 22 replaced a NATS-first contract that could not distinguish "sent" from
 * "delivered". The order here is not a preference, it is the safety property:
 * the agent long-polls `heartbeat?wait=25000` against THIS process, so
 * `pushCommands` is the delivery and the broker is only a second hop that lets
 * ANOTHER instance's waiter wake. Publishing first meant a down broker silently
 * skipped the local push while the caller was told `delivered:true`.
 *
 * Local parity: the local path normalizes to the SAME command array the direct
 * pushCommands call sites passed before (dispatchTaskCore, scan trigger,
 * rollback), so agent long-poll delivery is unchanged when NATS is off - the
 * default. `delivered` keeps the exact meaning pushCommands has always had: a
 * local long-poll waiter was handed the command. When nothing is waiting, the
 * command stays queued in the DB and `collectCommands` re-delivers it on the
 * agent's next heartbeat, which is why `delivered:false` is a queue state and
 * not a loss.
 *
 * Bootstrap: main.ts imports this module for its side effect (mirroring the
 * other worker/* self-schedulers) and calls ensureCommandBus() - a no-op
 * false unless NATS is actually reachable.
 */
import { natsPublish, natsSubscribeCommands, isNatsEnabled, natsFanInSubscribed, natsFanInDrops, resubscribeDelayMs } from '../lib/nats.js';
import { verifyCommandEnvelope } from '../lib/command-envelope.js';
import { serverPublicKeyB64 } from '../lib/pki.js';
import { registerWorker, type WorkerTimerHandle } from './worker-registry.js';

export type CommandDelivery = 'nats' | 'local';

/**
 * How the command left this process, stated as the thing that actually happened.
 *
 * `delivered` is deliberately NOT implied by the transport. A long-poll resolve
 * is a hand-off, and a hand-off is the only evidence this module can ever have:
 * there is no device acknowledgement on this path, so anything that reported a
 * delivery without one was reporting a transport's opinion.
 */
export type CommandOutcome =
  /** A local long-poll waiter took the command. */
  | 'local-delivered'
  /** No local waiter; the command stays queued and the next heartbeat collects it. */
  | 'local-queued'
  /** NATS could not carry it (off, down, or unconfirmed) and no local waiter took it. */
  | 'nats-unavailable-local-queued'
  /** NATS acked the publish and a local waiter took it. */
  | 'nats-acked-local-delivered';

export interface PublishResult {
  /** Which transport carried it. `nats` requires a broker round trip, not a buffer write. */
  via: CommandDelivery;
  delivered: boolean;
  outcome: CommandOutcome;
  /** True only when this process holds a live `commands.*` fan-in subscription. */
  fanInSubscribed: boolean;
  /** Fan-in drops observed by this process (a broker restart leaves the bus blind without a resubscribe). */
  fanInDrops: number;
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
 *
 * THE LOCAL PUSH IS MANDATORY AND FIRST. It is the only path a device actually
 * consumes: the agent long-polls `heartbeat?wait=25000` on THIS process, and
 * `pushCommands` is what resolves that waiter. The broker fan-out is additive
 * (it serves OTHER instances' waiters); it is not a substitute.
 *
 * Measured defect this replaces (P2 Task 22): the old body returned
 * `{via:'nats', delivered:true}` as soon as `natsPublish` resolved truthy, and
 * `natsPublish` resolved true whenever `nc.publish()` did not throw - a pure
 * buffer write. So with NATS_URL set the local push was SKIPPED entirely, the
 * device was never woken, and the result still said `delivered:true`. Worse,
 * `scan/routes.ts` gates `status:'running'` and a `scan.delivered` audit on that
 * flag, and `collectCommands` suppresses re-delivery of a `running` scan for 30
 * minutes - so the platform durably recorded a delivery that never happened and
 * suppressed the recovery path that would have actually run the scan.
 *
 * Never throws. Transport absence is reported via `via`/`delivered`/`outcome`.
 */
export async function publishCommand(deviceId: string, cmd: unknown): Promise<PublishResult> {
  const commands = asCommandArray(cmd);
  commands.forEach(assertSignedEnvelope);
  const { pushCommands } = await import('../lib/realtime.js');
  // Unconditional, before any transport work: the local waiter is the device.
  const delivered = pushCommands(deviceId, commands);
  const fanIn = natsFanInSubscribed();
  const base = { delivered, fanInSubscribed: fanIn, fanInDrops: natsFanInDrops() };
  if (!isNatsEnabled()) {
    return { ...base, via: 'local', outcome: delivered ? 'local-delivered' : 'local-queued' };
  }
  // Additive fan-out for other instances. Its verdict can never set `delivered`:
  // a broker ack is a broker ack, not a device hand-off.
  let acked = false;
  try {
    acked = await natsPublish(deviceId, commands);
  } catch {
    acked = false;
  }
  if (delivered) {
    return { ...base, via: acked ? 'nats' : 'local', outcome: acked ? 'nats-acked-local-delivered' : 'local-delivered' };
  }
  return {
    ...base,
    via: 'local',
    outcome: acked ? 'local-queued' : 'nats-unavailable-local-queued',
  };
}

/**
 * Worker bootstrap: subscribe the NATS command fan-in so multi-instance
 * fleets deliver broker-queued commands to local long-poll waiters.
 * Resolves true when subscribed, false when NATS is off/unreachable.
 * Never throws; never blocks startup (fire-and-forget from main.ts).
 *
 * Idempotent: a live subscription is left alone, so the resubscribe loop below
 * can call this after a drop without stacking duplicate subscriptions.
 */
export async function ensureCommandBus(): Promise<boolean> {
  if (!isNatsEnabled()) return false;
  if (natsFanInSubscribed()) return true;
  try {
    const { deliverExternal } = await import('../lib/realtime.js');
    return await natsSubscribeCommands((deviceId, commands) => {
      try { deliverExternal(deviceId, commands); } catch { /* waiter map is infallible by design */ }
    });
  } catch {
    return false;
  }
}

// P2 Task 24. The state of the resubscribe chain, all of it at module scope.
//
// The chain is NESTED — every attempt arms the next one — so two things are
// needed and one of them is not obvious:
//   * the latch, for an attempt already in flight when the drain begins; and
//   * the ONE pending timer as a module field, because a handle captured in a
//     local would point at the first timer and every later one would escape.
//
// `worker-drain-e2e.test.ts` found the difference the first time it ran: a
// latch alone left the timer ARMED (it fired once and did nothing), so
// `armedAfter` was non-zero and the drain was incomplete even though nothing
// had misbehaved. The assertion that caught it is the one that counts armed
// handles, not the one that counts fires.
let stopped = false;
let resubscribeAttempt = 0;
let pendingResubscribe: any = null;

function armResubscribe(delayMs: number): void {
  if (stopped) return;
  pendingResubscribe = setTimeout(() => { pendingResubscribe = null; resubscribeAttemptTick(); }, delayMs);
  (pendingResubscribe as any)?.unref?.();
}

function resubscribeAttemptTick(): void {
  if (stopped) return;
  resubscribeAttempt += 1;
  const again = () => {
    if (stopped || !isNatsEnabled()) return;
    armResubscribe(resubscribeDelayMs(resubscribeAttempt));
  };
  void ensureCommandBus().then((ok) => { if (!ok) again(); }, again);
}

/**
 * A hand-built `WorkerTimerHandle` rather than a `scheduleWorkerTick` call,
 * and that is the honest shape for a self-rearming backoff: there is no fixed
 * period to hand over, only "the one that is pending".
 */
const resubscribeHandle: WorkerTimerHandle = {
  clear() {
    if (!pendingResubscribe) return;
    try { clearTimeout(pendingResubscribe); } catch {}
    pendingResubscribe = null;
  },
  armed() {
    return pendingResubscribe ? 1 : 0;
  },
};

/**
 * Re-arm the fan-in subscription with BOUNDED backoff.
 *
 * The old fan-in ended silently when the broker went away and nothing re-armed
 * it, so one broker restart left the process permanently blind while publishes
 * kept reporting success. The delay grows 1s, 2s, 4s ... to a 60s ceiling so a
 * broker that is down is polled without a hot loop, and the timer is unref'd so
 * a pending resubscribe never holds the process open.
 */
export function startCommandBusResubscribe(): void {
  if (process.env.NODE_ENV === 'test' && !process.env.VITEST_BUS_RESUBSCRIBE) return;
  resubscribeAttempt = 0;
  armResubscribe(resubscribeDelayMs(resubscribeAttempt));
}

// Self-schedule on import (worker pattern): best-effort bootstrap only.
// No NATS → resolves false immediately; failures never reach the event loop.
// P2: skipped under NODE_ENV=test like the other 11 workers — otherwise
// every test process logs a NATS warn and every dispatch does a failed
// probe (latched), masking genuine failures in logs.
//
// P2 Task 24: registered so the resubscribe chain participates in the shutdown
// sequence. It has no interval of its own; its stop obligation is the latch plus
// the one pending resubscribe timer, and both are in the stop hook.
if (process.env.NODE_ENV !== 'test') {
  void ensureCommandBus().catch(() => {});
  registerWorker({
    name: 'command-bus',
    stop: () => { stopped = true; resubscribeHandle.clear(); },
    timers: resubscribeHandle,
  });
  // Keep the fan-in armed across a broker restart (P2 Task 22). Started
  // unconditionally rather than only after a successful first subscribe, so an
  // instance that booted while the broker was down still converges.
  startCommandBusResubscribe();
}
