/**
 * Command bus: LOCAL long-poll delivery only.
 *
 * The agent long-polls `heartbeat?wait=25000` against an API process, so
 * `pushCommands` is the delivery. It resolves this process's waiter directly;
 * `lib/realtime.ts` may also publish the same command array to Redis as an
 * optional second hop for a waiter on another API instance. Neither Redis nor
 * any broker acceptance is evidence that a device took the command.
 *
 * When no local waiter is parked the command remains queued in the database
 * and `collectCommands` re-delivers it on the next heartbeat. `delivered:false`
 * is therefore a queue state, not a loss.
 */
import { verifyCommandEnvelope } from '../lib/command-envelope.js';
import { serverPublicKeyB64 } from '../lib/pki.js';

export type CommandOutcome = 'local-delivered' | 'local-queued';

export interface PublishResult {
  /** True only when a local long-poll waiter took the command array. */
  delivered: boolean;
  outcome: CommandOutcome;
}

function asCommandArray(cmd: unknown): any[] {
  return Array.isArray(cmd) ? cmd : [cmd];
}

/**
 * AG-001: the bus is a TRANSPORT, not a producer.
 *
 * It forwards the envelope the producer already signed and never rebuilds or
 * re-signs it. Verification here is an assertion that the producer did its job;
 * the agent independently verifies the same envelope before execution.
 */
function isSignedEnvelope(command: any): boolean {
  if (!command || typeof command !== 'object' || command.version !== 1 || typeof command.signature !== 'string') {
    console.warn('[command-bus] refused to publish a command that is not a signed CommandEnvelopeV1', String(command?.id || command?.taskId || ''));
    return false;
  }
  if (!verifyCommandEnvelope(command, serverPublicKeyB64())) {
    console.warn('[command-bus] refused to publish a command that does not verify against the active server key', String(command.taskId || ''));
    return false;
  }
  return true;
}

/**
 * Publish one signed command envelope, or an array of envelopes, to a device.
 *
 * A single envelope is normalized to a one-element array so every caller and
 * every Redis subscriber see the same wire shape. The local push is the only
 * source of `delivered:true`; Redis fan-out is deliberately inside
 * `pushCommands` and cannot change this verdict.
 */
export async function publishCommand(deviceId: string, cmd: unknown): Promise<PublishResult> {
  const commands = asCommandArray(cmd);
  // A transport must never wake an agent with an envelope the producer failed
  // to sign. The durable row may still be collected on heartbeat, where the
  // agent rejects it, but this path must not report `delivered:true` for it.
  if (!commands.length || !commands.every(isSignedEnvelope)) {
    return { delivered: false, outcome: 'local-queued' };
  }
  const { pushCommands } = await import('../lib/realtime.js');
  const delivered = pushCommands(deviceId, commands);
  return { delivered, outcome: delivered ? 'local-delivered' : 'local-queued' };
}
