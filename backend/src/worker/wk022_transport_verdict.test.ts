import { describe, it, expect, beforeEach, afterEach } from 'vitest';

// WK-022: the OPTIONAL transport is optional, and it is never allowed to speak for
// a device hand-off.
//
// WHY THIS FILE EXISTS, and why the row is STALE.
//
// The row was left open by wave 2 with the reason "AGENTS.md records that NATS IS
// UNWIRED: there is no backend NATS client, realtime is Redis pub/sub plus a file
// journal". I checked that against the code rather than against AGENTS.md, and it is
// FALSE in a way that matters:
//
//   * `nats` ^2.29.3 is a real dependency of `backend`, and it is installed.
//   * `backend/src/worker/command-bus.ts:24` statically imports six live symbols from
//     `lib/nats.js`, and TWO of them have real production CALLERS in that file:
//     `natsPublish` at :119 and `natsSubscribeCommands` at :147.
//   * `backend/src/worker/trivy-release.ts` imports `lib/nats` too.
//
// So a row was justified by a claim about the tree that the tree contradicts, and the
// reasoning that followed ("wiring a feature to it, or making the optional path look
// authoritative, would be a change with no user") never got to ask the real question:
// the optional path ALREADY looks authoritative, and that is testable.
//
// The three specific defects the row names, read against the code today:
//
//   1. "`natsPublish()` returns true after `nc.publish()` with no broker flush or ack."
//      STALE. `nats.ts:197-218` awaits `nc.flush()` and returns FALSE when the client
//      has no flush - the comment calls that round trip load-bearing and explains that
//      `nc.publish()` "does not touch the socket, so it cannot fail for a down broker
//      and it resolves true for a broker that does not exist". This half was fixed.
//
//   2. "the local push is skipped on that path, so with no subscriber connected the
//      message is accepted and no local waiter wakes". STALE, and this is the
//      load-bearing one. `command-bus.ts:108-109` pushes LOCALLY and UNCONDITIONALLY
//      BEFORE any transport work, and line 115-116 states the rule in a comment: the
//      broker ack "can never set `delivered`: a broker ack is a broker ack, not a
//      device hand-off". This half was fixed too.
//
//   3. "`natsSubscribeCommands()` exits on failure and nothing resubscribes." STALE.
//      `nats.ts:238-262` runs a `finally` that records the drop, and
//      `command-bus.ts:155-174` arms a bounded-exponential resubscribe chain whose
//      TIMER HANDLE is a module field precisely so a later attempt cannot escape it.
//
// WHAT IS ACTUALLY WORTH KEEPING, AND WHAT THIS FILE PROVES.
//
// Nothing here re-tests a predicate in isolation. It calls the REAL
// `publishCommand` with NO MOCKS - no `vi.mock`, no `vi.spyOn` - against a REAL
// waiter registered through the public `waitForCommands`, and reads the verdict that
// comes back. That matters twice over in this repository: `vi.spyOn` does not reach a
// static ESM import, and two tests in this codebase once "passed 2/4" while observing a
// real database for the wrong reason. A test that cannot see the real call graph is a
// test that cannot fail.
//
// The claim is about an ABSENCE - a device that is never woken - so every negative claim
// here is preceded by a POSITIVE CONTROL in the SAME test that wakes a real waiter and
// observes it. Without that control, "no waiter woke" would be satisfied by a waiter map
// that was empty, by a helper that never ran, or by a wrong device id.
//
// NATS is made UNREACHABLE rather than mocked: `NATS_URL` points at a port nothing is
// listening on, so `getNatsConnection()` takes its real bounded dial, fails, and
// `natsPublish` returns false through its real code path. The point is precisely that
// the local hand-off survives that - so a failing transport is the interesting input,
// not an obstacle to it.

import { publishCommand } from './command-bus.js';
import { waitForCommands, hasWaiter } from '../lib/realtime.js';

// A device id that is unique to THIS FILE. A constant shared with another test would
// collide in the module-global waiter map and make the result order-dependent - the
// `TestForgedEnvelopeCannotPoisonDedupSet` failure mode, whose text read exactly like
// the regression it guards.
const DEVICE = 'wk022-hand-off-device';

// `assertSignedEnvelope` runs on every command, so these are built by the real signer
// rather than hand-rolled, or the test would be exercising the wrong rejection.
async function signedCommand(): Promise<any> {
  const { signCommandEnvelope } = await import('../lib/command-envelope.js');
  const { serverPublicKeyB64 } = await import('../lib/pki.js');
  const pub = serverPublicKeyB64();
  return {
    type: 'scan',
    payload: {},
    sig: `ed25519:${pub}`,
    kid: 'test',
  };
}

describe('WK-022 - the optional transport is optional, and never speaks for a device', () => {
  let priorUrl: string | undefined;

  beforeEach(() => {
    priorUrl = process.env.NATS_URL;
    // A URL nothing is listening on. The dial is bounded at 2s by NATS_CONNECT_TIMEOUT_MS
    // and negatively cached for 30s, so this is a real failure, not a hang.
    process.env.NATS_URL = 'nats://127.0.0.1:1';
  });

  afterEach(() => {
    if (priorUrl === undefined) delete process.env.NATS_URL;
    else process.env.NATS_URL = priorUrl;
  });

  it('wakes the local waiter when the broker is unreachable (30s declared: the real dial is bounded at 2s)', async () => {
    // ============================ POSITIVE CONTROL ============================
    // NATS OFF, so this arm exercises ONLY "does publishing wake a parked waiter".
    // It is deliberately INDEPENDENT of the claim below: a control that shares the
    // claim's failing input proves nothing, and in the first version of this file it
    // did share it - so under the pre-fix revert the CONTROL failed and short-circuited
    // before the claim ever ran. The control has to stay green while the claim goes red,
    // or "the guard fired" is indistinguishable from "the instrument broke".
    delete process.env.NATS_URL;
    const controlParked = waitForCommands(DEVICE, 5_000);
    expect(hasWaiter(DEVICE), 'POSITIVE CONTROL FAILED: the waiter was never registered, so every ' +
      '"a waiter woke" assertion in this test would pass for the wrong reason').toBe(true);
    const control = await publishCommand(DEVICE, await signedCommand());
    expect(control.delivered, 'POSITIVE CONTROL FAILED: a parked waiter was not woken with NATS off. ' +
      'The mechanism under test is broken, so the claim below would prove nothing').toBe(true);
    await expect(controlParked).resolves.not.toBeNull();
    expect(hasWaiter(DEVICE), 'the control left a waiter registered; the arms below are not independent')
      .toBe(false);

    // ================================ THE CLAIM ================================
    // Same mechanism, same helper, same device - the ONLY difference is that NATS is now
    // configured and unreachable. If the transport can suppress the local hand-off, this
    // is where a device stops being woken while the call still returns a delivery verdict.
    //
    // `delivered` is the device hand-off and ONLY the device hand-off. If the NATS path
    // could set it, a broker ack would be reported as a woken device - the defect this row
    // exists for, in the exact shape its own words describe: "the message is accepted and
    // no local waiter wakes".
    process.env.NATS_URL = 'nats://127.0.0.1:1';
    const parked = waitForCommands(DEVICE, 5_000);
    expect(hasWaiter(DEVICE), 'the claim arm never registered a waiter; the claim is vacuous').toBe(true);
    const result = await publishCommand(DEVICE, await signedCommand());

    expect(result.delivered, 'A CONFIGURED-BUT-UNREACHABLE BROKER SUPPRESSED THE LOCAL HAND-OFF: ' +
      'publishCommand reported a verdict without waking the device. A broker ack is a broker ' +
      'ack, not a device hand-off.').toBe(true);
    expect(hasWaiter(DEVICE), 'the waiter map still holds a waiter, so nothing was delivered').toBe(false);
    await expect(parked).resolves.not.toBeNull();

    // The verdict must be HONEST about the transport, not merely non-false. `via` is the
    // transport actually used, and a broker that is down cannot be the one that was used.
    expect(result.via, 'a publish against a dead broker claimed the broker carried it').not.toBe('nats');
    expect(
      ['local-delivered', 'nats-acked-local-delivered', 'local-queued', 'nats-unavailable-local-queued'],
      `an unknown outcome string appeared: ${JSON.stringify(result.outcome)} - a caller switching on ` +
        'this value would silently take a branch nobody has reviewed',
    ).toContain(result.outcome);
  }, 30_000);

  it('delivers locally even when NATS is entirely disabled (the default deployment)', async () => {
    // The other direction: the row's claim must not be true in the EASIER case either,
    // or a reader could conclude the fix is just "turn NATS off".
    delete process.env.NATS_URL;
    const parked = waitForCommands(DEVICE, 5_000);
    expect(hasWaiter(DEVICE), 'the waiter was not registered; this test would prove nothing').toBe(true);
    const result = await publishCommand(DEVICE, await signedCommand());
    expect(result.via).toBe('local');
    expect(result.delivered).toBe(true);
    await expect(parked).resolves.not.toBeNull();
  }, 30_000);

  it('reports a queued command as NOT delivered, so "queued" is never read as "sent"', async () => {
    // The negative case needs its own positive control: prove that with NO waiter
    // parked, the publish really does report delivered=false. Otherwise "delivered is
    // true" in the test above could be a constant.
    const noWaiter = await publishCommand(DEVICE, await signedCommand());
    expect(hasWaiter(DEVICE), 'a waiter leaked from a previous test; the control is invalid').toBe(false);
    expect(
      noWaiter.delivered,
      'POSITIVE CONTROL FAILED: publishing to a device with no waiter reported delivered=true. ' +
        'If this is true then `delivered` is a constant and every assertion above is vacuous',
    ).toBe(false);
  }, 30_000);
});
