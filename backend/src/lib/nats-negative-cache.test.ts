/**
 * A configured-but-absent NATS broker must not cost a connect timeout on every
 * command publish.
 *
 * MEASURED, out of process, on the live on-prem stack (2026-09-26):
 * `POST /api/v1/scans/trigger` took ~3,150 ms while every other endpoint on the
 * same server answered in 4-143 ms. Server-side instrumentation put 2,715 ms of
 * that inside `publishCommand` -> `natsPublish` -> `nats.connect`. The trigger is
 * not special: it shares `publishCommand` with remediation dispatch, rollback,
 * posture commands and self-update, so the whole command path carried the tax.
 * Against a blackholed address the same dial blocked for ~20,001 ms.
 *
 * After the fix, measured the same way:
 *   nats://nats:4222      first 2,521 ms   then 0 ms, 0 ms
 *   nats://192.0.2.1:4222 first 2,001 ms   then 0 ms, 0 ms   (was 20,001 ms each)
 *
 * WHY THIS FILE ASSERTS THE RULE AND NOT THE CLOCK. A wall-clock assertion is the
 * obvious choice and it is VACUOUS here. vitest's module runner rejects the
 * `Function('return import("nats")')` indirection that `loadNatsPackage` uses to
 * load the optional package ("A dynamic import callback was not specified"), so
 * under vitest the broker is never dialled at all - measured at 1 ms for the
 * first publish and 0 ms after. An earlier draft of this suite therefore passed
 * with the cache deleted, because both paths were instant. The rule is asserted
 * directly instead; the latency numbers above are the evidence for it.
 */
import { describe, it, expect } from "vitest";
import { natsShouldDial, natsNoteFailure, natsNoteSuccess, type NatsBackoff } from "./nats.js";

const T0 = 1_000_000;
const TTL = 30_000;

describe("NATS dial backoff", () => {
  it("attempts a dial when the broker state is unknown", () => {
    const s: NatsBackoff = { negativeUntil: 0 };
    expect(natsShouldDial(s, T0)).toBe(true);
  });

  it("suppresses the next attempt after a failure", () => {
    const s: NatsBackoff = { negativeUntil: 0 };
    natsNoteFailure(s, T0);
    // This is the whole defect: the second publish used to dial again.
    expect(natsShouldDial(s, T0)).toBe(false);
    expect(natsShouldDial(s, T0 + 1)).toBe(false);
    expect(natsShouldDial(s, T0 + TTL - 1)).toBe(false);
  });

  it("retries once the window has elapsed, so a recovered broker is picked up", () => {
    const s: NatsBackoff = { negativeUntil: 0 };
    natsNoteFailure(s, T0);
    expect(natsShouldDial(s, T0 + TTL)).toBe(true);
    expect(natsShouldDial(s, T0 + TTL + 1)).toBe(true);
  });

  it("clears the verdict after a successful connect", () => {
    const s: NatsBackoff = { negativeUntil: 0 };
    natsNoteFailure(s, T0);
    expect(natsShouldDial(s, T0)).toBe(false);
    natsNoteSuccess(s);
    expect(natsShouldDial(s, T0)).toBe(true);
  });

  it("does not accumulate: repeated failures extend rather than stack", () => {
    const s: NatsBackoff = { negativeUntil: 0 };
    natsNoteFailure(s, T0);
    natsNoteFailure(s, T0 + 10_000);
    // Window measured from the LATEST failure, not the first.
    expect(natsShouldDial(s, T0 + TTL)).toBe(false);
    expect(natsShouldDial(s, T0 + 10_000 + TTL)).toBe(true);
  });

  it("keeps each state independent, so one caller's backoff cannot poison another", () => {
    const a: NatsBackoff = { negativeUntil: 0 };
    const b: NatsBackoff = { negativeUntil: 0 };
    natsNoteFailure(a, T0);
    expect(natsShouldDial(a, T0)).toBe(false);
    expect(natsShouldDial(b, T0)).toBe(true);
  });
});
