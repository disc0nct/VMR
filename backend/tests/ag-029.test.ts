/**
 * AG-029, server half: a certificate rotation is a two-party state transition,
 * and this file is its guard.
 *
 * THE DEFECT. `modules/agent/est.ts` used to run
 *
 *     prisma.device.update({ data: { certFingerprint: issued.fingerprintSha256 } })
 *     agent.upsert({ update: { certExpiry: issued.expiresAt } })
 *
 * BEFORE returning the certificate to the device. So the server had already
 * stopped trusting the device's actual certificate by the time the agent had
 * written nothing at all, and a crash, a full disk or a dropped response
 * between the commit and the agent's `persistIdentitySet` left a device that
 * could not authenticate on any path: the old pin no longer matched the row, the
 * new pin was on a disk that was never written, and the agent-path JWT fallback
 * authenticates USERS, not devices. That is the row's blast radius, and it is
 * not repairable from the agent side — the irreversible step is on the other
 * side of the wire.
 *
 * THE FIX. The server RETAINS the old pin and the old `certExpiry` and records a
 * pending transition (`modules/agent/est-pin.ts`); the pin and the expiry are
 * promoted together, as a compare-and-set on the old pin, when the device
 * presents the pin the server just issued to it.
 *
 * ONE CONCEPT WORTH READING TWICE, because it decided the shape of half of this
 * file: PRESENTING the new pin IS the acknowledgement. There is no separate
 * "confirm" call. A device that persisted the pair dials with the new pin on its
 * next request — that is what the agent's fingerprint RoundTripper does, from
 * the on-disk file — and any of the two roll-forward sites (the device gate in
 * `main.ts`, or the `/result-key/challenge` call the Go agent makes immediately
 * after `persistIssuedPair`) promotes on it. So there is no state in which a
 * device presents the new pin and is refused, and an earlier draft of this file
 * asserted exactly that and was wrong.
 *
 * WHY EVERY NEGATIVE CLAIM HERE CARRIES A POSITIVE CONTROL IN THE SAME CASE. In
 * this defect class "the pin did not move" is also what a route that answers
 * nothing, a device that was never enrolled, or a claim table that was never
 * written all look like. So each case below either shows the old pin working
 * while the new one has not been presented, shows the claim row existing and
 * unconsumed before asserting that nothing promoted it, or shows the very same
 * claim promoting once the pin appears. A guard that could be satisfied by a
 * dead mechanism is worse than no guard.
 *
 * WHAT IS DELIBERATELY NOT TESTED HERE: any elapsed-time promotion. There is
 * none to test, and that is the point — see `EST_PIN_PROMOTION_POLICY`. Case 4
 * pins the absence with a positive control in both directions.
 *
 * Isolation: the provisioned per-run test database via VMR_TEST_DB, never
 * dev.db. Fixtures are uid()-prefixed and deleted in afterAll.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import forge from "node-forge";
import crypto from "node:crypto";
import { app } from "../src/main.js";
import { prisma } from "../src/lib/prisma.js";
import { fingerprintsEqual } from "../src/lib/pki.js";
import {
  estPinsEqual,
  estRotationClaimKey,
  openEstPinRotation,
  acceptEstPinPresentation,
  EST_PIN_PROMOTION_POLICY,
  EST_PIN_PROMOTED_AUDIT_ACTION,
  EST_ROTATION_CLAIM_PREFIX,
} from "../src/modules/agent/est-pin.js";
import { __resetEnrollLimiterForTests } from "../src/modules/auth/routes.js";
import { requireDb } from "./require-db.js";

const ENROLL_SECRET = process.env.ENROLL_TOKEN_SECRET || "dev_enroll_secret_change_me";
const SAVED_MTLS_CA = process.env.MTLS_CA_PATH;
const ENROLL = "/api/v1/agent/est/simpleenroll";
const RENEW = "/api/v1/agent/est/simplereenroll";
const CHALLENGE = "/api/v1/agent/result-key/challenge";

const uid = () => Math.random().toString(36).slice(2, 10);
const DAY = 86_400_000;

function enrollJwt(tenantId = "t_default") {
  // A UNIQUE jti per token. `enrollmentClaimKey` falls back to the signed token
  // when it carries no jti, so two identical tokens are ONE claim and the second
  // `/auth/enroll` answers 409 ENROLLMENT_CLAIM_CONSUMED — a fixture that reuses
  // a token is not testing the rotation at all. (The first draft of this file
  // did exactly that, and five cases failed in the fixture before the rotation
  // was ever reached.)
  return jwt.sign({ scope: "enroll", tenantId }, ENROLL_SECRET, { expiresIn: "15m", jwtid: crypto.randomUUID() } as any);
}

function makeCsr(cn: string, bits = 2048): string {
  const keys = forge.pki.rsa.generateKeyPair(bits);
  const csr = forge.pki.createCertificationRequest();
  csr.publicKey = keys.publicKey;
  csr.setSubject([{ name: "commonName", value: cn }]);
  csr.sign(keys.privateKey, forge.md.sha256.create());
  return forge.pki.certificationRequestToPem(csr);
}

const readPin = async (deviceId: string) =>
  String((await prisma.device.findUnique({ where: { id: deviceId } }))?.certFingerprint || "");
const readExpiry = async (deviceId: string) =>
  (await prisma.agent.findUnique({ where: { deviceId } }))?.certExpiry ?? null;
const claim = (deviceId: string, from: string, to: string) =>
  prisma.enrollmentClaim.findUnique({ where: { jtiHash: estRotationClaimKey(deviceId, from, to) } });

/** A real device path through main.ts `deviceIdentityCheck`, the roll-forward. */
function beat(deviceId: string, pin: string) {
  return request(app)
    .post(`/api/v1/agents/${deviceId}/heartbeat`)
    .set("X-VMR-Cert-Fingerprint", pin)
    .send({ status: "online" });
}

/** The call `ensureResultKeyRegistered` makes right after `persistIssuedPair`. */
function acknowledge(deviceId: string, pin: string) {
  return request(app).post(CHALLENGE).set("X-VMR-Cert-Fingerprint", pin).send({ deviceId });
}

async function dropDevice(deviceId: string) {
  for (const step of [
    () => prisma.enrollmentClaim.deleteMany({ where: { deviceId } }),
    () => prisma.agent.deleteMany({ where: { deviceId } }),
    () => prisma.device.deleteMany({ where: { id: deviceId } }),
  ]) {
    try { await step(); } catch { /* the fixture is unique per case */ }
  }
}

let deviceId = "";
const created: string[] = [];

beforeAll(async () => {
  process.env.MTLS_CA_PATH = "test-lab-bundle";
  await requireDb("AG-029 pending pin transition");
  const host = "ag029-" + uid();
  const r = await request(app).post("/api/v1/auth/enroll").send({
    enrollToken: enrollJwt(), csr: makeCsr(host),
    hostname: host, os: "Linux", osVersion: "22.04", arch: "x64",
  });
  expect(r.status).toBe(200);
  deviceId = r.body.deviceId as string;
  created.push(deviceId);
  expect(deviceId).toBeTruthy();
}, 120000);

afterAll(async () => {
  if (SAVED_MTLS_CA === undefined) delete process.env.MTLS_CA_PATH;
  else process.env.MTLS_CA_PATH = SAVED_MTLS_CA;
  for (const id of created) await dropDevice(id);
});

beforeEach(() => { __resetEnrollLimiterForTests(); });

/** A fresh device for a case, so no case can depend on another's pin. */
async function makeDevice(tag: string) {
  const host = `ag029-${tag}-${uid()}`;
  const r = await request(app).post("/api/v1/auth/enroll").send({
    enrollToken: enrollJwt(), csr: makeCsr(host),
    hostname: host, os: "Linux", osVersion: "22.04", arch: "x64",
  });
  expect(r.status, `enroll failed: ${JSON.stringify(r.body).slice(0, 300)}`).toBe(200);
  const id = r.body.deviceId as string;
  created.push(id);
  return { deviceId: id, pin: String(r.body.certFingerprint) };
}

async function renew(id: string, pin: string) {
  const r = await request(app)
    .post(RENEW)
    .set("X-VMR-Cert-Fingerprint", pin)
    .send({ enrollToken: enrollJwt(), deviceId: id, csr: makeCsr(id) });
  expect(r.status, `renew failed: ${JSON.stringify(r.body).slice(0, 300)}`).toBe(200);
  return r.body as any;
}

// 32s budget per case: two RSA-2048 keypairs (the CSR and the CA-side issuance)
// plus a handful of device-path round trips. Measured well under this; declared
// so a loaded box fails on its own terms instead of on a coincidence.
const CASE_TIMEOUT = 32000;

describe("AG-029: the server retains the old pin until the agent acknowledges the new one", () => {
  it("case 1: the 200 leaves the previous pin AND expiry in force, and names the transition durably", async () => {
    const { deviceId: id, pin } = await makeDevice("retain");
    const expiryBefore = await readExpiry(id);
    expect(expiryBefore, "the fixture must start with a real cert expiry").toBeInstanceOf(Date);

    const issued = await renew(id, pin);
    expect(issued.pinTransition).toBe("pending");
    const newPin = String(issued.certFingerprint);
    expect(newPin.toLowerCase()).not.toBe(pin.toLowerCase());

    // Nothing irreversible happened: the row still pins the old certificate and
    // the agent row still carries the old certificate's expiry. A server that
    // had already rebound the device is the whole defect.
    expect(await readPin(id)).toBe(pin);
    expect(await readExpiry(id)).toEqual(expiryBefore);

    // The transition is durably named, and it is OPEN. This is the positive
    // control for the deferral assertions: without a real unconsumed claim,
    // "the pin did not move" would be true for the wrong reason.
    const c = await claim(id, pin, newPin);
    expect(c, "issuance must leave a pending claim naming the transition").not.toBeNull();
    expect(String(c!.deviceId)).toBe(id);
    expect(c!.consumedAt).toBeNull();
    expect(new Date(c!.expiresAt!).getTime()).toBe(new Date(issued.expiresAt).getTime());

    // The issuance event says which phase it describes and names the pin that is
    // still in force. A 200 that silently meant "rotated" is what the row is
    // about, so the event has to be able to tell the two apart.
    const audit: any = await prisma.auditEvent.findFirst({
      where: { action: "device.cert_renewed", targetId: id },
      orderBy: { createdAt: "desc" },
    });
    expect(audit).not.toBeNull();
    const rawAfter: any = audit.afterJson;
    const after = typeof rawAfter === "string" ? JSON.parse(rawAfter) : rawAfter;
    expect(after?.pinTransition).toBe("pending");
    expect(String(after?.retainedFingerprint || "").toLowerCase()).toBe(pin.toLowerCase());

    // The device that FAILED to persist is the row's blast radius, negated: the
    // old pin still authenticates it on a real device path.
    const old = await beat(id, pin);
    expect(old.status, `the retained pin must still work: ${JSON.stringify(old.body).slice(0, 300)}`).toBe(200);
  }, CASE_TIMEOUT);

  it("case 2: the device gate promotes pin and expiry together, then retires the old pin", async () => {
    const { deviceId: id, pin } = await makeDevice("gate");
    const expiryBefore = await readExpiry(id);
    const issued = await renew(id, pin);
    const newPin = String(issued.certFingerprint);

    // The agent's next request after persistIssuedPair: its RoundTripper stamps
    // the pin it has on disk, which is the NEW one. That presentation IS the
    // acknowledgement, and main.ts is where the roll-forward happens.
    const ack = await beat(id, newPin);
    expect(ack.status, `roll-forward failed: ${JSON.stringify(ack.body).slice(0, 300)}`).toBe(200);

    expect(String(await readPin(id)).toLowerCase()).toBe(newPin.toLowerCase());
    const expiryAfter = await readExpiry(id);
    expect(expiryAfter).toBeInstanceOf(Date);
    expect(new Date(expiryAfter as Date).getTime()).toBe(new Date(issued.expiresAt).getTime());
    expect(new Date(expiryAfter as Date).getTime()).not.toBe(new Date(expiryBefore as Date).getTime());
    // The claim is consumed, so the transition can fire at most once.
    expect((await claim(id, pin, newPin))!.consumedAt).not.toBeNull();
    // The second phase is visible in the audit trail, not only in a log line.
    const audit: any = await prisma.auditEvent.findFirst({
      where: { action: EST_PIN_PROMOTED_AUDIT_ACTION, targetId: id },
      orderBy: { createdAt: "desc" },
    });
    expect(audit, "a promotion nobody can observe is not a safety property").not.toBeNull();
    const rawAfter: any = audit.afterJson;
    const after = typeof rawAfter === "string" ? JSON.parse(rawAfter) : rawAfter;
    expect(String(after?.previousFingerprint || "").toLowerCase()).toBe(pin.toLowerCase());
    expect(String(after?.fingerprint || "").toLowerCase()).toBe(newPin.toLowerCase());

    // Retirement, in both directions on a real device path. The new pin working
    // is the positive control: the old pin's 401 is not satisfied by a gate that
    // refuses everything.
    expect((await beat(id, newPin)).status).toBe(200);
    expect((await beat(id, pin)).status).toBe(401);
    expect(String(await readPin(id)).toLowerCase()).toBe(newPin.toLowerCase());
  }, CASE_TIMEOUT);

  it("case 3: the result-key challenge the agent posts after persisting is an acknowledgement too", async () => {
    const { deviceId: id, pin } = await makeDevice("challenge");
    const issued = await renew(id, pin);
    const newPin = String(issued.certFingerprint);

    // `ensureResultKeyRegistered` (est.go) runs the moment persistIssuedPair
    // returns nil, so this is the FIRST thing a device does after a successful
    // rotation — before any heartbeat.
    const ack = await acknowledge(id, newPin);
    expect(ack.status, `acknowledgement failed: ${JSON.stringify(ack.body).slice(0, 300)}`).toBe(200);
    expect(ack.body.pinTransition).toBe("promoted");
    // The promotion did not cost the route the job the agent came for.
    expect(String(ack.body.challenge || "").length).toBeGreaterThan(8);
    expect(String(await readPin(id)).toLowerCase()).toBe(newPin.toLowerCase());
    expect((await claim(id, pin, newPin))!.consumedAt).not.toBeNull();
    // And the device is usable, with the old pin retired.
    expect((await beat(id, newPin)).status).toBe(200);
    expect((await acknowledge(id, pin)).status).toBe(401);
  }, CASE_TIMEOUT);

  // THE CASE FOR THE TRAP THIS CAMPAIGN KEEPS FALLING INTO: "the replacement is
  // inferred from an absence". A roll-forward that promoted because a timeout
  // expired would be promoting because nobody said otherwise. There is no clock
  // in this design, and this case proves the absence in both directions.
  it("case 4: nothing promotes on elapsed time — an aged claim is REFUSED, and the same claim promotes the moment the pin appears", async () => {
    const { deviceId: id, pin } = await makeDevice("no-clock");
    const issued = await renew(id, pin);
    const newPin = String(issued.certFingerprint);
    const key = estRotationClaimKey(id, pin, newPin);

    // POSITIVE CONTROL FIRST: the claim is real, open, and answerable. Every
    // "nothing was promoted" below is therefore about a mechanism that works.
    const before = await claim(id, pin, newPin);
    expect(before).not.toBeNull();
    expect(before!.consumedAt).toBeNull();
    expect(new Date(before!.expiresAt!).getTime()).toBeGreaterThan(Date.now());

    // No request carrying the new pin has been made, and considerable time is
    // imagined: the pin has not moved. The row is aged in place rather than slept
    // through — this is a claim about the absence of a time-based trigger, and a
    // test that actually waited would only prove the machine was slow.
    await prisma.enrollmentClaim.update({ where: { jtiHash: key }, data: { expiresAt: new Date(Date.now() - 400 * DAY) } });
    expect(await readPin(id)).toBe(pin);
    expect((await beat(id, pin)).status, "the retained pin still works after the claim aged").toBe(200);
    expect((await claim(id, pin, newPin))!.consumedAt).toBeNull();

    // And an aged claim is REFUSED rather than promoted: the pending certificate
    // is itself dead, so a device cannot be holding it. Promoting here would be
    // reading an absence as a replacement — the exact shape being closed.
    const aged = await acknowledge(id, newPin);
    expect(aged.status).toBe(401);
    expect(await readPin(id), "an expired claim must never move the pin").toBe(pin);

    // POSITIVE CONTROL, SAME CLAIM: put the window back and the very same row
    // promotes. The refusals above were about the age, not about a dead path.
    const live = new Date(Date.now() + 365 * DAY);
    await prisma.enrollmentClaim.update({ where: { jtiHash: key }, data: { expiresAt: live } });
    const ack = await acknowledge(id, newPin);
    expect(ack.status, `live claim should promote: ${JSON.stringify(ack.body).slice(0, 300)}`).toBe(200);
    expect(ack.body.pinTransition).toBe("promoted");
    expect(String(await readPin(id)).toLowerCase()).toBe(newPin.toLowerCase());
    expect(new Date((await readExpiry(id)) as Date).getTime()).toBe(live.getTime());

    // The policy is named, and the name says there is no clock in it.
    expect(EST_PIN_PROMOTION_POLICY).toMatch(/no elapsed-time trigger/i);
    expect(EST_ROTATION_CLAIM_PREFIX).toBe("est-rotation:v1");
  }, CASE_TIMEOUT);

  it("case 5: a pin the server never issued changes nothing, and another device's claim cannot promote this one", async () => {
    const { deviceId: id, pin } = await makeDevice("foreign");
    const { deviceId: otherId, pin: otherPin } = await makeDevice("foreign-other");
    const issued = await renew(id, pin);
    const newPin = String(issued.certFingerprint);

    // A pin nobody issued. Refused on both roll-forward sites, and the pending
    // transition is left exactly as it was — the control is the claim after it,
    // still open and unconsumed, so the refusal is about the pin and not about a
    // claim set that had already been consumed.
    const invented = crypto.randomBytes(32).toString("hex");
    expect((await beat(id, invented)).status).toBe(401);
    expect((await acknowledge(id, invented)).status).toBe(401);
    expect(await readPin(id)).toBe(pin);
    expect(await claim(id, pin, invented)).toBeNull();
    const stillOpen = await claim(id, pin, newPin);
    expect(stillOpen).not.toBeNull();
    expect(stillOpen!.consumedAt).toBeNull();

    // A claim opened for ANOTHER device cannot promote this one. The key already
    // binds the device id, so this is a second line of defence rather than the
    // only one — asserted because "it is impossible" is not "it is checked".
    //
    // The control is the same claim, the same two pins and the same live expiry,
    // asked about with the device id it was opened FOR: that one does promote.
    // Without it, the refusal below would also be satisfied by a claim table
    // that promotes nothing.
    const crossPin = crypto.randomBytes(32).toString("hex");
    await openEstPinRotation({
      deviceId: otherId, tenantId: null,
      fromPin: otherPin, toPin: crossPin, expiresAt: new Date(Date.now() + 365 * DAY),
    });
    const stranger = await acceptEstPinPresentation({ deviceId: id, storedPin: pin, presentedPin: crossPin });
    expect(stranger.ok, `another device's claim must not promote this one (${stranger.state})`).toBe(false);
    expect(await readPin(id)).toBe(pin);
    const owner = await acceptEstPinPresentation({ deviceId: otherId, storedPin: otherPin, presentedPin: crossPin });
    expect(owner.ok, `the owning device must still be able to promote its own claim (${owner.state})`).toBe(true);
    expect(String(await readPin(otherId)).toLowerCase()).toBe(crossPin.toLowerCase());
    // And this device's own transition is untouched by any of it.
    expect(String(await readPin(id))).toBe(pin);

    // The control: the real claim for THIS device still promotes, so the two
    // refusals above were about the claims and not about a broken path.
    expect((await acknowledge(id, newPin)).status).toBe(200);
    expect(String(await readPin(id)).toLowerCase()).toBe(newPin.toLowerCase());
  }, CASE_TIMEOUT);

  it("case 6: a superseded transition cannot fire after the device has moved on", async () => {
    const { deviceId: id, pin } = await makeDevice("superseded");
    // Two rotations opened from the SAME pin, which is what a device that never
    // acknowledges produces.
    const first = await renew(id, pin);
    const firstPin = String(first.certFingerprint);
    const second = await renew(id, pin);
    const secondPin = String(second.certFingerprint);
    expect(firstPin).not.toBe(secondPin);
    expect((await claim(id, pin, firstPin))!.consumedAt).toBeNull();
    expect((await claim(id, pin, secondPin))!.consumedAt).toBeNull();

    // Acknowledge the SECOND. The first is now orphaned, and must be inert.
    expect((await acknowledge(id, secondPin)).status).toBe(200);
    expect(String(await readPin(id)).toLowerCase()).toBe(secondPin.toLowerCase());

    // The orphaned pin: the compare-and-set is keyed on the pin the transition
    // STARTED from, so it can no longer match a device already at secondPin.
    const orphan = await beat(id, firstPin);
    expect(orphan.status).toBe(401);
    expect(String(await readPin(id)).toLowerCase()).toBe(secondPin.toLowerCase());
    // The control: the transition that did commit is still the live one, and the
    // device is still usable.
    expect((await beat(id, secondPin)).status).toBe(200);
  }, CASE_TIMEOUT);

  it("case 7: a device that persisted nothing is not stranded — it can still renew on the certificate it holds", async () => {
    // The blast radius, end to end. A rotation was issued, the agent's disk write
    // never happened, and the agent says nothing. Before AG-029 this device was
    // locked out of every path forever; the point of the fix is that it is
    // indistinguishable from a device that never renewed.
    const { deviceId: id, pin } = await makeDevice("crash");
    const issued = await renew(id, pin);
    expect(issued.pinTransition).toBe("pending");
    // The agent never acknowledges. Nothing else in this case touches the
    // device, so whatever state it is in now is the state it would stay in.
    expect(await readPin(id)).toBe(pin);
    expect(String(issued.certFingerprint).toLowerCase()).not.toBe(pin.toLowerCase());
    // It still works.
    expect((await beat(id, pin)).status).toBe(200);
    // And it can rotate again from the pin it actually holds.
    const again = await renew(id, pin);
    expect(again.pinTransition).toBe("pending");
    expect(String(again.certFingerprint).toLowerCase()).not.toBe(String(issued.certFingerprint).toLowerCase());
    // Still on the original pin: two unacknowledged rotations, one live pin.
    expect(await readPin(id)).toBe(pin);
    // And it can still complete the newer rotation when it does get around to it.
    expect((await acknowledge(id, String(again.certFingerprint))).status).toBe(200);
    expect(String(await readPin(id)).toLowerCase()).toBe(String(again.certFingerprint).toLowerCase());
  }, CASE_TIMEOUT);
});

describe("AG-029: the pin normalizer cannot drift from lib/pki.fingerprintsEqual", () => {
  // `est-pin.ts` normalizes pins locally because `pki.ts` does not export its
  // normalizer, and a restatement that silently disagrees with the gate's
  // comparison would make a colon-formatted pin look like a different device.
  // This table is the guard, and its POSITIVE CONTROL is the equal-spelling and
  // colon-vs-hex rows: if the helper answered false for everything, the unequal
  // rows below would prove nothing.
  const PIN = "aa".repeat(32);
  const COLON = PIN.match(/../g)!.join(":").toUpperCase();
  it("agrees with pki.fingerprintsEqual on every spelling, and never calls two empty pins equal", () => {
    const rows: Array<[unknown, unknown, boolean]> = [
      [PIN, PIN, true],
      [PIN, PIN.toUpperCase(), true],
      [PIN, COLON, true],
      [COLON, PIN, true],
      // The gate's own compare does not trim, so a stray space is a DIFFERENT
      // pin there and must be a different pin here. The first version of
      // `normEstPin` trimmed, and this row is what caught it.
      [PIN, ` ${PIN} `, false],
      [PIN, "bb".repeat(32), false],
      ["", "", false],
      [null, null, false],
      [null, PIN, false],
    ];
    for (const [a, b, want] of rows) {
      expect(estPinsEqual(a, b), `estPinsEqual(${String(a)}, ${String(b)})`).toBe(want);
      expect(fingerprintsEqual(a, b), `fingerprintsEqual(${String(a)}, ${String(b)})`).toBe(want);
    }
    // And the claim key is stable across spellings of the same transition, so a
    // colon-formatted presentation finds the claim the lowercase issuance wrote.
    expect(estRotationClaimKey("dev_x", PIN, COLON)).toBe(estRotationClaimKey("dev_x", COLON, PIN));
    expect(estRotationClaimKey("dev_x", PIN, COLON)).toMatch(/^[0-9a-f]{64}$/);
    expect(estRotationClaimKey("dev_x", PIN, "bb".repeat(32))).not.toBe(estRotationClaimKey("dev_x", PIN, COLON));
    expect(estRotationClaimKey("dev_y", PIN, COLON)).not.toBe(estRotationClaimKey("dev_x", PIN, COLON));
  });
});
