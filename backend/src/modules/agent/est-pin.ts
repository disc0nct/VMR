/**
 * AG-029, server half: a certificate rotation is a TWO-PARTY state transition,
 * and this module is the ONE derivation of the second phase.
 *
 * THE DEFECT AS FOUND. `est.ts`'s shared issuance tail did
 *
 *     prisma.device.update({ data: { certFingerprint: issued.fingerprintSha256 } })
 *     agent.upsert({ update:   { certExpiry: issued.expiresAt } })
 *
 * and THEN returned the certificate to the device. Both irreversible promotions
 * therefore happened before the agent had written a single byte to disk. A crash,
 * a full disk, or a dropped response between the server's commit and the agent's
 * `persistIdentitySet` leaves the database expecting a fingerprint the agent
 * does not have and a 1-year expiry stamped on a certificate that may never
 * arrive. The device is then permanently unable to authenticate on any path: the
 * old pin no longer matches the row, and the JWT fallback is for USERS, not
 * devices. That is the row's blast radius verbatim, and no amount of care on the
 * agent's disk can repair it — the irreversible step is on the other side of the
 * wire.
 *
 * THE RULE THIS MODULE ENFORCES. The server RETAINS the old pin until the agent
 * proves it is presenting the new one, and promotes then — as a compare-and-set
 * on the old pin, so a transition the server never started can never fire, and a
 * transition the server has already moved past can never fire twice.
 *
 *     EST issuance  --(writes a PENDING claim)-->  old pin STILL trusted
 *     agent persists the new pair, dials with the new pin
 *                  --(presents the new pin)-->    PENDING claim matches
 *                  --(CAS on the old pin)------->   pin + expiry promoted together
 *
 * WHAT IS DELIBERATELY NOT HERE. There is no elapsed-time trigger, and that is
 * the point. A roll-forward that promotes because a timeout expired is promoting
 * because nobody said otherwise, which is the same class of defect as reading a
 * checker failure as "not revoked": a REPLACEMENT inferred from an ABSENCE. A
 * device that never acknowledges simply keeps its old pin and keeps working —
 * that is the safe direction, and it is also what an 80%-lifetime renewal exists
 * to buy. `EST_PIN_PROMOTION_POLICY` names the policy in one place, and
 * `ag-029.test.ts` proves the negative in both directions: elapsed time alone
 * never promotes, and the very same claim promotes the moment the pin appears.
 *
 * NO NEW COLUMNS, and none may be added for this (schema changes are forbidden
 * campaign-wide). The durable slot is `EnrollmentClaim` — a `@unique jtiHash`
 * with `tenantId`/`deviceId`/`expiresAt`/`consumedAt`, in BOTH Prisma schemas,
 * migration already applied. It is a durable one-time claim keyed by the hash of
 * something never persisted, which is exactly what an EST pin transition is.
 *
 *   jtiHash    = sha256("est-rotation:v1|<deviceId>|<fromPin>|<toPin>")
 *   deviceId   = the device the transition belongs to (re-verified on promote)
 *   tenantId   = the device's tenant, carried like every other claim's
 *   expiresAt  = the PENDING CERTIFICATE's own expiry. For a claim of this kind
 *                the claim's lifetime IS the pending certificate's lifetime: it
 *                is the bound on how long the server will wait to be told, AND
 *                the value written to Agent.certExpiry at promotion, so the pin
 *                and the expiry can never disagree about which certificate the
 *                device is holding. It BOUNDS the claim (a pending cert that has
 *                itself expired can never be promoted) and it NEVER triggers one.
 *   consumedAt = the moment the agent presented the new pin and the promotion
 *                committed — so the transition fires at most once.
 *
 * The key is DERIVABLE at both ends from `(deviceId, storedPin, presentedPin)`,
 * which is what makes the promotion a genuine compare-and-set rather than a
 * lookup of a stored "pending value" a stale row could satisfy: the claim exists
 * if and only if THIS server issued THAT cert for THAT device to move from THAT
 * pin.
 */
import crypto from 'node:crypto';
import { prisma } from '../../lib/prisma.js';

/**
 * The promotion policy, named in one place because "what makes the server let go
 * of a pin" is an operational decision an operator has to be able to read, and
 * because the absence of a clock is the part most likely to be "helpfully"
 * filled in by a later change.
 */
export const EST_PIN_PROMOTION_POLICY =
  'est-rotation/promote-on-presentation/v1: a pin transition is promoted only when the device presents the issued pin, compared against the pin the transition started from. No elapsed-time trigger exists; a claim whose pending certificate has expired is refused, never promoted.';

/** Namespace for the claim key. Versioned so a future key shape cannot collide. */
export const EST_ROTATION_CLAIM_PREFIX = 'est-rotation:v1';

/** Audit action emitted when a pending pin transition is promoted. */
export const EST_PIN_PROMOTED_AUDIT_ACTION = 'device.cert_pin_promoted';

/**
 * Colon/case-blind pin normalization, identical in effect to
 * `pki.fingerprintsEqual` (Node hands back `AA:BB:..`, EST stores `aabb..`).
 *
 * This is a RESTATEMENT, and restatements are how this repository has been
 * bitten four times, so the drift risk is closed by a test rather than by
 * trust: `ag-029.test.ts` table-checks that `estPinsEqual` and
 * `pki.fingerprintsEqual` agree on every spelling.
 *
 * The table is not decorative. The first version of this function also
 * `.trim()`ed, and the table caught it immediately: the gate's own
 * `fingerprintsEqual` does not, so a header with a stray space would have been
 * a DIFFERENT pin here and the same non-pin there — a normalizer that is
 * slightly more forgiving than the comparison it shadows is a way to get two
 * answers for one request. There is no trim here, deliberately, so the two
 * cannot disagree. Callers trim their own input at the edge, exactly as the
 * routes already did before this module existed.
 */
export function normEstPin(pin: unknown): string {
  return String(pin == null ? '' : pin).replace(/:/g, '').toLowerCase();
}

/** True when two pins are the same pin in different spellings. Never true of two empty pins. */
export function estPinsEqual(a: unknown, b: unknown): boolean {
  const x = normEstPin(a);
  return x !== '' && x === normEstPin(b);
}

/**
 * The claim key for one pin transition. Deterministic and derivable from the
 * request alone, which is what lets `main.ts`'s device-identity gate decide
 * "did the server start this transition?" with a single indexed lookup and no
 * read of any pending-pins table.
 */
export function estRotationClaimKey(deviceId: unknown, fromPin: unknown, toPin: unknown): string {
  const canonical = `${EST_ROTATION_CLAIM_PREFIX}|${String(deviceId || '')}|${normEstPin(fromPin)}|${normEstPin(toPin)}`;
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

export type EstPinVerdictState =
  | 'matched' // presented pin IS the enrolled pin; nothing changed
  | 'promoted' // a pending transition this server opened just committed
  | 'mismatch' // neither the enrolled pin nor a live pending transition
  | 'expired' // a live transition whose pending certificate is dead — refused
  | 'consumed' // the transition already fired
  | 'unavailable'; // the database could not be consulted — caller fails closed

export type EstPinVerdict = {
  ok: boolean;
  state: EstPinVerdictState;
  claimKey: string | null;
  reason?: string;
  /** The transition's from-pin and to-pin, normalized. */
  from: string;
  to: string;
  /** Set only on `promoted`: the expiry committed alongside the pin. */
  certExpiry?: Date;
};

/** Sentinel the promotion transaction aborts on, so the caller can tell
 *  "the device moved on" (a refusal) from "the write failed" (a 503). */
class EstPinPromotionRefused extends Error {
  constructor(readonly reason: string) {
    super(reason);
    this.name = 'EstPinPromotionRefused';
  }
}

/**
 * Record a pin transition as PENDING. Called by EST issuance INSTEAD of writing
 * the pin, so the old pin survives until the agent answers.
 *
 * Idempotent per (device, from, to): re-issuing the same transition refreshes
 * the window and re-opens the claim rather than tripping the unique index. Only
 * EXPIRED unconsumed claims for the same device are swept — a claim that can
 * never fire and is never removed is the same defect one level down as a bound
 * that is silently reached — and the count is reported. Claims for OTHER
 * transitions of the same device are deliberately kept: a device that renewed
 * twice without acknowledging the first still has to be able to present either
 * issued pin, and the compare-and-set is what keeps them from being confused.
 */
export async function openEstPinRotation(opts: {
  deviceId: string;
  tenantId?: string | null;
  fromPin: string;
  toPin: string;
  expiresAt: Date;
}): Promise<{ claimKey: string; sweptExpired: number }> {
  const from = normEstPin(opts.fromPin);
  const to = normEstPin(opts.toPin);
  if (!from || !to || from === to) {
    throw Object.assign(new Error('pin transition requires two distinct, non-empty pins'), {
      status: 500,
      code: 'EST_PIN_TRANSITION_INVALID',
    });
  }
  const claimKey = estRotationClaimKey(opts.deviceId, from, to);
  const now = new Date();
  const swept = await prisma.enrollmentClaim.deleteMany({
    where: { deviceId: opts.deviceId, consumedAt: null, expiresAt: { lt: now } },
  });
  if (swept.count > 0) {
    console.warn(
      `[est-pin] device ${opts.deviceId}: swept ${swept.count} expired pending pin transition(s) that could never be promoted`,
    );
  }
  const tenantId = opts.tenantId == null ? null : String(opts.tenantId);
  await prisma.enrollmentClaim.upsert({
    where: { jtiHash: claimKey },
    create: { jtiHash: claimKey, tenantId, deviceId: opts.deviceId, expiresAt: opts.expiresAt, consumedAt: null },
    update: { tenantId, deviceId: opts.deviceId, expiresAt: opts.expiresAt, consumedAt: null },
  });
  return { claimKey, sweptExpired: swept.count };
}

/**
 * The ONE pin-acceptance decision. Every caller that must answer "is this the
 * device's pin?" on a certificate-rotation path goes through here:
 *
 *   - `main.ts` `deviceIdentityCheck` (the gate every device path traverses, and
 *     therefore the roll-forward for a device that holds no result key and so
 *     never mints the challenge below);
 *   - `modules/agent/routes.ts` `/result-key/challenge` — the acknowledgement the
 *     Go agent makes immediately after `persistIssuedPair` returns nil, carrying
 *     the NEW pin;
 *   - `est.ts`'s own pin binding, so a device that already persisted a pending
 *     pin can renew again instead of being locked out by its own success.
 *
 * `storedPin` is the caller's (possibly stale) read of the device row. It is used
 * to derive the claim key; the promotion itself re-reads the row and
 * compare-and-sets on it, so a caller whose read is a minute old cannot promote a
 * transition the device has already moved past.
 */
export async function acceptEstPinPresentation(opts: {
  deviceId: string;
  storedPin: unknown;
  presentedPin: unknown;
}): Promise<EstPinVerdict> {
  const from = normEstPin(opts.storedPin);
  const to = normEstPin(opts.presentedPin);
  if (!to) {
    return { ok: false, state: 'mismatch', claimKey: null, reason: 'no pin presented', from, to };
  }
  if (from && from === to) {
    return { ok: true, state: 'matched', claimKey: null, from, to };
  }
  // A device with NO enrolled pin (dashboard-created) has no old pin to strand,
  // so EST promotes immediately for it and there is never a claim to find here.
  // Refusing rather than falling through keeps the direction honest: the absence
  // of a stored pin is not evidence for any particular new one.
  if (!from) {
    return { ok: false, state: 'mismatch', claimKey: null, reason: 'device has no enrolled pin', from, to };
  }
  const claimKey = estRotationClaimKey(opts.deviceId, from, to);
  let claim: any;
  try {
    claim = await prisma.enrollmentClaim.findUnique({ where: { jtiHash: claimKey } });
  } catch (e: any) {
    console.warn(`[est-pin] device ${opts.deviceId}: pending pin transition unreadable: ${String(e?.message || e).slice(0, 160)}`);
    return { ok: false, state: 'unavailable', claimKey, reason: 'claim read failed', from, to };
  }
  if (!claim) {
    return { ok: false, state: 'mismatch', claimKey, reason: 'no pending transition for this pin', from, to };
  }
  if (String(claim.deviceId || '') !== String(opts.deviceId)) {
    // A collision would need a SHA-256 preimage, but the row is checked anyway:
    // a claim that names another device is never this device's to promote.
    return { ok: false, state: 'mismatch', claimKey, reason: 'claim belongs to another device', from, to };
  }
  if (claim.consumedAt) {
    return { ok: false, state: 'consumed', claimKey, reason: 'transition already promoted', from, to };
  }
  const claimExpiry = claim.expiresAt ? new Date(claim.expiresAt) : null;
  if (!claimExpiry || !Number.isFinite(claimExpiry.getTime()) || claimExpiry.getTime() <= Date.now()) {
    // The pending certificate is dead. Refusing is the ONLY honest answer: a
    // device cannot be using a certificate that has expired, so promoting here
    // would be reading an absence as a replacement. Logged, because a bound that
    // is silently reached is the defect one level down.
    console.warn(
      `[est-pin] device ${opts.deviceId}: pending pin transition expired (${claimExpiry ? claimExpiry.toISOString() : 'no expiry'}) — refused, NOT promoted [${EST_PIN_PROMOTION_POLICY}]`,
    );
    return { ok: false, state: 'expired', claimKey, reason: 'pending certificate expired', from, to };
  }
  let promotedAt: Date;
  try {
    promotedAt = await prisma.$transaction(async (tx: any) => {
      // COMPARE-AND-SET on the pin the transition started from. `count === 0`
      // means the device already moved on (a concurrent promotion, or another
      // rotation committed first) — a refusal, not an error.
      const cas = await tx.device.updateMany({
        where: { id: opts.deviceId, certFingerprint: from },
        data: { certFingerprint: to },
      });
      if (cas.count === 0) {
        const current = await tx.device.findUnique({ where: { id: opts.deviceId }, select: { certFingerprint: true } });
        if (!current) throw new EstPinPromotionRefused('device disappeared');
        if (normEstPin(current.certFingerprint) === to) {
          // Already promoted by a concurrent request: idempotent, not a failure.
          throw new EstPinPromotionRefused('transition already promoted');
        }
        throw new EstPinPromotionRefused('device pin moved since the transition opened (superseded)');
      }
      // The expiry moves WITH the pin. A device row whose fingerprint names one
      // certificate and whose agent row carries another one's expiry is the
      // inconsistency this row exists about, so the two commit together or not
      // at all.
      await tx.agent.upsert({
        where: { deviceId: opts.deviceId },
        update: { certExpiry: claimExpiry },
        create: {
          deviceId: opts.deviceId, version: '0.1.0', status: 'active',
          lastHeartbeat: new Date(), certExpiry: claimExpiry,
        },
      });
      await tx.enrollmentClaim.update({ where: { jtiHash: claimKey }, data: { consumedAt: new Date() } });
      return new Date();
    }, { timeout: 15000 });
  } catch (e: any) {
    if (e instanceof EstPinPromotionRefused) {
      const state: EstPinVerdictState = e.reason === 'transition already promoted' ? 'consumed' : 'mismatch';
      return { ok: false, state, claimKey, reason: e.reason, from, to };
    }
    console.warn(`[est-pin] device ${opts.deviceId}: pin promotion failed: ${String(e?.message || e).slice(0, 160)}`);
    return { ok: false, state: 'unavailable', claimKey, reason: 'promotion transaction failed', from, to };
  }
  console.log(
    `[est-pin] device ${opts.deviceId}: acknowledged pending pin — promoted ${from.slice(0, 12)}… -> ${to.slice(0, 12)}…, certExpiry ${claimExpiry.toISOString()} [${EST_PIN_PROMOTION_POLICY}]`,
  );
  // Best-effort telemetry, appended OUTSIDE the promotion transaction: an audit
  // outage must not undo an identity the device has already proved it holds.
  try {
    const { appendAudit } = await import('../audit/routes.js');
    await appendAudit({
      action: EST_PIN_PROMOTED_AUDIT_ACTION,
      targetType: 'device',
      targetId: opts.deviceId,
      afterJson: {
        previousFingerprint: from,
        fingerprint: to,
        certExpiry: claimExpiry.toISOString(),
        claim: claimKey,
        policy: EST_PIN_PROMOTION_POLICY,
      },
    });
  } catch {}
  return { ok: true, state: 'promoted', claimKey, from, to, certExpiry: claimExpiry };
}
