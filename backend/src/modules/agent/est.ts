/**
 * Task 2 (mTLS rollout) — EST RFC 7030 `simpleenroll` (migration-mode).
 * Task 6 (mTLS rollout) — EST `simplereenroll` (renewal automation).
 *
 * POST /api/v1/agent/est/simpleenroll — PKCS#10 in, device cert (PEM) out.
 * POST /api/v1/agent/est/simplereenroll — PKCS#10 in, FRESH device cert out
 *   (same CSR validation + issuance internals, shared helpers below — the
 *   validation chain is never duplicated).
 *
 * Auth: the SAME enroll-token contract as /enroll (auth/routes.ts
 * enrollDevice): HS256 JWT verified with the enroll secret, scope=enroll.
 * Invalid/expired/wrong-scope token -> 401. No second token scheme.
 * simplereenroll ALSO accepts a still-valid device client cert bound to the
 * device as the credential (envelope field `clientCert`, X.509 PEM): a
 * renewing agent may no longer hold a fresh enroll-token. The presented cert
 * MUST verify against the issuing VMR CA (the same root the MTLS_CA_PATH
 * bundle distributes) AND its SHA-256 fingerprint must equal the device's
 * currently enrolled pin, else 401. Forgery analysis: SHA-256 preimage
 * resistance means only the genuinely issued cert can match the pin, and the
 * CA-signature check additionally rejects any foreign-issuer cert even if a
 * row's pin were ever attacker-set (locked by est-renew.test.ts). Note the
 * presented cert PEM and the pin header are bearer values on their own —
 * R2-04 closes that gap with a result-key possession proof whenever the
 * device has a registered result key (see assertEstReclaimProof).
 *
 * Gating: mounted but inert unless mTLS material is configured — without
 * MTLS_CA_PATH the routes answer 503 (default-off preserved, never crash).
 * The global /api/v1 gate (main.ts agentPath) lets /agent/* through
 * pre-auth; these routes enforce their credential themselves, exactly like
 * /enroll.
 *
 * CSR strictness (plan Task 2 Step 3, shared by both routes; the rules
 * themselves live in lib/pki.ts as `validateDeviceCsr`, which regular
 * enrollment also uses — P1 Task 4 / BE-007):
 *   - parseable PKCS#10 (PEM or base64-DER) with a valid self-signature
 *   - RSA >= 2048 bits. Non-RSA keys (incl. ECDSA) are rejected: the server
 *     CA library (vendored node-forge, RSA-only — no EC OIDs) cannot
 *     represent EC keys, and the sole CSR producer (the Go agent) generates
 *     RSA-2048. One named branch to extend when the CA library gains EC.
 *   - subject CN must equal the enrolling device id; empty subjects and
 *     wildcards are rejected.
 *
 * Binding with NO new DB columns: the request must carry the device's
 * currently-pinned X-VMR-Cert-Fingerprint (the existing pinning). On success the
 * pin is REPLACED with the newly issued cert — but AG-029 changed WHEN:
 * a rotation is a two-party transition, so for a device that already HAS a pin
 * the server records a PENDING transition (`est-pin.ts`) and leaves the old pin
 * and the old `certExpiry` in place. They are promoted together, as a
 * compare-and-set, when the device next presents the new pin — which is the
 * agent's own `X-VMR-Cert-Fingerprint` on the request after
 * `persistIdentitySet` succeeded, and therefore the acknowledgement, on every
 * device path (main.ts `deviceIdentityCheck`) and at
 * `/agent/result-key/challenge`. A device with a NULL stored pin
 * (dashboard-created) has no old pin to strand and is promoted immediately;
 * deferring would leave it with no identity at all.
 * Unknown device ids -> 404 (Task-1 gate contract).
 *
 * Audit: simpleenroll emits `device.cert_issued`; simplereenroll emits the
 * distinct `device.cert_renewed` (with the credential used: token|cert). Both
 * carry `pinTransition: promoted|pending` in afterJson, and the second phase
 * emits `device.cert_pin_promoted` when it commits.
 */
import { Router } from 'express';
import express from 'express';
import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import forge from 'node-forge';
import { getEnrollSecret } from '../../lib/vault.js';
import { isMtlsEnabled } from '../../lib/mtls.js';
import { issueDeviceCert, getOrCreateCa, serverPublicKeyB64, serverKeyId, serverKeyFingerprint, validateDeviceCsr, csrPublicKeyFingerprint } from '../../lib/pki.js';
import { registerDeviceResultKey } from '../../lib/command-store.js';
import { enrollmentResultKeyChallenge, rotationResultKeyChallenge, verifyDeclaredReclaimProof, verifyEnrollmentResultKeyProof } from '../../lib/result-proof.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { getIpKey } from '../../middleware/rateLimit.js';
import { getEnrollLimiter } from '../auth/routes.js';
import { asyncHandler } from '../../middleware/async-handler.js';
import { openEstPinRotation, acceptEstPinPresentation, EST_PIN_PROMOTION_POLICY } from './est-pin.js';

export const estRouter = Router();

// RFC 7030 posts the CSR as application/pkcs10 (base64 DER); also accept a
// PEM body. The JSON envelope {enrollToken, deviceId, csr[, clientCert]} rides
// the global express.json parser; this only handles the raw-CSR content types.
estRouter.use(
  express.text({ type: ['application/pkcs10', 'application/x-pem-file', 'text/plain'], limit: '64kb' }),
);

// Shared pre-auth IP guard with /enroll (same bearer-secret abuse surface).
// A disabled endpoint burns no budget — the handler answers 503 below.
async function estIpGuard(req: any, res: any, next: any) {
  if (!isMtlsEnabled()) return next();
  try {
    const lim: any = await getEnrollLimiter();
    await lim.consume(getIpKey(req), 1);
    return next();
  } catch (rej: any) {
    const secs = Math.max(1, Math.ceil((Number(rej?.msBeforeNext) || 300000) / 1000));
    res.set('Retry-After', String(secs));
    res.set('X-RateLimit-Limit', '10');
    res.set('X-RateLimit-Remaining', '0');
    return res.status(429).json({ error: 'Too many enrollment attempts - wait 5 minutes', retryAfterSeconds: secs });
  }
}

/** Same token contract as /enroll: HS256 enroll secret, scope=enroll. */
function verifyEnrollToken(token: string): { tenantId: string; role?: string; challenge: string | null } {
  const payload: any = jwt.verify(token, getEnrollSecret(), { algorithms: ['HS256'] });
  if (payload.scope !== 'enroll') throw Object.assign(new Error('Invalid enroll token scope'), { status: 401 });
  return {
    tenantId: payload.tenantId || 't_default',
    ...(typeof payload.role === 'string' && payload.role ? { role: payload.role } : {}),
    // AG-003: the token's jti is the challenge a device proves its result key
    // against. Carried here (not re-derived later) so both EST paths read the
    // same verified value.
    challenge: enrollmentResultKeyChallenge(payload),
  };
}

export interface ValidatedCsr {
  csrPem: string;
  commonName: string;
  keyBits: number;
}

/**
 * Strict CSR validation for the EST routes.
 *
 * P1 Task 4 / BE-007 moved the rules into `lib/pki.ts` as `validateDeviceCsr`,
 * the ONE validator now shared with regular enrollment: an enrollment token and
 * a CSR are the same trust decision, and two implementations of it is how the
 * default path ended up accepting RSA-1024 and unbound subjects. EST always
 * knows the device id (it binds an ALREADY-enrolled device), so it always gets
 * the exact CN == device id binding. Codes and statuses are unchanged.
 */
export function validateEstCsr(csrInput: string, deviceId: string): ValidatedCsr {
  return validateDeviceCsr(csrInput, deviceId);
}

export interface VerifiedRenewalCert {
  fingerprintHex: string;
  subject: string;
}

/**
 * Renewal-cert credential check (simplereenroll cert path only).
 * The presented device cert MUST be currently valid AND carry the issuing
 * VMR CA's signature AND hash to the device's enrolled pin — else 401.
 * Throws an Error with .status=401 and a machine-readable .code.
 */
export function verifyRenewalClientCert(clientCertPem: unknown, storedPin: string): VerifiedRenewalCert {
  const fail = (code: string, msg: string): never => {
    throw Object.assign(new Error(msg), { status: 401, code });
  };
  if (!clientCertPem || typeof clientCertPem !== 'string' || !clientCertPem.trim()) {
    fail('CERT_CREDENTIAL_INVALID', 'clientCert (device certificate PEM) is not a parseable X.509 certificate');
  }
  const pin = (storedPin || '').trim();
  if (!pin) {
    fail('CERT_CREDENTIAL_MISMATCH', 'device has no enrolled certificate pin (renew with an enroll token)');
  }
  let leaf: crypto.X509Certificate;
  try {
    leaf = new crypto.X509Certificate((clientCertPem as string).trim());
  } catch {
    fail('CERT_CREDENTIAL_INVALID', 'clientCert is not a parseable X.509 certificate');
  }
  const now = Date.now();
  const notBefore = new Date(leaf!.validFrom).getTime();
  const notAfter = new Date(leaf!.validTo).getTime();
  if (!Number.isFinite(notBefore) || !Number.isFinite(notAfter) || now < notBefore || now > notAfter) {
    fail('CERT_CREDENTIAL_EXPIRED', 'device certificate is expired or not yet valid');
  }
  // Trust anchor: the issuing VMR CA (same root the MTLS_CA_PATH bundle
  // distributes). Verified here rather than from the bundle FILE because the
  // bundle path may be a distributed copy while issuance is in-process — the
  // keypair is identical either way, and tests gate on a sentinel path.
  let trusted = false;
  try {
    const ca = getOrCreateCa();
    const caCert = new crypto.X509Certificate(forge.pki.certificateToPem(ca.cert));
    trusted = leaf!.verify(caCert.publicKey);
  } catch {
    trusted = false;
  }
  if (!trusted) fail('CERT_CREDENTIAL_UNTRUSTED', 'device certificate was not issued by the VMR CA');
  const fp = String(leaf!.fingerprint256).replace(/:/g, '').toLowerCase();
  if (fp !== pin.toLowerCase()) {
    fail('CERT_CREDENTIAL_MISMATCH', 'device certificate does not match the enrolled pin');
  }
  return { fingerprintHex: fp, subject: String(leaf!.subject) };
}

/**
 * Tenant pinning (HOLD fix, shared by both EST routes): the enroll token is
 * tenant-scoped — it may only touch a device in its own tenant. Resolve the
 * raw token tenant exactly like /enroll (t_default -> platform `default`
 * tenant; any other id must already exist), then 403 on mismatch BEFORE any
 * CSR validation / fingerprint comparison / issuance, so a tenant-A token can
 * neither take over nor pin-DoS a tenant-B device. Sibling-guard parity
 * (remediation assertTaskInTenant): SuperAdmin bypasses.
 * Throws {status:403, code:'EST_TENANT_MISMATCH'} on mismatch.
 */
export async function enforceEstTenantPin(
  dev: { tenantId: unknown },
  tokenTenant: string,
  tokenRole: string,
): Promise<string> {
  if (tokenRole === 'SuperAdmin') return String((dev as any).tenantId);
  let tokenTenantId = tokenTenant;
  try {
    const wantName = tokenTenant === 't_default' ? 'default' : tokenTenant;
    const tenantRow = await prisma.tenant.findFirst({ where: { OR: [{ id: tokenTenant }, { name: wantName }] } });
    if (tenantRow) tokenTenantId = tenantRow.id;
    else if (tokenTenant === 't_default') {
      const dflt = await prisma.tenant.findFirst({ where: { name: 'default' } });
      if (dflt) tokenTenantId = dflt.id;
    }
  } catch {}
  if (String((dev as any).tenantId) !== String(tokenTenantId)) {
    throw Object.assign(new Error('Enroll token tenant does not match device tenant'), {
      status: 403,
      code: 'EST_TENANT_MISMATCH',
    });
  }
  return tokenTenantId;
}

/**
 * Public command-trust metadata shared with regular enrollment.
 *
 * AG-001: EST is an enrollment/proof channel, never a command-signing channel.
 * These are the ONLY trust fields an enrolling device receives - the server
 * public key and its identity. A device result private key is never generated,
 * transported, or returned here: the DEVICE generates and keeps that key (the
 * server only ever sees the public half), so there is no field to leak.
 */
export function enrollmentTrustFields(): { serverPublicKey: string; serverKeyId: string; serverKeyFingerprint: string } {
  return {
    serverPublicKey: serverPublicKeyB64(),
    serverKeyId: serverKeyId(),
    serverKeyFingerprint: serverKeyFingerprint(),
  };
}

/**
 * AG-003: the shared result-key step of BOTH EST routes.
 *
 * A device may register (or rotate) its result key on the EST path exactly as it
 * does on /enroll: it generated the pair locally, it sends only the public half
 * plus a proof of possession over the challenge, and the reply echoes the public
 * fingerprint - never a private key. A device that registers no result key still
 * enrolls: it simply cannot claim a successful result, which is the fail-closed
 * direction.
 *
 * The challenge is the credential's own value: the enroll token's `jti` for the
 * token path, the currently-pinned cert fingerprint for the cert path. Both are
 * values the device already holds and both rotate with the credential, so a
 * captured request cannot be replayed later.
 *
 * Returns the public material to echo, or null when the device offered no key.
 * Throws {status:400, code:'RESULT_KEY_PROOF_INVALID'} on a bad proof.
 */
export async function estResultKeyFields(body: any, deviceId: string, tenantId: string | null, challenge: string | null):
  Promise<{ resultKeyId: string; resultKeyFingerprint: string } | null> {
  const keyId = typeof body?.resultKeyId === 'string' ? body.resultKeyId : '';
  const publicKeyB64 = typeof body?.resultPublicKeyB64 === 'string' ? body.resultPublicKeyB64 : '';
  const proof = typeof body?.resultKeyProof === 'string' ? body.resultKeyProof : '';
  if (!keyId && !publicKeyB64 && !proof) return null;
  if (!challenge) {
    throw Object.assign(new Error('Enrollment credential carries no result-key challenge - mint a fresh enroll token'), {
      status: 400,
      code: 'RESULT_KEY_CHALLENGE_MISSING',
    });
  }
  let verified: { keyId: string; fingerprint: string };
  try {
    verified = verifyEnrollmentResultKeyProof({ challenge, deviceId, tenantId, resultKeyId: keyId, resultPublicKeyB64: publicKeyB64, resultKeyProof: proof });
  } catch (e: any) {
    throw Object.assign(new Error(String(e?.message || 'result key proof rejected')), {
      status: 400,
      // One stable API code for every proof failure on this path: the route's
      // own codes, not the verifier's internal vocabulary.
      code: 'RESULT_KEY_PROOF_INVALID',
    });
  }
  // Rotating a cert REPLACES the bound public half, so the previous key stops
  // verifying from this point on - which is the point of a rotation. A
  // persistence failure is a 503, never a 200 for a device whose results the
  // platform would then be unable to verify.
  try {
    await registerDeviceResultKey({ deviceId, tenantId, challenge, resultKeyId: keyId, resultPublicKeyB64: publicKeyB64, resultKeyProof: proof });
  } catch (e: any) {
    throw Object.assign(new Error('Result key could not be stored - retry shortly'), { status: 503, code: 'DB_UNAVAILABLE', cause: String(e?.message || e) });
  }
  return { resultKeyId: verified.keyId, resultKeyFingerprint: verified.fingerprint };
}

/** The cert-credentialed challenge: the device's own currently-pinned fingerprint. */
export function estRotationResultKeyChallenge(certFingerprint: unknown): string | null {
  return rotationResultKeyChallenge(certFingerprint);
}

/**
 * The SHA-256 pin of a presented X.509 certificate, or '' if it will not parse.
 * Used only to NAME a pending transition for promotion — never to accept the
 * certificate. `verifyRenewalClientCert` still runs in full afterwards (CA
 * signature + validity window + pin equality), so nothing here can let an
 * unverified or expired certificate through.
 */
export function presentedCertFingerprint(clientCertPem: unknown): string {
  if (typeof clientCertPem !== 'string' || !clientCertPem.trim()) return '';
  try {
    return String(new crypto.X509Certificate(clientCertPem.trim()).fingerprint256).replace(/:/g, '').toLowerCase();
  } catch {
    return '';
  }
}

/**
 * AG-029, cert-credential path: a device renewing with the certificate it was
 * issued by a rotation the server has NOT yet been told about.
 *
 * `verifyRenewalClientCert` is deliberately NOT weakened. It still runs in full —
 * CA signature, validity window, and equality against the device's enrolled pin —
 * and it runs twice: once against the pin the row currently holds, and, only if
 * that fails on PIN EQUALITY ALONE, once more after the presented certificate's
 * pin has been promoted through the same compare-and-set every other path uses.
 * So a renewal with a pending certificate still has to present a CA-issued,
 * in-date certificate — it merely stops being locked out by its own success.
 * Any other failure code (untrusted issuer, expired) is returned untouched.
 */
export async function verifyRenewalClientCertWithPendingPin(
  clientCertPem: unknown,
  storedPin: string,
  deviceId: string,
): Promise<VerifiedRenewalCert> {
  try {
    return verifyRenewalClientCert(clientCertPem, storedPin);
  } catch (e: any) {
    if (e?.code !== 'CERT_CREDENTIAL_MISMATCH') throw e;
    const presented = presentedCertFingerprint(clientCertPem);
    if (!presented) throw e;
    const verdict = await acceptEstPinPresentation({ deviceId, storedPin, presentedPin: presented });
    if (!verdict.ok) throw e;
    // Re-verify in full against the pin the promotion just committed.
    return verifyRenewalClientCert(clientCertPem, presented);
  }
}

/**
 * Shared issuance tail (both EST routes): sign the validated CSR (1y device
 * cert) and BIND the device to it — with AG-029's two-phase timing.
 *
 * THE OLD FORM wrote `Device.certFingerprint` and `Agent.certExpiry` here, i.e.
 * BEFORE the reply left the process, so the server had already stopped trusting
 * the device's actual certificate by the time the agent had written any bytes.
 * A crash between the commit and the agent's `persistIdentitySet` stranded the
 * device permanently: the old pin no longer matched the row, the new pin was on
 * a disk that never got written, and the JWT fallback authenticates USERS, not
 * devices. That is the row's blast radius and it was measured, not hypothesised.
 *
 * THE NEW FORM, for a device that already holds a pin: write a PENDING
 * transition (`est-pin.ts`) and touch nothing. The old pin and the old expiry
 * stay exactly as they were, so an agent whose disk write failed is worse off by
 * nothing at all — it keeps working on the certificate it still holds. The
 * promotion is the agent presenting the pin the server just issued to it, which
 * is a compare-and-set on the old pin and carries the expiry with it.
 *
 * THE NULL-PIN DEVICE IS NOT DEFERRED, and that is a different decision, not an
 * exception to this one: a dashboard-created device has no old pin to strand, so
 * there is nothing to retain, and deferring would hand it a certificate it
 * cannot authenticate with and no pin of its own to fall back on.
 *
 * `pinTransition` is returned so a pending rotation is visible on the wire. A
 * rotation nobody can see is indistinguishable from a rotation that did not
 * happen, and "the device is mid-rotation" is the first thing an operator needs
 * to be able to say.
 *
 * Throws {status:400, code:'EST_ISSUANCE_FAILED'} / {status:503, code:'DB_UNAVAILABLE'}.
 */
export async function issueAndRotateDeviceCert(opts: {
  deviceId: string;
  validated: ValidatedCsr;
  deviceTenant: string;
  auditAction: 'device.cert_issued' | 'device.cert_renewed';
  via: string;
  credential: 'token' | 'cert';
  /** The device row's pin as read by the route, BEFORE this issuance. */
  currentPin: string | null;
}): Promise<ReturnType<typeof issueDeviceCert> & { pinTransition: 'promoted' | 'pending' }> {
  let issued: ReturnType<typeof issueDeviceCert>;
  try {
    issued = issueDeviceCert(opts.validated.csrPem, opts.deviceId);
  } catch (e: any) {
    throw Object.assign(new Error('CSR rejected: ' + (e?.message || 'issuance failed')), {
      status: 400,
      code: 'EST_ISSUANCE_FAILED',
    });
  }
  const previousPin = String(opts.currentPin || '').trim();
  let pinTransition: 'promoted' | 'pending' = 'promoted';
  try {
    if (previousPin) {
      const opened = await openEstPinRotation({
        deviceId: opts.deviceId,
        tenantId: opts.deviceTenant,
        fromPin: previousPin,
        toPin: issued.fingerprintSha256,
        expiresAt: issued.expiresAt,
      });
      pinTransition = 'pending';
      console.log(
        `[est] device ${opts.deviceId}: ${opts.via} issued ${issued.serial}; pin transition ${opened.claimKey.slice(0, 12)}… is PENDING — the previous pin stays trusted until the agent presents the new one [${EST_PIN_PROMOTION_POLICY}]`,
      );
    } else {
      // No pin to retain (dashboard-created device): promote now, and say so.
      await prisma.device.update({
        where: { id: opts.deviceId },
        data: { certFingerprint: issued.fingerprintSha256 },
      });
      await (prisma as any).agent.upsert({
        where: { deviceId: opts.deviceId },
        update: { certExpiry: issued.expiresAt },
        create: { deviceId: opts.deviceId, version: '0.1.0', status: 'active', lastHeartbeat: new Date(), certExpiry: issued.expiresAt },
      });
      console.log(
        `[est] device ${opts.deviceId}: ${opts.via} issued ${issued.serial}; no enrolled pin to retain, promoted immediately (pin + certExpiry)`,
      );
    }
  } catch {
    throw Object.assign(new Error('Database unavailable — retry shortly'), { status: 503, code: 'DB_UNAVAILABLE' });
  }
  try {
    const { appendAudit } = await import('../audit/routes.js');
    // Convention: omit tenantId so appendAudit stamps literal 't_default'
    // like every other writer (a real tenant id here would poison auditScope
    // for default-tenant chain readers). The real device tenant survives as
    // forensics-only afterJson.deviceTenant (presentation payload — never
    // scoping, never chain shape).
    await appendAudit({
      action: opts.auditAction,
      targetType: 'device',
      targetId: opts.deviceId,
      afterJson: {
        certSerial: issued.serial,
        fingerprint: issued.fingerprintSha256,
        cn: opts.validated.commonName,
        keyBits: opts.validated.keyBits,
        via: opts.via,
        credential: opts.credential,
        deviceTenant: opts.deviceTenant,
        // AG-029: which phase this event describes. `pending` means the pin in
        // the row is deliberately NOT this certificate's yet.
        pinTransition,
        ...(pinTransition === 'pending' ? { retainedFingerprint: previousPin } : {}),
      },
    });
  } catch {}
  return { ...issued, pinTransition };
}

/**
 * The EST pin binding, shared by both routes and routed through the ONE
 * pin-acceptance decision so an EST path and a device path can never disagree
 * about whether a pin is the device's.
 *
 * Before AG-029 this was a bare string equality against the stored pin, which
 * meant a device that had already persisted a pending certificate could not use
 * it — locked out by its own success until some other request happened to
 * promote the transition. `acceptEstPinPresentation` promotes it, which is the
 * acknowledgement this binding is really observing.
 */
export async function estPinBinding(
  deviceId: string,
  storedPin: string | null,
  presented: string,
): Promise<{ ok: boolean; reason?: string; state?: string }> {
  const verdict = await acceptEstPinPresentation({ deviceId, storedPin, presentedPin: presented });
  if (verdict.ok) return { ok: true, state: verdict.state };
  return { ok: false, state: verdict.state, reason: verdict.reason };
}

/**
 * R2-04 possession gate for EST rotations (QA-03): both EST credential paths
 * historically proved only knowledge of bearer values (enroll token, pin
 * fingerprint string, presented cert PEM copy) — none proves possession of
 * a device private key. When the device has a registered result key,
 * rotation now additionally requires the same declared-reclaim proof as
 * /enroll (old-key signature over challenge|deviceId|csrKeyFingerprint;
 * challenge = token jti on the token path, pinned-cert fingerprint on the
 * cert path). A revoked key blocks outright (never silently downgrades to
 * token-only); keyless rows keep the prior path. Throws 401
 * ENROLLMENT_RECLAIM_PROOF_REQUIRED — agents fall back per the /enroll
 * contract.
 */
async function assertEstReclaimProof(deviceId: string, declaredProof: unknown, challenge: string | null, csrPem: string): Promise<void> {
  const storedKey: any = await prisma.deviceResultKey.findFirst({ where: { deviceId } });
  if (!storedKey) return;
  const fail = (): never => {
    throw Object.assign(new Error('declared re-enroll requires proof of possession of the enrolled result key'), {
      status: 401, code: 'ENROLLMENT_RECLAIM_PROOF_REQUIRED',
    });
  };
  if (storedKey.revokedAt) fail();
  if (!challenge) fail();
  const ch = challenge as string; // guarded non-null immediately above
  let csrFp = '';
  try { csrFp = csrPublicKeyFingerprint(csrPem); } catch { fail(); }
  if (!verifyDeclaredReclaimProof({ challenge: ch, deviceId, csrKeyFingerprint: csrFp, publicKeyB64: String(storedKey.publicKeyB64), declaredProof })) fail();
}

function readDeviceId(req: any, body: any): string {
  return (
    (typeof body.deviceId === 'string' && body.deviceId.trim()) ||
    (typeof req.headers['x-vmr-device-id'] === 'string' && (req.headers['x-vmr-device-id'] as string).trim()) ||
    (typeof req.query.deviceId === 'string' && (req.query.deviceId as string).trim()) ||
    ''
  );
}

estRouter.post('/simpleenroll', asyncHandler(estIpGuard), asyncHandler(async (req: any, res: any) => {
  // Default-off: inert unless the operator configured mTLS material.
  if (!isMtlsEnabled()) {
    return res.status(503).json({
      error: 'mTLS EST enrollment is not configured: set MTLS_CA_PATH to a client-CA bundle to enable it',
      code: 'EST_DISABLED',
    });
  }
  try {
    // Token: JSON envelope field or Authorization Bearer (same secret/scope).
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as any;
    const h = (req.headers.authorization as string | undefined) || '';
    const token =
      (typeof body.enrollToken === 'string' && body.enrollToken) ||
      (h.startsWith('Bearer ') ? h.slice(7) : '');
    if (!token) return res.status(401).json({ error: 'Invalid or expired enrollToken', code: 'EST_UNAUTHORIZED' });
    let tokenTenant = 't_default';
    let tokenRole = '';
    let tokenChallenge: string | null = null;
    try {
      const verified = verifyEnrollToken(token);
      tokenTenant = verified.tenantId;
      tokenRole = verified.role || '';
      tokenChallenge = verified.challenge;
    } catch {
      return res.status(401).json({ error: 'Invalid or expired enrollToken', code: 'EST_UNAUTHORIZED' });
    }
    // Device id: JSON envelope, header, or query (agent sends the envelope).
    const deviceId = readDeviceId(req, body);
    if (!deviceId) return res.status(400).json({ error: 'deviceId required', code: 'EST_DEVICE_REQUIRED' });
    // CSR: JSON envelope or the raw pkcs10/PEM body.
    const csrInput =
      (typeof body.csr === 'string' && body.csr) || (typeof req.body === 'string' ? req.body : '');
    // Device must already be enrolled (EST binds/rotates, it does not create).
    if (!(await isDbAvailable())) {
      return res.status(503).json({ error: 'Database unavailable — retry shortly', code: 'DB_UNAVAILABLE' });
    }
    const dev: any = await prisma.device.findUnique({
      where: { id: deviceId },
      select: { id: true, tenantId: true, certFingerprint: true },
    });
    if (!dev) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
    try {
      await enforceEstTenantPin(dev, tokenTenant, tokenRole);
    } catch (e: any) {
      return res.status(e?.status || 403).json({ error: e?.message || 'tenant mismatch', code: e?.code || 'EST_TENANT_MISMATCH' });
    }
    let validated: ValidatedCsr;
    try {
      validated = validateEstCsr(csrInput, deviceId);
    } catch (e: any) {
      return res.status(e?.status || 400).json({ error: 'CSR rejected: ' + (e?.message || 'invalid'), code: e?.code || 'CSR_REJECTED' });
    }
    // Fingerprint binding: the caller proves the CURRENT pin (existing
    // pinning). NULL stored pins (dashboard-created) skip this — the valid
    // enroll-token above is their only proof, same as first enroll. AG-029: a
    // PENDING pin the server itself issued is accepted here too, and its
    // promotion is the acknowledgement this request carries.
    const stored = dev.certFingerprint ? String(dev.certFingerprint) : '';
    if (stored) {
      const presented = ((req.headers['x-vmr-cert-fingerprint'] as string) || '').trim();
      const bound = presented ? await estPinBinding(deviceId, stored, presented) : { ok: false, reason: 'no pin presented' };
      if (!bound.ok) {
        return res.status(401).json({ error: 'Invalid or missing client cert fingerprint', code: 'EST_FINGERPRINT_MISMATCH' });
      }
    }
    // R2-04: possession gate before any rotation (see assertEstReclaimProof).
    try {
      await assertEstReclaimProof(deviceId, body.declaredProof, tokenChallenge, validated.csrPem);
    } catch (e: any) {
      return res.status(e?.status || 401).json({ error: e?.message || 'declared re-enroll requires proof of possession of the enrolled result key', code: e?.code || 'ENROLLMENT_RECLAIM_PROOF_REQUIRED' });
    }
    // Issue the 1y device cert from the operator CA (same issuer as /enroll).
    let resultKey: { resultKeyId: string; resultKeyFingerprint: string } | null = null;
    try {
      resultKey = await estResultKeyFields(body, deviceId, dev.tenantId || tokenTenant, tokenChallenge);
    } catch (e: any) {
      return res.status(e?.status || 400).json({ error: e?.message || 'result key rejected', code: e?.code || 'RESULT_KEY_PROOF_INVALID' });
    }
    let issued: ReturnType<typeof issueDeviceCert> & { pinTransition: 'promoted' | 'pending' };
    try {
      issued = await issueAndRotateDeviceCert({
        deviceId,
        validated,
        deviceTenant: dev.tenantId || tokenTenant,
        auditAction: 'device.cert_issued',
        via: 'est-simpleenroll',
        credential: 'token',
        currentPin: dev.certFingerprint ? String(dev.certFingerprint) : null,
      });
    } catch (e: any) {
      return res.status(e?.status || 400).json({ error: e?.message || 'issuance failed', code: e?.code || 'EST_ISSUANCE_FAILED' });
    }
    return res.json({
      deviceId,
      deviceCert: issued.certPem,
      caChain: issued.caChainPem,
      certFingerprint: issued.fingerprintSha256,
      expiresAt: issued.expiresAt.toISOString(),
      tenantId: dev.tenantId,
      // AG-029: `pending` means the device row still pins the PREVIOUS
      // certificate and will until the agent presents this one. An operator
      // reading a 200 has to be able to tell the two apart.
      pinTransition: issued.pinTransition,
      ...enrollmentTrustFields(),
      // AG-003: public half only - never a result private key.
      ...(resultKey || {}),
    });
  } catch (e: any) {
    // Never crash on malformed input — worst case is a 400.
    return res.status(400).json({ error: 'CSR rejected: ' + String(e?.message || e).slice(0, 200), code: 'CSR_REJECTED' });
  }
}));

estRouter.post('/simplereenroll', asyncHandler(estIpGuard), asyncHandler(async (req: any, res: any) => {
  // Default-off: inert unless the operator configured mTLS material.
  if (!isMtlsEnabled()) {
    return res.status(503).json({
      error: 'mTLS EST renewal is not configured: set MTLS_CA_PATH to a client-CA bundle to enable it',
      code: 'EST_DISABLED',
    });
  }
  try {
    // Credential (enroll-token strongly preferred; bound device cert also
    // accepted): JSON envelope fields, or Authorization Bearer for the token.
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as any;
    const h = (req.headers.authorization as string | undefined) || '';
    const token =
      (typeof body.enrollToken === 'string' && body.enrollToken) ||
      (h.startsWith('Bearer ') ? h.slice(7) : '');
    const clientCert =
      (typeof body.clientCert === 'string' && body.clientCert.trim() && body.clientCert) || '';
    // Device id: JSON envelope, header, or query (agent sends the envelope).
    const deviceId = readDeviceId(req, body);
    if (!deviceId) return res.status(400).json({ error: 'deviceId required', code: 'EST_DEVICE_REQUIRED' });
    // CSR: JSON envelope or the raw pkcs10/PEM body.
    const csrInput =
      (typeof body.csr === 'string' && body.csr) || (typeof req.body === 'string' ? req.body : '');
    // Device must already be enrolled (renewal rotates, it does not create).
    if (!(await isDbAvailable())) {
      return res.status(503).json({ error: 'Database unavailable — retry shortly', code: 'DB_UNAVAILABLE' });
    }
    const dev: any = await prisma.device.findUnique({
      where: { id: deviceId },
      select: { id: true, tenantId: true, certFingerprint: true },
    });
    if (!dev) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
    let tokenTenant = 't_default';
    let tokenRole = '';
    let tokenChallenge: string | null = null;
    let credential: 'token' | 'cert' = 'token';
    // AG-029: the pin this request proved, which is the row's pin unless a
    // pending transition was promoted while verifying the credential.
    let effectivePin: string | null = dev.certFingerprint ? String(dev.certFingerprint) : null;
    if (token) {
      try {
        const verified = verifyEnrollToken(token);
        tokenTenant = verified.tenantId;
        tokenRole = verified.role || '';
        tokenChallenge = verified.challenge;
      } catch {
        return res.status(401).json({ error: 'Invalid or expired enrollToken', code: 'EST_UNAUTHORIZED' });
      }
      try {
        await enforceEstTenantPin(dev, tokenTenant, tokenRole);
      } catch (e: any) {
        return res.status(e?.status || 403).json({ error: e?.message || 'tenant mismatch', code: e?.code || 'EST_TENANT_MISMATCH' });
      }
    } else if (clientCert) {
      // Cert-bound renewal: the device proves itself with its currently
      // enrolled cert (same-device by construction — no token tenant to pin,
      // the credential IS the device row's pin). Verified against the CA +
      // pin equality inside; any failure is a 401.
      credential = 'cert';
      try {
        const verified = await verifyRenewalClientCertWithPendingPin(clientCert, dev.certFingerprint ? String(dev.certFingerprint) : '', deviceId);
        // AG-029: the pin this request actually proved possession of, which is
        // the row's pin UNLESS a pending transition was promoted just now. The
        // result-key challenge below is derived from it, so a device that
        // renewed with a pending certificate is not handed a challenge bound to
        // a pin the server has already retired.
        effectivePin = verified.fingerprintHex;
      } catch (e: any) {
        return res.status(401).json({ error: e?.message || 'invalid device certificate', code: e?.code || 'CERT_CREDENTIAL_INVALID' });
      }
    } else {
      return res.status(401).json({ error: 'Renewal credential required: enrollToken or bound clientCert', code: 'EST_UNAUTHORIZED' });
    }
    let validated: ValidatedCsr;
    try {
      validated = validateEstCsr(csrInput, deviceId);
    } catch (e: any) {
      return res.status(e?.status || 400).json({ error: 'CSR rejected: ' + (e?.message || 'invalid'), code: e?.code || 'CSR_REJECTED' });
    }
    // Token path keeps the simpleenroll pin binding (auth unchanged). The
    // cert path already proved the pin (fingerprint equality inside the
    // credential check) — no second header is required. AG-029: a PENDING pin
    // the server issued is accepted on the token path as well, and is promoted
    // by presenting it, so a device is never locked out by a rotation it
    // already completed on its own disk.
    if (credential === 'token') {
      const stored = dev.certFingerprint ? String(dev.certFingerprint) : '';
      if (stored) {
        const presented = ((req.headers['x-vmr-cert-fingerprint'] as string) || '').trim();
        const bound = presented ? await estPinBinding(deviceId, stored, presented) : { ok: false, reason: 'no pin presented' };
        if (!bound.ok) {
          return res.status(401).json({ error: 'Invalid or missing client cert fingerprint', code: 'EST_FINGERPRINT_MISMATCH' });
        }
      }
    }
    // R2-04: possession gate before any rotation (see assertEstReclaimProof).
    // Challenge mirrors the result-key challenge derivation below.
    try {
      await assertEstReclaimProof(deviceId, body.declaredProof, tokenChallenge || (credential === 'cert' ? estRotationResultKeyChallenge(effectivePin) : null), validated.csrPem);
    } catch (e: any) {
      return res.status(e?.status || 401).json({ error: e?.message || 'declared re-enroll requires proof of possession of the enrolled result key', code: e?.code || 'ENROLLMENT_RECLAIM_PROOF_REQUIRED' });
    }
    // AG-003: the same result-key step regular enrollment performs. The
    // challenge is the credential's own value - the token jti on the token path,
    // the pinned cert fingerprint on the cert path.
    const resultKeyChallenge = tokenChallenge || (credential === 'cert' ? estRotationResultKeyChallenge(effectivePin) : null);
    let resultKey: { resultKeyId: string; resultKeyFingerprint: string } | null = null;
    try {
      resultKey = await estResultKeyFields(body, deviceId, dev.tenantId || tokenTenant, resultKeyChallenge);
    } catch (e: any) {
      return res.status(e?.status || 400).json({ error: e?.message || 'result key rejected', code: e?.code || 'RESULT_KEY_PROOF_INVALID' });
    }
    // Issue the fresh 1y device cert. AG-029: for a device that already holds a
    // pin this opens a PENDING transition and leaves the enrolled pin and
    // certExpiry exactly as they were; the promotion happens when the agent
    // presents this certificate's fingerprint.
    let issued: ReturnType<typeof issueDeviceCert> & { pinTransition: 'promoted' | 'pending' };
    try {
      issued = await issueAndRotateDeviceCert({
        deviceId,
        validated,
        deviceTenant: dev.tenantId || tokenTenant,
        auditAction: 'device.cert_renewed',
        via: 'est-simplereenroll',
        credential,
        currentPin: effectivePin,
      });
    } catch (e: any) {
      return res.status(e?.status || 400).json({ error: e?.message || 'issuance failed', code: e?.code || 'EST_ISSUANCE_FAILED' });
    }
    return res.json({
      deviceId,
      deviceCert: issued.certPem,
      caChain: issued.caChainPem,
      certFingerprint: issued.fingerprintSha256,
      expiresAt: issued.expiresAt.toISOString(),
      tenantId: dev.tenantId,
      // AG-029: `pending` means the device row still pins the PREVIOUS
      // certificate until the agent presents this one.
      pinTransition: issued.pinTransition,
      ...enrollmentTrustFields(),
      // AG-003: public half only - never a result private key.
      ...(resultKey || {}),
    });
  } catch (e: any) {
    // Never crash on malformed input — worst case is a 400.
    return res.status(400).json({ error: 'CSR rejected: ' + String(e?.message || e).slice(0, 200), code: 'CSR_REJECTED' });
  }
}));
