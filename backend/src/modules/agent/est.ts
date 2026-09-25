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
 * row's pin were ever attacker-set (locked by est-renew.test.ts).
 *
 * Gating: mounted but inert unless mTLS material is configured — without
 * MTLS_CA_PATH the routes answer 503 (default-off preserved, never crash).
 * The global /api/v1 gate (main.ts agentPath) lets /agent/* through
 * pre-auth; these routes enforce their credential themselves, exactly like
 * /enroll.
 *
 * CSR strictness (plan Task 2 Step 3, shared by both routes):
 *   - parseable PKCS#10 (PEM or base64-DER) with a valid self-signature
 *   - RSA >= 2048 bits. Non-RSA keys (incl. ECDSA) are rejected: the server
 *     CA library (vendored node-forge, RSA-only — no EC OIDs) cannot
 *     represent EC keys, and the sole CSR producer (the Go agent) generates
 *     RSA-2048. One named branch to extend when the CA library gains EC.
 *   - subject CN must equal the enrolling device id; empty subjects and
 *     wildcards are rejected.
 *
 * Binding with NO new DB columns: the request must carry the device's
 * currently-pinned X-VMR-Cert-Fingerprint (the existing pinning), and on
 * success the device row's certFingerprint (+ agent certExpiry) is REPLACED
 * with the newly issued cert — the old pin dies at rotation. Devices with a
 * NULL stored pin (dashboard-created) rely on the enroll-token alone.
 * Unknown device ids -> 404 (Task-1 gate contract).
 *
 * Audit: simpleenroll emits `device.cert_issued`; simplereenroll emits the
 * distinct `device.cert_renewed` (with the credential used: token|cert).
 */
import { Router } from 'express';
import express from 'express';
import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import forge from 'node-forge';
import { getEnrollSecret } from '../../lib/vault.js';
import { isMtlsEnabled } from '../../lib/mtls.js';
import { issueDeviceCert, getOrCreateCa, serverPublicKeyB64, serverKeyId, serverKeyFingerprint } from '../../lib/pki.js';
import { registerDeviceResultKey } from '../../lib/command-store.js';
import { enrollmentResultKeyChallenge, rotationResultKeyChallenge, verifyEnrollmentResultKeyProof } from '../../lib/result-proof.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { getIpKey } from '../../middleware/rateLimit.js';
import { getEnrollLimiter } from '../auth/routes.js';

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
 * Strict CSR validation (pure over the PEM — unit-testable without a CA).
 * Throws an Error with .status=400 and a machine-readable .code.
 * Shared by simpleenroll AND simplereenroll (single validation chain).
 */
export function validateEstCsr(csrInput: string, deviceId: string): ValidatedCsr {
  const fail = (code: string, msg: string): never => {
    throw Object.assign(new Error(msg), { status: 400, code });
  };
  if (!csrInput || typeof csrInput !== 'string' || !csrInput.trim()) {
    fail('CSR_MISSING', 'csr (PKCS#10) required');
  }
  const raw = csrInput.trim();
  // Accept PEM or bare base64-DER (RFC 7030 wire form).
  let csrPem = raw;
  if (!raw.includes('BEGIN CERTIFICATE REQUEST') && !raw.includes('BEGIN NEW CERTIFICATE REQUEST')) {
    let der: Buffer;
    try {
      der = Buffer.from(raw.replace(/\s+/g, ''), 'base64');
    } catch {
      fail('CSR_UNPARSEABLE', 'csr is neither PEM nor base64-DER PKCS#10');
    }
    if (der!.length < 64 || der![0] !== 0x30) fail('CSR_UNPARSEABLE', 'csr is neither PEM nor base64-DER PKCS#10');
    const b64 = der!.toString('base64');
    const wrapped = (b64.match(/.{1,64}/g) || []).join('\n');
    csrPem = `-----BEGIN CERTIFICATE REQUEST-----\n${wrapped}\n-----END CERTIFICATE REQUEST-----\n`;
  }
  let csr: forge.pki.CertificateSigningRequest;
  try {
    csr = forge.pki.certificationRequestFromPem(csrPem);
  } catch {
    fail('CSR_UNPARSEABLE', 'csr is not a parseable PKCS#10 request');
  }
  if (!csr!.publicKey) fail('CSR_NO_PUBLIC_KEY', 'CSR carries no public key');
  try {
    if (!csr!.verify()) fail('CSR_BAD_SIGNATURE', 'CSR self-signature verification failed');
  } catch (e: any) {
    if (e?.status === 400) throw e;
    fail('CSR_BAD_SIGNATURE', 'CSR self-signature verification failed');
  }
  // Key strength: RSA >= 2048. The vendored CA lib is RSA-only, so non-RSA
  // keys (incl. ECDSA P-256+) cannot be issued — reject explicitly rather
  // than failing later inside issuance. Single branch to extend for EC.
  const pub: any = csr!.publicKey;
  if (!pub.n || !pub.e || typeof pub.n.bitLength !== 'function') {
    fail('CSR_KEY_UNSUPPORTED', 'only RSA keys are supported (ECDSA issuance needs an EC-capable CA library)');
  }
  let bits = 0;
  try {
    bits = pub.n.bitLength();
  } catch {
    fail('CSR_UNPARSEABLE', 'CSR public key unreadable');
  }
  if (!Number.isFinite(bits) || bits < 2048) {
    fail('CSR_WEAK_KEY', `RSA key too weak: ${bits} bits (minimum 2048)`);
  }
  // Subject binding: CN must equal the enrolling device id exactly.
  // (forge matches getField on the shortName — 'CN', not 'commonName';
  // probe both so non-forge producers are not misread.)
  const cnField = (csr!.subject.getField('CN' as any) as any) || (csr!.subject.getField('commonName' as any) as any);
  const cn = cnField?.value;
  if (typeof cn !== 'string' || !cn.trim()) fail('CSR_SUBJECT_EMPTY', 'CSR subject CN is required');
  if (cn.includes('*')) fail('CSR_SUBJECT_WILDCARD', 'wildcard subjects are not permitted');
  if (cn !== deviceId) fail('CSR_SUBJECT_MISMATCH', 'CSR subject CN must equal the enrolling device id');
  return { csrPem, commonName: cn, keyBits: bits };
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
 * Shared issuance tail (both EST routes): sign the validated CSR (1y device
 * cert), rotate the device row's certFingerprint + agent certExpiry in place
 * (no new columns), and emit the issuance audit event.
 * Throws {status:400, code:'EST_ISSUANCE_FAILED'} / {status:503, code:'DB_UNAVAILABLE'}.
 */
export async function issueAndRotateDeviceCert(opts: {
  deviceId: string;
  validated: ValidatedCsr;
  deviceTenant: string;
  auditAction: 'device.cert_issued' | 'device.cert_renewed';
  via: string;
  credential: 'token' | 'cert';
}): Promise<ReturnType<typeof issueDeviceCert>> {
  let issued: ReturnType<typeof issueDeviceCert>;
  try {
    issued = issueDeviceCert(opts.validated.csrPem, opts.deviceId);
  } catch (e: any) {
    throw Object.assign(new Error('CSR rejected: ' + (e?.message || 'issuance failed')), {
      status: 400,
      code: 'EST_ISSUANCE_FAILED',
    });
  }
  try {
    await prisma.device.update({
      where: { id: opts.deviceId },
      data: { certFingerprint: issued.fingerprintSha256 },
    });
    await (prisma as any).agent.upsert({
      where: { deviceId: opts.deviceId },
      update: { certExpiry: issued.expiresAt },
      create: { deviceId: opts.deviceId, version: '0.1.0', status: 'active', lastHeartbeat: new Date(), certExpiry: issued.expiresAt },
    });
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
      },
    });
  } catch {}
  return issued!;
}

function readDeviceId(req: any, body: any): string {
  return (
    (typeof body.deviceId === 'string' && body.deviceId.trim()) ||
    (typeof req.headers['x-vmr-device-id'] === 'string' && (req.headers['x-vmr-device-id'] as string).trim()) ||
    (typeof req.query.deviceId === 'string' && (req.query.deviceId as string).trim()) ||
    ''
  );
}

estRouter.post('/simpleenroll', estIpGuard, async (req: any, res: any) => {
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
    // enroll-token above is their only proof, same as first enroll.
    const stored = dev.certFingerprint ? String(dev.certFingerprint) : '';
    if (stored) {
      const presented = ((req.headers['x-vmr-cert-fingerprint'] as string) || '').trim();
      if (!presented || presented.toLowerCase() !== stored.toLowerCase()) {
        return res.status(401).json({ error: 'Invalid or missing client cert fingerprint', code: 'EST_FINGERPRINT_MISMATCH' });
      }
    }
    // Issue the 1y device cert from the operator CA (same issuer as /enroll).
    let resultKey: { resultKeyId: string; resultKeyFingerprint: string } | null = null;
    try {
      resultKey = await estResultKeyFields(body, deviceId, dev.tenantId || tokenTenant, tokenChallenge);
    } catch (e: any) {
      return res.status(e?.status || 400).json({ error: e?.message || 'result key rejected', code: e?.code || 'RESULT_KEY_PROOF_INVALID' });
    }
    let issued: ReturnType<typeof issueDeviceCert>;
    try {
      issued = await issueAndRotateDeviceCert({
        deviceId,
        validated,
        deviceTenant: dev.tenantId || tokenTenant,
        auditAction: 'device.cert_issued',
        via: 'est-simpleenroll',
        credential: 'token',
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
      ...enrollmentTrustFields(),
      // AG-003: public half only - never a result private key.
      ...(resultKey || {}),
    });
  } catch (e: any) {
    // Never crash on malformed input — worst case is a 400.
    return res.status(400).json({ error: 'CSR rejected: ' + String(e?.message || e).slice(0, 200), code: 'CSR_REJECTED' });
  }
});

estRouter.post('/simplereenroll', estIpGuard, async (req: any, res: any) => {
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
        verifyRenewalClientCert(clientCert, dev.certFingerprint ? String(dev.certFingerprint) : '');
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
    // credential check) — no second header is required.
    if (credential === 'token') {
      const stored = dev.certFingerprint ? String(dev.certFingerprint) : '';
      if (stored) {
        const presented = ((req.headers['x-vmr-cert-fingerprint'] as string) || '').trim();
        if (!presented || presented.toLowerCase() !== stored.toLowerCase()) {
          return res.status(401).json({ error: 'Invalid or missing client cert fingerprint', code: 'EST_FINGERPRINT_MISMATCH' });
        }
      }
    }
    // AG-003: the same result-key step regular enrollment performs. The
    // challenge is the credential's own value - the token jti on the token path,
    // the pinned cert fingerprint on the cert path.
    const resultKeyChallenge = tokenChallenge || (credential === 'cert' ? estRotationResultKeyChallenge(dev.certFingerprint) : null);
    let resultKey: { resultKeyId: string; resultKeyFingerprint: string } | null = null;
    try {
      resultKey = await estResultKeyFields(body, deviceId, dev.tenantId || tokenTenant, resultKeyChallenge);
    } catch (e: any) {
      return res.status(e?.status || 400).json({ error: e?.message || 'result key rejected', code: e?.code || 'RESULT_KEY_PROOF_INVALID' });
    }
    // Issue the fresh 1y device cert and rotate fingerprint+expiry in place.
    let issued: ReturnType<typeof issueDeviceCert>;
    try {
      issued = await issueAndRotateDeviceCert({
        deviceId,
        validated,
        deviceTenant: dev.tenantId || tokenTenant,
        auditAction: 'device.cert_renewed',
        via: 'est-simplereenroll',
        credential,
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
      ...enrollmentTrustFields(),
      // AG-003: public half only - never a result private key.
      ...(resultKey || {}),
    });
  } catch (e: any) {
    // Never crash on malformed input — worst case is a 400.
    return res.status(400).json({ error: 'CSR rejected: ' + String(e?.message || e).slice(0, 200), code: 'CSR_REJECTED' });
  }
});
