/**
 * Task 2 (mTLS rollout) — EST RFC 7030 `simpleenroll` (migration-mode).
 *
 * POST /api/v1/agent/est/simpleenroll — PKCS#10 in, device cert (PEM) out.
 *
 * Auth: the SAME enroll-token contract as /enroll (auth/routes.ts
 * enrollDevice): HS256 JWT verified with the enroll secret, scope=enroll.
 * Invalid/expired/wrong-scope token -> 401. No second token scheme.
 *
 * Gating: mounted but inert unless mTLS material is configured — without
 * MTLS_CA_PATH the route answers 503 (default-off preserved, never crashes).
 * The global /api/v1 gate (main.ts agentPath) lets /agent/* through
 * pre-auth; this route enforces the token itself, exactly like /enroll.
 *
 * CSR strictness (plan Task 2 Step 3):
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
 */
import { Router } from 'express';
import express from 'express';
import jwt from 'jsonwebtoken';
import forge from 'node-forge';
import { getEnrollSecret } from '../../lib/vault.js';
import { isMtlsEnabled } from '../../lib/mtls.js';
import { issueDeviceCert } from '../../lib/pki.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { getIpKey } from '../../middleware/rateLimit.js';
import { getEnrollLimiter } from '../auth/routes.js';

export const estRouter = Router();

// RFC 7030 posts the CSR as application/pkcs10 (base64 DER); also accept a
// PEM body. The JSON envelope {enrollToken, deviceId, csr} rides the global
// express.json parser; this only handles the raw-CSR content types.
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
function verifyEnrollToken(token: string): { tenantId: string; role?: string } {
  const payload: any = jwt.verify(token, getEnrollSecret(), { algorithms: ['HS256'] });
  if (payload.scope !== 'enroll') throw Object.assign(new Error('Invalid enroll token scope'), { status: 401 });
  return {
    tenantId: payload.tenantId || 't_default',
    ...(typeof payload.role === 'string' && payload.role ? { role: payload.role } : {}),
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
    try {
      const verified = verifyEnrollToken(token);
      tokenTenant = verified.tenantId;
      tokenRole = verified.role || '';
    } catch {
      return res.status(401).json({ error: 'Invalid or expired enrollToken', code: 'EST_UNAUTHORIZED' });
    }
    // Device id: JSON envelope, header, or query (agent sends the envelope).
    const deviceId =
      (typeof body.deviceId === 'string' && body.deviceId.trim()) ||
      (typeof req.headers['x-vmr-device-id'] === 'string' && (req.headers['x-vmr-device-id'] as string).trim()) ||
      (typeof req.query.deviceId === 'string' && (req.query.deviceId as string).trim()) ||
      '';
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
    // Tenant pinning (HOLD fix): the enroll token is tenant-scoped — it may
    // only rotate a device in its own tenant. Resolve the raw token tenant
    // exactly like /enroll (t_default -> platform `default` tenant; any other
    // id must already exist), then 403 on mismatch BEFORE any CSR validation
    // / fingerprint comparison / issuance, so a tenant-A token can neither
    // take over nor pin-DoS a tenant-B device. Sibling-guard parity
    // (remediation assertTaskInTenant): SuperAdmin bypasses.
    if (tokenRole !== 'SuperAdmin') {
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
      if (String(dev.tenantId) !== String(tokenTenantId)) {
        return res.status(403).json({ error: 'Enroll token tenant does not match device tenant', code: 'EST_TENANT_MISMATCH' });
      }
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
    let issued: ReturnType<typeof issueDeviceCert>;
    try {
      issued = issueDeviceCert(validated.csrPem, deviceId);
    } catch (e: any) {
      return res.status(400).json({ error: 'CSR rejected: ' + (e?.message || 'issuance failed'), code: 'EST_ISSUANCE_FAILED' });
    }
    // No-column binding: rotate the pinned fingerprint + expiry in place.
    try {
      await prisma.device.update({
        where: { id: deviceId },
        data: { certFingerprint: issued.fingerprintSha256 },
      });
      await (prisma as any).agent.upsert({
        where: { deviceId },
        update: { certExpiry: issued.expiresAt },
        create: { deviceId, version: '0.1.0', status: 'active', lastHeartbeat: new Date(), certExpiry: issued.expiresAt },
      });
    } catch (e: any) {
      return res.status(503).json({ error: 'Database unavailable — retry shortly', code: 'DB_UNAVAILABLE' });
    }
    try {
      const { appendAudit } = await import('../audit/routes.js');
      await appendAudit({
        action: 'device.cert_issued',
        targetType: 'device',
        targetId: deviceId,
        tenantId: dev.tenantId || tokenTenant,
        afterJson: { certSerial: issued.serial, fingerprint: issued.fingerprintSha256, cn: validated.commonName, keyBits: validated.keyBits, via: 'est-simpleenroll' },
      });
    } catch {}
    return res.json({
      deviceId,
      deviceCert: issued.certPem,
      caChain: issued.caChainPem,
      certFingerprint: issued.fingerprintSha256,
      expiresAt: issued.expiresAt.toISOString(),
      tenantId: dev.tenantId,
    });
  } catch (e: any) {
    // Never crash on malformed input — worst case is a 400.
    return res.status(400).json({ error: 'CSR rejected: ' + String(e?.message || e).slice(0, 200), code: 'CSR_REJECTED' });
  }
});
