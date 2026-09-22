import forge from 'node-forge';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import pino from 'pino';

const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

// Resolve relative to the compiled module (backend/dist/lib) so runtime state
// always lands in backend/data regardless of process.cwd(). In dev (tsx src/),
// this resolves to backend/src/lib -> climb one more to reach backend/.
function defaultBackendRoot(): string {
  // import.meta.url = .../backend/dist/lib/pki.js (built) or .../backend/src/lib/pki.ts (tsx)
  const here = path.dirname(decodeURIComponent(new URL(import.meta.url).pathname).replace(/^\/([A-Za-z]:)/, '$1'));
  // walk up until directory containing 'prisma' schema dir
  let dir = here;
  for (let i = 0; i < 6; i++) {
    if (fs.existsSync(path.join(dir, 'package.json')) && fs.existsSync(path.join(dir, 'prisma'))) return dir;
    dir = path.dirname(dir);
  }
  return process.cwd();
}

const CA_DIR = process.env.VMR_CA_DIR || path.join(defaultBackendRoot(), 'data', 'pki');
const CA_CERT_PATH = path.join(CA_DIR, 'ca.crt');
const CA_KEY_PATH = path.join(CA_DIR, 'ca.key');

export interface IssuedCert {
  certPem: string;
  caChainPem: string;
  serial: string;
  fingerprintSha256: string;
  expiresAt: Date;
}

let cachedCa: { cert: forge.pki.Certificate; key: any } | null = null;

/**
 * On-prem embedded CA (like step-ca, but in-process).
 * Generates and persists a self-signed CA on first use; signs device CSRs after that.
 * CN=<hostname>, O=VMR CA. 10y CA, 1y device certs.
 */
export function getOrCreateCa(): { cert: forge.pki.Certificate; key: forge.pki.PrivateKey } {
  if (cachedCa) return cachedCa;
  fs.mkdirSync(CA_DIR, { recursive: true });
  if (fs.existsSync(CA_CERT_PATH) && fs.existsSync(CA_KEY_PATH)) {
    const certPem = fs.readFileSync(CA_CERT_PATH, 'utf8');
    const keyPem = fs.readFileSync(CA_KEY_PATH, 'utf8');
    cachedCa = { cert: forge.pki.certificateFromPem(certPem), key: forge.pki.privateKeyFromPem(keyPem) };
    return cachedCa;
  }
  logger.info('[pki] generating new on-prem CA at ' + CA_DIR);
  const keys = forge.pki.rsa.generateKeyPair(2048);
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = crypto.randomBytes(8).toString('hex');
  cert.validity.notBefore = new Date();
  cert.validity.notAfter = new Date();
  cert.validity.notAfter.setFullYear(cert.validity.notAfter.getFullYear() + 10);
  const attrs = [{ name: 'commonName', value: 'VMR On-Prem CA' }, { name: 'organizationName', value: 'VMR' }];
  cert.setSubject(attrs);
  cert.setIssuer(attrs);
  cert.setExtensions([
    { name: 'basicConstraints', cA: true, critical: true },
    { name: 'keyUsage', keyCertSign: true, cRLSign: true, digitalSignature: true, critical: true },
  ]);
  cert.sign(keys.privateKey, forge.sha256.create());
  const certPem = forge.pki.certificateToPem(cert);
  const keyPem = forge.pki.privateKeyToPem(keys.privateKey);
  fs.writeFileSync(CA_CERT_PATH, certPem, { mode: 0o644 });
  fs.writeFileSync(CA_KEY_PATH, keyPem, { mode: 0o600 });
  cachedCa = { cert, key: keys.privateKey };
  logger.info({ serial: cert.serialNumber }, '[pki] CA created');
  return cachedCa;
}

export function caCertPem(): string {
  return forge.pki.certificateToPem(getOrCreateCa().cert);
}

/**
 * Validate + sign a device CSR. Returns real X.509 device cert (1y).
 * CSR CN becomes part of the cert subject; fingerprint is stored on Device for mTLS checks.
 */
export function issueDeviceCert(csrPem: string, deviceId: string): IssuedCert {
  const ca = getOrCreateCa();
  const csr = forge.pki.certificationRequestFromPem(csrPem);

  if (!csr.publicKey) {
    throw Object.assign(new Error('CSR missing public key'), { status: 400 });
  }
  // Verify CSR self-signature
  if (!csr.verify()) {
    throw Object.assign(new Error('CSR signature verification failed'), { status: 400 });
  }

  const cert = forge.pki.createCertificate();
  cert.publicKey = csr.publicKey;
  cert.serialNumber = crypto.randomBytes(8).toString('hex');
  cert.validity.notBefore = new Date();
  cert.validity.notAfter = new Date();
  cert.validity.notAfter.setFullYear(cert.validity.notAfter.getFullYear() + 1);
  const cn = (csr.subject.getField('commonName') as any)?.value || `device-${deviceId}`;
  cert.setSubject([
    { name: 'commonName', value: cn },
    { name: 'organizationName', value: 'VMR' },
    { name: 'organizationalUnitName', value: 'device' },
  ]);
  cert.setIssuer(ca.cert.subject.attributes);
  cert.setExtensions([
    { name: 'basicConstraints', cA: false, critical: true },
    { name: 'keyUsage', digitalSignature: true, keyEncipherment: true, critical: true },
    { name: 'extKeyUsage', clientAuth: true },
  ]);
  cert.sign(ca.key as any, forge.sha256.create());

  const certPem = forge.pki.certificateToPem(cert);
  const der = forge.asn1.toDer(forge.pki.certificateToAsn1(cert)).getBytes();
  const fingerprint = forge.md.sha256.create().update(der).digest().toHex();

  return {
    certPem,
    caChainPem: caCertPem(),
    serial: cert.serialNumber,
    fingerprintSha256: fingerprint,
    expiresAt: cert.validity.notAfter,
  };
}

// --- Ed25519 command signing (server holds keypair, agents pin pubkey) ---
const SIGN_KEY_PATH = path.join(CA_DIR, 'commands.ed25519.json');

export function getOrCreateSigningKey(): { publicKeyB64: string; privateKeyB64: string } {
  fs.mkdirSync(CA_DIR, { recursive: true });
  if (fs.existsSync(SIGN_KEY_PATH)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(SIGN_KEY_PATH, 'utf8'));
      if (parsed && typeof parsed.publicKeyB64 === 'string' && typeof parsed.privateKeyB64 === 'string') {
        return parsed;
      }
      logger.warn('[pki] signing key file malformed — regenerating Ed25519 keypair');
    } catch {
      logger.warn('[pki] signing key file corrupt — regenerating Ed25519 keypair');
    }
  }
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pub = publicKey.export({ format: 'jwk' }) as any;
  const priv = privateKey.export({ format: 'jwk' }) as any;
  const j = { publicKeyB64: pub.x, privateKeyB64: priv.d };
  fs.writeFileSync(SIGN_KEY_PATH, JSON.stringify(j), { mode: 0o600 });
  return j;
}

/** Sign command payload hash. Format: ed25519:<sig-b64url> */
export function signCommand(payloadHash: string): string {
  const { publicKeyB64, privateKeyB64 } = getOrCreateSigningKey();
  // Ed25519 JWK requires BOTH x (public) and d (private)
  const jwk = { kty: 'OKP', crv: 'Ed25519', x: publicKeyB64, d: privateKeyB64 } as any;
  const key = crypto.createPrivateKey({ key: jwk, format: 'jwk' });
  const sig = crypto.sign(null, Buffer.from(payloadHash, 'utf8'), key);
  return 'ed25519:' + sig.toString('base64url');
}

export function verifyCommandSig(payloadHash: string, sig: string): boolean {
  try {
    if (!sig.startsWith('ed25519:')) return false;
    const { publicKeyB64 } = getOrCreateSigningKey();
    const jwk = { kty: 'OKP', crv: 'Ed25519', x: publicKeyB64 } as any;
    const key = crypto.createPublicKey({ key: jwk, format: 'jwk' });
    const sigBytes = Buffer.from(sig.slice(8), 'base64url');
    return crypto.verify(null, Buffer.from(payloadHash, 'utf8'), key, sigBytes);
  } catch {
    return false;
  }
}

export function serverPublicKeyB64(): string {
  return getOrCreateSigningKey().publicKeyB64;
}

/** Verify peer certificate pin matches expected hex sha256 of leaf Raw ( DER ) — hardened mTLS pin.
 * P3: constant-time compare (the old toLowerCase()=== leaked prefix timing,
 * low-exploitability at 64-hex entropy but free to close). */
export function verifyPin(rawDer: Buffer, expectedPin: string): boolean {
  const pin = crypto.createHash('sha256').update(rawDer).digest('hex');
  const a = Buffer.from(pin.toLowerCase(), 'utf8');
  const b = Buffer.from(String(expectedPin || '').toLowerCase(), 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

/** Colon/case-blind fingerprint equality for device pins (Node gives
 *  AA:BB:.., EST stores aabb..). Normalizes both sides, then compares in
 *  constant time. Used by the device-identity gate (main.ts). */
export function fingerprintsEqual(a: unknown, b: unknown): boolean {
  const norm = (s: unknown) => String(s || '').replace(/:/g, '').toLowerCase();
  const x = Buffer.from(norm(a), 'utf8');
  const y = Buffer.from(norm(b), 'utf8');
  if (!x.length || x.length !== y.length) return false;
  return crypto.timingSafeEqual(x, y);
}

/** Revoke a device cert (append serial to CRL file; heartbeat/enroll can check).
 *  Serial 0 padding: device certs are issued with serials that node-forge stores
 *  as positive integers (no leading zero byte) — normalizes both forms so the
 *  CRL lookup can't be bypassed by representation differences. */
const CRL_PATH = path.join(CA_DIR, 'crl.json');
// In-memory CRL cache: avoids a sync readFileSync per request (heartbeat /
// verify-cert / gate hot path). Refreshes when the file mtime changes OR the
// 60s TTL expires, whichever comes first. Test hook __resetCrlCacheForTests
// clears it.
let crlCache: { list: string[]; mtimeMs: number; at: number } | null = null;
const CRL_TTL_MS = 60_000;
// Failed-read window: a transient read failure must not extend into
// minute-long revocation blindness (a revoked serial would verify clean).
// Past this window the read is retried; meanwhile last-known-good keeps
// serving (revoked stays revoked through a read outage).
const CRL_FAIL_TTL_MS = 5_000;
export function __resetCrlCacheForTests(): void { crlCache = null; }
function readCrlCached(): string[] {
  try {
    const st = fs.statSync(CRL_PATH);
    const now = Date.now();
    if (crlCache && crlCache.mtimeMs === st.mtimeMs && (now - crlCache.at) < CRL_TTL_MS) return crlCache.list;
    const list: string[] = JSON.parse(fs.readFileSync(CRL_PATH, 'utf8'));
    crlCache = { list: Array.isArray(list) ? list : [], mtimeMs: st.mtimeMs, at: now };
    return crlCache.list;
  } catch {
    // Missing/unreadable CRL: serve last-known-good (revocations survive
    // read outages; a fresh install with no file is correctly empty).
    // Short window only — then the read is retried instead of going blind
    // for the full TTL. Callers fail closed on identity separately.
    const prev = crlCache;
    if (prev && (Date.now() - prev.at) < CRL_FAIL_TTL_MS) return prev.list;
    crlCache = { list: prev?.list ?? [], mtimeMs: prev?.mtimeMs ?? 0, at: Date.now() };
    return crlCache.list;
  }
}
export function revokeDeviceCert(serial: string): void {
  const norm = (s: string) => s.replace(/^0+/, '').toLowerCase();
  let crl: string[] = [];
  try { crl = JSON.parse(fs.readFileSync(CRL_PATH, 'utf8')); } catch {}
  if (!crl.some((s) => norm(s) === norm(serial))) crl.push(serial);
  fs.writeFileSync(CRL_PATH, JSON.stringify(crl, null, 2));
  crlCache = null; // invalidate so the next isRevoked sees the revocation
}

export function isRevoked(serial: string): boolean {
  const norm = (s: string) => s.replace(/^0+/, '').toLowerCase();
  try {
    const crl = readCrlCached();
    const target = norm(serial);
    return crl.some((s) => norm(String(s)) === target);
  } catch { return false; }
}
