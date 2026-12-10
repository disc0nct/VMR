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

const DEFAULT_CA_DIR = path.join(defaultBackendRoot(), 'data', 'pki');
const CA_CERT_FILE = 'ca.crt';
const CA_KEY_FILE = 'ca.key';
const COMMAND_KEY_FILE = 'commands.ed25519.json';
export const AUDIT_CHECKPOINT_KEYRING_FILE = 'audit-checkpoint.ed25519.json';

export interface IssuedCert {
  certPem: string;
  caChainPem: string;
  serial: string;
  fingerprintSha256: string;
  expiresAt: Date;
}

export type TrustMaterialErrorCode =
  | 'TRUST_MATERIAL_MISSING'
  | 'TRUST_MATERIAL_MALFORMED'
  | 'TRUST_MATERIAL_UNSUPPORTED';

export class TrustMaterialError extends Error {
  readonly code: TrustMaterialErrorCode;
  constructor(code: TrustMaterialErrorCode, message: string) {
    super(`${code}: ${message}`);
    this.name = 'TrustMaterialError';
    this.code = code;
  }
}

function trustDir(): string {
  return process.env.VMR_CA_DIR?.trim() || DEFAULT_CA_DIR;
}

function trustPaths(dir: string) {
  const root = path.resolve(dir);
  return {
    dir: root,
    caCert: path.join(root, CA_CERT_FILE),
    caKey: path.join(root, CA_KEY_FILE),
    command: path.join(root, COMMAND_KEY_FILE),
    auditCheckpoint: path.join(root, AUDIT_CHECKPOINT_KEYRING_FILE),
  };
}

/**
 * A DER INTEGER is two's-complement: a serial whose top bit is set encodes as
 * a NEGATIVE number. node-forge and most TLS stacks accept that, but strict
 * parsers (Go's x509) reject the whole certificate with "negative serial
 * number" — which silently disabled CA-pin derivation on enrolled agents.
 * Random 8 bytes hit the sign bit half the time. Keep 63 bits of entropy and
 * force the value positive and non-zero (zero is invalid for a CA serial).
 */
export function positiveSerialHex(random: (size: number) => Buffer = crypto.randomBytes): string {
  const bytes = Buffer.from(random(8));
  bytes[0] &= 0x7f;
  if (bytes[0] === 0) bytes[0] = 0x01;
  return bytes.toString('hex');
}

function isProduction(): boolean {
  return process.env.NODE_ENV === 'production';
}

function readTrustFile(file: string, code: TrustMaterialErrorCode): string {
  try {
    return fs.readFileSync(file, 'utf8');
  } catch {
    throw new TrustMaterialError(code, `unable to read ${path.basename(file)}`);
  }
}

function parseCaMaterial(paths: ReturnType<typeof trustPaths>): { cert: forge.pki.Certificate; key: any; certPem: string; keyPem: string } {
  const certPem = readTrustFile(paths.caCert, 'TRUST_MATERIAL_MISSING');
  const keyPem = readTrustFile(paths.caKey, 'TRUST_MATERIAL_MISSING');
  try {
    const cert = forge.pki.certificateFromPem(certPem);
    const key = forge.pki.privateKeyFromPem(keyPem);
    const certPublic: any = cert.publicKey;
    if (!certPublic?.n || !key?.n || certPublic.n.compareTo(key.n) !== 0) {
      throw new Error('CA certificate and private key do not match');
    }
    return { cert, key, certPem, keyPem };
  } catch (e: any) {
    throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', `invalid CA material: ${String(e?.message || e).slice(0, 120)}`);
  }
}

export interface CommandKeyRecord {
  version: number;
  keyId: string;
  publicKeyB64: string;
  privateKeyB64: string;
  keyFingerprint: string;
}

export interface TrustMaterial {
  dir: string;
  caCertPem: string;
  caKeyPem: string;
  ca: { cert: forge.pki.Certificate; key: any };
  commandKey: CommandKeyRecord;
  /** Public aliases used by the bootstrap/artifact boundary. */
  publicKeyB64: string;
  privateKeyB64: string;
  keyId: string;
  keyFingerprint: string;
}

function decodeBase64Url(value: unknown, expectedLength: number): Buffer | null {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) return null;
  try {
    const bytes = Buffer.from(value, 'base64url');
    return bytes.length === expectedLength ? bytes : null;
  } catch {
    return null;
  }
}

interface ParsedCommandRecord {
  record: CommandKeyRecord;
  /** True when the on-disk record carried no `version` (the pre-v1 file). */
  legacy: boolean;
}

/**
 * Validate a command-key record and normalize it to v1.
 *
 * A record with no `version` is the pre-v1 deployment file. It is accepted only
 * when the full validation below passes: 32-byte Ed25519 halves, a real
 * keypair round-trip, matching public/private halves, and a declared
 * fingerprint (if any) equal to the derived one. Acceptance never means trust
 * in weaker material — it means an already-installed key can be carried
 * forward, so already-enrolled agents keep verifying after the upgrade.
 */
function commandKeyFromRecord(record: any): ParsedCommandRecord {
  const version = record?.version;
  const legacy = version === undefined;
  if (version !== 1 && !legacy) {
    throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', `unsupported command key record version: ${JSON.stringify(version)?.slice(0, 32)}`);
  }
  const publicKeyB64 = record?.publicKeyB64 ?? record?.x;
  const privateKeyB64 = record?.privateKeyB64 ?? record?.d;
  const publicBytes = decodeBase64Url(publicKeyB64, 32);
  const privateBytes = decodeBase64Url(privateKeyB64, 32);
  if (!publicBytes || !privateBytes) throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', 'command key is not a 32-byte Ed25519 JWK');
  const keyId = typeof record?.keyId === 'string' ? record.keyId.trim() : '';
  if (keyId && !/^[A-Za-z0-9._-]{1,64}$/.test(keyId)) throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', 'command key id is invalid');
  let derived: string;
  try {
    const privateKey = crypto.createPrivateKey({ key: { kty: 'OKP', crv: 'Ed25519', x: publicKeyB64, d: privateKeyB64 } as any, format: 'jwk' });
    const jwk: any = crypto.createPublicKey(privateKey).export({ format: 'jwk' });
    derived = jwk.x;
  } catch {
    throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', 'command key is not a valid Ed25519 keypair');
  }
  if (derived !== publicKeyB64) throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', 'command public/private halves do not match');
  const keyFingerprint = crypto.createHash('sha256').update(publicBytes).digest('hex');
  if (record?.keyFingerprint && String(record.keyFingerprint).toLowerCase() !== keyFingerprint) {
    throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', 'command key fingerprint does not match');
  }
  return {
    legacy,
    record: {
      version: 1,
      keyId: keyId || keyFingerprint.slice(0, 16),
      publicKeyB64: String(publicKeyB64),
      privateKeyB64: String(privateKeyB64),
      keyFingerprint,
    },
  };
}

/**
 * AG-003: the one Ed25519 public-half validator.
 *
 * Two trust directions now exist and they must agree on what a public key IS:
 * the server's own command key (this file) and the DEVICE-held result key
 * (lib/result-proof.ts). Both are 32-byte Ed25519 JWK `x` values in base64url,
 * and both are fingerprinted as sha256 over the DECODED bytes - not over the
 * base64 text, which has more than one legal encoding per key.
 *
 * Only the PUBLIC half ever crosses this boundary. A private key has no
 * validator here by design: the server has no use for a device result private
 * key and must never be a channel for one.
 */
export function ed25519PublicKeyBytes(value: unknown, what = 'ed25519 public key'): Buffer {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(value)) {
    throw new TypeError(`${what} is not a 32-byte Ed25519 public key`);
  }
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.length !== 32) throw new TypeError(`${what} is not a 32-byte Ed25519 public key`);
  return bytes;
}

/** Lowercase sha256 hex over raw public-key bytes. One derivation, both key kinds. */
export function keyFingerprintHex(publicKeyBytes: Buffer): string {
  if (!Buffer.isBuffer(publicKeyBytes) || publicKeyBytes.length !== 32) {
    throw new TypeError('key fingerprint requires a 32-byte Ed25519 public key');
  }
  return crypto.createHash('sha256').update(publicKeyBytes).digest('hex');
}

function parseCommandRecord(paths: ReturnType<typeof trustPaths>): CommandKeyRecord {
  const raw = readTrustFile(paths.command, 'TRUST_MATERIAL_MISSING');
  let parsed: any;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', 'command key record is not valid JSON');
  }
  const { record, legacy } = commandKeyFromRecord(parsed);
  if (legacy) upgradeLegacyCommandRecord(paths, record);
  return record;
}

/**
 * One-time, forward-only v0 -> v1 upgrade of the command-key file.
 *
 * This is reached only after `commandKeyFromRecord` has already validated the
 * legacy record, so the write below is a metadata upgrade and never a key
 * change: `publicKeyB64` / `privateKeyB64` are the exact strings that were just
 * validated, so every already-enrolled agent keeps verifying.
 *
 * A write failure is deliberately NOT fatal. The material on disk is valid and
 * usable; only the `version` field is missing. Refusing to boot here would
 * re-create exactly the upgrade crash-loop this migration exists to remove, for
 * a purely cosmetic field, so the condition is logged loudly instead.
 */
function upgradeLegacyCommandRecord(paths: ReturnType<typeof trustPaths>, record: CommandKeyRecord): void {
  try {
    writeTrustAtomic(paths.command, JSON.stringify(record, null, 2) + '\n', 0o600);
    logger.warn({ keyId: record.keyId, keyFingerprint: record.keyFingerprint }, '[pki] upgraded legacy command key record to version 1');
  } catch (error: any) {
    logger.warn({ err: String(error?.message || error), commandKey: paths.command }, '[pki] could not persist the v1 command key upgrade; continuing with the validated legacy record');
  }
}

/**
 * Read the command-key file exactly as stored, with no validation and no
 * upgrade. Used by operators and tests to inspect on-disk state.
 */
export function commandKeyRecordOnDisk(dir: string): Record<string, unknown> | null {
  const file = trustPaths(dir).command;
  if (!fs.existsSync(file)) return null;
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
}

/** Atomic, same-directory replacement used for every trust file write. */
function writeTrustAtomic(file: string, data: string, mode: number): void {
  const dir = path.dirname(file);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = `${file}.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
  let fd: number | undefined;
  try {
    fd = fs.openSync(tmp, 'w', mode);
    fs.writeFileSync(fd, data, 'utf8');
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.chmodSync(tmp, mode);
    fs.renameSync(tmp, file);
    try {
      const dirFd = fs.openSync(dir, 'r');
      fs.fsyncSync(dirFd);
      fs.closeSync(dirFd);
    } catch {}
  } catch (e) {
    if (fd !== undefined) { try { fs.closeSync(fd); } catch {} }
    try { fs.rmSync(tmp, { force: true }); } catch {}
    throw e;
  }
}

let injectedTrust: { commandKey?: CommandKeyRecord; caCertPem?: string; caKeyPem?: string } | null = null;
const caCache = new Map<string, { cert: forge.pki.Certificate; key: any }>();

function trustOverrideIsTestable(): boolean {
  // Both conditions matter: a production process must not inherit a Vitest
  // marker from its environment and then reach an injection seam.
  return process.env.NODE_ENV === 'test' && process.env.VITEST === 'true';
}

/**
 * Explicit test-only trust injection. It is deliberately not reachable from a
 * production route: both the setter and the consumer refuse non-test runtimes.
 */
export function __setTrustMaterialForTests(value: { commandKey?: Partial<CommandKeyRecord>; caCertPem?: string; caKeyPem?: string } | null): void {
  if (!trustOverrideIsTestable()) throw new Error('__setTrustMaterialForTests is test-only');
  if (!value) {
    injectedTrust = null;
    caCache.clear();
    return;
  }
  const commandKey = value.commandKey ? commandKeyFromRecord({ version: 1, keyId: value.commandKey.keyId, publicKeyB64: value.commandKey.publicKeyB64, privateKeyB64: value.commandKey.privateKeyB64, keyFingerprint: value.commandKey.keyFingerprint }).record : undefined;
  injectedTrust = { commandKey, caCertPem: value.caCertPem, caKeyPem: value.caKeyPem };
  caCache.clear();
}

/** Convenience seam for tests that only need a command signing key. */
export function __setCommandKeyForTests(publicKeyB64: string, privateKeyB64: string, keyId = 'test-command-key'): void {
  __setTrustMaterialForTests({ commandKey: { version: 1, keyId, publicKeyB64, privateKeyB64 } as any });
}

export function __clearTrustMaterialForTests(): void {
  if (!trustOverrideIsTestable()) throw new Error('__clearTrustMaterialForTests is test-only');
  injectedTrust = null;
  caCache.clear();
}

/**
 * Strictly load trust material. It never creates or repairs files: callers
 * that need bootstrap creation use the development-only ensure helpers below.
 */
export function loadTrustMaterial(dir: string): TrustMaterial {
  if (typeof dir !== 'string' || !dir.trim()) throw new TrustMaterialError('TRUST_MATERIAL_MISSING', 'trust directory is required');
  const paths = trustPaths(dir);
  if (![paths.caCert, paths.caKey, paths.command].every((file) => fs.existsSync(file))) {
    throw new TrustMaterialError('TRUST_MATERIAL_MISSING', 'CA and command key material is required');
  }
  const ca = parseCaMaterial(paths);
  const commandKey = parseCommandRecord(paths);
  return {
    dir: paths.dir,
    caCertPem: ca.certPem,
    caKeyPem: ca.keyPem,
    ca: { cert: ca.cert, key: ca.key },
    commandKey,
    publicKeyB64: commandKey.publicKeyB64,
    privateKeyB64: commandKey.privateKeyB64,
    keyId: commandKey.keyId,
    keyFingerprint: commandKey.keyFingerprint,
  };
}

// Production boot is fail-closed: an established trust directory is never
// regenerated or have its key material replaced as a side effect of importing
// the application. The one permitted side effect is the forward-only v0 -> v1
// upgrade of a pre-version command-key file, which rewrites the same validated
// key halves. The check lives beside the material owner so every production
// entry point (not just enrollment) observes the same invariant.
if (isProduction()) {
  try {
    loadTrustMaterial(trustDir());
  } catch (error: any) {
    throw new Error(`Refusing to boot: ${String(error?.message || error)}`);
  }
}

function commandRecordForFile(dir: string): CommandKeyRecord | null {
  const paths = trustPaths(dir);
  if (!fs.existsSync(paths.command)) return null;
  return parseCommandRecord(paths);
}

function ensureCommandRecord(dir: string): CommandKeyRecord {
  const existing = commandRecordForFile(dir);
  if (existing) return existing;
  if (isProduction()) throw new TrustMaterialError('TRUST_MATERIAL_MISSING', 'command key material is required in production');
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pub = publicKey.export({ format: 'jwk' }) as any;
  const priv = privateKey.export({ format: 'jwk' }) as any;
  const record: CommandKeyRecord = {
    version: 1,
    keyId: `cmd-${crypto.randomBytes(6).toString('hex')}`,
    publicKeyB64: pub.x,
    privateKeyB64: priv.d,
    keyFingerprint: crypto.createHash('sha256').update(Buffer.from(pub.x, 'base64url')).digest('hex'),
  };
  writeTrustAtomic(trustPaths(dir).command, JSON.stringify(record, null, 2) + '\n', 0o600);
  return record;
}

function envInjectedCommandRecord(): CommandKeyRecord | null {
  if (!trustOverrideIsTestable()) return null;
  const privateKeyB64 = process.env.VMR_TEST_COMMAND_PRIVATE_KEY_B64 || process.env.VMR_P0_PROBE_COMMAND_PRIVATE_KEY_B64;
  const publicEnv = process.env.VMR_TEST_COMMAND_PUBLIC_KEY_B64 || process.env.VMR_P0_PROBE_COMMAND_PUBLIC_KEY_B64;
  if (!privateKeyB64) return null;
  let publicKeyB64 = publicEnv;
  if (!publicKeyB64) {
    try {
      const seed = Buffer.from(privateKeyB64, 'base64url');
      const pkcs8Prefix = Buffer.from('302e020100300506032b657004220420', 'hex');
      const key = crypto.createPrivateKey({ key: Buffer.concat([pkcs8Prefix, seed]), format: 'der', type: 'pkcs8' });
      publicKeyB64 = (key.export({ format: 'jwk' }) as any).x;
    } catch {
      return null;
    }
  }
  return commandKeyFromRecord({
    version: 1,
    keyId: process.env.VMR_TEST_COMMAND_KEY_ID || process.env.VMR_P0_PROBE_COMMAND_KEY_ID || 'injected-test-key',
    publicKeyB64,
    privateKeyB64,
  }).record;
}

function activeCommandRecord(): CommandKeyRecord {
  if (injectedTrust?.commandKey) return injectedTrust.commandKey;
  return envInjectedCommandRecord() || ensureCommandRecord(trustDir());
}

/**
 * On-prem embedded CA (like step-ca, but in-process). Development may create
 * missing material; production never regenerates a missing or malformed
 * trust directory.
 */
export function getOrCreateCa(): { cert: forge.pki.Certificate; key: forge.pki.PrivateKey } {
  if (injectedTrust?.caCertPem && injectedTrust?.caKeyPem) {
    try {
      const cert = forge.pki.certificateFromPem(injectedTrust.caCertPem);
      const key = forge.pki.privateKeyFromPem(injectedTrust.caKeyPem);
      return { cert, key };
    } catch {
      throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', 'injected CA material is invalid');
    }
  }
  const dir = trustDir();
  const cached = caCache.get(dir);
  if (cached) return cached;
  const paths = trustPaths(dir);
  const hasCert = fs.existsSync(paths.caCert);
  const hasKey = fs.existsSync(paths.caKey);
  // A half-present trust directory is a tampering/backup-restore accident, not
  // a first boot: refuse it in every environment rather than silently minting
  // a replacement half and desynchronising the pair.
  if (hasCert || hasKey) {
    if (!hasCert || !hasKey) {
      throw new TrustMaterialError('TRUST_MATERIAL_MISSING', 'CA certificate and key must exist together');
    }
    const material = parseCaMaterial(paths);
    const value = { cert: material.cert, key: material.key };
    caCache.set(dir, value);
    return value;
  }
  if (isProduction()) throw new TrustMaterialError('TRUST_MATERIAL_MISSING', 'CA material is required in production');
  logger.info('[pki] generating new on-prem CA at ' + dir);
  const keys = forge.pki.rsa.generateKeyPair(2048);
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = positiveSerialHex();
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
  writeTrustAtomic(paths.caKey, keyPem, 0o600);
  writeTrustAtomic(paths.caCert, certPem, 0o644);
  const value = { cert, key: keys.privateKey };
  caCache.set(dir, value);
  logger.info({ serial: cert.serialNumber }, '[pki] CA created');
  return value;
}

export function caCertPem(): string {
  return forge.pki.certificateToPem(getOrCreateCa().cert);
}

export interface ValidatedDeviceCsr {
  /** Normalised PEM, safe to hand to `issueDeviceCert`. */
  csrPem: string;
  commonName: string;
  keyBits: number;
}

/**
 * THE device-CSR validator (P1 Task 4 / BE-007).
 *
 * One implementation for both enrollment paths. It used to live only in
 * modules/agent/est.ts, so EST enforced RSA-only / >=2048 bits / CN == device
 * id / self-signature while regular enrollment (`POST /api/v1/enroll`) handed
 * the same untrusted CSR straight to `issueDeviceCert` — the strict path and
 * the default path were two different standards for the same key.
 *
 * Rules, all of them fail-closed with a machine-readable `.code` and
 * `.status = 400`:
 *
 *   1. parseable PKCS#10 (PEM or base64-DER) carrying a public key;
 *   2. valid SELF-SIGNATURE over the request (a CSR whose signature does not
 *      verify is not a proof of possession of the key it carries);
 *   3. RSA only. The CA library here is RSA-only, so an ECDSA key cannot even
 *      be represented — refusing it is the only honest answer, and it is the
 *      answer the EST path has always given;
 *   4. RSA >= 2048 bits;
 *   5. a subject CN that is present, non-wildcard, and — when the caller knows
 *      the enrolling device id — EXACTLY that id.
 *
 * `deviceId` is the binding, so it is required by every path that knows the
 * identity (both EST routes, and enrollment whenever the request declares one).
 * A first enrollment that does NOT declare a device id cannot be bound to an id
 * the server has not minted yet; for that one case the CN is still required to
 * be a sane self-declared name (non-empty, no wildcard, length-capped) rather
 * than being dropped.
 */
export function validateDeviceCsr(csrInput: string, deviceId?: string | null): ValidatedDeviceCsr {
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
  if (cn.length > 128) fail('CSR_SUBJECT_TOO_LONG', 'CSR subject CN exceeds 128 characters');
  const boundDevice = typeof deviceId === 'string' && deviceId.trim() ? deviceId.trim() : null;
  if (boundDevice && cn !== boundDevice) {
    fail('CSR_SUBJECT_MISMATCH', 'CSR subject CN must equal the enrolling device id');
  }
  return { csrPem, commonName: cn, keyBits: bits };
}

/**
 * The last leg of issuance: the certificate handed to the device must carry the
 * public key the CSR proved possession of.
 *
 * A device whose cert pins a DIFFERENT key than the one it generated can never
 * complete a TLS/mTLS handshake and never matches the fingerprint the platform
 * stored, so this is checked here rather than discovered on the fleet. Throws
 * `{status:500}` — an internal CA inconsistency, not anything the caller can fix.
 */
export function assertIssuedCertMatchesCsr(certPem: string, validated: ValidatedDeviceCsr): void {
  const mismatch = (): never => {
    throw Object.assign(new Error('issued certificate does not carry the CSR public key'), {
      status: 500,
      code: 'CERT_PUBLIC_KEY_MISMATCH',
    });
  };
  let csr: forge.pki.CertificateSigningRequest;
  let cert: forge.pki.Certificate;
  try {
    csr = forge.pki.certificationRequestFromPem(validated.csrPem);
    cert = forge.pki.certificateFromPem(certPem);
  } catch {
    return mismatch();
  }
  if (!csr.publicKey || !cert.publicKey) return mismatch();
  // publicKeyToSubjectPublicKeyInfo exists in the vendored runtime but not in
  // its bundled .d.ts, hence the narrow cast. Comparing the SPKI is exactly
  // "is this the same key", independent of the key's own encoding.
  const spki = (forge.pki as any).publicKeyToSubjectPublicKeyInfo;
  if (typeof spki !== 'function') {
    throw Object.assign(new Error('this node-forge build cannot encode SubjectPublicKeyInfo'), {
      status: 500, code: 'CERT_ISSUANCE_FAILED',
    });
  }
  const expected = forge.asn1.toDer(spki(csr.publicKey)).getBytes();
  const actual = forge.asn1.toDer(spki(cert.publicKey)).getBytes();
  if (expected !== actual) return mismatch();
}

/**
 * SHA-256 (hex) of a CSR public key's SPKI DER. The declared-reclaim
 * possession proof (lib/result-proof.ts) binds to this fingerprint so a
 * captured (token, proof) pair cannot be replayed under a different CSR:
 * the proof authorizes THIS key's enrollment, not just this device row.
 * Agent mirror: x509.MarshalPKIXPublicKey + SHA-256 (standard SPKI DER).
 */
export function csrPublicKeyFingerprint(csrPem: string): string {
  const csr = forge.pki.certificationRequestFromPem(csrPem);
  if (!csr.publicKey) {
    throw Object.assign(new Error('CSR missing public key'), { status: 400 });
  }
  const spki = (forge.pki as any).publicKeyToSubjectPublicKeyInfo;
  if (typeof spki !== 'function') {
    throw Object.assign(new Error('this node-forge build cannot encode SubjectPublicKeyInfo'), {
      status: 500, code: 'CERT_ISSUANCE_FAILED',
    });
  }
  const der = forge.asn1.toDer(spki(csr.publicKey)).getBytes();
  return crypto.createHash('sha256').update(Buffer.from(der, 'binary')).digest('hex');
}

/**
 * Validate + sign a device CSR. Returns real X.509 device cert (1y).
 * CSR CN becomes part of the cert subject; fingerprint is stored on Device for mTLS checks.
 *
 * Callers MUST run `validateDeviceCsr` first: this function verifies the
 * self-signature and the public key, but it deliberately does not decide what
 * a device id may look like or how strong a key has to be — that policy lives
 * in the one validator above so the enrollment paths cannot drift apart.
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
  cert.serialNumber = positiveSerialHex();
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
export function getOrCreateSigningKey(): { publicKeyB64: string; privateKeyB64: string } {
  const record = activeCommandRecord();
  return { publicKeyB64: record.publicKeyB64, privateKeyB64: record.privateKeyB64 };
}

export function serverKeyId(): string {
  return activeCommandRecord().keyId;
}

export function serverKeyFingerprint(): string {
  return activeCommandRecord().keyFingerprint;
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

// --- Dedicated audit-checkpoint signing keyring (separate from command keys) ---

export interface AuditCheckpointKeyRecord {
  version: 1;
  keyId: string;
  publicKeyB64: string;
  privateKeyB64: string | null;
  keyFingerprint: string;
  status: 'active' | 'retired';
  retiredAt: string | null;
}

export interface AuditCheckpointKeyringV1 {
  version: 1;
  activeKeyId: string;
  keys: AuditCheckpointKeyRecord[];
}

function canonicalTrustInstant(value: unknown): boolean {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)) return false;
  const ms = Date.parse(value);
  return Number.isFinite(ms) && new Date(ms).toISOString() === value;
}

function checkpointKeyFromRecord(value: any): AuditCheckpointKeyRecord {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', 'audit checkpoint key record is invalid');
  }
  if (value.version !== 1) throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', 'unsupported audit checkpoint key record version');
  const keyId = typeof value.keyId === 'string' ? value.keyId.trim() : '';
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(keyId)) throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', 'audit checkpoint key id is invalid');
  if (value.status !== 'active' && value.status !== 'retired') throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', 'audit checkpoint key status is invalid');
  if (value.status === 'active' && value.retiredAt !== null) throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', 'active audit checkpoint key cannot have retiredAt');
  if (value.status === 'retired' && !canonicalTrustInstant(value.retiredAt)) throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', 'retired audit checkpoint key requires retiredAt');
  let publicBytes: Buffer;
  try {
    publicBytes = ed25519PublicKeyBytes(value.publicKeyB64, 'audit checkpoint public key');
  } catch {
    throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', 'audit checkpoint public key is not a 32-byte Ed25519 key');
  }
  if (publicBytes.toString('base64url') !== value.publicKeyB64) throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', 'audit checkpoint public key is not canonical base64url');
  let privateKeyB64: string | null = null;
  if (value.privateKeyB64 != null) {
    const privateBytes = decodeBase64Url(value.privateKeyB64, 32);
    if (!privateBytes || privateBytes.toString('base64url') !== value.privateKeyB64) {
      throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', 'audit checkpoint private key is not a canonical 32-byte Ed25519 seed');
    }
    let derived: string;
    try {
      const privateKey = crypto.createPrivateKey({
        key: { kty: 'OKP', crv: 'Ed25519', x: value.publicKeyB64, d: value.privateKeyB64 } as any,
        format: 'jwk',
      });
      derived = String((crypto.createPublicKey(privateKey).export({ format: 'jwk' }) as any).x);
    } catch {
      throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', 'audit checkpoint key is not a valid Ed25519 keypair');
    }
    if (derived !== value.publicKeyB64) throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', 'audit checkpoint public/private halves do not match');
    privateKeyB64 = value.privateKeyB64;
  } else if (value.status === 'active') {
    throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', 'active audit checkpoint key requires private material');
  }
  const keyFingerprint = keyFingerprintHex(publicBytes);
  if (value.keyFingerprint !== keyFingerprint) throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', 'audit checkpoint key fingerprint does not match');
  return {
    version: 1,
    keyId,
    publicKeyB64: value.publicKeyB64,
    privateKeyB64,
    keyFingerprint,
    status: value.status,
    retiredAt: value.retiredAt,
  };
}

function parseAuditCheckpointKeyring(raw: string): AuditCheckpointKeyringV1 {
  let value: any;
  try {
    value = JSON.parse(raw);
  } catch {
    throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', 'audit checkpoint keyring is not valid JSON');
  }
  if (!value || value.version !== 1 || !Array.isArray(value.keys) || value.keys.length === 0) {
    throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', 'audit checkpoint keyring shape is invalid');
  }
  const keys = (value.keys as any[]).map(checkpointKeyFromRecord);
  const ids = new Set<string>();
  const fingerprints = new Set<string>();
  for (const key of keys) {
    if (ids.has(key.keyId)) throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', 'audit checkpoint key ids must be unique');
    if (fingerprints.has(key.keyFingerprint)) throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', 'audit checkpoint key fingerprints must be unique');
    ids.add(key.keyId);
    fingerprints.add(key.keyFingerprint);
  }
  const active = keys.filter((key) => key.status === 'active');
  if (active.length !== 1 || value.activeKeyId !== active[0].keyId) {
    throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', 'audit checkpoint keyring must name exactly one active key');
  }
  return { version: 1, activeKeyId: active[0].keyId, keys };
}

/** The configured trust directory that holds the checkpoint keyring. */
export function auditCheckpointTrustDir(): string {
  return trustDir();
}

/** Strictly load the dedicated keyring. It never creates or repairs a file. */
export function loadAuditCheckpointKeyring(dir: string): AuditCheckpointKeyringV1 {
  if (typeof dir !== 'string' || !dir.trim()) throw new TrustMaterialError('TRUST_MATERIAL_MISSING', 'trust directory is required');
  return parseAuditCheckpointKeyring(readTrustFile(trustPaths(dir).auditCheckpoint, 'TRUST_MATERIAL_MISSING'));
}

/**
 * Test-only first creation. Production/service code must load a provisioned
 * keyring and fail closed when it is absent; it must never mint a replacement
 * after checkpoints might exist. The DB model is deliberately outside this
 * slice, so the service integration owns the "checkpoints exist" refusal.
 */
export function ensureAuditCheckpointKeyring(dir: string): AuditCheckpointKeyringV1 {
  const paths = trustPaths(dir);
  if (fs.existsSync(paths.auditCheckpoint)) return loadAuditCheckpointKeyring(dir);
  const testOnly = process.env.NODE_ENV === 'test' && process.env.VITEST === 'true';
  const configured = process.env.VMR_CA_DIR?.trim();
  if (!testOnly || !configured || path.resolve(configured) !== paths.dir) {
    throw new TrustMaterialError('TRUST_MATERIAL_MISSING', 'audit checkpoint keyring must be provisioned; automatic creation is test-only with explicit VMR_CA_DIR');
  }
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pub = publicKey.export({ format: 'jwk' }) as any;
  const priv = privateKey.export({ format: 'jwk' }) as any;
  const publicKeyB64 = String(pub.x);
  const record: AuditCheckpointKeyRecord = {
    version: 1,
    keyId: `acp-${crypto.randomBytes(6).toString('hex')}`,
    publicKeyB64,
    privateKeyB64: String(priv.d),
    keyFingerprint: keyFingerprintHex(Buffer.from(publicKeyB64, 'base64url')),
    status: 'active',
    retiredAt: null,
  };
  const keyring: AuditCheckpointKeyringV1 = { version: 1, activeKeyId: record.keyId, keys: [record] };
  writeTrustAtomic(paths.auditCheckpoint, JSON.stringify(keyring, null, 2) + '\n', 0o600);
  return keyring;
}

export function auditCheckpointKeyFingerprint(publicKeyB64: string): string {
  return keyFingerprintHex(ed25519PublicKeyBytes(publicKeyB64, 'audit checkpoint public key'));
}

function activeAuditCheckpointKey(dir?: string): AuditCheckpointKeyRecord {
  const keyring = loadAuditCheckpointKeyring(dir || trustDir());
  const key = keyring.keys.find((candidate) => candidate.keyId === keyring.activeKeyId);
  if (!key || key.status !== 'active' || !key.privateKeyB64) throw new TrustMaterialError('TRUST_MATERIAL_MALFORMED', 'audit checkpoint active signing key is missing');
  return key;
}

/** Public accessor for the active checkpoint signing record (no key material leaves pki). */
export function activeAuditCheckpointKeyRecord(dir?: string): AuditCheckpointKeyRecord {
  return activeAuditCheckpointKey(dir);
}

/** Sign exact checkpoint bytes with the active key; command-key semantics are untouched. */
export function signAuditCheckpointBytes(bytes: Uint8Array, dir?: string): { signature: string; keyId: string; keyFingerprint: string } {
  const key = activeAuditCheckpointKey(dir);
  const privateKey = crypto.createPrivateKey({
    key: { kty: 'OKP', crv: 'Ed25519', x: key.publicKeyB64, d: key.privateKeyB64 } as any,
    format: 'jwk',
  });
  const signature = crypto.sign(null, Buffer.from(bytes), privateKey).toString('base64url');
  return { signature: `ed25519:${signature}`, keyId: key.keyId, keyFingerprint: key.keyFingerprint };
}

/** Verify by key id across active AND retired records; unknown ids fail closed. */
export function verifyAuditCheckpointBytes(
  bytes: Uint8Array,
  signature: string,
  keyId: string,
  keyFingerprint?: string,
  dir?: string,
): boolean {
  try {
    if (typeof signature !== 'string' || !/^ed25519:[A-Za-z0-9_-]{86}$/.test(signature)) return false;
    const keyring = loadAuditCheckpointKeyring(dir || trustDir());
    const key = keyring.keys.find((candidate) => candidate.keyId === keyId);
    if (!key) return false;
    if (keyFingerprint !== undefined) {
      const expected = Buffer.from(key.keyFingerprint, 'utf8');
      const presented = Buffer.from(String(keyFingerprint), 'utf8');
      if (expected.length !== presented.length || !crypto.timingSafeEqual(expected, presented)) return false;
    }
    const publicKey = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: key.publicKeyB64 } as any, format: 'jwk' });
    return crypto.verify(null, Buffer.from(bytes), publicKey, Buffer.from(signature.slice(8), 'base64url'));
  } catch {
    return false;
  }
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
const crlPath = (): string => path.join(trustDir(), 'crl.json');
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

/**
 * Test-only: back-date the cached revocation read.
 *
 * The failed-read window is FIVE SECONDS of wall clock, and the whole point of
 * this lane's change is that the window is a BOUND rather than a self-extending
 * one. A test cannot prove a five-second bound by sleeping through it without
 * making the suite both slow and load-dependent, so the clock the reader
 * compares against is moved instead of the reader. Refused outside a vitest
 * runtime, exactly like the trust-material seams, so a production process can
 * never reach it.
 */
export function __ageCrlCacheForTests(atMs: number): void {
  if (process.env.NODE_ENV !== 'test' || process.env.VITEST !== 'true') {
    throw new Error('__ageCrlCacheForTests is test-only');
  }
  if (crlCache) crlCache = { ...crlCache, at: atMs };
}

/**
 * BE-009 — the revocation answer is a THREE-STATE decision, not a boolean with
 * a negative default.
 *
 * WHAT WAS ACTUALLY WRONG. `readCrlCached()` caught every stat/read/parse
 * failure and returned a LIST: the last-known-good one for five seconds, and
 * after that an EMPTY one. `isRevoked()` then wrapped even that in
 * `catch { return false; }`. So a CRL that was unreadable, torn by a crash, or
 * hand-edited into invalid JSON resolved to exactly the same answer as a CRL
 * that legitimately contains no revocations — "not revoked". A security
 * decision was being derived from something that did not happen: the read.
 *
 * THE THREE STATES, and why an ABSENT file is not one of the bad ones.
 * `revokeDeviceCert` creates `crl.json` on its first write, so on a fresh
 * install the file's absence genuinely means "nothing has ever been revoked"
 * and treating it as empty is correct. What is NOT correct is a file that
 * EXISTS and cannot be parsed, or one that cannot be read at all: that is an
 * infrastructure fault, and it is reported as `unavailable` so the caller
 * refuses instead of guessing.
 *
 * THE BOUND IS NOW A BOUND. A failed read no longer refreshes the cache
 * timestamp, so the five-second last-known-good window really does expire and
 * the read is retried. The previous form re-stamped `at` on every failure and
 * therefore served the same stale list indefinitely — a limit that was reached
 * silently, which is the same defect as no limit, one level down. `staleServed`
 * reports that the bound was reached, so a deployment running on a stale list
 * says so instead of looking healthy.
 */
export interface RevocationState {
  /** The verdict. NEVER assert on this without also reading `source`. */
  revoked: boolean;
  /**
   *   'crl'          a fresh read of the revocation list
   *   'crl-stale'    the bounded last-known-good window was used
   *   'unavailable'  the authority could not be read or parsed — NOT "clean"
   */
  source: 'crl' | 'crl-stale' | 'unavailable';
  /** True when the answer came from last-known-good rather than a fresh read. */
  staleServed: boolean;
  /** How many serials the list behind this answer holds. */
  serials: number;
  /** Why the authority was unavailable. Set only when `source` is 'unavailable'. */
  reason?: string;
}

function crlVerdict(list: string[], revoked: boolean): RevocationState {
  return { revoked, source: 'crl', staleServed: false, serials: list.length };
}

function readCrlState(): { list: string[]; state: RevocationState } {
  const file = crlPath();
  let raw: string;
  let mtimeMs: number;
  try {
    const st = fs.statSync(file);
    mtimeMs = st.mtimeMs;
    const now = Date.now();
    if (crlCache && crlCache.mtimeMs === mtimeMs && (now - crlCache.at) < CRL_TTL_MS) {
      return { list: crlCache.list, state: crlVerdict(crlCache.list, false) };
    }
    raw = fs.readFileSync(file, 'utf8');
  } catch (e: any) {
    // Absent is a legitimately empty list (see the note above); anything else
    // is a fault and goes to the bounded fallback.
    if (e?.code === 'ENOENT') {
      crlCache = { list: [], mtimeMs: 0, at: Date.now() };
      return { list: [], state: crlVerdict([], false) };
    }
    return lastKnownGoodOrUnavailable(e);
  }
  let list: string[];
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) throw new Error('CRL is not a JSON array');
    list = parsed.map((entry) => String(entry));
  } catch (e: any) {
    // A file that exists and is not a revocation list is a TORN or hand-edited
    // CRL. Serving last-known-good is right; reporting "not revoked" BECAUSE the
    // parse failed is exactly the defect this exists to remove.
    return lastKnownGoodOrUnavailable(e);
  }
  crlCache = { list, mtimeMs, at: Date.now() };
  return { list, state: crlVerdict(list, false) };
}

/**
 * The bounded fallback: last-known-good inside the window, and it says so
 * (`crl-stale`); outside the window, or with no last-known-good at all, it
 * reports `unavailable` rather than inventing an empty list. The cache
 * timestamp is deliberately NOT refreshed here.
 */
function lastKnownGoodOrUnavailable(error: any): { list: string[]; state: RevocationState } {
  const prev = crlCache;
  const withinWindow = !!prev && (Date.now() - prev.at) < CRL_FAIL_TTL_MS;
  if (withinWindow) {
    return {
      list: prev!.list,
      state: { revoked: false, source: 'crl-stale', staleServed: true, serials: prev!.list.length },
    };
  }
  return {
    list: [],
    state: {
      revoked: false,
      source: 'unavailable',
      staleServed: false,
      serials: 0,
      reason: `revocation list unreadable: ${String(error?.message || error).slice(0, 120)}`,
    },
  };
}

/** The revocation answer for one serial, WITH the state that produced it. */
export function revocationStateFor(serial: string): RevocationState {
  const norm = (s: string) => s.replace(/^0+/, '').toLowerCase();
  const { list, state } = readCrlState();
  if (state.source === 'unavailable') return state;
  const target = norm(serial);
  const revoked = list.some((s) => norm(String(s)) === target);
  if (state.source === 'crl-stale') return { ...state, revoked };
  return crlVerdict(list, revoked);
}

/**
 * Revocation across SEVERAL identifiers, as ONE answer.
 *
 * A device is recorded in the revocation list under more than one identifier —
 * the certificate fingerprint on the mTLS/EST path, the device id on the
 * enrollment path — and the old gate asked about both. Two separate questions
 * must not become two verdicts, so an unavailable authority on EITHER identifier
 * makes the whole answer unavailable, and a positive hit on EITHER is a
 * revocation.
 */
export function revocationStateForAny(candidates: Array<string | null | undefined>): RevocationState {
  const targets = candidates.map((s) => (s ? String(s) : '')).filter((s) => s.length > 0);
  if (targets.length === 0) return { revoked: false, source: 'crl', staleServed: false, serials: 0 };
  let staleServed = false;
  let knownSerials = 0;
  for (const target of targets) {
    const state = revocationStateFor(target);
    if (state.source === 'unavailable') return state;
    if (state.staleServed) { staleServed = true; knownSerials = Math.max(knownSerials, state.serials); }
    if (state.revoked) return { ...state, staleServed, serials: knownSerials || state.serials };
  }
  return { revoked: false, source: staleServed ? 'crl-stale' : 'crl', staleServed, serials: knownSerials };
}

/**
 * Boolean form, kept for the callers that genuinely only need the answer.
 *
 * IT STILL FAILS OPEN, and that is now a NAMED state rather than a silent one:
 * `revocationStateFor` reports `unavailable`, which the device gate in main.ts
 * turns into a retryable 503. A caller of THIS function cannot see the
 * difference, so it is the wrong tool for an authorization decision — new code
 * should use the tri-state.
 */
export function isRevoked(serial: string): boolean {
  return revocationStateFor(serial).revoked === true;
}
/**
 * Revoke a device cert by appending its serial to the CRL.
 *
 * Durability is the whole point of this function, so it writes the way every
 * other trust file is written: `writeTrustAtomic` (same-directory temp file,
 * fsync, rename, directory fsync) after `mkdir -p` of the trust dir.
 *
 * The previous version used a bare `fs.writeFileSync`. Two ways that silently
 * de-revoked certificates:
 *
 *   1. the trust dir did not exist -> writeFileSync threw ENOENT, and BOTH
 *      callers wrapped this in `try {} catch {}`. The revocation was dropped on
 *      the floor with no error anywhere, and the device certificate stayed
 *      valid.
 *   2. a crash or full disk mid-write left a TORN crl.json. The reader's
 *      catch then served an EMPTY list - `crlCache = { list: prev?.list ?? [] }`
 *      - so every previously-revoked serial silently re-validated for the whole
 *      CRL_TTL window. A revocation list that fails open is worse than no list.
 *      (BE-009: that read is now `readCrlState`, which reports the torn file as
 *      `unavailable` instead of an empty list — see the note there.)
 *
 * The write is therefore atomic, and a failure PROPAGATES. A caller that cannot
 * durably record a revocation must not be allowed to pretend it did.
 */
export function revokeDeviceCert(serial: string): void {
  const norm = (s: string) => s.replace(/^0+/, '').toLowerCase();
  let crl: string[] = [];
  try {
    const parsed = JSON.parse(fs.readFileSync(crlPath(), 'utf8'));
    if (Array.isArray(parsed)) crl = parsed.map((entry) => String(entry));
  } catch {
    // A missing or unreadable CRL is a fresh/empty list, not a reason to skip
    // the revocation being asked for.
  }
  if (!crl.some((s) => norm(s) === norm(serial))) crl.push(serial);
  // Atomic + parent dir created + errors thrown. Never a torn list, never a
  // silently dropped revocation.
  writeTrustAtomic(crlPath(), JSON.stringify(crl, null, 2) + '\n', 0o644);
  crlCache = null; // invalidate so the next revocation read sees the revocation
}
