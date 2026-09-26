import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import pino from 'pino';
import { sha256Json } from '../../lib/hash.js';
import { signCommand } from '../../lib/pki.js';
import { findDeviceResultKey, hashCommandNonce } from '../../lib/command-store.js';
import { verifyResultProof, type ResultProofCommandBinding } from '../../lib/result-proof.js';

const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

/**
 * A tamper-evident SERVER marker over an evidence hash pair. It is deliberately
 * NOT a signature and must never satisfy a "verified" predicate.
 *
 * This replaces `signEvidencePair`, which returned `signCommand(...)` - i.e. an
 * `ed25519:...` string indistinguishable from a device's. `storeEvidence` then
 * computed `verified = callerAsked && !!sig && sig !== 'unsigned'`, so a row with
 * ZERO device proof came back verified: true, and the only thing that had
 * changed since P0 closed this hole in the remediation module was the name of
 * the function. That is the exact pattern AG-003 exists to rule out: the server
 * signing a caller's success is a signature over nothing the server observed.
 *
 * The `server-attestation:v1:` prefix is part of the contract. It is not a valid
 * device proof (a device signature is always `ed25519:` over the command-bound
 * result bytes, verified against the enrolled DeviceResultKey), and
 * `isVerifiedDeviceProof` rejects it by shape as well as by signature. Nothing
 * downstream has to trust the naming.
 */
export const SERVER_EVIDENCE_ATTESTATION_PREFIX = 'server-attestation:v1:';

export function serverHashPairAttestation(preHash: string, postHash: string): string {
  try {
    const digest = crypto.createHash('sha256').update(`vmr-server-evidence-attestation-v1|${preHash}|${postHash}`).digest('hex');
    return `${SERVER_EVIDENCE_ATTESTATION_PREFIX}${digest}`;
  } catch (e) {
    // A marker we cannot compute is still not a proof: the row stays unverified
    // either way, so degrade to an explicit "could not attest" value rather than
    // to a bare 'unsigned' that reads like an attestation.
    logger.warn({ err: String(e) }, 'evidence server attestation failed - row will be recorded unverified');
    return `${SERVER_EVIDENCE_ATTESTATION_PREFIX}unavailable`;
  }
}

/**
 * Shape gate for a DEVICE proof. A device result signature is
 * `ed25519:<86 base64url chars>`; the server's own marker, a caller's arbitrary
 * string, the historical `agent:` form, `stub_sig_*` and the old
 * `sha256:<16 hex>` short hash are all rejected here without needing a
 * database round trip.
 */
const DEVICE_PROOF_SIGNATURE = /^ed25519:[A-Za-z0-9_-]{86}$/;

export function isVerifiedDeviceProof(proof: unknown): boolean {
  if (!proof || typeof proof !== 'object' || Array.isArray(proof)) return false;
  const signature = (proof as Record<string, unknown>).signature;
  return typeof signature === 'string' && DEVICE_PROOF_SIGNATURE.test(signature);
}

/**
 * What reading the command store actually told us. P1 Task 5.
 *
 * The pre-fix signature returned `{id} | null`, so "the store has no such
 * attempt" and "the store could not be reached" were the same answer. The
 * second one is not a verdict about the evidence: it is an admission that the
 * platform never looked. Reporting it as "this proof names a nonce the store
 * never issued" states a conclusion nobody reached — and, worse, the row was
 * written into the evidence tree as if it had been.
 */
type AttemptLookup =
  | { kind: 'recorded'; id: string }
  | { kind: 'absent' }
  | { kind: 'unavailable'; reason: string };

/**
 * Resolve the command attempt a proof's nonce names.
 *
 * The store holds only the nonce's DIGEST, so the lookup hashes the claimed
 * nonce and requires a row for exactly this task/device/tenant/action. That
 * makes the nonce an assertion the platform can check against its own record
 * rather than a value the proof supplies and the verifier then echoes back.
 */
async function findRecordedAttempt(input: {
  taskId: string;
  deviceId: string;
  tenantId: string | null;
  action: string;
  nonce: string;
}): Promise<AttemptLookup> {
  try {
    const prisma: any = (await import('../../lib/prisma.js')).prisma;
    const row = await prisma.commandNonce.findFirst({
      where: {
        taskId: input.taskId,
        deviceId: input.deviceId,
        action: input.action,
        nonceHash: hashCommandNonce(input.nonce),
      },
      select: { id: true, tenantId: true },
    });
    if (!row) return { kind: 'absent' };
    const attemptTenant = row.tenantId === null || row.tenantId === undefined ? null : String(row.tenantId);
    return attemptTenant === input.tenantId ? { kind: 'recorded', id: String(row.id) } : { kind: 'absent' };
  } catch (error) {
    // No readable store means no verifiable delivery. A degraded database must
    // not turn into a way to mark evidence verified — and, per P1 Task 5, it
    // must not turn into a confident statement that the nonce was never issued
    // either. It is reported as UNAVAILABLE so the caller stores nothing.
    logger.warn({ err: String(error).slice(0, 150) }, 'evidence device-proof: command store unavailable');
    return { kind: 'unavailable', reason: 'the command store that issues nonces could not be read, so this proof cannot be checked' };
  }
}

/** What the store concluded about an evidence row's device proof. */
type DeviceProofVerdict =
  | { kind: 'proven'; fingerprint: string }
  | { kind: 'rejected'; reason: string }
  /** P1 Task 5: the authority for this check could not be read. Not a verdict. */
  | { kind: 'unavailable'; reason: string };

/**
 * Does this evidence row have a REAL device proof?
 *
 * The proof is the P0 result proof (lib/result-proof.ts): an Ed25519 signature
 * by the device's enrolled, non-revoked result key over bytes that bind the
 * task, device, tenant, action and the command nonce. The binding is built from
 * the EVIDENCE ROW plus the claimed nonce, never from the proof itself, so a
 * proof cannot be re-pointed at a different finding by editing the body.
 *
 * Returns the provenance to persist: the fingerprint of the key that signed it,
 * a rejection with its reason, or `unavailable` when the check could not be
 * performed at all.
 */
async function deviceProofFor(rec: EvidenceRecord): Promise<DeviceProofVerdict> {
  if (!isVerifiedDeviceProof(rec.resultProof)) {
    return { kind: 'rejected', reason: rec.resultProof === undefined
      ? 'no device-signed result proof was supplied'
      : 'the supplied signature is not a device-signed result proof' };
  }
  if (!rec.taskId) return { kind: 'rejected', reason: 'a device proof must be bound to a task, and this evidence row names none' };
  const proof = rec.resultProof as Record<string, any>;
  const deviceId = String(rec.deviceId || '');
  if (String(proof.deviceId || '') !== deviceId) {
    return { kind: 'rejected', reason: 'the device proof is bound to a different device' };
  }
  // The action is taken from the EVIDENCE ROW, never from the proof. Building it
  // from the proof would make the comparison a tautology: any signed action
  // would "match" itself, and a proof minted for a different action would
  // verify. A row offering a device proof therefore has to say which action it
  // is claiming evidence for.
  const action = typeof rec.action === 'string' ? rec.action.trim() : '';
  if (!action) return { kind: 'rejected', reason: 'a device proof must be offered with the action the evidence claims, and this row names none' };
  if (String(proof.action || '') !== action) {
    return { kind: 'rejected', reason: 'the device proof is bound to a different action' };
  }
  const tenantId = proof.tenantId === null || proof.tenantId === undefined ? null : String(proof.tenantId);
  const nonce = typeof proof.nonce === 'string' ? proof.nonce : '';
  if (!nonce) return { kind: 'rejected', reason: 'the device proof names no command nonce' };
  // The nonce cannot be checked against anything else in the evidence row, so
  // it is resolved where it is authoritative: the command store. A proof over a
  // nonce the store never issued names no real delivery, so the evidence is
  // about nothing that happened.
  //
  // Taking the nonce from the proof and comparing it to itself is the tautology
  // this check exists to avoid: the signature then proves only that the device
  // signed SOMETHING, not that it signed a result for this task.
  const attempt = await findRecordedAttempt({
    taskId: String(rec.taskId),
    deviceId,
    tenantId,
    action,
    nonce,
  });
  if (attempt.kind === 'unavailable') return { kind: 'unavailable', reason: attempt.reason };
  if (attempt.kind === 'absent') return { kind: 'rejected', reason: 'the device proof names a command nonce the store never issued' };
  const resultKey = await findDeviceResultKey({ deviceId });
  if (!resultKey?.publicKeyB64) return { kind: 'rejected', reason: 'the device has no enrolled result key' };
  const binding: ResultProofCommandBinding = { taskId: String(rec.taskId), deviceId, tenantId, action, nonce };
  if (!verifyResultProof(rec.resultProof, binding, String(resultKey.publicKeyB64))) {
    return { kind: 'rejected', reason: 'the device proof does not verify against the enrolled result key' };
  }
  return { kind: 'proven', fingerprint: String(resultKey.fingerprint || '') };
}

// Resolve relative to the compiled module so runtime state always lands in
// backend/data regardless of process.cwd() (see pki.ts defaultBackendRoot).
function defaultBackendRoot(): string {
  const here = path.dirname(decodeURIComponent(new URL(import.meta.url).pathname).replace(/^\/([A-Za-z]:)/, '$1'));
  let dir = here;
  for (let i = 0; i < 6; i++) {
    if (fs.existsSync(path.join(dir, 'package.json')) && fs.existsSync(path.join(dir, 'prisma'))) return dir;
    dir = path.dirname(dir);
  }
  return process.cwd();
}

const EVIDENCE_ROOT = process.env.EVIDENCE_ROOT || path.join(defaultBackendRoot(), 'data', 'evidence');
const S3_ENDPOINT = process.env.S3_ENDPOINT;
const S3_BUCKET = process.env.S3_BUCKET || 'vmr-evidence';

export interface EvidenceRecord {
  deviceId: string;
  findingId: string;
  taskId?: string;
  /**
   * The action this evidence claims to be about. Required whenever a device
   * proof is offered: it is one half of the comparison that proves the proof
   * belongs to this work, and it is read from THIS record, never from the proof.
   */
  action?: string;
  preHash: string;
  postHash: string;
  preJson: any;
  postJson: any;
  /**
   * Retained as untrusted caller input and recorded verbatim for forensics. It
   * is NEVER a verification input: any non-empty string used to satisfy the
   * `verified` predicate, which is how a caller could mark evidence verified
   * with a signature no one ever checked. See `isVerifiedDeviceProof`.
   */
  attestationSig?: string;
  /**
   * The P0 device-signed result proof (lib/result-proof.ts). This - and only
   * this - can make a row `verified`.
   */
  resultProof?: unknown;
  createdAt: string;
  verified?: boolean;
  changed?: boolean;
}

// Path-traversal guard: device/finding ids come from request bodies and URL
// params, so '..' or separators could escape EVIDENCE_ROOT (arbitrary file
// write/read). Only strict single-path-segment ids are accepted.
export function safeEvidenceSegment(s: unknown): string {
  const str = typeof s === 'string' ? s : '';
  if (!str || !/^[A-Za-z0-9._-]+$/.test(str) || str.includes('..')) {
    throw new Error('invalid evidence path segment');
  }
  return str;
}

function localPath(deviceId: string, findingId: string, which: 'pre' | 'post' | 'diff'): string {
  const dev = safeEvidenceSegment(deviceId);
  const finding = safeEvidenceSegment(findingId);
  const resolved = path.resolve(EVIDENCE_ROOT, dev, finding, `${which}.json`);
  // Defense in depth: after join, the result must still live under the root.
  if (!resolved.startsWith(path.resolve(EVIDENCE_ROOT))) {
    throw new Error('invalid evidence path segment');
  }
  return resolved;
}

/**
 * P1 Task 5: a stored row, or an explicit "we could not check this" answer.
 *
 * Both arms carry the three path fields so an existing caller that reads
 * `result.prePath` keeps compiling; only the `stored` discriminant says whether
 * anything was actually written.
 */
export type StoreEvidenceResult =
  | { stored: true; prePath: string; postPath: string; attestation: string }
  | {
    stored: false;
    prePath: null;
    postPath: null;
    attestation: null;
    code: 'EVIDENCE_OWNERSHIP_UNAVAILABLE';
    reason: string;
  };

export async function storeEvidence(rec: EvidenceRecord): Promise<StoreEvidenceResult> {
  const prePath = localPath(rec.deviceId, rec.findingId, 'pre');
  const postPath = localPath(rec.deviceId, rec.findingId, 'post');
  const diffPath = localPath(rec.deviceId, rec.findingId, 'diff');

  // Provenance is resolved BEFORE the first write (P1 Task 5). The old order
  // wrote pre.json/post.json, then discovered the command store was unreadable
  // and still persisted diff.json with a confident "unverified: names a nonce
  // the store never issued" — a verdict about a check that never ran, recorded
  // under the caller's device/finding pair. On `unavailable` this function now
  // returns without creating, reading or writing a single byte.
  const preHash = rec.preHash || sha256Json(rec.preJson);
  const postHash = rec.postHash || sha256Json(rec.postJson);
  const proof = await deviceProofFor(rec);
  if (proof.kind === 'unavailable') {
    logger.warn({ deviceId: rec.deviceId, findingId: rec.findingId }, 'evidence provenance unavailable - nothing written');
    return {
      stored: false,
      prePath: null,
      postPath: null,
      attestation: null,
      code: 'EVIDENCE_OWNERSHIP_UNAVAILABLE',
      reason: proof.reason,
    };
  }
  const deviceProven = proof.kind === 'proven';

  await fs.promises.mkdir(path.dirname(prePath), { recursive: true });
  await fs.promises.writeFile(prePath, JSON.stringify(rec.preJson, null, 2), 'utf8');
  await fs.promises.writeFile(postPath, JSON.stringify(rec.postJson, null, 2), 'utf8');

  const computedChanged = rec.changed ?? (JSON.stringify(rec.preJson) !== JSON.stringify(rec.postJson) || (rec.preHash || sha256Json(rec.preJson)) !== (rec.postHash || sha256Json(rec.postJson)));
  // verified != changed: a diff only proves mutation, not remediation.
  //
  // AG-003: a row is `verified` ONLY with a real, format-validated DEVICE
  // signature - the P0 result proof, verified here against the device's enrolled
  // result key. The old predicate was
  // `rec.verified === true && !!sig && sig !== 'unsigned'`, where `sig` was
  // either ANY caller string (no format check) or the SERVER's own Ed25519
  // signature over the hash pair. Both halves are gone: the caller string is no
  // longer consulted, and the server no longer signs anything on a caller's
  // behalf. A row with no device proof is recorded unverified, with the reason.
  const computedVerified = rec.verified === true && deviceProven;
  // A device signature is recorded as-is (it is the proof). Everything else gets
  // the server's clearly-labelled marker, which no verified predicate accepts.
  const sig = deviceProven
    ? String((rec.resultProof as Record<string, any>).signature)
    : serverHashPairAttestation(preHash, postHash);
  const diff = {
    deviceId: rec.deviceId,
    findingId: rec.findingId,
    taskId: rec.taskId,
    action: rec.action ?? null,
    preHash,
    postHash,
    changed: computedChanged,
    verified: computedVerified,
    // Why the row is or is not verified, in the record itself. A reader no
    // longer has to infer provenance from the shape of a signature string.
    verifiedReason: deviceProven
      ? 'verified: the device signed this result with its enrolled result key'
      : `unverified: ${(proof as { reason: string }).reason}`,
    resultKeyFingerprint: deviceProven ? proof.fingerprint : null,
    // The device's own signature when there is one; otherwise the server's
    // tamper-evident marker over the hash pair.
    attestationSig: sig,
    // The caller's string, kept verbatim and clearly NOT load-bearing, so a
    // forensic reader can see what was claimed without it ever having counted.
    claimedAttestationSig: typeof rec.attestationSig === 'string' && rec.attestationSig.trim() !== '' ? rec.attestationSig : null,
    createdAt: rec.createdAt,
    preJson: rec.preJson,
    postJson: rec.postJson,
  };
  await fs.promises.writeFile(diffPath, JSON.stringify(diff, null, 2), 'utf8');

  // Try MinIO if configured (now installed as @aws-sdk/client-s3 for smooth on-prem S3/MinIO)
  // Health cached 30s (not per-request probe) + HeadBucket semantics: GET / returns
  // non-null even on 403/wrong creds, so probe effectiveness requires bucket check.
  if (S3_ENDPOINT) {
    try {
      const now = Date.now();
      const lastCheck: number = (globalThis as any).__vmrS3LastCheck || 0;
      let healthy: boolean | null = (globalThis as any).__vmrS3Healthy ?? null;
      if (now - lastCheck > 30000 || healthy === null) {
        let ok = false;
        try {
          // Prefer HeadBucket when bucket known, else GET with status check (2xx/403 both mean reachable)
          const probe = await fetch(S3_ENDPOINT, { method: 'HEAD', signal: AbortSignal.timeout(1500) }).catch(() => null) as any;
          ok = !!probe && (probe.ok || probe.status === 403 || probe.status === 400);
          if (!ok) {
            const getProbe: any = await fetch(S3_ENDPOINT, { signal: AbortSignal.timeout(1500) }).catch(() => null);
            ok = !!getProbe;
          }
        } catch { ok = false; }
        (globalThis as any).__vmrS3LastCheck = now;
        (globalThis as any).__vmrS3Healthy = ok;
        healthy = ok;
      }
      if (!healthy) {
        logger.warn({ endpoint: S3_ENDPOINT }, 'S3 unreachable (cached) — evidence stored locally only');
        return { stored: true, prePath, postPath, attestation: diff.attestationSig };
      }
      const { S3Client, PutObjectCommand }: any = await import('@aws-sdk/client-s3').catch(() => ({ S3Client: null }));
      if (S3Client) {
        const client = new S3Client({ endpoint: S3_ENDPOINT, region: 'us-east-1', credentials: { accessKeyId: process.env.S3_ACCESS_KEY || 'vmr', secretAccessKey: process.env.S3_SECRET_KEY || 'vmrminio123' }, forcePathStyle: true });
        await client.send(new PutObjectCommand({ Bucket: S3_BUCKET, Key: `${rec.deviceId}/${rec.findingId}/pre.json`, Body: JSON.stringify(rec.preJson), ContentType: 'application/json' }));
        await client.send(new PutObjectCommand({ Bucket: S3_BUCKET, Key: `${rec.deviceId}/${rec.findingId}/post.json`, Body: JSON.stringify(rec.postJson), ContentType: 'application/json' }));
        await client.send(new PutObjectCommand({ Bucket: S3_BUCKET, Key: `${rec.deviceId}/${rec.findingId}/diff.json`, Body: JSON.stringify(diff), ContentType: 'application/json' }));
        logger.info(`evidence uploaded to s3 ${rec.deviceId}/${rec.findingId} (pre/post/diff)`);
      }
    } catch (e) {
      logger.warn({ err: String(e).slice(0, 150) }, 's3 upload failed, local only');
    }
  }

  logger.info({ deviceId: rec.deviceId, findingId: rec.findingId, preHash: diff.preHash, postHash: diff.postHash }, 'evidence stored');
  return { stored: true, prePath, postPath, attestation: diff.attestationSig };
}

export async function getEvidenceDiff(deviceId: string, findingId: string): Promise<any | null> {
  const diffPath = localPath(deviceId, findingId, 'diff');
  try {
    const txt = await fs.promises.readFile(diffPath, 'utf8');
    return JSON.parse(txt);
  } catch {
    return null;
  }
}

export async function getEvidenceBundle(deviceId?: string): Promise<Buffer> {
  // Real ZIP via archiver (was concatenated-text stub)
  const archiverMod: any = await import('archiver');
  const archiver = archiverMod.default ?? archiverMod;
  const files: string[] = [];
  async function walk(dir: string) {
    const entries = await fs.promises.readdir(dir, { withFileTypes: true }).catch(() => []);
    for (const e of entries as any) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) await walk(p);
      else files.push(p);
    }
  }
  await fs.promises.mkdir(EVIDENCE_ROOT, { recursive: true });
  await walk(EVIDENCE_ROOT);
  const filtered = deviceId ? files.filter((f) => f.includes(deviceId)) : files;

  return new Promise((resolve, reject) => {
    const archive = archiver('zip', { zlib: { level: 9 } });
    const chunks: Buffer[] = [];
    archive.on('data', (c: Buffer) => chunks.push(c));
    archive.on('end', () => resolve(Buffer.concat(chunks)));
    archive.on('error', reject);
    if (!filtered.length) {
      archive.append('No evidence records yet — run a remediation to generate before/after proof.', { name: 'README.txt' });
    }
    for (const f of filtered.slice(0, 500)) {
      archive.file(f, { name: path.relative(EVIDENCE_ROOT, f) });
    }
    archive.finalize();
  });
}

export { sha256Json };
