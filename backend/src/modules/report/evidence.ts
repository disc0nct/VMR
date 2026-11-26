import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import pino from 'pino';
import { sha256Json } from '../../lib/hash.js';
// AG-024 (evidence boundary). The vocabulary is IMPORTED, never restated: a sixth
// copy of a secret list is a list that will drift, and this repository has been
// bitten five times by a restated expression. The Go side is pinned against this
// exact module in both directions by `agent/supervisor/redaction_contract_test.go`.
import { redactDiagnosticText } from '../../lib/diagnostic-redaction.js';
import { signCommand } from '../../lib/pki.js';
import { findDeviceResultKey, hashCommandNonce } from '../../lib/command-store.js';
import { verifyResultProof, type ResultProofCommandBinding } from '../../lib/result-proof.js';
import { EVIDENCE_STAGING_PREFIX, fsyncFile, isEvidenceStagingName, publishStagedDirectory } from './evidence-publish.js';
export { EVIDENCE_STAGING_PREFIX, isEvidenceStagingName };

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

/**
 * Deep-scrub an arbitrary caller-supplied JSON value for storage.
 *
 * ## WHY THIS IS NOT `redactDiagnostic`
 *
 * `redactDiagnostic` is an ALLOW-LIST: it keeps only `SAFE_DIAGNOSTIC_FIELDS` and
 * drops every other key. That is the right shape for a diagnostic envelope, where
 * the consumer decides which fields it reads. It is the WRONG shape for an evidence
 * record, which exists to be a faithful record - silently dropping the caller's
 * fields would destroy the thing evidence is FOR, and an allow-list applied to
 * evidence would be a quieter version of the same defect this function exists to
 * close.
 *
 * So evidence gets a DENY-LIST over the same shared vocabulary: every string is
 * passed through `redactDiagnosticText` - one implementation, the one pinned
 * against the Go agent in both directions - and the structure is preserved.
 *
 * ## WHY IT IS RECURSIVE AND WHY THERE IS A DEPTH BOUND
 *
 * `preJson`/`postJson` arrive straight from `req.body`, so a credential can be at
 * any depth: `{a:{b:{c:{stdout:"token=..."}}}}`. A single-level scrub would pass
 * the moment the value was not directly under a known key.
 *
 * The depth and breadth bounds are not politeness. An unbounded recursive walk over
 * caller-supplied JSON is a stack-overflow and CPU surface, and `storeEvidence` is
 * on a write route an authenticated operator can call in a loop. A value cut by
 * either bound is REPLACED, not truncated in place: half an object with a dangling
 * brace is not evidence, and silently dropping a branch would produce a record that
 * looks complete and is not - the absence this campaign keeps finding.
 */
const EVIDENCE_MAX_DEPTH = 12;
const EVIDENCE_MAX_KEYS = 2000;
const EVIDENCE_CUT = '[truncated: evidence value exceeded the redaction walk bound]';

/** Count the redactions performed, so the caller can REPORT rather than assume. */
export const EVIDENCE_REDACTION_COUNTER = { lastCount: 0 };

function redactEvidenceJson(value: unknown, depth = 0, budget = { keys: 0 }): unknown {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') {
    const n = redactionsIn(value);
    EVIDENCE_REDACTION_COUNTER.lastCount += n;
    return n > 0 ? redactDiagnosticText(value) : value;
  }
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') return value;
  if (typeof value !== 'object') return value;

  if (depth >= EVIDENCE_MAX_DEPTH) return EVIDENCE_CUT;
  if (Array.isArray(value)) {
    // A key budget over array INDICES too, so a million-element array is bounded.
    return value.slice(0, EVIDENCE_MAX_KEYS).map((v) => redactEvidenceJson(v, depth + 1, budget));
  }
  if (budget.keys >= EVIDENCE_MAX_KEYS) return EVIDENCE_CUT;
  budget.keys += 1;

  const out: Record<string, unknown> = {};
  for (const key of Object.keys(value as Record<string, unknown>)) {
    if (budget.keys >= EVIDENCE_MAX_KEYS) { out[EVIDENCE_CUT] = true; break; }
    budget.keys += 1;
    out[key] = redactEvidenceJson((value as Record<string, unknown>)[key], depth + 1, budget);
  }
  return out;
}

/** How many credential-shaped substrings a string holds, without altering it. */
function redactionsIn(s: string): number {
  if (!s) return 0;
  if (s === redactDiagnosticText(s)) return 0;
  return 1;
}

/**
 * Scrub an evidence payload, and RESET the counter first.
 *
 * The counter is reset per call rather than accumulated so the number an operator
 * sees is about THAT record. A monotonically rising total is the shape this
 * campaign has had to unpick twice - a "redactions: 47" on a record that contains
 * none of its own is worse than no number at all.
 */
export function redactEvidenceRecord(value: unknown): unknown {
  EVIDENCE_REDACTION_COUNTER.lastCount = 0;
  return redactEvidenceJson(value);
}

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
/**
 * P1 Task 13 adds two fields to the stored arm, and both exist because the old
 * one-field answer could not be acted on.
 *
 * durable is WHICH stores the record actually reached. The old code returned
 * stored: true whether or not the S3 upload had happened, so "evidence is
 * archived" and "evidence is archived where the contract says" were the same
 * answer, and an S3 outage was a debug line above a success.
 *
 * publication is HOW the record became visible: 'atomic' means one rename, so
 * no reader can ever observe a half-written record. It is reported rather than
 * assumed, because an atomicity claim that is only ever one value is a claim
 * nobody checked.
 */
export type StoreEvidenceResult =
  | {
      stored: true;
      prePath: string;
      postPath: string;
      attestation: string;
      /** 'local-and-remote' | 'local-only'. Never 'remote' alone: local is where it lands first. */
      durable: 'local-and-remote' | 'local-only';
      /** 'atomic' when the directory was published by a single rename. */
      publication: 'atomic' | 'in-place';
    }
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

  // AG-024 (evidence boundary): the caller's JSON is scrubbed ONCE, here, before
  // it is hashed and before it is written.
  //
  // WHY HERE AND NOT AT THE ROUTE. `POST /report/evidence` destructures
  // `preJson`/`postJson` straight out of `req.body` (report/routes.ts:1090) and
  // hands them to this function, which writes them to `pre.json` / `post.json` on
  // disk. So an operator holding a write-role JWT could POST a credential and
  // have the platform persist it in cleartext - a second, larger hole than the one
  // the four `slice(0, 2000)` sites were, and one that no agent-side redaction
  // can reach because no agent is involved. The remediation caller already
  // inherits the new redaction (it reads stdout back out of the stored
  // `resultJson`), which is exactly why fixing it at the route would have left
  // this path open.
  //
  // ORDER, AND IT IS LOAD-BEARING HERE FOR A DIFFERENT REASON THAN BEFORE. The
  // hash and the file MUST be derived from the SAME bytes or the evidence stops
  // verifying: a `preHash` over the raw payload and a `pre.json` holding the
  // redacted one would differ, and a verifier comparing them would report a
  // tampered record. So redaction happens once, up front, and everything
  // downstream - the fallback hashes, the `changed` comparison, the three files -
  // reads the scrubbed object. A caller-supplied `preHash` is still taken at
  // face value, because it is the DEVICE's hash of the host state and is not
  // derived from this payload at all.
  const safePreJson = redactEvidenceRecord(rec.preJson);
  const safePostJson = redactEvidenceRecord(rec.postJson);

  // Provenance is resolved BEFORE the first write (P1 Task 5). The old order
  // wrote pre.json/post.json, then discovered the command store was unreadable
  // and still persisted diff.json with a confident "unverified: names a nonce
  // the store never issued" — a verdict about a check that never ran, recorded
  // under the caller's device/finding pair. On `unavailable` this function now
  // returns without creating, reading or writing a single byte.
  const preHash = rec.preHash || sha256Json(safePreJson);
  const postHash = rec.postHash || sha256Json(safePostJson);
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

  // P1 Task 13: NOTHING is written to the live record directory any more. The
  // whole record is built in a private staging directory and published with a
  // single rename (see evidence-publish.ts for the measurement this replaces).
  // A crash before that rename leaves no half-written record for a reader to
  // find - the failure it leaves is an ABSENT record, which is honest, rather
  // than a partial one, which is not.
  const finalDir = path.dirname(prePath);
  // The staging directory is a SIBLING of the live record directory, not a
  // child of it, so `getEvidenceBundle`'s depth walk and the Task 14 selection
  // never have to reason about a record that is mid-publication.
  const stagingDir = path.join(
    path.dirname(finalDir),
    EVIDENCE_STAGING_PREFIX + path.basename(finalDir) + '-' + crypto.randomBytes(6).toString('hex'),
  );

  // The `changed` comparison reads the SCRUBBED pair, for the same reason the
  // hashes do: a comparison over two different byte sequences than the ones on disk
  // would report a change that is only a redaction, and would hide a real one that
  // redaction made identical. `rec.changed` supplied by the caller still wins,
  // because that is an explicit assertion rather than a derivation.
  const computedChanged = rec.changed ?? (JSON.stringify(safePreJson) !== JSON.stringify(safePostJson) || (rec.preHash || preHash) !== (rec.postHash || postHash));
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
    preJson: safePreJson,
    postJson: safePostJson,
  };
  // The staged set. pre.json, post.json and diff.json are all written HERE, all
  // fsynced, and only then published - so the three files become visible as one
  // unit or not at all.
  //
  // The two payload files carry the SCRUBBED objects, which is the whole point of
  // computing `safePreJson`/`safePostJson` before anything else: these three
  // `JSON.stringify` calls are the only place the caller's bytes reach the disk,
  // and an evidence tree is the LAST place a credential should still be readable -
  // it is copied by export, by S3, and by whatever an operator attaches to a
  // ticket. The hashes above are over the same objects, so the record still
  // verifies.
  const staged: Array<[string, string]> = [
    [path.join(stagingDir, 'pre.json'), JSON.stringify(safePreJson, null, 2)],
    [path.join(stagingDir, 'post.json'), JSON.stringify(safePostJson, null, 2)],
    [path.join(stagingDir, 'diff.json'), JSON.stringify(diff, null, 2)],
  ];
  let publication: 'atomic' | 'in-place';
  try {
    await fs.promises.mkdir(stagingDir, { recursive: true });
    for (const [file, body] of staged) {
      await fs.promises.writeFile(file, body, 'utf8');
      await fsyncFile(file);
    }
    publication = await publishStagedDirectory(stagingDir, finalDir);
  } catch (err) {
    // The record was NOT published. Remove the staging directory so the next
    // attempt starts clean, and surface the failure rather than leaving a
    // .staging-* directory a future walk could mistake for evidence.
    await fs.promises.rm(stagingDir, { recursive: true, force: true }).catch(() => {});
    throw err;
  }

  let uploaded = false;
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
        return { stored: true, prePath, postPath, attestation: diff.attestationSig, durable: 'local-only', publication };
      }
      const { S3Client, PutObjectCommand }: any = await import('@aws-sdk/client-s3').catch(() => ({ S3Client: null }));
      if (S3Client) {
        // No default credential, ever - see resolveS3Credentials. An absent or
        // half-configured pair is a configuration error, so say which variables
        // are missing and keep the local copy written above.
        const creds = resolveS3Credentials();
        if (!creds) {
          logger.warn(
            { endpoint: S3_ENDPOINT },
            'S3 is configured but S3_ACCESS_KEY / S3_SECRET_KEY are not both set - evidence stays on local disk. Set both to enable remote evidence storage.',
          );
        } else {
          const client = new S3Client({ endpoint: S3_ENDPOINT, region: 'us-east-1', credentials: creds, forcePathStyle: true });
          // The S3 copy carries the same scrubbed objects as the local one. Redacting
          // only the disk copy would leave the credential readable in whichever store
          // the deployment happens to enable, which is the worse half: an object store
          // is the copy that outlives the host and gets shared.
          await client.send(new PutObjectCommand({ Bucket: S3_BUCKET, Key: `${rec.deviceId}/${rec.findingId}/pre.json`, Body: JSON.stringify(safePreJson), ContentType: 'application/json' }));
          await client.send(new PutObjectCommand({ Bucket: S3_BUCKET, Key: `${rec.deviceId}/${rec.findingId}/post.json`, Body: JSON.stringify(safePostJson), ContentType: 'application/json' }));
          await client.send(new PutObjectCommand({ Bucket: S3_BUCKET, Key: `${rec.deviceId}/${rec.findingId}/diff.json`, Body: JSON.stringify(diff), ContentType: 'application/json' }));
          logger.info(`evidence uploaded to s3 ${rec.deviceId}/${rec.findingId} (pre/post/diff)`);
          uploaded = true;
        }
      }
    } catch (e) {
      logger.warn({ err: String(e).slice(0, 150) }, 's3 upload failed, local only');
    }
  }

  // P1 Task 13: the S3 arm's outcome is now a REPORTED value, not an assumption.
  // durable starts at 'local-only' and is only raised to 'local-and-remote'
  // by a completed upload, so an unreachable endpoint, a missing credential and
  // a thrown SDK error all say the same true thing.
  let durable: 'local-and-remote' | 'local-only' = 'local-only';
  if (uploaded) durable = 'local-and-remote';
  logger.info({ deviceId: rec.deviceId, findingId: rec.findingId, preHash: diff.preHash, postHash: diff.postHash, durable, publication }, 'evidence stored');
  return { stored: true, prePath, postPath, attestation: diff.attestationSig, durable, publication };
}

/**
 * Resolve the S3 credentials, or `null` when they are not configured.
 *
 * There is deliberately NO default. This decision used to be inlined at the call
 * site as
 *   `accessKeyId:   process.env.S3_ACCESS_KEY  || 'vmr'`
 *   `secretAccessKey: process.env.S3_SECRET_KEY || 'vmrminio123'`
 * which are values printed in this repository. Two bad outcomes and no good one:
 * against a store still carrying that published default it uploaded evidence
 * with a publicly-known credential, and against a correctly-configured store it
 * failed 401 and degraded to local-only storage behind a debug line. P1 Task 34
 * removed those credentials from compose, which turned the second case from
 * "works by accident" into "silently broken".
 *
 * An absent credential is a CONFIGURATION ERROR. Returning null makes that rule
 * explicit and testable, and the caller keeps the local copy it already wrote.
 * Half-configured counts as absent: signing with an empty half yields a
 * confusing 401 rather than an honest "S3 is not configured".
 */
export function resolveS3Credentials(
  env: { S3_ACCESS_KEY?: string; S3_SECRET_KEY?: string } = process.env,
): { accessKeyId: string; secretAccessKey: string } | null {
  const accessKeyId = (env.S3_ACCESS_KEY ?? '').trim();
  const secretAccessKey = (env.S3_SECRET_KEY ?? '').trim();
  if (!accessKeyId || !secretAccessKey) return null;
  return { accessKeyId, secretAccessKey };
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

// ── Evidence bundle (P1 Task 14) ────────────────────────────────────────────
/**
 * Hard caps on ONE bundle.
 *
 * The evidence tree is grown by remote agents — an agent uploads pre/post JSON
 * for every remediation it runs — so its size is not under the operator's
 * control. The old implementation collected every file under the root, filtered
 * by substring, `slice(0, 500)`-ed the result and concatenated the whole
 * archive into one in-process Buffer with no byte cap at all: an unbounded
 * memory sink, and a SILENT drop (a bundle holding half a device's evidence was
 * byte-for-byte indistinguishable from a complete one, including to the
 * SHA-256 header the console shows inline as its integrity proof).
 *
 * The 500-file count cap is kept; the byte caps are new; and reaching either is
 * now reported to the caller instead of being invisible.
 */
export const EVIDENCE_BUNDLE_CAPS = {
  maxFiles: 500,
  maxTotalBytes: 64 * 1024 * 1024,
  maxFileBytes: 8 * 1024 * 1024,
} as const;

/** Which cap stopped the archive. Never reported as anything else. */
export type EvidenceBundleTruncation = 'file-count' | 'total-bytes' | 'file-bytes';

export interface EvidenceBundle {
  zip: Buffer;
  /** Files actually written into the archive. */
  included: number;
  /** Files the exact selection matched, BEFORE the caps were applied. */
  matched: number;
  /** Uncompressed source bytes written. */
  bytes: number;
  truncated: boolean;
  truncationReason: EvidenceBundleTruncation | null;
  /** Entries refused because they were symlinks or not regular files. */
  refused: { links: number; irregular: number };
}

/** Depth guard for the tree walk: `<root>/<device>/<finding>/<file>` is 3. */
const EVIDENCE_WALK_MAX_DEPTH = 8;

/**
 * P1 Task 14: is `absolute` a regular file inside the evidence subtree of
 * `deviceId`?
 *
 * The test is an EXACT comparison of the FIRST normalized path segment below
 * EVIDENCE_ROOT, on the path RELATIVE to that root. The old filter was
 * `files.filter((f) => f.includes(deviceId))` — a substring test against the
 * whole ABSOLUTE path, which matched three unrelated things at once:
 *
 *   1. a device whose id merely STARTS with this one (`dev_1` matched
 *      `dev_10/…` and `dev_1x/…`, so one device's download carried two other
 *      devices' before/after proof),
 *   2. any path that merely CONTAINS the id anywhere, and
 *   3. — worst — EVERY file, whenever EVIDENCE_ROOT itself happened to contain
 *      the id as a substring, because the match was against the absolute path
 *      rather than the segment. The device filter then silently degraded to
 *      "no filter at all".
 *
 * The route has already proved the caller owns `deviceId`; this is the second,
 * independent half — the directory that is actually read is the one the
 * validated id names, not one that looks like it.
 */
function ownedEvidenceFile(root: string, deviceId: string, absolute: string): boolean {
  const rel = path.relative(root, absolute);
  // No relative path, or one that climbs out of the root, is not ours.
  if (!rel || path.isAbsolute(rel) || rel === '..' || rel.startsWith(`..${path.sep}`) || rel.startsWith('../')) return false;
  const segments = rel.split(/[\\/]+/).filter((s) => s !== '');
  // `<root>/<device>/<file>` at minimum: a file must sit BELOW the device dir.
  if (segments.length < 2) return false;
  if (segments.some((s) => s === '.' || s === '..')) return false;
  // EXACT. Not a prefix, not a substring, case-sensitively equal.
  if (segments[0] !== deviceId) return false;
  // Belt and braces: the resolved path must still be inside the device dir.
  return path.resolve(absolute).startsWith(path.join(root, deviceId) + path.sep);
}

const NO_EVIDENCE_README = 'No evidence records yet — run a remediation to generate before/after proof.';

export async function getEvidenceBundle(deviceId?: string): Promise<EvidenceBundle> {
  // Real ZIP via archiver (was concatenated-text stub)
  const archiverMod: any = await import('archiver');
  const archiver = archiverMod.default ?? archiverMod;
  const root = path.resolve(EVIDENCE_ROOT);
  // Reuse the ONE id allow-list the read/write paths already share, so the
  // bundle cannot be pointed at a segment the rest of the module rejects.
  // `undefined` (no filter at all, the SuperAdmin platform bundle) is the ONLY
  // way to skip selection: an empty string is a rejected id, not a request for
  // everything.
  const wanted = deviceId === undefined ? null : safeEvidenceSegment(deviceId);
  const selected: { absolute: string; name: string; size: number }[] = [];
  const refused = { links: 0, irregular: 0 };
  let matched = 0;
  let bytes = 0;
  let truncated = false;
  let truncationReason: EvidenceBundleTruncation | null = null;

  const note = (reason: EvidenceBundleTruncation) => {
    truncated = true;
    if (!truncationReason) truncationReason = reason;
  };
  // The walk has TWO phases. Until the file cap it lstats every entry (symlink
  // safety, staging exclusion, regular-file check) and collects. After the cap
  // it only counts dirents, because `matched` is a reported number ("505 files
  // matched, 500 were included") but lstat on every remaining file is what made
  // a 33k-file lab evidence tree take >8s on Windows.
  let stopped = false;

  async function walk(dir: string, depth: number): Promise<void> {
    if (depth > EVIDENCE_WALK_MAX_DEPTH) return;
    const entries = await fs.promises.readdir(dir, { withFileTypes: true }).catch(() => []);
    for (const e of entries as any[]) {
      const p = path.join(dir, e.name);
      // A device-scoped bundle only descends into that device's directory at
      // the root; without this the walk traversed every other device's tree to
      // discard it one file at a time.
      if (depth === 0 && wanted && e.isDirectory() && e.name !== wanted) continue;
      if (stopped) {
        // Counting phase: dirent types only. No lstat, no archive work.
        if (e.isDirectory()) { if (!isEvidenceStagingName(e.name)) await walk(p, depth + 1); }
        else if (e.isFile()) matched += 1;
        continue;
      }
      // `withFileTypes` reports the dirent type, but a SYMLINK must never be
      // followed and never be archived: a link planted inside one device's
      // directory pointing at another device's directory would put that
      // device's proof into this bundle under a plausible-looking path. lstat
      // decides, not the dirent and not a resolved target.
      let stat: fs.Stats;
      try { stat = await fs.promises.lstat(p); } catch { continue; }
      if (stat.isSymbolicLink()) { refused.links += 1; continue; }
      // P1 Task 13: a .staging-* directory is a PUBLICATION IN PROGRESS, not
      // evidence. The old walk descended into it, so a record that was mid-write
      // was archived as a member of the device's evidence - which is the
      // half-written record this whole change exists to stop, re-introduced one
      // layer up.
      if (stat.isDirectory()) {
        if (isEvidenceStagingName(e.name)) continue;
        await walk(p, depth + 1);
        continue;
      }
      // Sockets, FIFOs and device nodes are not evidence; archiving one would
      // block the walk on a FIFO read forever.
      if (!stat.isFile()) { refused.irregular += 1; continue; }
      if (wanted && !ownedEvidenceFile(root, wanted, p)) continue;
      matched += 1;
      if (selected.length >= EVIDENCE_BUNDLE_CAPS.maxFiles) { note('file-count'); stopped = true; continue; }
      if (stat.size > EVIDENCE_BUNDLE_CAPS.maxFileBytes) { note('file-bytes'); continue; }
      if (bytes + stat.size > EVIDENCE_BUNDLE_CAPS.maxTotalBytes) { note('total-bytes'); stopped = true; continue; }
      // ZIP paths are POSIX-separated by specification. `path.relative` returns
      // the platform separator, so on Windows the old code wrote entries named
      // `dev_1\evidence.json`, which most extractors treat as ONE opaque file
      // name rather than a directory.
      const name = path.relative(root, p).split(path.sep).join('/');
      selected.push({ absolute: p, name, size: stat.size });
      bytes += stat.size;
    }
  }

  await fs.promises.mkdir(root, { recursive: true });
  const rootStat = await fs.promises.lstat(root).catch(() => null);
  // A symlinked EVIDENCE_ROOT would make every path below it resolve outside
  // the tree the operator configured; refuse to walk it rather than serve it.
  if (rootStat && rootStat.isDirectory() && !rootStat.isSymbolicLink()) await walk(root, 0);

  return new Promise<EvidenceBundle>((resolve, reject) => {
    const archive = archiver('zip', { zlib: { level: 9 } });
    const chunks: Buffer[] = [];
    let settled = false;
    const finish = (value: EvidenceBundle) => { if (!settled) { settled = true; resolve(value); } };
    const fail = (err: unknown) => { if (!settled) { settled = true; reject(err); } };
    archive.on('data', (c: Buffer) => chunks.push(c));
    archive.on('end', () => finish({ zip: Buffer.concat(chunks), included: selected.length, matched, bytes, truncated, truncationReason, refused }));
    archive.on('warning', (e: any) => logger.warn({ err: String(e?.message || e).slice(0, 150) }, 'evidence bundle warning'));
    archive.on('error', fail);
    if (!selected.length) {
      // Never a bare "nothing here" when files were actually found and then
      // dropped: say which cap took them, so an empty bundle is never mistaken
      // for a device with no evidence.
      archive.append(
        truncated
          ? `No evidence files were included: ${matched} matched this device but the bundle ${truncationReason} cap stopped the archive. Narrow the request or raise EVIDENCE_BUNDLE_CAPS.`
          : NO_EVIDENCE_README,
        { name: 'README.txt' },
      );
    }
    for (const f of selected) archive.file(f.absolute, { name: f.name });
    try {
      const done = archive.finalize();
      if (done && typeof done.catch === 'function') done.catch(fail);
    } catch (e) { fail(e); }
  });
}

export { sha256Json };
