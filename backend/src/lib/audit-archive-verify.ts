/** Pure, fail-closed verification for sealed audit archive segments. */
import crypto from 'node:crypto';
import { TextDecoder } from 'node:util';
import {
  AUDIT_ARCHIVE_MANIFEST_FIELDS,
  AuditArchiveError,
  auditArchiveManifestBytes,
  auditArchiveStorageReference,
  canonicalAuditArchiveEvent,
  canonicalAuditArchiveManifest,
  validateAuditArchiveEvents,
} from './audit-archive.js';
import type {
  AuditArchiveManifestV1,
  AuditArchiveSegmentRecord,
  AuditArchiveStore,
} from './audit-archive.js';
import { auditCheckpointCanonicalBytes, canonicalCheckpointStatement } from './audit-checkpoint.js';
import type {
  AuditCheckpointRecord,
  AuditCheckpointTailEvent,
  CheckpointReader,
  CheckpointSignatureInput,
} from './audit-checkpoint-verify.js';
import { verifyAuditCheckpoints } from './audit-checkpoint-verify.js';
import type { AuditCheckpointFailureCode } from './audit-checkpoint-verify.js';

export type AuditArchiveFailureCode =
  | 'ARCHIVE_STORAGE_INVALID'
  | 'ARCHIVE_MANIFEST_INVALID'
  | 'ARCHIVE_MANIFEST_HASH_MISMATCH'
  | 'ARCHIVE_MANIFEST_CANONICAL_MISMATCH'
  | 'ARCHIVE_METADATA_MISMATCH'
  | 'ARCHIVE_CHECKPOINT_MISMATCH'
  | 'ARCHIVE_SIGNATURE_INVALID'
  | 'ARCHIVE_MISSING'
  | 'ARCHIVE_READER_ERROR'
  | 'ARCHIVE_HASH_MISMATCH'
  | 'ARCHIVE_SIZE_MISMATCH'
  | 'ARCHIVE_JSONL_INVALID'
  | 'ARCHIVE_ROW_COUNT_MISMATCH'
  | 'ARCHIVE_SEQ_GAP'
  | 'ARCHIVE_DUPLICATE_EVENT'
  | 'ARCHIVE_BOUNDARY_MISMATCH'
  | 'ARCHIVE_WINDOW_MISMATCH'
  | 'ARCHIVE_CHAIN_BREAK'
  | 'ARCHIVE_EVENT_HASH_MISMATCH'
  | 'ARCHIVE_HEAD_MISMATCH';

export interface AuditArchiveFailure {
  code: AuditArchiveFailureCode;
  message: string;
  checkpointSeq?: number;
  seq?: number;
}

export interface AuditArchiveSegmentVerification {
  valid: boolean;
  failures: AuditArchiveFailure[];
  archiveBytes: Buffer | null;
  manifestBytes: Buffer | null;
}

export interface AuditArchiveSegmentVerifyOptions {
  readArchive(record: AuditArchiveSegmentRecord): Promise<Buffer>;
  verifySignature(input: CheckpointSignatureInput): boolean | Promise<boolean>;
}

function failure(code: AuditArchiveFailureCode, message: string, checkpointSeq?: number, seq?: number): AuditArchiveFailure {
  return { code, message, ...(checkpointSeq === undefined ? {} : { checkpointSeq }), ...(seq === undefined ? {} : { seq }) };
}

function manifestFromRecord(record: AuditArchiveSegmentRecord): Record<string, unknown> {
  const value: Record<string, unknown> = {};
  for (const field of AUDIT_ARCHIVE_MANIFEST_FIELDS) value[field] = record[field];
  return value;
}

function checkpointMatches(record: AuditArchiveSegmentRecord, checkpoint: AuditCheckpointRecord, previous: AuditCheckpointRecord | null): boolean {
  if (record.checkpointSeq !== checkpoint.seq) return false;
  if (record.windowStart !== checkpoint.windowStart || record.windowEnd !== checkpoint.windowEnd) return false;
  if (record.prevHead !== checkpoint.prevHead || record.head !== checkpoint.head) return false;
  if (record.firstSeq !== checkpoint.firstSeq || record.lastSeq !== checkpoint.lastSeq) return false;
  if (record.firstEventId !== checkpoint.firstEventId || record.lastEventId !== checkpoint.lastEventId) return false;
  if (record.eventCount !== checkpoint.eventCount || record.totalEvents !== checkpoint.totalEvents) return false;
  if (record.chainVersion !== checkpoint.chainVersion || record.hashAlgorithm !== checkpoint.hashAlgorithm) return false;
  if (record.createdAt !== checkpoint.createdAt) return false;
  if (previous) {
    if (checkpoint.windowStart !== previous.windowEnd || checkpoint.prevHead !== previous.head) return false;
    if (checkpoint.eventCount > 0 && checkpoint.firstSeq !== previous.totalEvents + 1) return false;
  } else if (checkpoint.seq === 1) {
    if (checkpoint.prevHead !== 'genesis') return false;
    if (checkpoint.eventCount > 0 && checkpoint.firstSeq !== 1) return false;
  }
  return true;
}

function parseArchiveJsonl(bytes: Buffer, checkpointSeq: number): { events: AuditCheckpointTailEvent[]; failures: AuditArchiveFailure[] } {
  if (!bytes.length) return { events: [], failures: [] };
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return { events: [], failures: [failure('ARCHIVE_JSONL_INVALID', 'archive is not valid UTF-8', checkpointSeq)] };
  }
  if (!text.endsWith('\n')) return { events: [], failures: [failure('ARCHIVE_JSONL_INVALID', 'archive JSONL must end with a newline', checkpointSeq)] };
  const lines = text.slice(0, -1).split('\n');
  const events: AuditCheckpointTailEvent[] = [];
  for (let index = 0; index < lines.length; index++) {
    const line = lines[index];
    if (!line) return { events: [], failures: [failure('ARCHIVE_JSONL_INVALID', 'archive contains a blank JSONL row', checkpointSeq, index + 1)] };
    let parsed: unknown;
    try { parsed = JSON.parse(line); } catch {
      return { events: [], failures: [failure('ARCHIVE_JSONL_INVALID', 'archive contains invalid JSON', checkpointSeq, index + 1)] };
    }
    let event: AuditCheckpointTailEvent;
    try { event = canonicalAuditArchiveEvent(parsed as Record<string, unknown>); } catch (error) {
      return { events: [], failures: [failure('ARCHIVE_JSONL_INVALID', `archive row is not canonical: ${String(error)}`, checkpointSeq, index + 1)] };
    }
    if (JSON.stringify(event) !== line) {
      return { events: [], failures: [failure('ARCHIVE_JSONL_INVALID', 'archive JSONL bytes are not canonical fixed-field JSON', checkpointSeq, index + 1)] };
    }
    events.push(event);
  }
  return { events, failures: [] };
}

function eventFailureCode(code: string): AuditArchiveFailureCode {
  const stripped = code.replace(/^AUDIT_/, '');
  switch (stripped) {
    case 'ARCHIVE_ROW_COUNT_MISMATCH':
    case 'ARCHIVE_SEQ_GAP':
    case 'ARCHIVE_DUPLICATE_EVENT':
    case 'ARCHIVE_BOUNDARY_MISMATCH':
    case 'ARCHIVE_WINDOW_MISMATCH':
    case 'ARCHIVE_CHAIN_BREAK':
    case 'ARCHIVE_EVENT_HASH_MISMATCH':
    case 'ARCHIVE_HEAD_MISMATCH':
      return stripped;
    default:
      return 'ARCHIVE_JSONL_INVALID';
  }
}

/** Verify one archive without consulting the database or trusting its file path. */
export async function verifyAuditArchiveSegment(
  record: AuditArchiveSegmentRecord,
  checkpoint: AuditCheckpointRecord,
  options: AuditArchiveSegmentVerifyOptions,
  previous: AuditCheckpointRecord | null = null,
): Promise<AuditArchiveSegmentVerification> {
  const failures: AuditArchiveFailure[] = [];
  let archiveBytes: Buffer | null = null;
  let manifestBytes: Buffer | null = null;
  const seq = Number.isSafeInteger(record?.checkpointSeq) ? record.checkpointSeq : undefined;

  if (record.storageRef !== auditArchiveStorageReference(record.checkpointSeq)) {
    failures.push(failure('ARCHIVE_STORAGE_INVALID', 'archive storage reference is invalid', seq));
  }

  let manifest: AuditArchiveManifestV1;
  try {
    manifest = canonicalAuditArchiveManifest(manifestFromRecord(record));
  } catch (error) {
    failures.push(failure('ARCHIVE_MANIFEST_INVALID', `archive metadata is invalid: ${String(error)}`, seq));
    return { valid: false, failures, archiveBytes, manifestBytes };
  }
  for (const field of AUDIT_ARCHIVE_MANIFEST_FIELDS) {
    if (record[field] !== manifest[field]) failures.push(failure('ARCHIVE_METADATA_MISMATCH', `archive column ${field} differs from canonical metadata`, seq));
  }
  if (typeof record.manifestSha256 !== 'string' || !/^[0-9a-f]{64}$/.test(record.manifestSha256)) {
    failures.push(failure('ARCHIVE_MANIFEST_INVALID', 'manifestSha256 is invalid', seq));
  }
  if (typeof record.manifestJson !== 'string') {
    failures.push(failure('ARCHIVE_MANIFEST_INVALID', 'manifestJson is missing', seq));
    return { valid: false, failures, archiveBytes, manifestBytes };
  }
  manifestBytes = Buffer.from(record.manifestJson, 'utf8');
  if (crypto.createHash('sha256').update(manifestBytes).digest('hex') !== record.manifestSha256) {
    failures.push(failure('ARCHIVE_MANIFEST_HASH_MISMATCH', 'manifest bytes do not match manifestSha256', seq));
  }
  if (!manifestBytes.equals(auditArchiveManifestBytes(manifest))) {
    failures.push(failure('ARCHIVE_MANIFEST_CANONICAL_MISMATCH', 'manifest bytes are not canonical fixed-field JSON', seq));
  }

  let canonicalCheckpoint;
  try {
    canonicalCheckpoint = canonicalCheckpointStatement({
      version: checkpoint.version,
      seq: checkpoint.seq,
      windowStart: checkpoint.windowStart,
      windowEnd: checkpoint.windowEnd,
      prevHead: checkpoint.prevHead,
      head: checkpoint.head,
      firstSeq: checkpoint.firstSeq,
      lastSeq: checkpoint.lastSeq,
      firstEventId: checkpoint.firstEventId,
      lastEventId: checkpoint.lastEventId,
      eventCount: checkpoint.eventCount,
      totalEvents: checkpoint.totalEvents,
      chainVersion: checkpoint.chainVersion,
      hashAlgorithm: checkpoint.hashAlgorithm,
      createdAt: checkpoint.createdAt,
      keyId: checkpoint.keyId,
      keyFingerprint: checkpoint.keyFingerprint,
    });
  } catch (error) {
    failures.push(failure('ARCHIVE_CHECKPOINT_MISMATCH', `checkpoint is invalid: ${String(error)}`, seq));
    return { valid: false, failures, archiveBytes, manifestBytes };
  }
  if (checkpoint.statementJson !== auditCheckpointCanonicalBytes(canonicalCheckpoint).toString('utf8')) {
    failures.push(failure('ARCHIVE_CHECKPOINT_MISMATCH', 'checkpoint statement bytes are not canonical', seq));
  }
  if (!checkpointMatches(record, checkpoint, previous)) {
    failures.push(failure('ARCHIVE_CHECKPOINT_MISMATCH', 'archive metadata or continuity does not match its checkpoint', seq));
  }

  try {
    const validSignature = await options.verifySignature({
      bytes: manifestBytes,
      signature: record.signature,
      keyId: record.keyId,
      keyFingerprint: record.keyFingerprint,
    });
    if (!validSignature) failures.push(failure('ARCHIVE_SIGNATURE_INVALID', 'archive manifest signature did not verify', seq));
  } catch (error) {
    failures.push(failure('ARCHIVE_SIGNATURE_INVALID', `archive signature verifier failed: ${String(error)}`, seq));
  }

  try {
    archiveBytes = await options.readArchive(record);
  } catch (error) {
    if (error instanceof AuditArchiveError && error.code === 'AUDIT_ARCHIVE_MISSING') {
      failures.push(failure('ARCHIVE_MISSING', error.message, seq));
    } else {
      failures.push(failure('ARCHIVE_READER_ERROR', `unable to read archive: ${String(error)}`, seq));
    }
    return { valid: false, failures, archiveBytes, manifestBytes };
  }
  if (archiveBytes.byteLength !== record.archiveSizeBytes) failures.push(failure('ARCHIVE_SIZE_MISMATCH', 'archive byte length differs from the signed manifest', seq));
  if (crypto.createHash('sha256').update(archiveBytes).digest('hex') !== record.archiveSha256) failures.push(failure('ARCHIVE_HASH_MISMATCH', 'archive bytes do not match archiveSha256', seq));
  if (failures.length) return { valid: false, failures, archiveBytes, manifestBytes };

  const parsed = parseArchiveJsonl(archiveBytes, record.checkpointSeq);
  failures.push(...parsed.failures);
  if (failures.length) return { valid: false, failures, archiveBytes, manifestBytes };
  try {
    validateAuditArchiveEvents(checkpoint, parsed.events);
  } catch (error) {
    if (error instanceof AuditArchiveError) failures.push(failure(eventFailureCode(error.code), error.message, seq));
    else failures.push(failure('ARCHIVE_JSONL_INVALID', `archive validation failed: ${String(error)}`, seq));
  }
  return { valid: failures.length === 0, failures, archiveBytes, manifestBytes };
}

export type AuditIncrementalFailureCode =
  | AuditCheckpointFailureCode
  | AuditArchiveFailureCode
  | 'ARCHIVE_ANCHOR_UNAVAILABLE'
  | 'ARCHIVE_ORDER';

export interface AuditIncrementalFailure {
  code: AuditIncrementalFailureCode;
  message: string;
  checkpointSeq?: number;
}

export interface AuditIncrementalVerification {
  valid: boolean;
  checkpointValid: boolean;
  sealedPrefixContentVerified: boolean;
  verificationScope: 'ARCHIVED_PREFIX_AND_UNSEALED_TAIL_CONTENT';
  archiveSegmentsVerified: number;
  attestedEvents: number;
  newest: AuditCheckpointRecord | null;
  tailEvents: AuditCheckpointTailEvent[];
  failures: AuditIncrementalFailure[];
  limitations: Array<{ code: 'SEALED_PREFIX_CONTENT_NOT_VERIFIED' | 'EXTERNAL_WORM_RETENTION_NOT_VERIFIED'; message: string }>;
  /** Null only on success; otherwise the caller must use default full verification. */
  fallback: 'FULL_CHAIN_VERIFICATION_REQUIRED' | null;
}

export interface IncrementalAuditArchiveOptions {
  reader: CheckpointReader;
  store: AuditArchiveStore;
  readArchive(record: AuditArchiveSegmentRecord): Promise<Buffer>;
  verifySignature(input: CheckpointSignatureInput): boolean | Promise<boolean>;
}

const EXTERNAL_RETENTION_LIMITATION = Object.freeze({
  code: 'EXTERNAL_WORM_RETENTION_NOT_VERIFIED',
  message: 'Archive content is verified locally; external WORM/object-lock retention is an operator responsibility and is not verified here.',
} as const);
const SEALED_PREFIX_LIMITATION = Object.freeze({
  code: 'SEALED_PREFIX_CONTENT_NOT_VERIFIED',
  message: 'The newest checkpoint does not have a complete, verified archive chain, so sealed-prefix content is not verified.',
} as const);

/**
 * Verify the newest fully valid checkpoint only when every checkpoint through
 * it has a verified archive. The existing checkpoint verifier then supplies the
 * sole database-body read: the unsealed tail. A missing, duplicate, conflicting
 * or invalid archive is a non-success result, never a silent full scan or a
 * false sealed-prefix claim.
 */
export async function verifyIncrementalAuditArchives(
  options: IncrementalAuditArchiveOptions,
): Promise<AuditIncrementalVerification> {
  let checkpoints: AuditCheckpointRecord[];
  try {
    checkpoints = await options.reader.checkpoints();
    if (!Array.isArray(checkpoints)) throw new Error('checkpoints() did not return an array');
  } catch (error) {
    return {
      valid: false,
      checkpointValid: false,
      sealedPrefixContentVerified: false,
      verificationScope: 'ARCHIVED_PREFIX_AND_UNSEALED_TAIL_CONTENT',
      archiveSegmentsVerified: 0,
      attestedEvents: 0,
      newest: null,
      tailEvents: [],
      failures: [{ code: 'READER_ERROR', message: `unable to read checkpoints: ${String(error)}` }],
      limitations: [SEALED_PREFIX_LIMITATION, EXTERNAL_RETENTION_LIMITATION],
      fallback: 'FULL_CHAIN_VERIFICATION_REQUIRED',
    };
  }

  const snapshotReader: CheckpointReader = {
    checkpoints: () => checkpoints,
    readSegment: (query) => options.reader.readSegment(query),
    countSealedEvents: (throughSeq) => options.reader.countSealedEvents(throughSeq),
    readTailEvents: (afterSeq) => options.reader.readTailEvents(afterSeq),
    countEvents: () => options.reader.countEvents(),
  };
  const checkpointVerification = await verifyAuditCheckpoints(snapshotReader, options.verifySignature);
  const anchor = checkpointVerification.anchor;
  if (!checkpointVerification.checkpointValid || !anchor) {
    const failures: AuditIncrementalFailure[] = checkpointVerification.failures.map((item) => ({ ...item }));
    if (!failures.some((item) => item.code === 'READER_ERROR')) {
      failures.push({
        code: 'ARCHIVE_ANCHOR_UNAVAILABLE',
        message: anchor
          ? 'checkpoint verification failed; no archive anchor is trusted'
          : 'no fully valid checkpoint anchor exists',
      });
    }
    return {
      valid: false,
      checkpointValid: false,
      sealedPrefixContentVerified: false,
      verificationScope: 'ARCHIVED_PREFIX_AND_UNSEALED_TAIL_CONTENT',
      archiveSegmentsVerified: 0,
      attestedEvents: 0,
      newest: anchor,
      tailEvents: checkpointVerification.tailEvents,
      failures,
      limitations: [SEALED_PREFIX_LIMITATION, EXTERNAL_RETENTION_LIMITATION],
      fallback: 'FULL_CHAIN_VERIFICATION_REQUIRED',
    };
  }

  let records: AuditArchiveSegmentRecord[];
  try {
    records = await options.store.list();
    if (!Array.isArray(records)) throw new Error('archive list did not return an array');
  } catch (error) {
    return {
      valid: false,
      checkpointValid: true,
      sealedPrefixContentVerified: false,
      verificationScope: 'ARCHIVED_PREFIX_AND_UNSEALED_TAIL_CONTENT',
      archiveSegmentsVerified: 0,
      attestedEvents: 0,
      newest: anchor,
      tailEvents: checkpointVerification.tailEvents,
      failures: [{ code: 'ARCHIVE_READER_ERROR', message: `unable to list archives: ${String(error)}` }],
      limitations: [SEALED_PREFIX_LIMITATION, EXTERNAL_RETENTION_LIMITATION],
      fallback: 'FULL_CHAIN_VERIFICATION_REQUIRED',
    };
  }

  const failures: AuditIncrementalFailure[] = [];
  const bySeq = new Map<number, AuditArchiveSegmentRecord>();
  let previousSeq = 0;
  for (const record of records) {
    if (record.checkpointSeq > anchor.seq) continue;
    if (!Number.isSafeInteger(record.checkpointSeq) || record.checkpointSeq < 1 || record.checkpointSeq <= previousSeq || bySeq.has(record.checkpointSeq)) {
      failures.push({ code: 'ARCHIVE_ORDER', message: 'archive checkpoint sequences are duplicate, conflicting or out of order', checkpointSeq: record.checkpointSeq });
      break;
    }
    bySeq.set(record.checkpointSeq, record);
    previousSeq = record.checkpointSeq;
  }
  // Completeness is independent of the highest seq present: [2] with anchor 2
  // and [1,3] with anchor 3 are both incomplete, and the loop below must never
  // dereference an absent record.
  if (!failures.length) {
    const missing = Array.from({ length: anchor.seq }, (_, index) => index + 1).find((seq) => !bySeq.has(seq));
    if (missing !== undefined) {
      failures.push({
        code: 'ARCHIVE_ANCHOR_UNAVAILABLE',
        message: `newest checkpoint ${anchor.seq} is not fully archived; missing checkpoint archive ${missing}`,
        checkpointSeq: missing,
      });
    }
  }

  let verified = 0;
  if (!failures.length) {
    for (let seq = 1; seq <= anchor.seq; seq++) {
      const record = bySeq.get(seq);
      if (!record) {
        failures.push({ code: 'ARCHIVE_ANCHOR_UNAVAILABLE', message: `checkpoint ${seq} has no archive`, checkpointSeq: seq });
        break;
      }
      const checkpoint = checkpoints[seq - 1];
      const previous = seq === 1 ? null : checkpoints[seq - 2];
      const result = await verifyAuditArchiveSegment(record, checkpoint, options, previous);
      if (!result.valid) {
        failures.push(...result.failures.map((item) => ({ ...item })));
        break;
      }
      verified++;
    }
  }

  const valid = failures.length === 0 && verified === anchor.seq;
  return {
    valid,
    checkpointValid: true,
    sealedPrefixContentVerified: valid,
    verificationScope: 'ARCHIVED_PREFIX_AND_UNSEALED_TAIL_CONTENT',
    archiveSegmentsVerified: verified,
    attestedEvents: valid ? anchor.totalEvents : 0,
    newest: anchor,
    tailEvents: checkpointVerification.tailEvents,
    failures,
    limitations: valid ? [EXTERNAL_RETENTION_LIMITATION] : [SEALED_PREFIX_LIMITATION, EXTERNAL_RETENTION_LIMITATION],
    fallback: valid ? null : 'FULL_CHAIN_VERIFICATION_REQUIRED',
  };
}
