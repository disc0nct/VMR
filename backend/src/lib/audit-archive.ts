/**
 * Copy-on-write audit archives.
 *
 * An archive is the exact canonical JSONL representation of one checkpoint
 * window. Its fixed-field manifest is signed with the existing audit-checkpoint
 * keyring. AuditEvent rows are never deleted or rewritten by this module.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseJsonField } from './json-field.js';
import {
  AUDIT_CHAIN_VERSION,
  CHAIN_GENESIS,
  eventMatches,
  sortedChain,
  verifyChainReport,
} from './audit-chain.js';
import {
  auditCheckpointCanonicalBytes,
  canonicalCheckpointStatement,
} from './audit-checkpoint.js';
import type {
  AuditCheckpointRecord,
  AuditCheckpointTailEvent,
  CheckpointSignatureInput,
} from './audit-checkpoint-verify.js';

export const AUDIT_ARCHIVE_VERSION = 1 as const;
export const AUDIT_ARCHIVE_TEST_ROOT_ENV = 'VMR_TEST_ARCHIVE_DIR';
export const AUDIT_ARCHIVE_ROOT_ENV = 'AUDIT_ARCHIVE_DIR';

/** Fixed field order is part of the signed manifest byte contract. */
export const AUDIT_ARCHIVE_MANIFEST_FIELDS = [
  'version',
  'checkpointSeq',
  'windowStart',
  'windowEnd',
  'prevHead',
  'head',
  'firstSeq',
  'lastSeq',
  'firstEventId',
  'lastEventId',
  'eventCount',
  'totalEvents',
  'chainVersion',
  'hashAlgorithm',
  'archiveSha256',
  'archiveSizeBytes',
  'createdAt',
  'keyId',
  'keyFingerprint',
] as const;

/** Fixed field order is part of the deterministic JSONL byte contract. */
export const AUDIT_ARCHIVE_EVENT_FIELDS = [
  'seq',
  'id',
  'tenantId',
  'actorId',
  'action',
  'targetType',
  'targetId',
  'beforeJson',
  'afterJson',
  'createdAt',
  'prevHash',
  'hashChain',
] as const;

export interface AuditArchiveManifestV1 {
  version: typeof AUDIT_ARCHIVE_VERSION;
  checkpointSeq: number;
  windowStart: string;
  windowEnd: string;
  prevHead: string;
  head: string;
  firstSeq: number | null;
  lastSeq: number | null;
  firstEventId: string | null;
  lastEventId: string | null;
  eventCount: number;
  totalEvents: number;
  chainVersion: string;
  hashAlgorithm: 'sha256';
  archiveSha256: string;
  archiveSizeBytes: number;
  createdAt: string;
  keyId: string;
  keyFingerprint: string;
}

export interface AuditArchiveSegmentMetadata extends AuditArchiveManifestV1 {
  /** Hash of the exact signed manifest bytes; not a self-referential manifest field. */
  manifestSha256: string;
  /** Exact canonical manifest bytes, retained so downloads need no reconstruction. */
  manifestJson: string;
  signature: string;
  /** Relative, resolver-owned path. Never an absolute operator-supplied path. */
  storageRef: string;
}

export interface AuditArchiveSegmentRecord extends AuditArchiveSegmentMetadata {
  id: string;
  persistedAt: string;
}

export type AuditArchiveSourceEvent = Omit<AuditCheckpointTailEvent, 'seq'>;
export type AuditArchiveDialect = 'sqlite' | 'postgres';

export interface AuditArchiveSourceReader {
  dialect: AuditArchiveDialect;
  /** The complete chain prefix before the checkpoint's exclusive windowEnd. */
  readPrefix(windowEnd: string): Promise<AuditArchiveSourceEvent[]>;
}

export interface AuditArchiveStore {
  list(): Promise<AuditArchiveSegmentRecord[]>;
  find(checkpointSeq: number): Promise<AuditArchiveSegmentRecord | null>;
  insert(metadata: AuditArchiveSegmentMetadata): Promise<AuditArchiveSegmentRecord>;
}

export interface AuditArchiveSigningKey {
  keyId: string;
  keyFingerprint: string;
}

export type AuditArchiveErrorCode =
  | 'AUDIT_ARCHIVE_MANIFEST_INVALID'
  | 'AUDIT_ARCHIVE_EVENT_INVALID'
  | 'AUDIT_ARCHIVE_SOURCE_CHAIN_INVALID'
  | 'AUDIT_ARCHIVE_POSTGRES_JSONB_ORDERING_DRIFT'
  | 'AUDIT_ARCHIVE_ROW_COUNT_MISMATCH'
  | 'AUDIT_ARCHIVE_SEQ_GAP'
  | 'AUDIT_ARCHIVE_DUPLICATE_EVENT'
  | 'AUDIT_ARCHIVE_BOUNDARY_MISMATCH'
  | 'AUDIT_ARCHIVE_WINDOW_MISMATCH'
  | 'AUDIT_ARCHIVE_CHAIN_BREAK'
  | 'AUDIT_ARCHIVE_EVENT_HASH_MISMATCH'
  | 'AUDIT_ARCHIVE_HEAD_MISMATCH'
  | 'AUDIT_ARCHIVE_DIRECTORY_UNAVAILABLE'
  | 'AUDIT_ARCHIVE_STORAGE_INVALID'
  | 'AUDIT_ARCHIVE_STORAGE_CONFLICT'
  | 'AUDIT_ARCHIVE_MISSING'
  | 'AUDIT_ARCHIVE_INVALID'
  | 'AUDIT_ARCHIVE_CHECKPOINT_INVALID'
  | 'AUDIT_ARCHIVE_NOT_FOUND'
  | 'AUDIT_ARCHIVE_DB_UNAVAILABLE';

export class AuditArchiveError extends Error {
  readonly code: AuditArchiveErrorCode;
  readonly statusCode: number;
  constructor(code: AuditArchiveErrorCode, message: string, statusCode = 409) {
    super(message);
    this.name = 'AuditArchiveError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

const SHA256_HEX = /^[0-9a-f]{64}$/;
const KEY_ID = /^[A-Za-z0-9._-]{1,64}$/;
const CANONICAL_INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

function invalid(message: string): never {
  throw new AuditArchiveError('AUDIT_ARCHIVE_MANIFEST_INVALID', message, 400);
}

function isCount(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function isPositiveSeq(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 1;
}

function canonicalInstant(value: unknown, field: string): string {
  if (typeof value !== 'string' || !CANONICAL_INSTANT.test(value)) invalid(`${field} must be a canonical UTC instant`);
  const ms = Date.parse(value);
  if (!Number.isFinite(ms) || new Date(ms).toISOString() !== value) invalid(`${field} must be a canonical UTC instant`);
  return value;
}

function hashOrGenesis(value: unknown, field: string): string {
  if (typeof value !== 'string' || !(SHA256_HEX.test(value) || value === CHAIN_GENESIS)) {
    invalid(`${field} must be genesis or a lowercase sha256 hex digest`);
  }
  return value;
}

function optionalEventId(value: unknown, field: string): string | null {
  if (value == null) return null;
  if (typeof value !== 'string' || !value || value.length > 128) invalid(`${field} is invalid`);
  return value;
}

/** Normalize a manifest and emit its exact signed representation. */
export function canonicalAuditArchiveManifest(input: AuditArchiveManifestV1 | Record<string, unknown>): AuditArchiveManifestV1 {
  if (!input || typeof input !== 'object' || Array.isArray(input)) invalid('archive manifest must be an object');
  const record = input as Record<string, unknown>;
  const allowed = new Set<string>(AUDIT_ARCHIVE_MANIFEST_FIELDS);
  const unknown = Object.keys(record).filter((key) => !allowed.has(key));
  if (unknown.length) invalid(`archive manifest contains unsupported fields: ${unknown.sort().join(',')}`);
  for (const field of AUDIT_ARCHIVE_MANIFEST_FIELDS) {
    if (!Object.prototype.hasOwnProperty.call(record, field) || record[field] === undefined) invalid(`archive manifest.${field} is required`);
  }
  if (record.version !== AUDIT_ARCHIVE_VERSION) invalid(`archive manifest.version must be ${AUDIT_ARCHIVE_VERSION}`);
  if (!isPositiveSeq(record.checkpointSeq)) invalid('checkpointSeq must be a positive safe integer');
  if (record.chainVersion !== AUDIT_CHAIN_VERSION) invalid(`chainVersion must be ${AUDIT_CHAIN_VERSION}`);
  if (record.hashAlgorithm !== 'sha256') invalid('hashAlgorithm must be sha256');
  if (typeof record.keyId !== 'string' || !KEY_ID.test(record.keyId)) invalid('keyId is invalid');
  if (typeof record.keyFingerprint !== 'string' || !SHA256_HEX.test(record.keyFingerprint)) invalid('keyFingerprint is invalid');
  if (typeof record.archiveSha256 !== 'string' || !SHA256_HEX.test(record.archiveSha256)) invalid('archiveSha256 is invalid');
  if (!isCount(record.archiveSizeBytes)) invalid('archiveSizeBytes must be a non-negative safe integer');

  const windowStart = canonicalInstant(record.windowStart, 'windowStart');
  const windowEnd = canonicalInstant(record.windowEnd, 'windowEnd');
  const duration = Date.parse(windowEnd) - Date.parse(windowStart);
  if (duration <= 0 || duration > 24 * 60 * 60 * 1000) invalid('archive window must be positive and no longer than 24h');
  const createdAt = canonicalInstant(record.createdAt, 'createdAt');
  if (Date.parse(createdAt) < Date.parse(windowEnd)) invalid('createdAt cannot precede windowEnd');

  const prevHead = hashOrGenesis(record.prevHead, 'prevHead');
  const head = hashOrGenesis(record.head, 'head');
  const firstSeq = record.firstSeq == null ? null : record.firstSeq;
  const lastSeq = record.lastSeq == null ? null : record.lastSeq;
  const firstEventId = optionalEventId(record.firstEventId, 'firstEventId');
  const lastEventId = optionalEventId(record.lastEventId, 'lastEventId');
  const eventCount = record.eventCount;
  const totalEvents = record.totalEvents;
  if (!isCount(eventCount) || !isCount(totalEvents) || totalEvents < eventCount) invalid('archive counts are invalid');
  if (totalEvents - eventCount + (eventCount ? 1 : 0) < 1) invalid('archive sequence arithmetic is invalid');

  const empty = firstSeq === null && lastSeq === null && firstEventId === null && lastEventId === null;
  if (empty) {
    if (eventCount !== 0) invalid('an empty archive segment must have eventCount 0');
    if (head !== prevHead) invalid('an empty archive segment must carry the previous head');
  } else {
    if (!isPositiveSeq(firstSeq) || !isPositiveSeq(lastSeq)) invalid('a non-empty archive requires positive firstSeq and lastSeq');
    if (firstSeq > lastSeq || lastSeq - firstSeq + 1 !== eventCount) invalid('archive sequence arithmetic does not match eventCount');
    if (firstSeq !== totalEvents - eventCount + 1 || lastSeq !== totalEvents) invalid('archive segment is not a global chain suffix');
    if (firstSeq === lastSeq && firstEventId !== lastEventId) invalid('a one-event archive must use the same firstEventId and lastEventId');
    if (head === CHAIN_GENESIS) invalid('a non-empty archive must carry a sha256 head');
  }

  return {
    version: AUDIT_ARCHIVE_VERSION,
    checkpointSeq: record.checkpointSeq,
    windowStart,
    windowEnd,
    prevHead,
    head,
    firstSeq,
    lastSeq,
    firstEventId,
    lastEventId,
    eventCount,
    totalEvents,
    chainVersion: AUDIT_CHAIN_VERSION,
    hashAlgorithm: 'sha256',
    archiveSha256: record.archiveSha256,
    archiveSizeBytes: record.archiveSizeBytes,
    createdAt,
    keyId: record.keyId,
    keyFingerprint: record.keyFingerprint,
  };
}

export function auditArchiveManifestBytes(input: AuditArchiveManifestV1 | Record<string, unknown>): Buffer {
  return Buffer.from(JSON.stringify(canonicalAuditArchiveManifest(input)), 'utf8');
}

/** Normalize one event; unknown fields are refused because they would be unsigned. */
export function canonicalAuditArchiveEvent(input: AuditCheckpointTailEvent | Record<string, unknown>): AuditCheckpointTailEvent {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new AuditArchiveError('AUDIT_ARCHIVE_EVENT_INVALID', 'archive event must be an object', 400);
  }
  const record = input as Record<string, unknown>;
  const allowed = new Set<string>(AUDIT_ARCHIVE_EVENT_FIELDS);
  const unknown = Object.keys(record).filter((key) => !allowed.has(key));
  if (unknown.length) throw new AuditArchiveError('AUDIT_ARCHIVE_EVENT_INVALID', `archive event contains unsupported fields: ${unknown.sort().join(',')}`, 400);
  for (const field of AUDIT_ARCHIVE_EVENT_FIELDS) {
    if (!Object.prototype.hasOwnProperty.call(record, field) || record[field] === undefined) {
      throw new AuditArchiveError('AUDIT_ARCHIVE_EVENT_INVALID', `archive event.${field} is required`, 400);
    }
  }
  if (!isPositiveSeq(record.seq)) throw new AuditArchiveError('AUDIT_ARCHIVE_EVENT_INVALID', 'archive event.seq is invalid', 400);
  if (typeof record.id !== 'string' || !record.id || record.id.length > 128) throw new AuditArchiveError('AUDIT_ARCHIVE_EVENT_INVALID', 'archive event.id is invalid', 400);
  if (typeof record.tenantId !== 'string' || !record.tenantId) throw new AuditArchiveError('AUDIT_ARCHIVE_EVENT_INVALID', 'archive event.tenantId is invalid', 400);
  if (record.actorId !== null && typeof record.actorId !== 'string') throw new AuditArchiveError('AUDIT_ARCHIVE_EVENT_INVALID', 'archive event.actorId is invalid', 400);
  if (typeof record.action !== 'string' || typeof record.targetType !== 'string') throw new AuditArchiveError('AUDIT_ARCHIVE_EVENT_INVALID', 'archive event action/targetType is invalid', 400);
  if (record.targetId !== null && typeof record.targetId !== 'string') throw new AuditArchiveError('AUDIT_ARCHIVE_EVENT_INVALID', 'archive event.targetId is invalid', 400);
  const createdAt = canonicalInstant(record.createdAt, 'archive event.createdAt');
  if (typeof record.prevHash !== 'string' || !(record.prevHash === CHAIN_GENESIS || SHA256_HEX.test(record.prevHash))) {
    throw new AuditArchiveError('AUDIT_ARCHIVE_EVENT_INVALID', 'archive event.prevHash is invalid', 400);
  }
  if (typeof record.hashChain !== 'string' || !SHA256_HEX.test(record.hashChain)) {
    throw new AuditArchiveError('AUDIT_ARCHIVE_EVENT_INVALID', 'archive event.hashChain is invalid', 400);
  }
  return {
    seq: record.seq,
    id: record.id,
    tenantId: record.tenantId,
    actorId: record.actorId,
    action: record.action,
    targetType: record.targetType,
    targetId: record.targetId,
    beforeJson: record.beforeJson ?? null,
    afterJson: record.afterJson ?? null,
    createdAt,
    prevHash: record.prevHash,
    hashChain: record.hashChain,
  };
}

export function serializeAuditArchiveEvents(events: AuditCheckpointTailEvent[]): Buffer {
  if (!Array.isArray(events)) throw new AuditArchiveError('AUDIT_ARCHIVE_EVENT_INVALID', 'archive events must be an array', 400);
  if (!events.length) return Buffer.alloc(0);
  return Buffer.from(events.map((event) => `${JSON.stringify(canonicalAuditArchiveEvent(event))}\n`).join(''), 'utf8');
}

/** Validate event content and links against the checkpoint that owns the window. */
export function validateAuditArchiveEvents(checkpoint: AuditCheckpointRecord, events: AuditCheckpointTailEvent[]): void {
  if (events.length !== checkpoint.eventCount) {
    throw new AuditArchiveError('AUDIT_ARCHIVE_ROW_COUNT_MISMATCH', `archive has ${events.length} rows; checkpoint attests ${checkpoint.eventCount}`);
  }
  const ids = new Set<string>();
  let expectedSeq = checkpoint.totalEvents - checkpoint.eventCount + 1;
  let expectedPrev = checkpoint.prevHead;
  for (const event of events) {
    if (ids.has(event.id)) throw new AuditArchiveError('AUDIT_ARCHIVE_DUPLICATE_EVENT', `archive repeats event id ${event.id}`);
    ids.add(event.id);
    if (event.seq !== expectedSeq) throw new AuditArchiveError('AUDIT_ARCHIVE_SEQ_GAP', `expected archive seq ${expectedSeq}, found ${event.seq}`);
    const at = Date.parse(event.createdAt);
    if (!Number.isFinite(at) || at < Date.parse(checkpoint.windowStart) || at >= Date.parse(checkpoint.windowEnd)) {
      throw new AuditArchiveError('AUDIT_ARCHIVE_WINDOW_MISMATCH', `event ${event.id} falls outside its checkpoint window`);
    }
    if (event.prevHash !== expectedPrev) throw new AuditArchiveError('AUDIT_ARCHIVE_CHAIN_BREAK', `event ${event.id} does not link to its predecessor`);
    if (!eventMatches(event, expectedPrev)) throw new AuditArchiveError('AUDIT_ARCHIVE_EVENT_HASH_MISMATCH', `event ${event.id} does not reproduce its stored hash`);
    expectedPrev = event.hashChain;
    expectedSeq++;
  }
  if (checkpoint.eventCount > 0) {
    if (events[0].id !== checkpoint.firstEventId || events[events.length - 1].id !== checkpoint.lastEventId) {
      throw new AuditArchiveError('AUDIT_ARCHIVE_BOUNDARY_MISMATCH', 'archive event ids do not match the checkpoint boundaries');
    }
  }
  if (expectedPrev !== checkpoint.head) throw new AuditArchiveError('AUDIT_ARCHIVE_HEAD_MISMATCH', 'archive final head does not match the checkpoint head');
}

function canonicalArchiveCheckpoint(checkpoint: AuditCheckpointRecord) {
  try {
    const statement = canonicalCheckpointStatement({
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
    if (checkpoint.statementJson !== auditCheckpointCanonicalBytes(statement).toString('utf8')) {
      throw new Error('checkpoint statement bytes are not canonical');
    }
    return statement;
  } catch (error) {
    throw new AuditArchiveError('AUDIT_ARCHIVE_CHECKPOINT_INVALID', `checkpoint is invalid: ${String(error)}`, 409);
  }
}

export function buildAuditArchiveArtifacts(
  checkpoint: AuditCheckpointRecord,
  events: AuditCheckpointTailEvent[],
  key: AuditArchiveSigningKey & { sign(bytes: Uint8Array): string },
): AuditArchiveSegmentMetadata {
  // Validate the persisted checkpoint bytes before allowing them to anchor an
  // archive. This does not trust a caller's restated statement fields.
  canonicalArchiveCheckpoint(checkpoint);
  const canonicalEvents = events.map((event) => canonicalAuditArchiveEvent(event));
  validateAuditArchiveEvents(checkpoint, canonicalEvents);
  const archiveBytes = serializeAuditArchiveEvents(canonicalEvents);
  const archiveSha256 = crypto.createHash('sha256').update(archiveBytes).digest('hex');
  const manifest = canonicalAuditArchiveManifest({
    version: AUDIT_ARCHIVE_VERSION,
    checkpointSeq: checkpoint.seq,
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
    archiveSha256,
    archiveSizeBytes: archiveBytes.byteLength,
    createdAt: checkpoint.createdAt,
    keyId: key.keyId,
    keyFingerprint: key.keyFingerprint,
  });
  const manifestBytes = auditArchiveManifestBytes(manifest);
  const signed = key.sign(manifestBytes);
  if (typeof signed !== 'string' || !/^ed25519:[A-Za-z0-9_-]{86}$/.test(signed)) {
    throw new AuditArchiveError('AUDIT_ARCHIVE_MANIFEST_INVALID', 'archive manifest signer returned an invalid signature', 409);
  }
  return {
    ...manifest,
    manifestSha256: crypto.createHash('sha256').update(manifestBytes).digest('hex'),
    manifestJson: manifestBytes.toString('utf8'),
    signature: signed,
    storageRef: auditArchiveStorageReference(checkpoint.seq),
  };
}

export interface CreateAuditArchiveSegmentOptions {
  archiveRoot: string;
  store: AuditArchiveStore;
  source: AuditArchiveSourceReader;
  /** The checkpoint before this one, when seq > 1. The idempotent-retry path
   *  re-verifies continuity against it (window/prevHead/firstSeq), exactly
   *  like the download/anchor paths; omitting it for seq > 1 would let a
   *  discontinuous existing archive pass as "already sealed". */
  previousCheckpoint?: AuditCheckpointRecord | null;
  key: AuditArchiveSigningKey;
  sign(bytes: Uint8Array): string;
  verifySignature(input: CheckpointSignatureInput): boolean | Promise<boolean>;
}

export interface CreateAuditArchiveSegmentResult {
  record: AuditArchiveSegmentRecord;
  created: boolean;
}

function sameArchiveMetadata(left: AuditArchiveSegmentMetadata, right: AuditArchiveSegmentMetadata): boolean {
  return AUDIT_ARCHIVE_MANIFEST_FIELDS.every((field) => left[field] === right[field])
    && left.manifestSha256 === right.manifestSha256
    && left.manifestJson === right.manifestJson
    && left.signature === right.signature
    && left.storageRef === right.storageRef;
}

/**
 * Seal one checkpoint. Existing identical metadata is verified and returned
 * idempotently; conflicting metadata or bytes are never overwritten.
 */
export async function createAuditArchiveSegment(
  checkpoint: AuditCheckpointRecord,
  options: CreateAuditArchiveSegmentOptions,
): Promise<CreateAuditArchiveSegmentResult> {
  canonicalArchiveCheckpoint(checkpoint);
  let checkpointSignatureValid = false;
  try {
    checkpointSignatureValid = await options.verifySignature({
      bytes: Buffer.from(checkpoint.statementJson, 'utf8'),
      signature: checkpoint.signature,
      keyId: checkpoint.keyId,
      keyFingerprint: checkpoint.keyFingerprint,
    });
  } catch {
    checkpointSignatureValid = false;
  }
  if (!checkpointSignatureValid) {
    throw new AuditArchiveError('AUDIT_ARCHIVE_CHECKPOINT_INVALID', 'checkpoint signature did not verify; no archive was written');
  }
  assertAuditArchiveDirectory(options.archiveRoot);

  const existing = await options.store.find(checkpoint.seq);
  if (existing) {
    const { verifyAuditArchiveSegment } = await import('./audit-archive-verify.js');
    const verified = await verifyAuditArchiveSegment(existing, checkpoint, {
      readArchive: (record) => readAuditArchiveFile(options.archiveRoot, record),
      verifySignature: options.verifySignature,
    }, options.previousCheckpoint ?? null);
    if (!verified.valid) {
      throw new AuditArchiveError('AUDIT_ARCHIVE_INVALID', `existing archive for checkpoint ${checkpoint.seq} is invalid: ${verified.failures.map((item) => item.code).join(',')}`);
    }
    return { record: existing, created: false };
  }

  const events = await preflightAuditArchiveSource(checkpoint, options.source);
  const metadata = buildAuditArchiveArtifacts(checkpoint, events, {
    keyId: options.key.keyId,
    keyFingerprint: options.key.keyFingerprint,
    sign: options.sign,
  });
  await writeAuditArchiveFile(options.archiveRoot, metadata, serializeAuditArchiveEvents(events));
  try {
    const record = await options.store.insert(metadata);
    return { record, created: true };
  } catch (error: any) {
    if (String(error?.code || '') !== 'P2002') {
      // Publication happened before the insert. A retry would hit the EEXIST
      // reservation, so remove OUR file - but only after re-reading it and
      // proving its hash, never a competitor's bytes at the same path.
      try {
        const published = await readAuditArchiveFile(options.archiveRoot, metadata);
        if (crypto.createHash('sha256').update(published).digest('hex') === metadata.archiveSha256) {
          fs.unlinkSync(archivePath(options.archiveRoot, metadata));
        }
      } catch {}
      throw error;
    }
    const raced = await options.store.find(checkpoint.seq);
    if (!raced) throw error;
    if (!sameArchiveMetadata(raced, metadata)) {
      throw new AuditArchiveError('AUDIT_ARCHIVE_STORAGE_CONFLICT', `checkpoint ${checkpoint.seq} already holds conflicting archive metadata`);
    }
    return { record: raced, created: false };
  }
}

function sourceBoundariesIntact(checkpoint: AuditCheckpointRecord, prefix: AuditArchiveSourceEvent[]): boolean {
  if (prefix.length !== checkpoint.totalEvents) return false;
  if (!checkpoint.eventCount) return checkpoint.head === checkpoint.prevHead;
  const first = prefix[0];
  const last = prefix[prefix.length - 1];
  return first?.id === checkpoint.firstEventId
    && last?.id === checkpoint.lastEventId
    && last?.hashChain === checkpoint.head;
}

/**
 * Re-hash the actual source prefix with the canonical chain verifier before any
 * bytes are written. PostgreSQL JSONB may reorder object keys; in that case the
 * stored hash cannot be reproduced and archiving is declined with a named error.
 */
export async function preflightAuditArchiveSource(
  checkpoint: AuditCheckpointRecord,
  source: AuditArchiveSourceReader,
): Promise<AuditCheckpointTailEvent[]> {
  const prefix = sortedChain(await source.readPrefix(checkpoint.windowEnd));
  const report = verifyChainReport(prefix);
  const boundariesIntact = sourceBoundariesIntact(checkpoint, prefix);
  if (!report.valid) {
    if (source.dialect === 'postgres' && report.mismatches.length > 0 && report.linkBreaks.length === 0 && boundariesIntact) {
      throw new AuditArchiveError(
        'AUDIT_ARCHIVE_POSTGRES_JSONB_ORDERING_DRIFT',
        'PostgreSQL source rows did not reproduce their stored audit hashes with intact links and boundaries; JSONB key ordering or content changed, so no archive was written',
      );
    }
    throw new AuditArchiveError('AUDIT_ARCHIVE_SOURCE_CHAIN_INVALID', 'source audit prefix failed canonical chain re-hashing; no archive was written');
  }
  if (!boundariesIntact) {
    throw new AuditArchiveError('AUDIT_ARCHIVE_SOURCE_CHAIN_INVALID', 'source prefix count or boundaries do not match the checkpoint');
  }
  const end = Date.parse(checkpoint.windowEnd);
  if (prefix.some((event) => Date.parse(event.createdAt) >= end)) {
    throw new AuditArchiveError('AUDIT_ARCHIVE_SOURCE_CHAIN_INVALID', 'source reader returned rows outside the sealed prefix');
  }
  const segment = prefix
    .map((event, index) => ({ ...event, seq: index + 1 }))
    .filter((event) => Date.parse(event.createdAt) >= Date.parse(checkpoint.windowStart));
  validateAuditArchiveEvents(checkpoint, segment);
  return segment;
}

export function auditArchiveStorageReference(checkpointSeq: number): string {
  if (!isPositiveSeq(checkpointSeq) || checkpointSeq > Number.MAX_SAFE_INTEGER) {
    throw new AuditArchiveError('AUDIT_ARCHIVE_STORAGE_INVALID', 'checkpointSeq is invalid', 400);
  }
  return `${String(checkpointSeq).padStart(20, '0')}.jsonl`;
}

/** Resolve on every call so a test seam can point at a fresh temp directory. */
export function auditArchiveRoot(): string {
  const seam = process.env[AUDIT_ARCHIVE_TEST_ROOT_ENV]?.trim();
  if ((process.env.NODE_ENV === 'test' || !!process.env.VITEST) && seam) return path.resolve(seam);
  const configured = process.env[AUDIT_ARCHIVE_ROOT_ENV]?.trim();
  if (configured) return path.resolve(configured);
  return path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../var/audit-archives');
}

function archivePath(root: string, record: AuditArchiveSegmentMetadata): string {
  const expected = auditArchiveStorageReference(record.checkpointSeq);
  if (record.storageRef !== expected) throw new AuditArchiveError('AUDIT_ARCHIVE_STORAGE_INVALID', 'archive storage reference is not resolver-owned');
  const resolvedRoot = path.resolve(root);
  const resolved = path.resolve(resolvedRoot, record.storageRef);
  if (path.dirname(resolved) !== resolvedRoot) throw new AuditArchiveError('AUDIT_ARCHIVE_STORAGE_INVALID', 'archive path escapes the resolver root');
  return resolved;
}

export function assertAuditArchiveDirectory(root: string): void {
  try {
    if (!fs.statSync(root).isDirectory()) throw new Error('not a directory');
  } catch {
    throw new AuditArchiveError('AUDIT_ARCHIVE_DIRECTORY_UNAVAILABLE', 'audit archive directory is missing or not a directory', 503);
  }
}

/**
 * Write a same-directory temp file and atomically rename it into place. An
 * exclusive empty reservation prevents another writer from replacing an
 * existing archive; the rename publishes the complete bytes over our own
 * reservation. Failed publication removes only the reservation we created.
 */
export async function writeAuditArchiveFile(
  root: string,
  record: AuditArchiveSegmentMetadata,
  bytes: Buffer,
): Promise<void> {
  assertAuditArchiveDirectory(root);
  const finalPath = archivePath(root, record);
  const tempPath = path.join(path.resolve(root), `.${path.basename(finalPath)}.${process.pid}.${crypto.randomUUID()}.tmp`);
  let reservation: fs.Stats | null = null;
  let tempCreated = false;
  try {
    let fd: number;
    try {
      fd = fs.openSync(finalPath, 'wx', 0o600);
    } catch (error: any) {
      if (error?.code === 'EEXIST') throw new AuditArchiveError('AUDIT_ARCHIVE_STORAGE_CONFLICT', `archive already exists for checkpoint ${record.checkpointSeq}`);
      throw error;
    }
    fs.closeSync(fd);
    reservation = fs.statSync(finalPath);
    try {
      fs.writeFileSync(tempPath, bytes, { flag: 'wx', mode: 0o600 });
      tempCreated = true;
      const tempFd = fs.openSync(tempPath, 'r+');
      try { fs.fsyncSync(tempFd); } finally { fs.closeSync(tempFd); }
      fs.renameSync(tempPath, finalPath);
      tempCreated = false;
      reservation = null;
    } catch (error) {
      if (reservation) {
        try {
          const current = fs.statSync(finalPath);
          if (current.dev === reservation.dev && current.ino === reservation.ino) fs.unlinkSync(finalPath);
        } catch {}
      }
      throw error;
    }
  } finally {
    if (tempCreated) {
      try { fs.unlinkSync(tempPath); } catch {}
    }
  }
}

export async function readAuditArchiveFile(root: string, record: AuditArchiveSegmentMetadata): Promise<Buffer> {
  assertAuditArchiveDirectory(root);
  try {
    return fs.readFileSync(archivePath(root, record));
  } catch (error: any) {
    if (error?.code === 'ENOENT') throw new AuditArchiveError('AUDIT_ARCHIVE_MISSING', `archive file is missing for checkpoint ${record.checkpointSeq}`, 404);
    throw error;
  }
}

/* ------------------------------------------------------------------ *
 * Production adapters. Prisma and pki are loaded lazily so pure format and
 * verifier tests do not need a generated AuditArchiveSegment client or trust
 * material. The controller regenerates the client after this lane lands.
 * ------------------------------------------------------------------ */

function archiveRecord(row: any): AuditArchiveSegmentRecord {
  return {
    id: String(row.id),
    version: Number(row.version) as 1,
    checkpointSeq: Number(row.checkpointSeq),
    windowStart: String(row.windowStart),
    windowEnd: String(row.windowEnd),
    prevHead: String(row.prevHead),
    head: String(row.head),
    firstSeq: row.firstSeq == null ? null : Number(row.firstSeq),
    lastSeq: row.lastSeq == null ? null : Number(row.lastSeq),
    firstEventId: row.firstEventId == null ? null : String(row.firstEventId),
    lastEventId: row.lastEventId == null ? null : String(row.lastEventId),
    eventCount: Number(row.eventCount),
    totalEvents: Number(row.totalEvents),
    chainVersion: String(row.chainVersion),
    hashAlgorithm: String(row.hashAlgorithm) as 'sha256',
    archiveSha256: String(row.archiveSha256),
    manifestSha256: String(row.manifestSha256),
    archiveSizeBytes: Number(row.archiveSizeBytes),
    keyId: String(row.keyId),
    keyFingerprint: String(row.keyFingerprint),
    signature: String(row.signature),
    storageRef: String(row.storageRef),
    manifestJson: String(row.manifestJson),
    createdAt: String(row.createdAt),
    persistedAt: row.persistedAt instanceof Date ? row.persistedAt.toISOString() : String(row.persistedAt),
  };
}

let productionStorePromise: Promise<AuditArchiveStore> | null = null;

async function productionAuditArchiveStore(): Promise<AuditArchiveStore> {
  if (!productionStorePromise) {
    productionStorePromise = (async () => {
      const { prisma } = await import('./prisma.js');
      const model = () => {
        const value = (prisma as any).auditArchiveSegment;
        if (!value) throw new AuditArchiveError('AUDIT_ARCHIVE_DB_UNAVAILABLE', 'AuditArchiveSegment is unavailable in the generated Prisma client', 503);
        return value;
      };
      return {
        async list() {
          const rows = await model().findMany({ orderBy: { checkpointSeq: 'asc' } });
          return rows.map(archiveRecord);
        },
        async find(checkpointSeq) {
          const row = await model().findUnique({ where: { checkpointSeq } });
          return row ? archiveRecord(row) : null;
        },
        async insert(metadata) {
          try {
            const row = await model().create({ data: metadata });
            return archiveRecord(row);
          } catch (error: any) {
            if (String(error?.code || '') !== 'P2002') throw error;
            const existing = await model().findUnique({ where: { checkpointSeq: metadata.checkpointSeq } });
            if (!existing) throw error;
            const record = archiveRecord(existing);
            if (!sameArchiveMetadata(record, metadata)) {
              throw new AuditArchiveError('AUDIT_ARCHIVE_STORAGE_CONFLICT', `checkpoint ${metadata.checkpointSeq} already holds conflicting archive metadata`);
            }
            return record;
          }
        },
      };
    })();
  }
  return productionStorePromise;
}

export async function listAuditArchiveSegments(): Promise<AuditArchiveSegmentRecord[]> {
  return (await productionAuditArchiveStore()).list();
}

export async function findAuditArchiveSegment(checkpointSeq: number): Promise<AuditArchiveSegmentRecord | null> {
  return (await productionAuditArchiveStore()).find(checkpointSeq);
}

export async function auditArchiveSourceReader(): Promise<AuditArchiveSourceReader> {
  const [{ prisma }, { isSqliteUrl }] = await Promise.all([import('./prisma.js'), import('./db.js')]);
  const dialect: AuditArchiveDialect = isSqliteUrl() ? 'sqlite' : 'postgres';
  return {
    dialect,
    async readPrefix(windowEnd) {
      const rows: any[] = await prisma.auditEvent.findMany({
        where: { createdAt: { lt: new Date(windowEnd) } },
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
      });
      return rows.map((row) => ({
        id: String(row.id),
        tenantId: String(row.tenantId),
        actorId: row.actorId == null ? null : String(row.actorId),
        action: String(row.action),
        targetType: String(row.targetType),
        targetId: row.targetId == null ? null : String(row.targetId),
        beforeJson: parseJsonField(row.beforeJson),
        afterJson: parseJsonField(row.afterJson),
        createdAt: new Date(row.createdAt).toISOString(),
        prevHash: row.prevHash == null ? null : String(row.prevHash),
        hashChain: String(row.hashChain),
      }));
    },
  };
}

async function verifyCheckpointSignature(checkpoint: AuditCheckpointRecord): Promise<boolean> {
  const { verifyAuditCheckpointBytes } = await import('./pki.js');
  return verifyAuditCheckpointBytes(
    Buffer.from(checkpoint.statementJson, 'utf8'),
    checkpoint.signature,
    checkpoint.keyId,
    checkpoint.keyFingerprint,
  );
}

export async function archiveAuditCheckpoint(checkpointSeq: number): Promise<CreateAuditArchiveSegmentResult> {
  const { isDbAvailable } = await import('./prisma.js');
  if (!(await isDbAvailable())) throw new AuditArchiveError('AUDIT_ARCHIVE_DB_UNAVAILABLE', 'audit archive requires the database', 503);
  const [{ activeAuditCheckpointKeyRecord, signAuditCheckpointBytes, verifyAuditCheckpointBytes }, checkpointStore] = await Promise.all([
    import('./pki.js'),
    import('./audit-checkpoint-store.js'),
  ]);
  const checkpoints = await checkpointStore.listAuditCheckpoints();
  const checkpoint = checkpoints.find((candidate) => candidate.seq === checkpointSeq);
  if (!checkpoint) throw new AuditArchiveError('AUDIT_ARCHIVE_NOT_FOUND', `checkpoint ${checkpointSeq} was not found`, 404);
  const key = activeAuditCheckpointKeyRecord();
  const previousCheckpoint = checkpoints.find((candidate) => candidate.seq === checkpointSeq - 1) ?? null;
  return createAuditArchiveSegment(checkpoint, {
    archiveRoot: auditArchiveRoot(),
    previousCheckpoint,
    store: await productionAuditArchiveStore(),
    source: await auditArchiveSourceReader(),
    key,
    sign(bytes) {
      const signed = signAuditCheckpointBytes(bytes);
      if (signed.keyId !== key.keyId || signed.keyFingerprint !== key.keyFingerprint) {
        throw new AuditArchiveError('AUDIT_ARCHIVE_CHECKPOINT_INVALID', 'active audit signing key changed while signing the archive manifest');
      }
      return signed.signature;
    },
    verifySignature: (input) => verifyAuditCheckpointBytes(input.bytes, input.signature, input.keyId, input.keyFingerprint),
  });
}

export type AuditArchiveArtifact = 'archive' | 'manifest';

export interface AuditArchiveDownload {
  record: AuditArchiveSegmentRecord;
  artifact: AuditArchiveArtifact;
  bytes: Buffer;
}

export async function downloadAuditArchiveSegment(checkpointSeq: number, artifact: AuditArchiveArtifact): Promise<AuditArchiveDownload> {
  const store = await productionAuditArchiveStore();
  const record = await store.find(checkpointSeq);
  if (!record) throw new AuditArchiveError('AUDIT_ARCHIVE_NOT_FOUND', `archive for checkpoint ${checkpointSeq} was not found`, 404);
  const checkpointStore = await import('./audit-checkpoint-store.js');
  const checkpoints = await checkpointStore.listAuditCheckpoints();
  const index = checkpoints.findIndex((candidate) => candidate.seq === checkpointSeq);
  const checkpoint = checkpoints[index];
  if (!checkpoint) throw new AuditArchiveError('AUDIT_ARCHIVE_NOT_FOUND', `checkpoint ${checkpointSeq} was not found`, 404);
  if (!(await verifyCheckpointSignature(checkpoint))) {
    throw new AuditArchiveError('AUDIT_ARCHIVE_CHECKPOINT_INVALID', 'checkpoint signature did not verify');
  }
  const { verifyAuditCheckpointBytes } = await import('./pki.js');
  const { verifyAuditArchiveSegment } = await import('./audit-archive-verify.js');
  const root = auditArchiveRoot();
  const verified = await verifyAuditArchiveSegment(record, checkpoint, {
    readArchive: (candidate) => readAuditArchiveFile(root, candidate),
    verifySignature: (input) => verifyAuditCheckpointBytes(input.bytes, input.signature, input.keyId, input.keyFingerprint),
  }, index > 0 ? checkpoints[index - 1] : null);
  if (!verified.valid || !verified.archiveBytes) {
    throw new AuditArchiveError('AUDIT_ARCHIVE_INVALID', `archive verification failed: ${verified.failures.map((item) => item.code).join(',')}`);
  }
  return {
    record,
    artifact,
    bytes: artifact === 'manifest' ? Buffer.from(record.manifestJson, 'utf8') : verified.archiveBytes,
  };
}

export interface AuditArchiveAnchor {
  valid: true;
  checkpoint: AuditCheckpointRecord;
  archive: AuditArchiveSegmentRecord;
  manifest: AuditArchiveManifestV1;
  verification: { archiveSegmentsVerified: number; attestedEvents: number };
}

export async function anchorAuditArchiveSegment(checkpointSeq: number): Promise<AuditArchiveAnchor> {
  const [checkpointStore, pki] = await Promise.all([
    import('./audit-checkpoint-store.js'),
    import('./pki.js'),
  ]);
  const { auditCheckpointReader } = checkpointStore;
  const checkpoints = await checkpointStore.listAuditCheckpoints();
  const index = checkpoints.findIndex((candidate) => candidate.seq === checkpointSeq);
  const checkpoint = checkpoints[index];
  if (!checkpoint) throw new AuditArchiveError('AUDIT_ARCHIVE_NOT_FOUND', `checkpoint ${checkpointSeq} was not found`, 404);
  const { verifyAuditCheckpoints } = await import('./audit-checkpoint-verify.js');
  const checkpointVerification = await verifyAuditCheckpoints(
    auditCheckpointReader(),
    (input) => pki.verifyAuditCheckpointBytes(input.bytes, input.signature, input.keyId, input.keyFingerprint),
  );
  if (!checkpointVerification.checkpointValid) {
    throw new AuditArchiveError('AUDIT_ARCHIVE_CHECKPOINT_INVALID', `checkpoint chain verification failed: ${checkpointVerification.failures.map((item) => item.code).join(',')}`);
  }
  const record = await findAuditArchiveSegment(checkpointSeq);
  if (!record) throw new AuditArchiveError('AUDIT_ARCHIVE_NOT_FOUND', `archive for checkpoint ${checkpointSeq} was not found`, 404);
  const { verifyAuditArchiveSegment } = await import('./audit-archive-verify.js');
  const root = auditArchiveRoot();
  const verified = await verifyAuditArchiveSegment(record, checkpoint, {
    readArchive: (candidate) => readAuditArchiveFile(root, candidate),
    verifySignature: (input) => pki.verifyAuditCheckpointBytes(input.bytes, input.signature, input.keyId, input.keyFingerprint),
  }, index > 0 ? checkpoints[index - 1] : null);
  if (!verified.valid) {
    throw new AuditArchiveError('AUDIT_ARCHIVE_INVALID', `archive verification failed: ${verified.failures.map((item) => item.code).join(',')}`);
  }
  return {
    valid: true,
    checkpoint,
    archive: record,
    manifest: JSON.parse(record.manifestJson) as AuditArchiveManifestV1,
    verification: { archiveSegmentsVerified: 1, attestedEvents: checkpoint.totalEvents },
  };
}

export async function verifyIncrementalAuditChain() {
  const [{ auditCheckpointReader }, pki, { verifyIncrementalAuditArchives }] = await Promise.all([
    import('./audit-checkpoint-store.js'),
    import('./pki.js'),
    import('./audit-archive-verify.js'),
  ]);
  const root = auditArchiveRoot();
  return verifyIncrementalAuditArchives({
    reader: auditCheckpointReader(),
    store: await productionAuditArchiveStore(),
    readArchive: (record) => readAuditArchiveFile(root, record),
    verifySignature: (input) => pki.verifyAuditCheckpointBytes(input.bytes, input.signature, input.keyId, input.keyFingerprint),
  });
}
