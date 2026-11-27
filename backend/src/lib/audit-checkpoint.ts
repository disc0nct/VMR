import { AUDIT_CHAIN_VERSION, CHAIN_GENESIS } from './audit-chain.js';

/** Statement version and the maximum duration of one sealed window. */
export const AUDIT_CHECKPOINT_VERSION = 1 as const;
export const AUDIT_CHECKPOINT_WINDOW_MS = 24 * 60 * 60 * 1000;
export const AUDIT_CHECKPOINT_DEFAULT_GRACE_MS = 60 * 60 * 1000;

/** Fixed field order is part of the signed byte contract. */
export const CHECKPOINT_STATEMENT_V1_FIELDS = [
  'version',
  'seq',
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
  'createdAt',
  'keyId',
  'keyFingerprint',
] as const;

export interface AuditCheckpointSegment {
  firstSeq: number | null;
  lastSeq: number | null;
  firstEventId: string | null;
  lastEventId: string | null;
  eventCount: number;
  /** Stored hashChain of the segment's last row; null for an empty segment. */
  head: string | null;
}

export interface CheckpointStatementV1 {
  version: typeof AUDIT_CHECKPOINT_VERSION;
  seq: number;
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
  createdAt: string;
  keyId: string;
  keyFingerprint: string;
}

export type CheckpointStatementInput = Omit<CheckpointStatementV1, 'firstSeq' | 'lastSeq' | 'firstEventId' | 'lastEventId'> & {
  firstSeq?: number | null;
  lastSeq?: number | null;
  firstEventId?: string | null;
  lastEventId?: string | null;
};

export interface CheckpointWindowPlan {
  seq: number;
  windowStart: string;
  windowEnd: string;
  /** Last event sequence covered by the preceding checkpoint; null before the first event. */
  afterSeq: number | null;
  prevHead: string;
  totalEvents: number;
}

export type AuditCheckpointErrorCode =
  | 'CHECKPOINT_STATEMENT_INVALID'
  | 'CHECKPOINT_WINDOW_INVALID'
  | 'CHECKPOINT_SEGMENT_INVALID';

export class AuditCheckpointError extends Error {
  readonly code: AuditCheckpointErrorCode;
  constructor(code: AuditCheckpointErrorCode, message: string) {
    super(message);
    this.name = 'AuditCheckpointError';
    this.code = code;
  }
}

const SHA256_HEX = /^[0-9a-f]{64}$/;
const KEY_ID = /^[A-Za-z0-9._-]{1,64}$/;
const CANONICAL_INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

function invalid(message: string): never {
  throw new AuditCheckpointError('CHECKPOINT_STATEMENT_INVALID', message);
}

function isSafeCount(value: unknown): value is number {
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

function hashOrGenesis(value: unknown, field: string, allowGenesis: boolean): string {
  if (typeof value !== 'string' || !(SHA256_HEX.test(value) || (allowGenesis && value === CHAIN_GENESIS))) {
    invalid(`${field} must be ${allowGenesis ? 'genesis or ' : ''}a lowercase sha256 hex digest`);
  }
  return value;
}

/**
 * Normalize a v1 statement and emit its exact signed representation.
 *
 * The four optional segment-boundary fields are always emitted as explicit
 * nulls. Unknown fields are rejected rather than silently excluded: otherwise a
 * producer could believe an extra field was signed while the verifier dropped
 * it. Timestamps must already be canonical UTC strings, not Date objects or
 * offset-bearing equivalents.
 */
export function canonicalCheckpointStatement(input: CheckpointStatementInput | Record<string, unknown>): CheckpointStatementV1 {
  if (!input || typeof input !== 'object' || Array.isArray(input)) invalid('checkpoint statement must be an object');
  const record = input as Record<string, unknown>;
  const allowed = new Set<string>(CHECKPOINT_STATEMENT_V1_FIELDS);
  const unknown = Object.keys(record).filter((key) => !allowed.has(key));
  if (unknown.length) invalid(`checkpoint statement contains unsupported fields: ${unknown.sort().join(',')}`);
  for (const field of CHECKPOINT_STATEMENT_V1_FIELDS) {
    if (field === 'firstSeq' || field === 'lastSeq' || field === 'firstEventId' || field === 'lastEventId') continue;
    if (!Object.prototype.hasOwnProperty.call(record, field) || record[field] === undefined) invalid(`checkpoint statement.${field} is required`);
  }
  if (record.version !== AUDIT_CHECKPOINT_VERSION) invalid(`checkpoint statement.version must be ${AUDIT_CHECKPOINT_VERSION}`);
  if (!isPositiveSeq(record.seq)) invalid('checkpoint statement.seq must be a positive safe integer');
  if (record.chainVersion !== AUDIT_CHAIN_VERSION) invalid(`checkpoint statement.chainVersion must be ${AUDIT_CHAIN_VERSION}`);
  if (record.hashAlgorithm !== 'sha256') invalid('checkpoint statement.hashAlgorithm must be sha256');
  if (typeof record.keyId !== 'string' || !KEY_ID.test(record.keyId)) invalid('checkpoint statement.keyId is invalid');
  if (typeof record.keyFingerprint !== 'string' || !SHA256_HEX.test(record.keyFingerprint)) invalid('checkpoint statement.keyFingerprint is invalid');

  const windowStart = canonicalInstant(record.windowStart, 'windowStart');
  const windowEnd = canonicalInstant(record.windowEnd, 'windowEnd');
  const duration = Date.parse(windowEnd) - Date.parse(windowStart);
  if (duration <= 0 || duration > AUDIT_CHECKPOINT_WINDOW_MS) invalid('checkpoint window must be positive and no longer than 24h');
  const createdAt = canonicalInstant(record.createdAt, 'createdAt');
  if (Date.parse(createdAt) < Date.parse(windowEnd)) invalid('checkpoint createdAt cannot precede windowEnd');
  const prevHead = hashOrGenesis(record.prevHead, 'prevHead', true);
  const head = hashOrGenesis(record.head, 'head', true);

  const firstSeq = record.firstSeq == null ? null : record.firstSeq;
  const lastSeq = record.lastSeq == null ? null : record.lastSeq;
  const firstEventId = record.firstEventId == null ? null : record.firstEventId;
  const lastEventId = record.lastEventId == null ? null : record.lastEventId;
  const eventCount = record.eventCount;
  const totalEvents = record.totalEvents;
  if (!isSafeCount(eventCount) || !isSafeCount(totalEvents)) invalid('checkpoint counts must be non-negative safe integers');
  if (totalEvents < eventCount) invalid('checkpoint totalEvents cannot be smaller than eventCount');

  const empty = firstSeq === null && lastSeq === null && firstEventId === null && lastEventId === null;
  if (empty) {
    if (eventCount !== 0) invalid('an empty checkpoint segment must have eventCount 0');
    if (head !== prevHead) invalid('an empty checkpoint segment must carry the previous head');
  } else {
    if (!isPositiveSeq(firstSeq) || !isPositiveSeq(lastSeq)) invalid('a non-empty checkpoint segment requires positive firstSeq and lastSeq');
    if (firstSeq > lastSeq || lastSeq - firstSeq + 1 !== eventCount) invalid('checkpoint segment sequence arithmetic does not match eventCount');
    if (typeof firstEventId !== 'string' || !firstEventId || firstEventId.length > 128) invalid('firstEventId is invalid');
    if (typeof lastEventId !== 'string' || !lastEventId || lastEventId.length > 128) invalid('lastEventId is invalid');
    if (firstSeq === lastSeq && firstEventId !== lastEventId) invalid('a one-event segment must use the same firstEventId and lastEventId');
    if (head === CHAIN_GENESIS) invalid('a non-empty checkpoint segment must carry a sha256 head');
  }

  // Construct in signed field order; never spread the caller's object.
  return {
    version: AUDIT_CHECKPOINT_VERSION,
    seq: record.seq,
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
    createdAt,
    keyId: record.keyId,
    keyFingerprint: record.keyFingerprint,
  };
}

export function auditCheckpointCanonicalText(input: CheckpointStatementInput | Record<string, unknown>): string {
  return JSON.stringify(canonicalCheckpointStatement(input));
}

export function auditCheckpointCanonicalBytes(input: CheckpointStatementInput | Record<string, unknown>): Buffer {
  return Buffer.from(auditCheckpointCanonicalText(input), 'utf8');
}

/** Derive a statement from an indexed segment summary without re-hashing its rows. */
export function composeCheckpointStatement(input: {
  seq: number;
  previous?: Pick<CheckpointStatementV1, 'head' | 'totalEvents'> | null;
  windowStart: string;
  windowEnd: string;
  segment: AuditCheckpointSegment;
  createdAt: string;
  keyId: string;
  keyFingerprint: string;
}): CheckpointStatementV1 {
  if (!input.segment || typeof input.segment !== 'object') {
    throw new AuditCheckpointError('CHECKPOINT_SEGMENT_INVALID', 'checkpoint segment summary is required');
  }
  const segment = input.segment;
  if (!isSafeCount(segment.eventCount)) {
    throw new AuditCheckpointError('CHECKPOINT_SEGMENT_INVALID', 'segment eventCount must be a non-negative safe integer');
  }
  const prevHead = input.previous?.head ?? CHAIN_GENESIS;
  return canonicalCheckpointStatement({
    version: AUDIT_CHECKPOINT_VERSION,
    seq: input.seq,
    windowStart: input.windowStart,
    windowEnd: input.windowEnd,
    prevHead,
    head: segment.head ?? prevHead,
    firstSeq: segment.firstSeq ?? null,
    lastSeq: segment.lastSeq ?? null,
    firstEventId: segment.firstEventId ?? null,
    lastEventId: segment.lastEventId ?? null,
    eventCount: segment.eventCount,
    totalEvents: (input.previous?.totalEvents ?? 0) + segment.eventCount,
    chainVersion: AUDIT_CHAIN_VERSION,
    hashAlgorithm: 'sha256',
    createdAt: input.createdAt,
    keyId: input.keyId,
    keyFingerprint: input.keyFingerprint,
  });
}

/**
 * Plan contiguous [start,end) UTC windows through `now - graceMs`.
 *
 * The first anchor is either the preceding checkpoint's exclusive windowEnd or
 * an explicit chain-start instant. A wall clock earlier than the preceding
 * checkpoint's createdAt yields no work, even when its windowEnd is still in the
 * past. Downtime is caught up one bounded window at a time; empty windows are
 * retained so their head carry-forward remains attestable.
 */
export function planCheckpointWindows(input: {
  previous?: Pick<CheckpointStatementV1, 'seq' | 'windowEnd' | 'head' | 'totalEvents' | 'lastSeq' | 'createdAt'> | null;
  start?: string;
  now: string;
  graceMs?: number;
  maxWindowMs?: number;
}): CheckpointWindowPlan[] {
  const graceMs = input.graceMs ?? AUDIT_CHECKPOINT_DEFAULT_GRACE_MS;
  const maxWindowMs = input.maxWindowMs ?? AUDIT_CHECKPOINT_WINDOW_MS;
  if (!isSafeCount(graceMs)) throw new AuditCheckpointError('CHECKPOINT_WINDOW_INVALID', 'graceMs must be a non-negative safe integer');
  if (!Number.isSafeInteger(maxWindowMs) || maxWindowMs <= 0 || maxWindowMs > AUDIT_CHECKPOINT_WINDOW_MS) {
    throw new AuditCheckpointError('CHECKPOINT_WINDOW_INVALID', 'maxWindowMs must be positive and no longer than 24h');
  }
  const nowText = canonicalInstant(input.now, 'now');
  const nowMs = Date.parse(nowText);
  if (input.previous && Date.parse(canonicalInstant(input.previous.createdAt, 'previous.createdAt')) > nowMs) return [];

  let cursorText: string;
  let seq: number;
  let afterSeq: number | null;
  let prevHead: string;
  let totalEvents: number;
  if (input.previous) {
    cursorText = canonicalInstant(input.previous.windowEnd, 'previous.windowEnd');
    if (!isPositiveSeq(input.previous.seq)) throw new AuditCheckpointError('CHECKPOINT_WINDOW_INVALID', 'previous.seq is invalid');
    if (!isSafeCount(input.previous.totalEvents)) throw new AuditCheckpointError('CHECKPOINT_WINDOW_INVALID', 'previous.totalEvents is invalid');
    seq = input.previous.seq + 1;
    // An empty window carries lastSeq = null but still covers every event in
    // `totalEvents`. Deriving the ordinal from lastSeq resets it to 1 after an
    // empty window, so the next checkpoint's firstSeq disagrees with the
    // verifier's carried covered sequence. totalEvents IS the cumulative
    // 1-based ordinal of the last sealed event.
    afterSeq = input.previous.totalEvents > 0 ? input.previous.totalEvents : null;
    prevHead = input.previous.head;
    totalEvents = input.previous.totalEvents;
  } else {
    if (!input.start) throw new AuditCheckpointError('CHECKPOINT_WINDOW_INVALID', 'start is required when no previous checkpoint exists');
    cursorText = canonicalInstant(input.start, 'start');
    seq = 1;
    afterSeq = null;
    prevHead = CHAIN_GENESIS;
    totalEvents = 0;
  }

  const cutoffMs = nowMs - graceMs;
  let cursorMs = Date.parse(cursorText);
  const windows: CheckpointWindowPlan[] = [];
  while (cursorMs < cutoffMs) {
    const endMs = Math.min(cursorMs + maxWindowMs, cutoffMs);
    windows.push({
      seq,
      windowStart: new Date(cursorMs).toISOString(),
      windowEnd: new Date(endMs).toISOString(),
      afterSeq,
      prevHead,
      totalEvents,
    });
    cursorMs = endMs;
    seq++;
  }
  return windows;
}
