import { CHAIN_GENESIS, eventMatches } from './audit-chain.js';
import {
  AuditCheckpointSegment,
  CHECKPOINT_STATEMENT_V1_FIELDS,
  CheckpointStatementV1,
  auditCheckpointCanonicalBytes,
  composeCheckpointStatement,
} from './audit-checkpoint.js';

type MaybePromise<T> = T | Promise<T>;

/** Persisted checkpoint columns plus the exact signed statement bytes. */
export interface AuditCheckpointRecord extends CheckpointStatementV1 {
  statementJson: string;
  signature: string;
}

/** Only the fields the existing canonical audit-chain payload needs, plus sequence. */
export interface AuditCheckpointTailEvent {
  seq: number;
  id: string;
  tenantId: string;
  actorId: string | null;
  action: string;
  targetType: string;
  targetId: string | null;
  beforeJson: unknown;
  afterJson: unknown;
  createdAt: string;
  prevHash: string | null;
  hashChain: string;
}

export interface CheckpointSegmentQuery {
  afterSeq: number | null;
  windowStart: string;
  windowEnd: string;
}

/**
 * Storage port for the pure verifier.
 *
 * `readSegment` returns indexed boundary/count/head data, not event bodies. An
 * adapter may use SQL MIN/MAX/COUNT plus the last stored hashChain in the range;
 * it must not re-hash the sealed prefix. `countSealedEvents` is the independent
 * prefix-count oracle that detects a deleted or inserted sealed row.
 *
 * All reads for one verification must observe one consistent snapshot. Separate
 * snapshots can make a normal concurrent append look like a tail-count mismatch.
 * Cumulative prefix counts must also avoid re-scanning every growing prefix once
 * per checkpoint; the service adapter needs a batched or maintained count source.
 */
export interface CheckpointReader {
  checkpoints(): MaybePromise<AuditCheckpointRecord[]>;
  readSegment(query: CheckpointSegmentQuery): MaybePromise<AuditCheckpointSegment>;
  countSealedEvents(throughSeq: number | null): MaybePromise<number>;
  readTailEvents(afterSeq: number | null): MaybePromise<AuditCheckpointTailEvent[]>;
  countEvents(): MaybePromise<number>;
}

export interface CheckpointSignatureInput {
  bytes: Buffer;
  signature: string;
  keyId: string;
  keyFingerprint: string;
}

export type CheckpointSignatureVerifier = (input: CheckpointSignatureInput) => MaybePromise<boolean>;

export type AuditCheckpointFailureCode =
  | 'CHECKPOINT_ORDER'
  | 'SEQ_GAP'
  | 'EVENT_SEQ_GAP'
  | 'WINDOW_GAP'
  | 'WINDOW_INVALID'
  | 'PREV_HEAD_FORK'
  | 'TOTAL_MISMATCH'
  | 'COUNT_ARITHMETIC'
  | 'STATEMENT_MISMATCH'
  | 'STATEMENT_INVALID'
  | 'SIGNATURE_INVALID'
  | 'SEALED_COUNT_MISMATCH'
  | 'TAIL_COUNT_MISMATCH'
  | 'TAIL_SEQ_GAP'
  | 'TAIL_WINDOW_OVERLAP'
  | 'TAIL_CHAIN_BREAK'
  | 'TAIL_HASH_MISMATCH'
  | 'READER_ERROR';

export interface AuditCheckpointFailure {
  code: AuditCheckpointFailureCode;
  message: string;
  seq?: number;
  fields?: string[];
}

export type AuditCheckpointVerificationScope = 'CHECKPOINT_CONTINUITY_AND_UNSEALED_TAIL_CONTENT';

export interface AuditCheckpointVerificationLimitation {
  code: 'SEALED_PREFIX_CONTENT_NOT_VERIFIED';
  message: string;
}

const SEALED_PREFIX_CONTENT_LIMITATION = Object.freeze({
  code: 'SEALED_PREFIX_CONTENT_NOT_VERIFIED',
  message: 'Sealed event bodies are not read or re-hashed; checkpointValid does not verify sealed-prefix content.',
} as const satisfies AuditCheckpointVerificationLimitation);

export interface AuditCheckpointVerification {
  checkpointValid: boolean;
  /** The exact assurance covered by checkpointValid; never a full-chain content verdict. */
  verificationScope: AuditCheckpointVerificationScope;
  /** Always false for the scale-preserving v1 verifier. */
  sealedPrefixContentVerified: false;
  limitations: AuditCheckpointVerificationLimitation[];
  failures: AuditCheckpointFailure[];
  /** Rows newer than the newest fully valid checkpoint's covered sequence. */
  tailEvents: AuditCheckpointTailEvent[];
  /** Cumulative total of the newest fully valid checkpoint; a trusted prefix remains meaningful after a later failure. */
  attestedEvents: number;
  /** Newest fully valid checkpoint, which may precede `newest` after a later failure. */
  anchor: AuditCheckpointRecord | null;
  newest: AuditCheckpointRecord | null;
}

function failure(code: AuditCheckpointFailureCode, message: string, seq?: number, fields?: string[]): AuditCheckpointFailure {
  return { code, message, ...(seq === undefined ? {} : { seq }), ...(fields?.length ? { fields } : {}) };
}

function isPositiveSeq(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 1;
}

function isCount(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function canonicalInstant(value: unknown): boolean {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)) return false;
  const ms = Date.parse(value);
  return Number.isFinite(ms) && new Date(ms).toISOString() === value;
}

function columns(record: AuditCheckpointRecord): Record<string, unknown> {
  const value: Record<string, unknown> = {};
  for (const field of CHECKPOINT_STATEMENT_V1_FIELDS) value[field] = record[field];
  return value;
}

function arithmeticFailure(record: AuditCheckpointRecord): AuditCheckpointFailure | null {
  const { firstSeq, lastSeq, firstEventId, lastEventId, eventCount, totalEvents } = record;
  if (!isCount(eventCount) || !isCount(totalEvents) || totalEvents < eventCount) {
    return failure('COUNT_ARITHMETIC', 'checkpoint counts are invalid', record.seq);
  }
  const empty = firstSeq == null && lastSeq == null && firstEventId == null && lastEventId == null;
  if (empty) return eventCount === 0 ? null : failure('COUNT_ARITHMETIC', 'an empty segment cannot contain events', record.seq);
  if (!isPositiveSeq(firstSeq) || !isPositiveSeq(lastSeq) || firstSeq > lastSeq || lastSeq - firstSeq + 1 !== eventCount) {
    return failure('COUNT_ARITHMETIC', 'segment sequence arithmetic does not match eventCount', record.seq);
  }
  return null;
}

/**
 * Verify signed checkpoints, their continuity, the sealed-prefix count, and the
 * unsealed tail. This function has no database or filesystem dependency.
 *
 * A true verdict means every checkpoint statement matches an independently
 * recomputed canonical statement and the tail is intact. It does not verify
 * sealed event bodies or replace the authoritative full-chain `/audit/verify`;
 * the returned metadata states that limitation explicitly. With no checkpoints,
 * the whole chain is the tail and `attestedEvents` is zero; callers must not
 * present that as checkpoint attestation.
 */
export async function verifyAuditCheckpoints(
  reader: CheckpointReader,
  verifySignature: CheckpointSignatureVerifier,
): Promise<AuditCheckpointVerification> {
  const failures: AuditCheckpointFailure[] = [];
  let records: AuditCheckpointRecord[];
  try {
    records = await reader.checkpoints();
    if (!Array.isArray(records)) throw new Error('checkpoints() did not return an array');
  } catch (error) {
    return {
      checkpointValid: false,
      verificationScope: 'CHECKPOINT_CONTINUITY_AND_UNSEALED_TAIL_CONTENT',
      sealedPrefixContentVerified: false,
      limitations: [SEALED_PREFIX_CONTENT_LIMITATION],
      failures: [failure('READER_ERROR', `unable to read checkpoints: ${String(error)}`)],
      tailEvents: [],
      attestedEvents: 0,
      anchor: null,
      newest: null,
    };
  }

  let computedPrevious: CheckpointStatementV1 | null = null;
  let coveredSeq: number | null = null;
  let trustedPrevious: CheckpointStatementV1 | null = null;
  let trustedCoveredSeq: number | null = null;
  let expectedSeq = 1;
  let previousRecordSeq: number | null = null;

  for (const record of records) {
    if (!record || typeof record !== 'object') {
      failures.push(failure('CHECKPOINT_ORDER', 'checkpoint row is not an object'));
      continue;
    }
    if (previousRecordSeq !== null && (!isPositiveSeq(record.seq) || record.seq <= previousRecordSeq)) {
      failures.push(failure('CHECKPOINT_ORDER', 'checkpoints are not in strictly increasing sequence order', record.seq));
    }
    previousRecordSeq = isPositiveSeq(record.seq) ? record.seq : previousRecordSeq;
    if (record.seq !== expectedSeq) failures.push(failure('SEQ_GAP', `expected checkpoint seq ${expectedSeq}`, record.seq));

    const arithmetic = arithmeticFailure(record);
    if (arithmetic) failures.push(arithmetic);

    const validWindow = canonicalInstant(record.windowStart)
      && canonicalInstant(record.windowEnd)
      && Date.parse(record.windowEnd) > Date.parse(record.windowStart)
      && Date.parse(record.windowEnd) - Date.parse(record.windowStart) <= 24 * 60 * 60 * 1000;
    if (!validWindow) {
      failures.push(failure('WINDOW_INVALID', 'checkpoint window is not a positive canonical UTC window of at most 24h', record.seq));
    }
    if (computedPrevious && record.windowStart !== computedPrevious.windowEnd) {
      failures.push(failure('WINDOW_GAP', `expected windowStart ${computedPrevious.windowEnd}`, record.seq));
    }
    if (computedPrevious && record.prevHead !== computedPrevious.head) {
      failures.push(failure('PREV_HEAD_FORK', `expected prevHead ${computedPrevious.head}`, record.seq));
    }

    let segment: AuditCheckpointSegment;
    try {
      segment = await reader.readSegment({ afterSeq: coveredSeq, windowStart: record.windowStart, windowEnd: record.windowEnd });
    } catch (error) {
      failures.push(failure('READER_ERROR', `unable to summarize checkpoint segment: ${String(error)}`, record.seq));
      break;
    }

    let expected: CheckpointStatementV1;
    try {
      expected = composeCheckpointStatement({
        seq: expectedSeq,
        previous: computedPrevious,
        windowStart: record.windowStart,
        windowEnd: record.windowEnd,
        segment,
        createdAt: record.createdAt,
        keyId: record.keyId,
        keyFingerprint: record.keyFingerprint,
      });
    } catch (error) {
      failures.push(failure('STATEMENT_INVALID', `recomputed statement is invalid: ${String(error)}`, record.seq));
      expectedSeq++;
      continue;
    }

    if (expected.firstSeq !== null && expected.firstSeq !== (coveredSeq ?? 0) + 1) {
      failures.push(failure('EVENT_SEQ_GAP', `expected first sealed event seq ${(coveredSeq ?? 0) + 1}`, record.seq));
    }
    if (computedPrevious && expected.totalEvents !== computedPrevious.totalEvents + expected.eventCount) {
      failures.push(failure('TOTAL_MISMATCH', 'checkpoint totalEvents is not continuous', record.seq));
    }
    if (record.totalEvents !== expected.totalEvents) {
      failures.push(failure('TOTAL_MISMATCH', `expected totalEvents ${expected.totalEvents}`, record.seq));
    }

    const changedFields = CHECKPOINT_STATEMENT_V1_FIELDS.filter((field) => record[field] !== expected[field]);
    const expectedBytes = auditCheckpointCanonicalBytes(expected).toString('utf8');
    if (changedFields.length || record.statementJson !== expectedBytes) {
      failures.push(failure('STATEMENT_MISMATCH', 'persisted columns or statement bytes differ from the recomputed canonical statement', record.seq, changedFields));
    }

    try {
      const valid = await verifySignature({
        bytes: Buffer.from(record.statementJson, 'utf8'),
        signature: record.signature,
        keyId: record.keyId,
        keyFingerprint: record.keyFingerprint,
      });
      if (!valid) failures.push(failure('SIGNATURE_INVALID', 'checkpoint signature did not verify with its declared key', record.seq));
    } catch (error) {
      failures.push(failure('SIGNATURE_INVALID', `checkpoint signature verifier failed: ${String(error)}`, record.seq));
    }

    const effectiveSeq: number | null = expected.lastSeq ?? coveredSeq;
    try {
      const sealedCount = await reader.countSealedEvents(effectiveSeq);
      if (sealedCount !== expected.totalEvents) {
        failures.push(failure('SEALED_COUNT_MISMATCH', `sealed prefix has ${sealedCount} events, checkpoint attests ${expected.totalEvents}`, record.seq));
      }
    } catch (error) {
      failures.push(failure('READER_ERROR', `unable to count sealed prefix: ${String(error)}`, record.seq));
    }

    computedPrevious = expected;
    coveredSeq = effectiveSeq;
    if (failures.length === 0) {
      trustedPrevious = expected;
      trustedCoveredSeq = effectiveSeq;
    }
    expectedSeq++;
  }

  const attestedEvents = trustedPrevious?.totalEvents ?? 0;
  const newest = records.length ? records[records.length - 1] : null;
  let tailEvents: AuditCheckpointTailEvent[] = [];
  try {
    tailEvents = await reader.readTailEvents(trustedCoveredSeq);
    if (!Array.isArray(tailEvents)) throw new Error('readTailEvents() did not return an array');
  } catch (error) {
    failures.push(failure('READER_ERROR', `unable to read audit tail: ${String(error)}`));
    tailEvents = [];
  }

  try {
    const total = await reader.countEvents();
    if (total !== attestedEvents + tailEvents.length) {
      failures.push(failure('TAIL_COUNT_MISMATCH', `ledger count ${total} does not equal attested ${attestedEvents} plus tail ${tailEvents.length}`));
    }
  } catch (error) {
    failures.push(failure('READER_ERROR', `unable to count audit events: ${String(error)}`));
  }

  let tailHead = trustedPrevious?.head ?? CHAIN_GENESIS;
  let expectedTailSeq = trustedCoveredSeq === null ? 1 : trustedCoveredSeq + 1;
  // If a checkpoint failed validation (for example because a tail row was
  // counted inside its sealed prefix), it must not become a TRUSTED anchor —
  // but its declared window is still useful diagnostics. Reporting the overlap
  // alongside the count mismatch makes the actual corruption legible without
  // changing the fail-closed verdict.
  const tailWindowEnd = trustedPrevious?.windowEnd ?? newest?.windowEnd ?? null;
  for (const row of tailEvents) {
    if (row.seq !== expectedTailSeq) failures.push(failure('TAIL_SEQ_GAP', `expected audit seq ${expectedTailSeq}`, row.seq));
    if (!canonicalInstant(row.createdAt)) {
      failures.push(failure('WINDOW_INVALID', 'tail event createdAt is not a canonical UTC instant', row.seq));
    } else if (tailWindowEnd && Date.parse(row.createdAt) < Date.parse(tailWindowEnd)) {
      failures.push(failure('TAIL_WINDOW_OVERLAP', 'tail event predates the newest checkpoint windowEnd', row.seq));
    }
    if (row.prevHash !== tailHead) failures.push(failure('TAIL_CHAIN_BREAK', 'tail prevHash does not name the preceding row', row.seq));
    if (!eventMatches(row, tailHead)) failures.push(failure('TAIL_HASH_MISMATCH', 'tail row content does not reproduce hashChain', row.seq));
    tailHead = row.hashChain;
    expectedTailSeq++;
  }

  return {
    checkpointValid: failures.length === 0,
    verificationScope: 'CHECKPOINT_CONTINUITY_AND_UNSEALED_TAIL_CONTENT',
    sealedPrefixContentVerified: false,
    limitations: [SEALED_PREFIX_CONTENT_LIMITATION],
    failures,
    tailEvents,
    attestedEvents,
    anchor: trustedPrevious ? records.find((record) => record.seq === trustedPrevious.seq) ?? null : null,
    newest,
  };
}
