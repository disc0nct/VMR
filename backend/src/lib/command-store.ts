import { createHash, randomBytes, randomUUID } from "node:crypto";
import { prisma as defaultPrisma } from "./prisma.js";
import { isSqliteUrl } from "./db.js";
import { dispatchLatencySeconds } from "./metrics.js";
import { lockTaskRow, withTaskResultLock } from "./task-result-lock.js";
import { normalizeResultProofBody, normalizeResultProofV2Body, verifyEnrollmentResultKeyProof, verifyResultProof, RESULT_PROOF_V2_VERSION } from "./result-proof.js";
import {
  canonicalEnvelopeText,
  signCommandEnvelope,
  CommandEnvelopeError,
  type CommandArtifactV1,
  type CommandEnvelopeV1,
} from "./command-envelope.js";

/**
 * The command store is the only persistence owner for command attempts and
 * result receipts. Callers receive a wire nonce transiently from
 * beginCommandAttempt(), while the database only ever receives its digest.
 *
 * AG-001: the signed bytes come from lib/command-envelope.ts (the fixed-order
 * canonical form shared with the Go agent). This module owns persistence only:
 * it re-derives those bytes to prove the caller's envelope really is the
 * canonical one, and it signs through the same single helper every producer
 * uses (issueCommandEnvelope) rather than signing anything ad hoc.
 */

type CommandDb = any;

/**
 * Timeout terminals are the only task states that veto a fresh result receipt.
 * Every other terminal state (cancelled, rejected, success, verified, ...) still
 * has its own route-level forensic branch after the device proof is verified:
 * the late result is retained and audited, but never flips state. Blocking all
 * non-open states here made those branches unreachable for signed results.
 */
const RECEIPT_STATUS_VETO = new Set(["failed", "verify_failed"]);

export type CommandStoreOptions = {
  db?: CommandDb;
  now?: Date;
} | CommandDb;

export interface BeginCommandAttemptInput {
  taskId: string;
  deviceId: string;
  tenantId?: string | null;
  action: string;
  dryRun?: boolean;
  now?: Date;
  expiresAt?: Date;
  ttlMs?: number;
}

export interface CommandReservation {
  id: string;
  taskId: string;
  deviceId: string;
  tenantId: string | null;
  action: string;
  nonceHash: string;
  envelopeHash: string;
  /** Empty while reserved; ready rows contain a non-dispatchable PersistedCommandEnvelopeV1 projection. */
  envelopeJson: string;
  dryRun: boolean;
  attempt: number;
  state: string;
  claimToken: string;
  issuedAt: Date;
  expiresAt: Date;
  envelopePersistedAt: Date | null;
  consumedAt: Date | null;
  lastError: string | null;
  dryRunEvidenceJson: string | null;
  createdAt: Date;
  /** Ephemeral wire value; deliberately not part of the persisted row. */
  nonce: string;
}

/** Non-dispatchable persisted projection. A dispatcher must use a transient wire envelope or reissue. */
export interface PersistedCommandEnvelopeV1 {
  version: 1;
  taskId: string;
  deviceId: string;
  tenantId: string | null;
  action: string;
  params: unknown;
  dryRun: boolean;
  issuedAt: string;
  expiresAt: string;
  artifacts: unknown[];
  payloadHash: string;
  signature: string;
  nonceHash: string;
  dispatchable: false;
}

export interface CommitSignedEnvelopeInput {
  taskId: string;
  deviceId: string;
  tenantId?: string | null;
  action: string;
  nonce: string;
  claimToken: string;
  envelope: unknown;
  /** Optional exact transient wire bytes; validated and then discarded, never persisted. */
  envelopeJson?: string;
  /** SHA-256 of the exact transient canonical wire envelope. */
  envelopeHash: string;
  /** Optional copy of the unsigned-body payloadHash; both copies must match. */
  payloadHash?: string;
  signature?: string;
  /** Optional JSON evidence; canonicalized and rejected if it contains the plaintext wire nonce. */
  dryRunEvidenceJson?: string;
  now?: Date;
}

export interface AcceptCommandResultInput {
  taskId: string;
  deviceId: string;
  tenantId?: string | null;
  action: string;
  nonce: string;
  claimToken?: string;
  resultKind: string;
  simulated?: boolean;
  kernelState?: string | null;
  exitCode: number;
  rawExitCode?: number | null;
  rebootRequired?: boolean;
  /** V2 only: canonical digest of the structured pkgPreflight payload. */
  pkgPreflightHash?: string;
  stdoutHash?: string | null;
  stderrHash?: string | null;
  preHash?: string | null;
  postHash?: string | null;
  /**
   * The device-signed result proof (lib/result-proof.ts). Required: this store
   * never signs a result itself, so there is no path to a receipt without one.
   */
  proof: unknown;
  /** Callers may override the recorded provenance; it is never derived here. */
  attestation?: string;
  completedAt?: Date;
  receivedAt?: Date;
  resultJson?: unknown;
  now?: Date;
}

export interface AcceptCommandResultOutput {
  replay: boolean;
  receipt: any;
  nonce: any;
  task: any;
  /** The device's result key fingerprint, for honest provenance in resultJson. */
  resultKeyFingerprint: string | null;
}

export type CommandStoreErrorCode =
  | "COMMAND_INPUT_INVALID"
  | "COMMAND_TASK_IDENTITY"
  | "COMMAND_ATTEMPT_ACTIVE"
  | "COMMAND_RESERVATION_INVALID"
  | "COMMAND_RESERVATION_EXPIRED"
  | "COMMAND_TASK_CONFLICT"
  | "COMMAND_RESULT_INVALID"
  | "COMMAND_RESULT_PROOF_INVALID"
  | "COMMAND_RESULT_UNKNOWN_NONCE"
  | "COMMAND_RESULT_CONSUMED"
  | "COMMAND_RESULT_REPLAY"
  | "COMMAND_RESULT_CONFLICT"
  // A device presented a result key whose public half is already bound to a
  // DIFFERENT device. `DeviceResultKey.fingerprint` is unique across devices on
  // purpose - the key IS the signing identity - so this is a cloned image or a
  // copied identity file, never a legitimate re-enrollment.
  | "RESULT_KEY_ALREADY_BOUND";

export class CommandStoreError extends Error {
  readonly code: CommandStoreErrorCode;
  readonly status: number;

  constructor(code: CommandStoreErrorCode, message: string, status = 409) {
    super(message);
    this.name = "CommandStoreError";
    this.code = code;
    this.status = status;
  }
}

function fail(code: CommandStoreErrorCode, message: string, status = 409): never {
  throw new CommandStoreError(code, message, status);
}

function requiredString(value: unknown, name: string): string {
  if (typeof value !== "string" || value.trim() === "") fail("COMMAND_INPUT_INVALID", `${name} is required`, 400);
  return value;
}

function validNow(value: Date | undefined): Date {
  const result = value || new Date();
  if (!(result instanceof Date) || !Number.isFinite(result.getTime())) fail("COMMAND_INPUT_INVALID", "now must be a valid Date", 400);
  return new Date(result.getTime());
}

function databaseFor(options: CommandStoreOptions): CommandDb {
  const candidate = options as any;
  if (candidate && (candidate.commandNonce || candidate.remediationTask || candidate.deviceResultKey)) return candidate;
  return candidate?.db || defaultPrisma;
}

async function transaction<T>(db: CommandDb, fn: (tx: CommandDb) => Promise<T>): Promise<T> {
  if (typeof db.$transaction !== "function") return fn(db);
  return db.$transaction(fn);
}

function freshNonce(): string {
  return randomBytes(32).toString("base64url");
}

function parseJson(value: unknown): any {
  if (value === undefined || value === null) return value;
  if (typeof value !== "string") return value;
  try {
    return JSON.parse(value);
  } catch {
    fail("COMMAND_INPUT_INVALID", "envelopeJson must contain valid JSON", 400);
  }
}

function envelopeObject(value: unknown): Record<string, any> {
  const parsed = typeof value === "string" ? parseJson(value) : value;
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) fail("COMMAND_INPUT_INVALID", "envelope must be an object", 400);
  return parsed as Record<string, any>;
}

const CANONICAL_ENVELOPE_FIELDS = [
  "version",
  "taskId",
  "deviceId",
  "tenantId",
  "action",
  "params",
  "dryRun",
  "nonce",
  "issuedAt",
  "expiresAt",
  "artifacts",
] as const;

/** Translate the envelope module's typed errors into the store's 400 codes. */
function envelopeValue<T>(fn: () => T): T {
  try {
    return fn();
  } catch (error) {
    if (error instanceof CommandEnvelopeError) fail("COMMAND_INPUT_INVALID", error.message, 400);
    throw error;
  }
}

function canonicalJsonValue(value: unknown, path: string, ancestors: Set<object>): string {
  if (value === null) return "null";
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) fail("COMMAND_INPUT_INVALID", `${path} must be a finite number`, 400);
    return JSON.stringify(value);
  }
  if (typeof value !== "object") fail("COMMAND_INPUT_INVALID", `${path} is not JSON-serializable`, 400);
  if (ancestors.has(value)) fail("COMMAND_INPUT_INVALID", `${path} contains a cycle`, 400);
  ancestors.add(value);
  try {
    if (Array.isArray(value)) {
      if (Object.getOwnPropertySymbols(value).length > 0 || Object.keys(value).length !== value.length) {
        fail("COMMAND_INPUT_INVALID", `${path} must be a dense JSON array`, 400);
      }
      return `[${value.map((entry, index) => canonicalJsonValue(entry, `${path}[${index}]`, ancestors)).join(",")}]`;
    }
    const prototype = Object.getPrototypeOf(value);
    if ((prototype !== Object.prototype && prototype !== null) || Object.getOwnPropertySymbols(value).length > 0) {
      fail("COMMAND_INPUT_INVALID", `${path} must be a plain JSON object`, 400);
    }
    const object = value as Record<string, unknown>;
    const keys = Object.keys(object).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJsonValue(object[key], `${path}.${key}`, ancestors)}`).join(",")}}`;
  } finally {
    ancestors.delete(value);
  }
}

/**
 * The signed bytes are the ONE canonical form owned by lib/command-envelope.ts
 * (fixed declared order, sorted nested keys). The store re-derives them with the
 * same helper rather than keeping a second serializer that could drift.
 */
function canonicalEnvelopeSource(envelope: Record<string, any>): Record<string, unknown> {
  const allowed = new Set<string>([...CANONICAL_ENVELOPE_FIELDS, "payloadHash", "signature"]);
  const unknown = Object.keys(envelope).filter((key) => !allowed.has(key));
  if (unknown.length > 0) fail("COMMAND_INPUT_INVALID", `envelope contains unsupported fields: ${unknown.sort().join(",")}`, 400);
  for (const field of CANONICAL_ENVELOPE_FIELDS) {
    if (!Object.prototype.hasOwnProperty.call(envelope, field)) fail("COMMAND_INPUT_INVALID", `envelope.${field} is required`, 400);
  }
  const source: Record<string, unknown> = {};
  for (const field of CANONICAL_ENVELOPE_FIELDS) source[field] = envelope[field];
  return source;
}

/** Hash the canonical unsigned command body; payloadHash/signature are non-self-referential metadata. */
function canonicalCommandPayloadHash(value: unknown): string {
  const envelope = envelopeObject(value);
  const text = envelopeValue(() => canonicalEnvelopeText(canonicalEnvelopeSource(envelope)));
  return createHash("sha256").update(text, "utf8").digest("hex");
}

/**
 * The wire form appends the two non-self-referential metadata fields AFTER the
 * signed body, in the one order the agent re-derives.
 */
function canonicalWireEnvelopeJson(envelope: Record<string, any>, signature: string, payloadHash: string): string {
  const signed = envelopeValue(() => canonicalEnvelopeText(canonicalEnvelopeSource(envelope)));
  return `${signed.slice(0, -1)},"payloadHash":${JSON.stringify(payloadHash)},"signature":${JSON.stringify(signature)}}`;
}

function canonicalPersistedEnvelopeJson(wireEnvelopeJson: string, nonceHash: string): string {
  const wire = envelopeObject(wireEnvelopeJson);
  const redacted: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(wire)) {
    if (key !== "nonce") redacted[key] = value;
  }
  redacted.nonceHash = nonceHash;
  redacted.dispatchable = false;
  return canonicalJsonValue(redacted, "persistedEnvelope", new Set());
}

function canonicalEvidenceJson(value: string | undefined, nonce: string): string | null {
  if (value === undefined) return null;
  const evidence = requiredString(value, "dryRunEvidenceJson");
  const canonical = canonicalJsonValue(parseJson(evidence), "dryRunEvidence", new Set());
  if (canonical.includes(nonce)) fail("COMMAND_INPUT_INVALID", "dryRunEvidenceJson must not contain the plaintext wire nonce", 400);
  return canonical;
}

function assertEnvelopeBinding(
  envelope: Record<string, any>,
  input: { taskId: string; deviceId: string; tenantId: string | null; action: string; nonce: string },
): void {
  if (envelope.taskId !== input.taskId || envelope.deviceId !== input.deviceId || envelope.action !== input.action || envelope.tenantId !== input.tenantId) {
    fail("COMMAND_INPUT_INVALID", "envelope identity does not match the command reservation", 400);
  }
  if (typeof envelope.nonce !== "string" || envelope.nonce !== input.nonce) {
    fail("COMMAND_INPUT_INVALID", "envelope nonce does not match the command reservation", 400);
  }
  if (typeof envelope.dryRun !== "boolean") fail("COMMAND_INPUT_INVALID", "envelope dryRun must be boolean", 400);
}

function normalizeHash(value: unknown, name: string): string {
  const hash = requiredString(value, name);
  if (!/^[0-9a-f]{64}$/.test(hash)) fail("COMMAND_INPUT_INVALID", `${name} must be a lowercase SHA-256 hex digest`, 400);
  return hash;
}

function assertTaskIdentity(task: any, input: { deviceId: string; tenantId?: string | null; action: string; dryRun?: boolean }): void {
  const tenantId = input.tenantId === undefined ? task.tenantId : input.tenantId;
  if (task.deviceId !== input.deviceId || task.tenantId !== tenantId || task.action !== input.action) {
    fail("COMMAND_TASK_IDENTITY", "task identity does not match the command request", 400);
  }
  if (input.dryRun !== undefined && Boolean(input.dryRun) !== Boolean(task.dryRun)) {
    fail("COMMAND_TASK_IDENTITY", "task dryRun does not match the command request", 400);
  }
}

async function loadTask(tx: CommandDb, taskId: string): Promise<any> {
  const task = await tx.remediationTask.findUnique({ where: { id: taskId } });
  if (!task) fail("COMMAND_TASK_IDENTITY", "command task was not found", 404);
  return task;
}

function isAllocationRace(error: unknown): boolean {
  const value = error as { code?: unknown; message?: unknown } | undefined;
  const text = `${String(value?.code || "")} ${String(value?.message || "")}`.toLowerCase();
  return value?.code === "P2002" || value?.code === "P2028" || value?.code === "P2034" ||
    text.includes("unique constraint") || text.includes("duplicate key") || text.includes("database is locked") || text.includes("sqlite_busy");
}

function rowMatches(row: any, input: { taskId: string; deviceId: string; tenantId: string; action: string }): boolean {
  return row.taskId === input.taskId && row.deviceId === input.deviceId && row.tenantId === input.tenantId && row.action === input.action;
}

function throwReservationError(row: any, now: Date): void {
  if (!row) fail("COMMAND_RESERVATION_INVALID", "command nonce reservation was not found");
  if (row.state === "expired" || new Date(row.expiresAt).getTime() <= now.getTime()) fail("COMMAND_RESERVATION_EXPIRED", "command nonce reservation has expired");
  if (row.state !== "reserved") fail("COMMAND_RESERVATION_INVALID", `command nonce is ${row.state}, not reserved`);
}

/** Hash a wire nonce exactly once at the persistence boundary. */
export function hashCommandNonce(nonce: string): string {
  requiredString(nonce, "nonce");
  return createHash("sha256").update(nonce, "utf8").digest("hex");
}

async function createReservation(db: CommandDb, input: BeginCommandAttemptInput, now: Date, expiresAt: Date): Promise<{ row: any; nonce: string }> {
  return transaction(db, async (tx) => {
    const task = await loadTask(tx, input.taskId);
    assertTaskIdentity(task, input);
    if (!["pending_approval", "scheduled"].includes(String(task.status))) {
      fail("COMMAND_TASK_CONFLICT", "task is not in a dispatchable state");
    }

    await tx.commandNonce.updateMany({
      where: { taskId: input.taskId, deviceId: task.deviceId, action: task.action, state: { in: ["reserved", "ready"] }, expiresAt: { lte: now } },
      data: { state: "expired", lastError: "reservation_expired" },
    });
    const live = await tx.commandNonce.findFirst({
      where: { taskId: input.taskId, deviceId: task.deviceId, action: task.action, state: { in: ["reserved", "ready"] }, expiresAt: { gt: now } },
      select: { id: true },
    });
    if (live) fail("COMMAND_ATTEMPT_ACTIVE", "an unexpired command attempt already exists", 409);

    const prior = await tx.commandNonce.aggregate({ where: { taskId: input.taskId, deviceId: task.deviceId, action: task.action }, _max: { attempt: true } });
    const attempt = Number(prior?._max?.attempt || 0) + 1;
    const nonce = freshNonce();
    const row = await tx.commandNonce.create({
      data: {
        taskId: task.id,
        deviceId: task.deviceId,
        tenantId: task.tenantId,
        action: task.action,
        nonceHash: hashCommandNonce(nonce),
        envelopeHash: "",
        envelopeJson: "",
        dryRun: Boolean(task.dryRun),
        attempt,
        state: "reserved",
        claimToken: randomUUID(),
        issuedAt: now,
        expiresAt,
        createdAt: now,
      },
    });
    return { row, nonce };
  });
}

/** Reserve a fresh attempt. The returned nonce is intentionally not persisted. */
export async function beginCommandAttempt(input: BeginCommandAttemptInput, options: CommandStoreOptions = {}): Promise<CommandReservation> {
  const taskId = requiredString(input.taskId, "taskId");
  const deviceId = requiredString(input.deviceId, "deviceId");
  const action = requiredString(input.action, "action");
  const now = validNow(input.now || (options as any).now);
  const expiresAt = input.expiresAt ? new Date(input.expiresAt) : new Date(now.getTime() + (input.ttlMs ?? 300_000));
  if (!Number.isFinite(expiresAt.getTime()) || expiresAt.getTime() <= now.getTime()) fail("COMMAND_INPUT_INVALID", "expiresAt must be after now", 400);
  const db = databaseFor(options);
  const normalizedInput = { ...input, taskId, deviceId, action };

  for (let attemptNumber = 0; attemptNumber < 4; attemptNumber += 1) {
    try {
      const created = await createReservation(db, normalizedInput, now, expiresAt);
      return { ...created.row, nonce: created.nonce };
    } catch (error) {
      if (!isAllocationRace(error) || attemptNumber === 3) throw error;
      await new Promise((resolve) => setTimeout(resolve, 5 * (attemptNumber + 1)));
    }
  }
  throw new CommandStoreError("COMMAND_ATTEMPT_ACTIVE", "unable to allocate a command attempt", 409);
}

/** Mark a failed enrichment reservation expired without deleting its attempt record. */
export async function expireCommandAttempt(input: { nonce: string; now?: Date }, options: CommandStoreOptions = {}): Promise<any> {
  const nonce = requiredString(input.nonce, "nonce");
  const db = databaseFor(options);
  const nonceHash = hashCommandNonce(nonce);
  return transaction(db, async (tx) => {
    const result = await tx.commandNonce.updateMany({ where: { nonceHash, state: "reserved" }, data: { state: "expired", lastError: "enrichment_failed" } });
    if (result.count !== 1) fail("COMMAND_RESERVATION_INVALID", "only a reserved command attempt can be expired");
    return tx.commandNonce.findUnique({ where: { nonceHash } });
  });
}

/** Persist the fully enriched signed envelope and CAS the task into dispatched. */
export async function commitSignedEnvelope(input: CommitSignedEnvelopeInput, options: CommandStoreOptions = {}): Promise<any> {
  const taskId = requiredString(input.taskId, "taskId");
  const deviceId = requiredString(input.deviceId, "deviceId");
  const action = requiredString(input.action, "action");
  const nonce = requiredString(input.nonce, "nonce");
  const claimToken = requiredString(input.claimToken, "claimToken");
  const now = validNow(input.now || (options as any).now);
  const envelope = envelopeObject(input.envelope);
  const tenantId = input.tenantId === undefined ? envelope.tenantId : input.tenantId;
  if (tenantId !== null && typeof tenantId !== "string") fail("COMMAND_TASK_IDENTITY", "tenantId must be a string or null", 400);
  assertEnvelopeBinding(envelope, { taskId, deviceId, tenantId: tenantId as string | null, action, nonce });
  const signature = input.signature || envelope.signature;
  requiredString(signature, "signature");
  if (!String(signature).startsWith("ed25519:")) fail("COMMAND_INPUT_INVALID", "signature must be an Ed25519 command signature", 400);
  if (envelope.signature !== undefined && envelope.signature !== signature) fail("COMMAND_INPUT_INVALID", "envelope signature does not match the supplied signature", 400);
  const payloadHash = canonicalCommandPayloadHash(envelope);
  const wireEnvelopeJson = canonicalWireEnvelopeJson(envelope, String(signature), payloadHash);
  const canonicalHash = createHash("sha256").update(wireEnvelopeJson, "utf8").digest("hex");
  if (input.envelopeHash === undefined) fail("COMMAND_INPUT_INVALID", "envelopeHash is required", 400);
  if (normalizeHash(input.envelopeHash, "envelopeHash") !== canonicalHash) {
    fail("COMMAND_INPUT_INVALID", "envelopeHash does not match sha256(canonical envelope bytes)", 400);
  }
  if (input.payloadHash !== undefined && normalizeHash(input.payloadHash, "payloadHash") !== payloadHash) {
    fail("COMMAND_INPUT_INVALID", "payloadHash does not match sha256(canonical unsigned envelope bytes)", 400);
  }
  const envelopeHash = canonicalHash;
  if (envelope.payloadHash === undefined) fail("COMMAND_INPUT_INVALID", "envelope.payloadHash is required", 400);
  if (normalizeHash(envelope.payloadHash, "envelope.payloadHash") !== payloadHash) {
    fail("COMMAND_INPUT_INVALID", "envelope.payloadHash does not match sha256(canonical unsigned envelope bytes)", 400);
  }
  if (input.envelopeJson !== undefined && requiredString(input.envelopeJson, "envelopeJson") !== wireEnvelopeJson) {
    fail("COMMAND_INPUT_INVALID", "envelopeJson must equal canonical wire envelope bytes", 400);
  }
  const wireEnvelope = envelopeObject(wireEnvelopeJson);
  assertEnvelopeBinding(wireEnvelope, { taskId, deviceId, tenantId: tenantId as string | null, action, nonce });
  const nonceHash = hashCommandNonce(nonce);
  const persistedEnvelopeJson = canonicalPersistedEnvelopeJson(wireEnvelopeJson, nonceHash);
  if (persistedEnvelopeJson.includes(nonce)) fail("COMMAND_INPUT_INVALID", "persisted envelope must not contain the plaintext wire nonce", 400);
  const dryRunEvidenceJson = canonicalEvidenceJson(input.dryRunEvidenceJson, nonce);
  const db = databaseFor(options);
  let taskCreatedAt: Date | null = null;

  const committed = await transaction(db, async (tx) => {
    const task = await loadTask(tx, taskId);
    taskCreatedAt = task.createdAt instanceof Date ? task.createdAt : new Date(task.createdAt);
    assertTaskIdentity(task, { deviceId, tenantId: tenantId as string | null, action, dryRun: envelope.dryRun });
    if (!["pending_approval", "scheduled"].includes(String(task.status))) fail("COMMAND_TASK_CONFLICT", "task is not in a dispatchable state");
    const row = await tx.commandNonce.findUnique({ where: { nonceHash } });
    throwReservationError(row, now);
    if (!rowMatches(row, { taskId, deviceId, tenantId: task.tenantId, action })) fail("COMMAND_RESERVATION_INVALID", "command reservation identity does not match");
    if (row.claimToken !== claimToken) fail("COMMAND_RESERVATION_INVALID", "command reservation claim token does not match");
    const envelopeIssuedAt = Date.parse(envelope.issuedAt);
    const envelopeExpiresAt = Date.parse(envelope.expiresAt);
    if (!Number.isFinite(envelopeIssuedAt) || !Number.isFinite(envelopeExpiresAt)) {
      fail("COMMAND_INPUT_INVALID", "envelope timestamps must be valid ISO-8601 instants", 400);
    }
    if (envelopeIssuedAt !== new Date(row.issuedAt).getTime()) {
      fail("COMMAND_RESERVATION_INVALID", "envelope issuedAt must equal reservation issuedAt");
    }
    if (envelopeExpiresAt > new Date(row.expiresAt).getTime()) {
      fail("COMMAND_RESERVATION_INVALID", "envelope expiresAt must not exceed reservation expiresAt");
    }
    if (Boolean(row.dryRun) !== Boolean(task.dryRun) || Boolean(envelope.dryRun) !== Boolean(task.dryRun)) fail("COMMAND_TASK_IDENTITY", "command dryRun does not match the task", 400);

    const taskClaim = await tx.remediationTask.updateMany({
      where: {
        id: taskId,
        deviceId: task.deviceId,
        tenantId: task.tenantId,
        action: task.action,
        dryRun: Boolean(task.dryRun),
        status: { in: ["pending_approval", "scheduled"] },
      },
      data: { status: "dispatched", updatedAt: now },
    });
    if (taskClaim.count !== 1) fail("COMMAND_TASK_CONFLICT", "command task could not be claimed from a dispatchable state");
    const nonceUpdate = await tx.commandNonce.updateMany({
      where: { id: row.id, nonceHash: row.nonceHash, state: "reserved", claimToken },
      data: { state: "ready", envelopeHash, envelopeJson: persistedEnvelopeJson, envelopePersistedAt: now, lastError: null, dryRunEvidenceJson },
    });
    if (nonceUpdate.count !== 1) fail("COMMAND_RESERVATION_INVALID", "command reservation changed before commit");
    return tx.commandNonce.findUnique({ where: { id: row.id } });
  });
  if (taskCreatedAt) {
    const latencySeconds = (now.getTime() - new Date(taskCreatedAt).getTime()) / 1000;
    if (Number.isFinite(latencySeconds) && latencySeconds >= 0) dispatchLatencySeconds.observe(latencySeconds);
  }
  return committed;
}

/**
 * AG-003: accept a device result exactly once, and only with a device-signed,
 * command-bound proof.
 *
 * The nonce row IS the authority, not the task's current attempt. A heartbeat
 * re-delivery of an already-dispatched task mints a FRESH nonce and re-signs
 * the same taskId, so "the newest attempt" would strand a legitimate result
 * whose delivery was superseded. Resolution is therefore by sha256(nonce):
 *
 *   1. resolve the row by nonce hash - an unknown nonce is refused, never
 *      inferred from the task row;
 *   2. require it unconsumed and unexpired, with taskId/deviceId/tenantId/action
 *      equal to what the result claims;
 *   3. verify the Ed25519 proof over the canonical result bytes with the stored
 *      DeviceResultKey public half for that device (active, not revoked);
 *   4. in ONE transaction insert the unique CommandResultReceipt and set
 *      consumedAt.
 *
 * A replay of the same nonce returns the ORIGINAL receipt with 409 and performs
 * no second state transition: each nonce is consumable exactly once.
 */
export async function acceptCommandResult(input: AcceptCommandResultInput, options: CommandStoreOptions = {}): Promise<AcceptCommandResultOutput> {
  const taskId = requiredString(input.taskId, "taskId");
  const deviceId = requiredString(input.deviceId, "deviceId");
  const action = requiredString(input.action, "action");
  const nonce = requiredString(input.nonce, "nonce");
  const resultKind = requiredString(input.resultKind, "resultKind");
  if (input.proof === undefined || input.proof === null || typeof input.proof !== "object") {
    fail("COMMAND_RESULT_PROOF_INVALID", "a device-signed result proof is required; the server never signs a result itself", 401);
  }
  const exitCode = input.exitCode;
  if (typeof exitCode !== "number" || !Number.isSafeInteger(exitCode)) fail("COMMAND_RESULT_INVALID", "exitCode must be a safe integer", 400);
  // Every caller gets the same blank/null kernel-state semantics, including
  // callers that forward the Go proof's raw empty string without a top-level
  // normalization step. The receipt persists this normalized value too.
  const kernelState = String(input.kernelState ?? "") || null;
  const now = validNow(input.now || (options as any).now);
  const db = databaseFor(options);
  const nonceHash = hashCommandNonce(nonce);
  const receivedAt = input.receivedAt instanceof Date && Number.isFinite(input.receivedAt.getTime())
    ? new Date(input.receivedAt.getTime())
    : now;
  const resultJson = input.resultJson === undefined ? null : (isSqliteUrl() ? JSON.stringify(input.resultJson) : input.resultJson);

  // Steps 1-3 read; step 4 is the only write, and it is a single transaction.
  const attempt = await db.commandNonce.findUnique({ where: { nonceHash } });
  if (!attempt) fail("COMMAND_RESULT_UNKNOWN_NONCE", "command nonce is unknown to the store", 409);
  // A replay is answered with the ORIGINAL receipt, not with a bare refusal: the
  // device learns its result was already recorded, and no second transition
  // happens. The unique receipt row is the boundary, so it is consulted first.
  const existingReceipt = await db.commandResultReceipt.findUnique({ where: { nonceHash } });
  if (existingReceipt || attempt.consumedAt) {
    if (!existingReceipt) fail("COMMAND_RESULT_CONSUMED", "command nonce already carries a result receipt", 409);
    return {
      replay: true,
      receipt: existingReceipt,
      nonce: attempt,
      task: await db.remediationTask.findUnique({ where: { id: String(attempt.taskId) } }).catch(() => null),
      resultKeyFingerprint: String((await findDeviceResultKey({ deviceId }, options))?.fingerprint || "") || null,
    };
  }
  if (attempt.state === "expired" || new Date(attempt.expiresAt).getTime() <= now.getTime()) {
    fail("COMMAND_RESERVATION_EXPIRED", "command nonce has expired", 409);
  }
  if (attempt.state !== "ready") fail("COMMAND_RESERVATION_INVALID", `command nonce is ${attempt.state}, not ready`, 409);
  // The caller's claimed identity must be the ATTEMPT's identity. The tenant is
  // checked separately below (it is nullable, so it is not part of rowMatches).
  if (String(attempt.taskId) !== taskId || String(attempt.deviceId) !== deviceId || String(attempt.action) !== action) {
    fail("COMMAND_RESULT_CONFLICT", "result identity does not match the command attempt", 409);
  }
  const tenantId = attempt.tenantId === undefined || attempt.tenantId === null ? null : String(attempt.tenantId);
  if (input.tenantId !== undefined && input.tenantId !== null && String(input.tenantId) !== tenantId) {
    fail("COMMAND_RESULT_CONFLICT", "result tenant does not match the command attempt", 409);
  }
  const resultKey = await findDeviceResultKey({ deviceId }, options);
  if (!resultKey || !resultKey.publicKeyB64) {
    fail("COMMAND_RESULT_PROOF_INVALID", "device has no enrolled result key", 401);
  }
  let binding: { taskId: string; deviceId: string; tenantId: string | null; action: string; nonce: string };
  let completedAtIso: string;
  try {
    const proofVersion = (input.proof as Record<string, any>).version;
    const body = proofVersion === RESULT_PROOF_V2_VERSION
      ? normalizeResultProofV2Body(input.proof, nonce)
      : normalizeResultProofBody(input.proof, nonce);
    // The attempt was dry run IFF the ENVELOPE's signed dryRun said so. A
    // simulation can therefore never be laundered into a recorded execution
    // (or the reverse) by a device that signs freely.
    const attemptWasDryRun = Boolean(attempt.dryRun);
    const proofIsDryRun = body.resultKind === "dry_run" && body.simulated === true;
    if (attemptWasDryRun !== proofIsDryRun) {
      fail("COMMAND_RESULT_CONFLICT", `result kind ${body.resultKind}/${body.simulated ? "simulated" : "executed"} does not match the signed ${attemptWasDryRun ? "dry run" : "real command"}`, 409);
    }
    // The signature authenticates these fields, so the independently supplied
    // top-level values must agree. Previously a valid signed failure could be
    // posted with top-level exitCode 0 and recorded as a success.
    if (body.exitCode !== exitCode
      || (body.rawExitCode ?? null) !== (input.rawExitCode ?? null)
      || body.resultKind !== resultKind
      || body.simulated !== Boolean(input.simulated)
      || (body.kernelState ?? null) !== kernelState
      || body.rebootRequired !== Boolean(input.rebootRequired)) {
      fail("COMMAND_RESULT_CONFLICT", "signed result fields do not match the submitted result", 409);
    }
    if (body.exitCode === 3010 && body.rebootRequired !== true) {
      fail("COMMAND_RESULT_INVALID", "exitCode 3010 requires rebootRequired=true", 400);
    }
    if ("pkgPreflightHash" in body && body.pkgPreflightHash !== String(input.pkgPreflightHash ?? "")) {
      fail("COMMAND_RESULT_CONFLICT", "signed pkgPreflight digest does not match the submitted candidate fact", 409);
    }
    completedAtIso = body.completedAt;
    // The binding is built from the ATTEMPT ROW, never from the proof: the
    // device's claimed task/device/tenant/action are what gets compared against
    // it, and building it from the proof would make that comparison a tautology.
    binding = { taskId: String(attempt.taskId), deviceId: String(attempt.deviceId), tenantId, action: String(attempt.action), nonce };
  } catch (error) {
    if (error instanceof CommandStoreError) throw error;
    fail("COMMAND_RESULT_PROOF_INVALID", `result proof is malformed: ${(error as any)?.message || error}`, 401);
  }
  if (!verifyResultProof(input.proof, binding, String(resultKey.publicKeyB64))) {
    fail("COMMAND_RESULT_PROOF_INVALID", "result proof is not a valid device signature for this command attempt", 401);
  }

  const receiptData = {
    nonceHash,
    taskId: String(attempt.taskId),
    deviceId: String(attempt.deviceId),
    tenantId,
    action: String(attempt.action),
    resultKind,
    simulated: Boolean(input.simulated),
    kernelState,
    exitCode,
    rawExitCode: input.rawExitCode === undefined || input.rawExitCode === null ? null : Number(input.rawExitCode),
    rebootRequired: Boolean(input.rebootRequired),
    stdoutHash: input.stdoutHash ?? null,
    stderrHash: input.stderrHash ?? null,
    preHash: input.preHash ?? null,
    postHash: input.postHash ?? null,
    attestation: String(input.attestation || "device"),
    signature: String((input.proof as any).signature || ""),
    resultKeyId: String(resultKey.keyId || "") || null,
    resultPublicKeyB64: String(resultKey.publicKeyB64 || "") || null,
    completedAt: new Date(completedAtIso),
    receivedAt,
    verifiedAt: now,
    resultJson,
  };

  let receipt: any = null;
  let replay = false;
  try {
    receipt = await withTaskResultLock(taskId, () => transaction(db, async (tx) => {
      await lockTaskRow(tx, taskId);
      const existing = await tx.commandResultReceipt.findUnique({ where: { nonceHash } });
      if (existing) {
        replay = true;
        return existing;
      }
      // The reads above happen before the shared lock. A timeout can claim the
      // task while a result is being verified, so re-read both authorities under
      // the lock/row lock. Otherwise a late result leaves an authenticated
      // receipt and consumes a nonce for an already-failed task. Posture tasks
      // have no RemediationTask row and remain governed by their own route.
      const currentAttempt = await tx.commandNonce.findUnique({ where: { nonceHash } });
      if (!currentAttempt) fail("COMMAND_RESULT_UNKNOWN_NONCE", "command nonce is unknown to the store", 409);
      if (currentAttempt.consumedAt) fail("COMMAND_RESULT_CONSUMED", "command nonce already carries a result receipt", 409);
      if (currentAttempt.state === "expired" || new Date(currentAttempt.expiresAt).getTime() <= now.getTime()) {
        fail("COMMAND_RESERVATION_EXPIRED", "command nonce has expired", 409);
      }
      if (currentAttempt.state !== "ready") fail("COMMAND_RESERVATION_INVALID", `command nonce is ${currentAttempt.state}, not ready`, 409);
      if (String(currentAttempt.taskId) !== taskId || String(currentAttempt.deviceId) !== deviceId || String(currentAttempt.action) !== action) {
        fail("COMMAND_RESULT_CONFLICT", "result identity does not match the command attempt", 409);
      }
      const currentTask = await tx.remediationTask.findUnique({ where: { id: taskId }, select: { status: true } });
      if (currentTask && RECEIPT_STATUS_VETO.has(String(currentTask.status))) {
        fail("COMMAND_TASK_CONFLICT", `task is ${currentTask.status}; no new result receipt can be accepted`, 409);
      }
      const created = await tx.commandResultReceipt.create({ data: receiptData });
      const claim = await tx.commandNonce.updateMany({
        where: { id: attempt.id, nonceHash, consumedAt: null },
        data: { consumedAt: now, state: "consumed" },
      });
      if (claim.count !== 1) {
        // A concurrent acceptance won the nonce. The unique receipt index is
        // the real boundary: if its insert threw we never got here, so the row
        // we just inserted IS the single receipt and the consume CAS is a
        // bookkeeping update on the same attempt.
        return created;
      }
      return created;
    }));
  } catch (error) {
    if (isAllocationRace(error)) {
      const existing = await db.commandResultReceipt.findUnique({ where: { nonceHash } });
      if (existing) {
        fail("COMMAND_RESULT_REPLAY", "command nonce already carries a result receipt", 409);
      }
    }
    throw error;
  }
  const task = await db.remediationTask.findUnique({ where: { id: String(attempt.taskId) } }).catch(() => null);
  return { replay, receipt, nonce: await db.commandNonce.findUnique({ where: { id: attempt.id } }).catch(() => attempt), task, resultKeyFingerprint: String(resultKey.fingerprint || "") || null };
}

/** Return only an active public result key; private key material has no column. */
export async function findDeviceResultKey(input: { deviceId: string; keyId?: string }, options: CommandStoreOptions = {}): Promise<any | null> {
  const deviceId = requiredString(input.deviceId, "deviceId");
  const db = databaseFor(options);
  return db.deviceResultKey.findFirst({ where: { deviceId, keyId: input.keyId, revokedAt: null } });
}

/**
 * Register a device's RESULT key at enrollment.
 *
 * The device generated the pair locally; the server only ever sees the public
 * half plus a proof of possession over the challenge it issued. `DeviceResultKey`
 * has no private column, so there is no code path by which a result private key
 * could be persisted here - and the enrollment RESPONSE never carries one either.
 *
 * The device's single key row is replaced in place (one row per device by
 * schema): a re-enrollment rotates the key and stamps `rotatedAt`, and the old
 * public half stops verifying immediately because the row is what every later
 * proof is checked against.
 */
export async function registerDeviceResultKey(
  input: {
    deviceId: string;
    tenantId: string | null;
    challenge: string;
    resultKeyId: string;
    resultPublicKeyB64: string;
    resultKeyProof: string;
  },
  options: CommandStoreOptions = {},
): Promise<{ keyId: string; publicKeyB64: string; fingerprint: string; proofAlgorithm: string; proof: string }> {
  const deviceId = requiredString(input.deviceId, "deviceId");
  const challenge = requiredString(input.challenge, "challenge");
  const verified = verifyEnrollmentResultKeyProof({
    challenge,
    deviceId,
    tenantId: input.tenantId ?? null,
    resultKeyId: input.resultKeyId,
    resultPublicKeyB64: input.resultPublicKeyB64,
    resultKeyProof: input.resultKeyProof,
  });
  const db = databaseFor(options);
  const now = new Date();
  try {
    return await db.deviceResultKey.upsert({
      where: { deviceId },
      update: { ...verified, rotatedAt: now, revokedAt: null },
      create: { deviceId, ...verified },
    });
  } catch (e: any) {
    if (String(e?.code || "") !== "P2002") throw e;
    // `fingerprint` is UNIQUE ACROSS DEVICES by design: the result key is the
    // device's signing identity, so two hosts presenting the same public half
    // is a cloned image or a copied identity file. Honouring it would let one
    // host sign successful results for the other, so this fails closed with a
    // code the agent can act on.
    //
    // The shipped code let the Prisma P2002 escape, and the route's catch-all
    // answered 503 DB_UNAVAILABLE "retry shortly" - so a cloned VM retried
    // forever and an operator had to move the key row in the database by hand
    // to enroll it. A revoked colliding row still occupies the unique index,
    // which is why "revoke the other device" cannot be the answer either.
    const colliding: any = await db.deviceResultKey
      .findUnique({ where: { fingerprint: String(verified.fingerprint) }, select: { deviceId: true } })
      .catch(() => null);
    if (colliding && String(colliding.deviceId) !== deviceId) {
      fail(
        "RESULT_KEY_ALREADY_BOUND",
        `result key is already bound to another device (${String(colliding.deviceId)}) - this host must generate its own key`,
        409,
      );
    }
    throw e;
  }
}

// ---------------------------------------------------------------------------
// AG-001: the single producer sequence.
//
//   beginCommandAttempt() -> enrich -> signCommandEnvelope() -> commitSignedEnvelope()
//
// Every producer in the closure matrix (remediation dispatch/rollback, timeout
// retry, auto-dispatch, AWX, scan, posture, self-update) calls this and nothing
// else. There is no second way to put a signed command on the wire, so a new
// producer cannot accidentally ship the old short-hash shape.
// ---------------------------------------------------------------------------

export type CommandPersistence = "task-attempt" | "delivery";

export interface IssueCommandEnvelopeInput {
  /**
   * "task-attempt" (the default) is for RemediationTask-backed commands: it
   * reserves a nonce attempt, persists the redacted projection, and CASes the
   * task into `dispatched`. It is the ONLY mode that may claim a task.
   *
   * "delivery" is for producers with no task row to claim - a Scan row, a
   * PostureAuditRequest/PostureRemediation row, an agent self-update - and for
   * re-delivery of an already-dispatched task over the heartbeat long-poll. The
   * persisted projection is deliberately non-dispatchable (F0), so a redelivery
   * MUST mint a fresh single-use nonce; the signature is re-derived rather than
   * replayed, and nothing is claimed or reserved.
   */
  persistence: CommandPersistence;
  taskId: string;
  deviceId: string;
  tenantId?: string | null;
  action: string;
  dryRun: boolean;
  params: unknown;
  /** Fully enriched artifact records. Signing happens AFTER this is final. */
  artifacts?: CommandArtifactV1[];
  now?: Date;
  ttlMs?: number;
  expiresAt?: Date;
  dryRunEvidenceJson?: string;
  /** Skip the task claim (used when the row is already `dispatched`). */
  claimTask?: boolean;
  /**
   * `delivery` only: record the attempt row (default) or not.
   *
   * A recorded attempt is what makes that delivery's result PROVABLE - the
   * result path resolves the nonce the device answers with. So it must be
   * recorded for every envelope that actually reaches a device.
   *
   * `false` is for the bookkeeping envelope a producer signs only to stamp a
   * canonical payloadHash/signature on a still-pending row (create, bulk
   * create, coalesced target raise, retry). Nobody receives those, and a
   * phantom unexpired attempt would occupy the delivery slot and make the real
   * dispatch of the very same task fail with COMMAND_ATTEMPT_ACTIVE.
   */
  recordAttempt?: boolean;
}

export interface IssuedCommandEnvelope {
  /** Transient wire envelope, including the plaintext nonce. Never persisted. */
  envelope: CommandEnvelopeV1;
  /** Non-dispatchable persisted projection, or null for a delivery envelope. */
  receipt: PersistedCommandEnvelopeV1 | null;
  reservation: CommandReservation | null;
}

const DEFAULT_COMMAND_TTL_MS = 300_000;

/**
 * Mint, enrich, sign, and (for task-backed commands) persist ONE command
 * envelope. Enrichment is the caller's job and must already be complete: the
 * signature covers the artifact array, so signing before enrichment would leave
 * a download URL outside the signed bytes.
 */
export async function issueCommandEnvelope(
  input: IssueCommandEnvelopeInput,
  options: CommandStoreOptions = {},
): Promise<IssuedCommandEnvelope> {
  const taskId = requiredString(input.taskId, "taskId");
  const deviceId = requiredString(input.deviceId, "deviceId");
  const action = requiredString(input.action, "action");
  const now = validNow(input.now || (options as any).now);
  const ttlMs = input.ttlMs ?? DEFAULT_COMMAND_TTL_MS;
  const expiresAt = input.expiresAt ? new Date(input.expiresAt) : new Date(now.getTime() + ttlMs);
  if (!Number.isFinite(expiresAt.getTime()) || expiresAt.getTime() <= now.getTime()) fail("COMMAND_INPUT_INVALID", "expiresAt must be after now", 400);
  const artifacts = Array.isArray(input.artifacts) ? input.artifacts : [];
  const tenantId = input.tenantId === undefined ? null : input.tenantId;
  if (tenantId !== null && typeof tenantId !== "string") fail("COMMAND_INPUT_INVALID", "tenantId must be a string or null", 400);
  const body = {
    version: 1 as const,
    taskId,
    deviceId,
    tenantId,
    action,
    params: (input.params === undefined || input.params === null) ? {} : input.params,
    dryRun: Boolean(input.dryRun),
    artifacts,
  };

  if (input.persistence === "delivery") {
    // Fresh nonce per delivery: never reuse a value that could already have
    // travelled to an agent. The attempt row IS recorded, even though nothing is
    // claimed or reserved: a result may only be accepted against a nonce the
    // store knows (AG-003), and a delivery - a heartbeat re-delivery, a scan, a
    // posture command, a self-update - is exactly as result-bearing as a
    // task-attempt dispatch. The projection stays non-dispatchable; only the
    // nonce binding and its one-time receipt exist.
    const envelope = envelopeValue(() => signCommandEnvelope({
      ...body,
      nonce: freshNonce(),
      issuedAt: now.toISOString(),
      expiresAt: expiresAt.toISOString(),
    }));
    const attempt = input.recordAttempt === false
      ? null
      : await recordDeliveryAttempt({ taskId, deviceId, tenantId, action, dryRun: Boolean(input.dryRun), envelope, now, expiresAt }, options);
    return { envelope, receipt: null, reservation: attempt };
  }

  const reservation = await beginCommandAttempt({
    taskId,
    deviceId,
    tenantId,
    action,
    dryRun: Boolean(input.dryRun),
    now,
    expiresAt,
  }, options);
  let envelope: CommandEnvelopeV1;
  try {
    envelope = envelopeValue(() => signCommandEnvelope({
      ...body,
      nonce: reservation.nonce,
      issuedAt: new Date(reservation.issuedAt).toISOString(),
      expiresAt: new Date(reservation.expiresAt).toISOString(),
    }));
  } catch (error) {
    // A reservation that never reached signing must not sit reserved until it
    // expires: burn it now so the next attempt gets a fresh nonce + attempt.
    await expireCommandAttempt({ nonce: reservation.nonce, now: new Date(now.getTime() + 1) }, options).catch(() => {});
    throw error;
  }
  const wireEnvelopeJson = canonicalWireEnvelopeJson(envelope as unknown as Record<string, any>, envelope.signature, envelope.payloadHash);
  const committed = input.claimTask === false
    ? await commitSignedEnvelopeClaimless({ reservation, envelope, envelopeHash: createHash("sha256").update(wireEnvelopeJson, "utf8").digest("hex") }, options)
    : await commitSignedEnvelope({
      taskId,
      deviceId,
      tenantId,
      action,
      nonce: reservation.nonce,
      claimToken: reservation.claimToken,
      envelope,
      envelopeHash: createHash("sha256").update(wireEnvelopeJson, "utf8").digest("hex"),
      dryRunEvidenceJson: input.dryRunEvidenceJson,
      now,
    }, options);
  let receipt: PersistedCommandEnvelopeV1 | null = null;
  try {
    receipt = committed?.envelopeJson ? (JSON.parse(committed.envelopeJson) as PersistedCommandEnvelopeV1) : null;
  } catch {
    receipt = null;
  }
  return { envelope, receipt, reservation };
}

/**
 * Record a DELIVERY attempt: one append-only row per envelope that went on the
 * wire, with the same shape (and the same redacted, non-dispatchable
 * projection) a reserved attempt gets. No task claim, no reservation gate: a
 * re-delivery is a legitimate repeat, and the per-(task, device, action) attempt
 * counter plus the unique nonce hash are what keep rows distinct.
 */
async function recordDeliveryAttempt(
  input: { taskId: string; deviceId: string; tenantId: string | null; action: string; dryRun: boolean; envelope: CommandEnvelopeV1; now: Date; expiresAt: Date },
  options: CommandStoreOptions,
): Promise<any> {
  const db = databaseFor(options);
  const envelope = input.envelope as unknown as Record<string, any>;
  const nonce = String(envelope.nonce);
  const nonceHash = hashCommandNonce(nonce);
  const wireEnvelopeJson = canonicalWireEnvelopeJson(envelope, String(envelope.signature), String(envelope.payloadHash));
  const persistedEnvelopeJson = canonicalPersistedEnvelopeJson(wireEnvelopeJson, nonceHash);
  if (persistedEnvelopeJson.includes(nonce)) fail("COMMAND_INPUT_INVALID", "persisted envelope must not contain the plaintext wire nonce", 400);
  const envelopeHash = createHash("sha256").update(wireEnvelopeJson, "utf8").digest("hex");
  for (let attemptNumber = 0; attemptNumber < 4; attemptNumber += 1) {
    try {
      return await transaction(db, async (tx) => {
        const prior = await tx.commandNonce.aggregate({
          where: { taskId: input.taskId, deviceId: input.deviceId, action: input.action },
          _max: { attempt: true },
        });
        const row = await tx.commandNonce.create({
          data: {
            taskId: input.taskId,
            deviceId: input.deviceId,
            tenantId: input.tenantId,
            action: input.action,
            nonceHash,
            envelopeHash,
            envelopeJson: persistedEnvelopeJson,
            dryRun: Boolean(input.dryRun),
            attempt: Number(prior?._max?.attempt || 0) + 1,
            state: "ready",
            claimToken: randomUUID(),
            issuedAt: input.now,
            expiresAt: input.expiresAt,
            envelopePersistedAt: input.now,
            createdAt: input.now,
          },
        });
        return { ...row, nonce };
      });
    } catch (error) {
      if (!isAllocationRace(error) || attemptNumber === 3) throw error;
      await new Promise((resolve) => setTimeout(resolve, 5 * (attemptNumber + 1)));
    }
  }
  throw new CommandStoreError("COMMAND_ATTEMPT_ACTIVE", "unable to record a delivery attempt", 409);
}

/**
 * Same sequence with the task claim omitted: the row is already `dispatched`
 * (a re-dispatch or a redelivery), so claiming it again would fail the CAS. The
 * reservation is still reserved-then-persisted, so the redacted projection and
 * the attempt counter stay authoritative.
 */
async function commitSignedEnvelopeClaimless(
  input: { reservation: CommandReservation; envelope: CommandEnvelopeV1; envelopeHash: string },
  options: CommandStoreOptions,
): Promise<any> {
  const db = databaseFor(options);
  const nonceHash = input.reservation.nonceHash;
  const payloadHash = input.envelope.payloadHash;
  const wireEnvelopeJson = canonicalWireEnvelopeJson(input.envelope as unknown as Record<string, any>, input.envelope.signature, payloadHash);
  const persistedEnvelopeJson = canonicalPersistedEnvelopeJson(wireEnvelopeJson, nonceHash);
  if (persistedEnvelopeJson.includes(input.reservation.nonce)) fail("COMMAND_INPUT_INVALID", "persisted envelope must not contain the plaintext wire nonce", 400);
  return transaction(db, async (tx) => {
    const row = await tx.commandNonce.findUnique({ where: { nonceHash } });
    if (!row) fail("COMMAND_RESERVATION_INVALID", "command nonce reservation was not found");
    const result = await tx.commandNonce.updateMany({
      where: { id: row.id, nonceHash: row.nonceHash, state: "reserved", claimToken: input.reservation.claimToken },
      data: { state: "ready", envelopeHash: input.envelopeHash, envelopeJson: persistedEnvelopeJson, envelopePersistedAt: new Date(), lastError: null },
    });
    if (result.count !== 1) fail("COMMAND_RESERVATION_INVALID", "command reservation changed before commit");
    return tx.commandNonce.findUnique({ where: { id: row.id } });
  });
}
