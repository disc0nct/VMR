import { createHash, randomBytes, randomUUID } from "node:crypto";
import { prisma as defaultPrisma } from "./prisma.js";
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
  stdoutHash?: string | null;
  stderrHash?: string | null;
  preHash?: string | null;
  postHash?: string | null;
  attestation: string;
  signature: string;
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
}

export type CommandStoreErrorCode =
  | "COMMAND_INPUT_INVALID"
  | "COMMAND_TASK_IDENTITY"
  | "COMMAND_ATTEMPT_ACTIVE"
  | "COMMAND_RESERVATION_INVALID"
  | "COMMAND_RESERVATION_EXPIRED"
  | "COMMAND_TASK_CONFLICT"
  | "COMMAND_RESULT_INVALID"
  | "COMMAND_RESULT_PROOF_PENDING"
  | "COMMAND_RESULT_REPLAY"
  | "COMMAND_RESULT_CONFLICT";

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

  return transaction(db, async (tx) => {
    const task = await loadTask(tx, taskId);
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
}

/** Result persistence is intentionally closed until Task 4 verifies a device proof. */
export async function acceptCommandResult(input: AcceptCommandResultInput, options: CommandStoreOptions = {}): Promise<AcceptCommandResultOutput> {
  requiredString(input.taskId, "taskId");
  requiredString(input.deviceId, "deviceId");
  requiredString(input.action, "action");
  requiredString(input.nonce, "nonce");
  requiredString(input.resultKind, "resultKind");
  requiredString(input.attestation, "attestation");
  requiredString(input.signature, "signature");
  throw new CommandStoreError("COMMAND_RESULT_PROOF_PENDING", "cryptographic result proof verification is not available before Task 4", 501);
}

/** Return only an active public result key; private key material has no column. */
export async function findDeviceResultKey(input: { deviceId: string; keyId?: string }, options: CommandStoreOptions = {}): Promise<any | null> {
  const deviceId = requiredString(input.deviceId, "deviceId");
  const db = databaseFor(options);
  return db.deviceResultKey.findFirst({ where: { deviceId, keyId: input.keyId, revokedAt: null } });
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
    // travelled to an agent.
    const envelope = envelopeValue(() => signCommandEnvelope({
      ...body,
      nonce: freshNonce(),
      issuedAt: now.toISOString(),
      expiresAt: expiresAt.toISOString(),
    }));
    return { envelope, receipt: null, reservation: null };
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
