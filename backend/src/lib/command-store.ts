import { createHash, randomBytes, randomUUID } from "node:crypto";
import { prisma as defaultPrisma } from "./prisma.js";

/**
 * The command store is the only persistence owner for command attempts and
 * result receipts. Callers receive a wire nonce transiently from
 * beginCommandAttempt(), while the database only ever receives its digest.
 */

type CommandDb = any;

export type CommandStoreOptions = {
  db?: CommandDb;
  now?: Date;
  databaseUrl?: string;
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

export interface CommitSignedEnvelopeInput {
  taskId: string;
  deviceId: string;
  tenantId?: string | null;
  action: string;
  nonce: string;
  claimToken: string;
  envelope: unknown;
  envelopeJson?: string;
  envelopeHash?: string;
  payloadHash?: string;
  signature?: string;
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
  const hash = requiredString(value, name).toLowerCase();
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
  const envelopeHash = normalizeHash(input.envelopeHash || input.payloadHash || envelope.payloadHash, "envelopeHash");
  if (envelope.payloadHash !== undefined && normalizeHash(envelope.payloadHash, "envelope.payloadHash") !== envelopeHash) fail("COMMAND_INPUT_INVALID", "envelope payloadHash does not match envelopeHash", 400);
  if (envelope.signature !== undefined && envelope.signature !== signature) fail("COMMAND_INPUT_INVALID", "envelope signature does not match the supplied signature", 400);
  const envelopeJson = input.envelopeJson === undefined ? JSON.stringify({ ...envelope, signature }) : requiredString(input.envelopeJson, "envelopeJson");
  const persistedEnvelope = envelopeObject(envelopeJson);
  if (persistedEnvelope.signature !== signature) fail("COMMAND_INPUT_INVALID", "persisted envelope signature does not match the supplied signature", 400);
  assertEnvelopeBinding(persistedEnvelope, { taskId, deviceId, tenantId: tenantId as string | null, action, nonce });
  const db = databaseFor(options);

  return transaction(db, async (tx) => {
    const task = await loadTask(tx, taskId);
    assertTaskIdentity(task, { deviceId, tenantId: tenantId as string | null, action, dryRun: envelope.dryRun });
    if (!["pending_approval", "scheduled"].includes(String(task.status))) fail("COMMAND_TASK_CONFLICT", "task is not in a dispatchable state");
    const row = await tx.commandNonce.findUnique({ where: { nonceHash: hashCommandNonce(nonce) } });
    throwReservationError(row, now);
    if (!rowMatches(row, { taskId, deviceId, tenantId: task.tenantId, action })) fail("COMMAND_RESERVATION_INVALID", "command reservation identity does not match");
    if (row.claimToken !== claimToken) fail("COMMAND_RESERVATION_INVALID", "command reservation claim token does not match");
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
      data: { state: "ready", envelopeHash, envelopeJson, envelopePersistedAt: now, lastError: null, dryRunEvidenceJson: input.dryRunEvidenceJson ?? null },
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
