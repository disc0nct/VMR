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
  nonceFactory?: () => string;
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
  /** Test/transport seam only. It is hashed immediately and never persisted. */
  nonce?: string;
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
  verified?: boolean;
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
  | "COMMAND_RESERVATION_INVALID"
  | "COMMAND_RESERVATION_EXPIRED"
  | "COMMAND_TASK_CONFLICT"
  | "COMMAND_RESULT_INVALID"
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

function optionalString(value: unknown): string | null {
  return value === undefined || value === null ? null : String(value);
}

function validNow(value: Date | undefined): Date {
  const result = value || new Date();
  if (!(result instanceof Date) || !Number.isFinite(result.getTime())) fail("COMMAND_INPUT_INVALID", "now must be a valid Date", 400);
  return new Date(result.getTime());
}

function databaseFor(options: CommandStoreOptions): CommandDb {
  // Accept a Prisma client/transaction client directly as a convenience for
  // callers that already own a transaction, while retaining the explicit
  // `{ db }` context for clocks, nonce factories, and provider URLs.
  const candidate = options as any;
  if (candidate && (candidate.commandNonce || candidate.remediationTask || candidate.deviceResultKey)) return candidate;
  return candidate?.db || defaultPrisma;
}

function isSqliteDatabase(options: CommandStoreOptions): boolean {
  if (typeof options.databaseUrl === "string") return options.databaseUrl.startsWith("file:");
  return String(process.env.DATABASE_URL || "").startsWith("file:");
}

async function transaction<T>(db: CommandDb, fn: (tx: CommandDb) => Promise<T>): Promise<T> {
  if (typeof db.$transaction !== "function") return fn(db);
  return db.$transaction(fn);
}

function parseJson(value: unknown, code: CommandStoreErrorCode, message: string): any {
  if (value === undefined || value === null) return value;
  if (typeof value !== "string") return value;
  try {
    return JSON.parse(value);
  } catch {
    fail(code, message, 400);
  }
}

function envelopeObject(value: unknown): Record<string, any> {
  const parsed = typeof value === "string" ? parseJson(value, "COMMAND_INPUT_INVALID", "envelopeJson must contain valid JSON") : value;
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) fail("COMMAND_INPUT_INVALID", "envelope must be an object", 400);
  return parsed as Record<string, any>;
}

function assertEnvelopeBinding(
  envelope: Record<string, any>,
  input: { taskId: string; deviceId: string; action: string; nonce: string; tenantId?: string | null },
): void {
  if (envelope.taskId !== input.taskId || envelope.deviceId !== input.deviceId || envelope.action !== input.action) {
    fail("COMMAND_INPUT_INVALID", "envelope identity does not match the command reservation", 400);
  }
  if (typeof envelope.nonce !== "string" || envelope.nonce !== input.nonce) {
    fail("COMMAND_INPUT_INVALID", "envelope nonce does not match the command reservation", 400);
  }
  if (input.tenantId !== undefined && envelope.tenantId !== undefined && envelope.tenantId !== input.tenantId) {
    fail("COMMAND_INPUT_INVALID", "envelope tenant does not match the command reservation", 400);
  }
}

function normalizeHash(value: unknown, name: string): string {
  const hash = requiredString(value, name).toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(hash)) fail("COMMAND_INPUT_INVALID", `${name} must be a lowercase SHA-256 hex digest`, 400);
  return hash;
}

function freshNonce(options: CommandStoreOptions, supplied?: string): string {
  const nonce = supplied === undefined ? options.nonceFactory?.() || randomBytes(32).toString("base64url") : supplied;
  requiredString(nonce, "nonce");
  return nonce;
}

function rowMatches(row: any, input: { taskId: string; deviceId: string; action: string; tenantId?: string | null }): boolean {
  if (row.taskId !== input.taskId || row.deviceId !== input.deviceId || row.action !== input.action) return false;
  if (input.tenantId !== undefined && row.tenantId !== input.tenantId) return false;
  return true;
}

function throwReservationError(row: any, now: Date): void {
  if (!row) fail("COMMAND_RESERVATION_INVALID", "command nonce reservation was not found");
  if (row.state === "expired" || new Date(row.expiresAt).getTime() <= now.getTime()) {
    fail("COMMAND_RESERVATION_EXPIRED", "command nonce reservation has expired");
  }
  if (row.state !== "reserved") fail("COMMAND_RESERVATION_INVALID", `command nonce is ${row.state}, not reserved`);
}

/** Hash a wire nonce exactly once at the persistence boundary. */
export function hashCommandNonce(nonce: string): string {
  requiredString(nonce, "nonce");
  return createHash("sha256").update(nonce, "utf8").digest("hex");
}

/** Reserve a fresh attempt. The returned nonce is intentionally not persisted. */
export async function beginCommandAttempt(
  input: BeginCommandAttemptInput,
  options: CommandStoreOptions = {},
): Promise<CommandReservation> {
  const taskId = requiredString(input.taskId, "taskId");
  const deviceId = requiredString(input.deviceId, "deviceId");
  const action = requiredString(input.action, "action");
  const now = validNow(input.now || options.now);
  const expiresAt = input.expiresAt ? new Date(input.expiresAt) : new Date(now.getTime() + (input.ttlMs ?? 300_000));
  if (!Number.isFinite(expiresAt.getTime()) || expiresAt.getTime() <= now.getTime()) {
    fail("COMMAND_INPUT_INVALID", "expiresAt must be after now", 400);
  }
  const nonce = freshNonce(options, input.nonce);
  const nonceHash = hashCommandNonce(nonce);
  const db = databaseFor(options);

  const row = await transaction(db, async (tx) => {
    if (!tx.commandNonce?.aggregate) fail("COMMAND_RESERVATION_INVALID", "Prisma CommandNonce client is unavailable", 503);
    // Failed enrichment leaves an attempt row, but never a live reservation.
    // Expire only rows whose lease has elapsed; an active reservation remains
    // protected until its caller commits or explicitly expires it.
    await tx.commandNonce.updateMany({
      where: { taskId, deviceId, action, state: "reserved", expiresAt: { lte: now } },
      data: { state: "expired", lastError: "reservation_expired" },
    });
    const prior = await tx.commandNonce.aggregate({
      where: { taskId, deviceId, action },
      _max: { attempt: true },
    });
    const attempt = Number(prior?._max?.attempt || 0) + 1;
    return tx.commandNonce.create({
      data: {
        taskId,
        deviceId,
        tenantId: input.tenantId ?? null,
        action,
        nonceHash,
        // Required scalar columns are filled with an empty reservation value;
        // commitSignedEnvelope replaces both atomically after enrichment.
        envelopeHash: "",
        envelopeJson: "",
        dryRun: input.dryRun === true,
        attempt,
        state: "reserved",
        claimToken: randomUUID(),
        issuedAt: now,
        expiresAt,
        createdAt: now,
      },
    });
  });

  return { ...row, nonce };
}

/** Mark a failed enrichment reservation expired without deleting its attempt record. */
export async function expireCommandAttempt(
  input: { nonce: string; now?: Date },
  options: CommandStoreOptions = {},
): Promise<any> {
  const nonce = requiredString(input.nonce, "nonce");
  const now = validNow(input.now || options.now);
  const db = databaseFor(options);
  return transaction(db, async (tx) => {
    const result = await tx.commandNonce.updateMany({
      where: { nonceHash: hashCommandNonce(nonce), state: "reserved" },
      data: { state: "expired", lastError: "enrichment_failed" },
    });
    if (result.count !== 1) fail("COMMAND_RESERVATION_INVALID", "only a reserved command attempt can be expired");
    return tx.commandNonce.findUnique({ where: { nonceHash: hashCommandNonce(nonce) } });
  });
}

/** Persist the fully enriched signed envelope and CAS the task into dispatched. */
export async function commitSignedEnvelope(
  input: CommitSignedEnvelopeInput,
  options: CommandStoreOptions = {},
): Promise<any> {
  const taskId = requiredString(input.taskId, "taskId");
  const deviceId = requiredString(input.deviceId, "deviceId");
  const action = requiredString(input.action, "action");
  const nonce = requiredString(input.nonce, "nonce");
  const claimToken = requiredString(input.claimToken, "claimToken");
  const now = validNow(input.now || options.now);
  const envelope = envelopeObject(input.envelope);
  assertEnvelopeBinding(envelope, { taskId, deviceId, action, nonce, tenantId: input.tenantId });
  const signature = input.signature || envelope.signature;
  requiredString(signature, "signature");
  if (!String(signature).startsWith("ed25519:")) fail("COMMAND_INPUT_INVALID", "signature must be an Ed25519 command signature", 400);
  const envelopeHash = normalizeHash(input.envelopeHash || input.payloadHash || envelope.payloadHash, "envelopeHash");
  if (envelope.payloadHash !== undefined && normalizeHash(envelope.payloadHash, "envelope.payloadHash") !== envelopeHash) {
    fail("COMMAND_INPUT_INVALID", "envelope payloadHash does not match envelopeHash", 400);
  }
  if (envelope.signature !== undefined && envelope.signature !== signature) {
    fail("COMMAND_INPUT_INVALID", "envelope signature does not match the supplied signature", 400);
  }
  const envelopeJson = input.envelopeJson === undefined
    ? JSON.stringify({ ...envelope, signature })
    : requiredString(input.envelopeJson, "envelopeJson");
  // Parse the exact persisted representation as well as the caller's object.
  const persistedEnvelope = envelopeObject(envelopeJson);
  if (persistedEnvelope.signature !== signature) {
    fail("COMMAND_INPUT_INVALID", "persisted envelope signature does not match the supplied signature", 400);
  }
  assertEnvelopeBinding(persistedEnvelope, { taskId, deviceId, action, nonce, tenantId: input.tenantId });
  const db = databaseFor(options);

  return transaction(db, async (tx) => {
    const row = await tx.commandNonce.findUnique({ where: { nonceHash: hashCommandNonce(nonce) } });
    throwReservationError(row, now);
    if (!rowMatches(row, { taskId, deviceId, action, tenantId: input.tenantId })) {
      fail("COMMAND_RESERVATION_INVALID", "command reservation identity does not match");
    }
    if (row.claimToken !== claimToken) fail("COMMAND_RESERVATION_INVALID", "command reservation claim token does not match");

    const taskClaim = await tx.remediationTask.updateMany({
      where: { id: taskId, deviceId, status: { in: ["pending_approval", "scheduled"] } },
      data: { status: "dispatched", updatedAt: now },
    });
    if (taskClaim.count !== 1) fail("COMMAND_TASK_CONFLICT", "command task could not be claimed from a dispatchable state");

    const nonceUpdate = await tx.commandNonce.updateMany({
      where: { id: row.id, nonceHash: row.nonceHash, state: "reserved", claimToken },
      data: {
        state: "ready",
        envelopeHash,
        envelopeJson,
        dryRun: envelope.dryRun === true,
        envelopePersistedAt: now,
        lastError: null,
        dryRunEvidenceJson: input.dryRunEvidenceJson ?? null,
      },
    });
    if (nonceUpdate.count !== 1) fail("COMMAND_RESERVATION_INVALID", "command reservation changed before commit");
    return tx.commandNonce.findUnique({ where: { id: row.id } });
  });
}

/** Accept exactly one device-attested result and transition the task in the same transaction. */
export async function acceptCommandResult(
  input: AcceptCommandResultInput,
  options: CommandStoreOptions = {},
): Promise<AcceptCommandResultOutput> {
  const taskId = requiredString(input.taskId, "taskId");
  const deviceId = requiredString(input.deviceId, "deviceId");
  const action = requiredString(input.action, "action");
  const nonce = requiredString(input.nonce, "nonce");
  const resultKind = requiredString(input.resultKind, "resultKind");
  const attestation = requiredString(input.attestation, "attestation");
  const signature = requiredString(input.signature, "signature");
  if (attestation !== "device") fail("COMMAND_RESULT_INVALID", "result attestation must be device", 401);
  if (!signature.startsWith("ed25519:")) fail("COMMAND_RESULT_INVALID", "result signature must be device-signed", 401);
  if (!Number.isInteger(input.exitCode) || !Number.isSafeInteger(input.exitCode)) {
    fail("COMMAND_RESULT_INVALID", "exitCode must be a safe integer", 400);
  }
  if (input.rawExitCode !== undefined && input.rawExitCode !== null && !Number.isSafeInteger(input.rawExitCode)) {
    fail("COMMAND_RESULT_INVALID", "rawExitCode must be a safe integer", 400);
  }
  const now = validNow(input.now || options.now);
  const completedAt = input.completedAt ? validNow(input.completedAt) : now;
  const resultPayload = input.resultJson === undefined ? {} : input.resultJson;
  const db = databaseFor(options);
  const sqlite = isSqliteDatabase(options);

  try {
    return await transaction(db, async (tx) => {
      const nonceHash = hashCommandNonce(nonce);
      const row = await tx.commandNonce.findUnique({ where: { nonceHash } });
      if (!row) fail("COMMAND_RESULT_INVALID", "command nonce was not found", 404);
      if (!rowMatches(row, { taskId, deviceId, action, tenantId: input.tenantId })) {
        fail("COMMAND_RESULT_INVALID", "result identity does not match the command nonce", 400);
      }

      const existingReceipt = await tx.commandResultReceipt.findUnique({ where: { nonceHash } });
      if (existingReceipt) {
        return { replay: true, receipt: existingReceipt, nonce: row, task: null };
      }
      if (row.state !== "ready" || row.consumedAt) fail("COMMAND_RESULT_INVALID", "command nonce is not ready for a result", 409);
      if (new Date(row.expiresAt).getTime() < now.getTime()) fail("COMMAND_RESULT_INVALID", "command nonce has expired", 409);
      if (input.claimToken !== undefined && input.claimToken !== row.claimToken) {
        fail("COMMAND_RESULT_INVALID", "result claim token does not match the command reservation", 401);
      }

      const envelope = envelopeObject(row.envelopeJson);
      assertEnvelopeBinding(envelope, { taskId, deviceId, action, nonce, tenantId: input.tenantId });

      // CommandResultReceipt.resultJson is deliberately String on both
      // providers; serialize before the provider-specific task projection.
      const receiptResultJson = JSON.stringify(resultPayload);
      const receipt = await tx.commandResultReceipt.create({
        data: {
          nonceHash,
          taskId,
          deviceId,
          tenantId: input.tenantId ?? row.tenantId ?? null,
          action,
          resultKind,
          simulated: input.simulated === true,
          kernelState: optionalString(input.kernelState),
          exitCode: input.exitCode,
          rawExitCode: input.rawExitCode ?? null,
          rebootRequired: input.rebootRequired === true,
          stdoutHash: optionalString(input.stdoutHash),
          stderrHash: optionalString(input.stderrHash),
          preHash: optionalString(input.preHash),
          postHash: optionalString(input.postHash),
          attestation,
          signature,
          completedAt,
          receivedAt: input.receivedAt ? validNow(input.receivedAt) : now,
          verifiedAt: input.verified === false ? null : now,
          resultJson: receiptResultJson,
        },
      });

      const nonceUpdate = await tx.commandNonce.updateMany({
        where: { id: row.id, nonceHash, state: "ready", consumedAt: null },
        data: { state: "consumed", consumedAt: now, lastError: null },
      });
      if (nonceUpdate.count !== 1) fail("COMMAND_RESULT_CONFLICT", "command nonce was consumed concurrently", 409);

      const taskResult = {
        ...((resultPayload && typeof resultPayload === "object" && !Array.isArray(resultPayload)) ? resultPayload : { value: resultPayload }),
        receiptId: receipt.id,
        nonceHash,
        resultKind,
        simulated: input.simulated === true,
        exitCode: input.exitCode,
        attestation,
      };
      const taskData: any = {
        status: input.exitCode === 0 ? "success" : "failed",
        resultJson: sqlite ? JSON.stringify(taskResult) : taskResult,
        updatedAt: now,
      };
      const taskClaim = await tx.remediationTask.updateMany({
        where: { id: taskId, deviceId, status: { in: ["dispatched", "executing"] } },
        data: taskData,
      });
      if (taskClaim.count !== 1) fail("COMMAND_RESULT_CONFLICT", "task is no longer accepting a command result", 409);
      const task = await tx.remediationTask.findUnique({ where: { id: taskId } });
      const consumedNonce = await tx.commandNonce.findUnique({ where: { id: row.id } });
      return { replay: false, receipt, nonce: consumedNonce, task };
    });
  } catch (error: any) {
    // A concurrent first insert can win the unique nonceHash race. Return the
    // original receipt as a replay rather than applying a second task state.
    if (error?.code === "P2002") {
      const receipt = await db.commandResultReceipt.findUnique({ where: { nonceHash: hashCommandNonce(nonce) } });
      if (receipt) {
        const row = await db.commandNonce.findUnique({ where: { nonceHash: hashCommandNonce(nonce) } });
        return { replay: true, receipt, nonce: row, task: null };
      }
    }
    throw error;
  }
}

/** Return only an active public result key; private key material has no column. */
export async function findDeviceResultKey(
  input: { deviceId: string; keyId?: string },
  options: CommandStoreOptions = {},
): Promise<any | null> {
  const deviceId = requiredString(input.deviceId, "deviceId");
  const db = databaseFor(options);
  return db.deviceResultKey.findFirst({
    where: {
      deviceId,
      keyId: input.keyId,
      revokedAt: null,
    },
  });
}
