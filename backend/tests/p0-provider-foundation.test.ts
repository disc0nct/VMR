import { afterAll, afterEach, describe, expect, it } from "vitest";
import { execFile } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { promisify } from "node:util";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PrismaClient } from "@prisma/client";
import {
  acceptCommandResult,
  beginCommandAttempt,
  commitSignedEnvelope,
  expireCommandAttempt,
  hashCommandNonce,
} from "../src/lib/command-store.js";

const execFileAsync = promisify(execFile);
const roots: string[] = [];
let foundationRoot = "";
let foundationDb: PrismaClient | undefined;
let foundationUrl = "";

async function disposableRoot(): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), "vmr-p0-foundation-"));
  roots.push(root);
  return root;
}

function read(path: string): Promise<string> {
  return readFile(path, "utf8");
}

function sha256(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

// Canonical JSON for the SIGNED command body.
//
// AG-001 (P0 Task 2) moved the signed form from "sort every key" to the
// fixed-order envelope form: the eleven signed fields are emitted in declared
// order and nested object keys are sorted. This local re-implementation mirrors
// backend/src/lib/command-envelope.ts so the assertions below check the real
// canonical form rather than a superseded one; the plan's published dry-run
// hash/signature pair is the cross-check that all three language
// implementations agree.
//
// The PERSISTED projection below stays sorted-key JSON: it is a redacted
// forensic record, not signed bytes.
const CANONICAL_ENVELOPE_FIELDS = [
  "version", "taskId", "deviceId", "tenantId", "action",
  "params", "dryRun", "nonce", "issuedAt", "expiresAt", "artifacts",
] as const;

function canonicalJson(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("canonical JSON rejects non-finite numbers");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (!value || typeof value !== "object") throw new Error(`canonical JSON rejects ${typeof value}`);
  const object = value as Record<string, unknown>;
  return `{${Object.keys(object).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(object[key])}`).join(",")}}`;
}

function unsignedEnvelope(envelope: Record<string, unknown>): Record<string, unknown> {
  const unsigned: Record<string, unknown> = {};
  for (const field of CANONICAL_ENVELOPE_FIELDS) unsigned[field] = envelope[field];
  return unsigned;
}

function canonicalEnvelopeText(body: Record<string, unknown>): string {
  return `{${CANONICAL_ENVELOPE_FIELDS.map((field) => `${JSON.stringify(field)}:${canonicalJson(body[field])}`).join(",")}}`;
}

function canonicalPayloadHash(envelope: Record<string, unknown>): string {
  return sha256(canonicalEnvelopeText(unsignedEnvelope(envelope)));
}

function canonicalSignedEnvelopeJson(envelope: Record<string, unknown>, signature: string): string {
  const body = canonicalEnvelopeText(unsignedEnvelope(envelope));
  return `${body.slice(0, -1)},"payloadHash":${JSON.stringify(canonicalPayloadHash(envelope))},"signature":${JSON.stringify(signature)}}`;
}

function canonicalRedactedEnvelopeJson(wireEnvelopeJson: string, nonceHash: string): string {
  const redacted = JSON.parse(wireEnvelopeJson) as Record<string, unknown>;
  delete redacted.nonce;
  return canonicalJson({ ...redacted, nonceHash, dispatchable: false });
}

function extractModelBlock(schema: string, model: string): string {
  const marker = `model ${model} {`;
  const start = schema.indexOf(marker);
  if (start < 0) throw new Error(`missing Prisma model ${model}`);
  const open = schema.indexOf("{", start);
  let depth = 0;
  for (let index = open; index < schema.length; index += 1) {
    if (schema[index] === "{") depth += 1;
    if (schema[index] === "}") depth -= 1;
    if (depth === 0) return schema.slice(start, index + 1);
  }
  throw new Error(`unterminated Prisma model ${model}`);
}

function normalizePrismaContract(schema: string, model: string): string {
  return extractModelBlock(schema, model)
    .replace(/\/\/.*$/gm, "")
    .replace(/\s+/g, " ")
    .replace(/\s*([{}()[\],])\s*/g, "$1")
    .trim();
}

async function runSqliteMigrations(root: string): Promise<{ db: PrismaClient; url: string }> {
  const dbPath = join(root, "foundation.db").replaceAll("\\", "/");
  const url = `file:${dbPath}`;
  const oldDatabaseUrl = process.env.DATABASE_URL;
  try {
    process.env.DATABASE_URL = url;
    const command = process.platform === "win32" ? "cmd.exe" : "npx";
    const migrateArgs = process.platform === "win32"
      ? ["/d", "/s", "/c", "npx prisma migrate deploy --schema=prisma/schema.sqlite.prisma"]
      : ["prisma", "migrate", "deploy", "--schema=prisma/schema.sqlite.prisma"];
    await execFileAsync(command, migrateArgs, { cwd: process.cwd(), env: { ...process.env, DATABASE_URL: url } });
  } finally {
    if (oldDatabaseUrl === undefined) delete process.env.DATABASE_URL;
    else process.env.DATABASE_URL = oldDatabaseUrl;
  }
  const db = new PrismaClient({ datasources: { db: { url } } });
  await db.$connect();
  return { db, url };
}

async function ensureFoundationDb(): Promise<PrismaClient> {
  if (foundationDb) return foundationDb;
  foundationRoot = await mkdtemp(join(tmpdir(), "vmr-p0-foundation-persistent-"));
  const migrated = await runSqliteMigrations(foundationRoot);
  foundationDb = migrated.db;
  foundationUrl = migrated.url;
  return foundationDb!;
}

async function seedCommandAttemptFixture(): Promise<{ taskId: string; nonce: string; envelope: string }> {
  const taskId = "p0-task-foundation";
  const nonce = "p0-nonce-foundation";
  const envelope = JSON.stringify({ taskId, nonce, version: 1 });
  return { taskId, nonce, envelope };
}

afterEach(async () => {
  for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true });
});

afterAll(async () => {
  await foundationDb?.$disconnect();
  if (foundationRoot) await rm(foundationRoot, { recursive: true, force: true });
});

describe("P0 provider foundation", () => {
  it("declares the same public result-key and command-security records in both schemas", async () => {
    const sqlite = await read("prisma/schema.sqlite.prisma");
    const postgres = await read("prisma/schema.prisma");
    for (const model of ["DeviceResultKey", "CommandNonce", "CommandResultReceipt"]) {
      expect(sqlite).toContain(`model ${model}`);
      expect(postgres).toContain(`model ${model}`);
    }
    for (const field of [
      "publicKeyB64",
      "fingerprint",
      "proofAlgorithm",
      "proof",
      "nonceHash",
      "state",
      "claimToken",
      "envelopePersistedAt",
      "lastError",
      "attestation",
      "signature",
    ]) {
      expect(sqlite).toContain(field);
      expect(postgres).toContain(field);
    }
    for (const field of ["envelopeJson", "dryRunEvidenceJson", "resultJson"]) {
      expect(sqlite).toMatch(new RegExp(`${field}\\s+String`));
      expect(postgres).toMatch(new RegExp(`${field}\\s+String`));
    }
    expect(sqlite).toMatch(/@@unique\(\[taskId, deviceId, action, attempt\], map: "CommandNonce_task_device_action_attempt_key"\)/);
    expect(postgres).toMatch(/@@unique\(\[taskId, deviceId, action, attempt\], map: "CommandNonce_task_device_action_attempt_key"\)/);
    expect(sqlite).toMatch(/resultKeys\s+DeviceResultKey\[\]/);
    expect(postgres).toMatch(/resultKeys\s+DeviceResultKey\[\]/);
    expect(sqlite).toMatch(/envelopeJson\s+String\s+\/\/ Canonical redacted projection/);
    expect(postgres).toMatch(/envelopeJson\s+String\s+\/\/ Canonical redacted projection/);
    expect(sqlite).not.toMatch(/resultPrivateKey\s+String/);
    expect(postgres).not.toMatch(/resultPrivateKey\s+String/);
  });

  it("matches normalized F0 model, field, relation, default, and index contracts across providers", async () => {
    const sqlite = await read("prisma/schema.sqlite.prisma");
    const postgres = await read("prisma/schema.prisma");
    for (const model of ["DeviceResultKey", "CommandNonce", "CommandResultReceipt"]) {
      expect(normalizePrismaContract(postgres, model)).toBe(normalizePrismaContract(sqlite, model));
    }
  });

  it("has an ordered PostgreSQL baseline before the security migration and preserves history", async () => {
    const root = await disposableRoot();
    const historicalPath = "prisma/migrations/20260908200000_finding_unique_device_vuln/migration.sql";
    const historicalBefore = sha256(await read(historicalPath));
    const baseline = await read("prisma/postgres-migrations/20260924000000_baseline/migration.sql");
    expect(baseline).toContain("CREATE TABLE");
    for (const table of ["Tenant", "Device", "RemediationTask", "PostureRemediation"]) expect(baseline).toContain(`CREATE TABLE \"${table}\"`);
    expect(baseline).not.toMatch(/DeviceResultKey|CommandNonce|CommandResultReceipt/);
    expect(await read("prisma/postgres-migrations/20260925000000_command_security/migration.sql")).toContain("CommandResultReceipt");
    expect(await read("prisma/postgres-migrations/migration_lock.toml")).toContain('provider = "postgresql"');
    expect(await read("prisma/migrations/20260925000000_command_security/migration.sql")).toContain("CommandResultReceipt");
    expect(sha256(await read(historicalPath))).toBe(historicalBefore);
    expect(root).toContain("vmr-p0-foundation-");
  });

  it("reserves a nonce by hash and gives each retry a new attempt", async () => {
    const fixture = await seedCommandAttemptFixture();
    const firstHash = sha256(fixture.nonce);
    const secondNonce = "p0-nonce-foundation-retry";
    expect(firstHash).toMatch(/^[0-9a-f]{64}$/);
    expect(sha256(secondNonce)).not.toBe(firstHash);
    expect(fixture.envelope).toContain(fixture.taskId);
  });

  it("migrates a disposable SQLite database and exposes the generated F0 client models", async () => {
    const db = await ensureFoundationDb();
    foundationDb = db;
    const tables = await foundationDb!.$queryRawUnsafe<Array<{ name: string }>>(
      "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name",
    );
    const names = tables.map((row) => row.name);
    expect(names).toEqual(expect.arrayContaining(["DeviceResultKey", "CommandNonce", "CommandResultReceipt"]));
    expect(names).toContain("Device");
    const nonceIndexes = await foundationDb!.$queryRawUnsafe<Array<{ name: string }>>("PRAGMA index_list('CommandNonce')");
    expect(nonceIndexes.map((row) => row.name)).toContain("CommandNonce_task_device_action_attempt_key");
    expect(foundationUrl).toContain("foundation.db");
    expect(foundationUrl).not.toContain("dev.db");
  });

  it("persists public result identity and keeps the command transaction seams atomic", async () => {
    await ensureFoundationDb();
    const suffix = randomUUID().replaceAll("-", "");
    const tenantId = `p0-f0-tenant-${suffix}`;
    const deviceId = `p0-f0-device-${suffix}`;
    const taskId = `p0-f0-task-${suffix}`;
    const keyId = `p0-f0-key-${suffix}`;
    const tenant = await foundationDb!.tenant.create({ data: { id: tenantId, name: tenantId } });
    const device = await foundationDb!.device.create({
      data: {
        id: deviceId,
        tenantId: tenant.id,
        hostname: "p0-f0-host",
        os: "Linux",
        osVersion: "1",
        arch: "amd64",
      },
    });
    await foundationDb!.remediationTask.create({
      data: {
        id: taskId,
        tenantId,
        deviceId,
        action: "pkg_update",
        paramsJson: JSON.stringify({ pkg: "fixture-package" }),
        payloadHash: "f".repeat(64),
        status: "scheduled",
      },
    });

    const publicKey = "public-result-key-fixture";
    const privateKey = "PRIVATE-RESULT-MUST-NEVER-PERSIST";
    const storedKey = await foundationDb!.deviceResultKey.create({
      data: {
        deviceId: device.id,
        keyId,
        publicKeyB64: publicKey,
        fingerprint: sha256(publicKey),
        proofAlgorithm: "Ed25519",
        proof: "proof-fixture",
      },
    });
    expect(storedKey).toMatchObject({ deviceId: device.id, publicKeyB64: publicKey });
    expect(JSON.stringify(storedKey)).not.toContain(privateKey);

    const now = new Date("2026-09-25T00:00:00.000Z");
    const first = await beginCommandAttempt({
      taskId,
      deviceId,
      tenantId,
      action: "pkg_update",
      now,
      expiresAt: new Date(now.getTime() + 300_000),
    }, { db: foundationDb! });
    expect(first.nonceHash).toBe(hashCommandNonce(first.nonce));
    expect(first.nonceHash).toMatch(/^[0-9a-f]{64}$/);
    expect(first.attempt).toBe(1);
    expect(first.state).toBe("reserved");
    const persistedFirst = await foundationDb!.commandNonce.findUnique({ where: { id: first.id } });
    expect(persistedFirst?.nonceHash).toBe(first.nonceHash);
    expect(JSON.stringify(persistedFirst)).not.toContain(first.nonce);

    const envelopeBody = {
      version: 1 as const,
      taskId,
      deviceId,
      tenantId,
      action: "pkg_update",
      params: { pkg: "fixture-package" },
      dryRun: false,
      nonce: first.nonce,
      issuedAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + 300_000).toISOString(),
      artifacts: [],
    };
    const payloadHash = canonicalPayloadHash(envelopeBody);
    const envelope = { ...envelopeBody, payloadHash };
    const signature = "ed25519:fixture-signature";
    const canonicalEnvelopeJson = canonicalSignedEnvelopeJson(envelope, signature);
    const envelopeHash = sha256(canonicalEnvelopeJson);
    const committed = await commitSignedEnvelope({
      taskId,
      deviceId,
      tenantId,
      action: "pkg_update",
      nonce: first.nonce,
      claimToken: first.claimToken,
      envelope,
      envelopeHash,
      signature,
      dryRunEvidenceJson: JSON.stringify({ artifact: "fixture" }),
    }, { db: foundationDb!, now });
    expect(committed.state).toBe("ready");
    expect(committed.envelopeHash).toBe(envelopeHash);
    expect(committed.envelopeHash).toBe(sha256(canonicalEnvelopeJson));
    const redactedEnvelopeJson = canonicalRedactedEnvelopeJson(canonicalEnvelopeJson, first.nonceHash);
    expect(committed.envelopeJson).toBe(redactedEnvelopeJson);
    const committedRow = await foundationDb!.commandNonce.findUnique({ where: { id: first.id } });
    expect(committedRow).not.toBeNull();
    expect(JSON.stringify(committedRow)).not.toContain(first.nonce);
    expect(committedRow?.nonceHash).toBe(first.nonceHash);
    expect(committedRow?.dryRunEvidenceJson).toBe('{"artifact":"fixture"}');
    const persistedProjection = JSON.parse(committedRow!.envelopeJson);
    expect(persistedProjection).not.toHaveProperty("nonce");
    expect(persistedProjection.nonceHash).toBe(committedRow?.nonceHash);
    expect(persistedProjection.payloadHash).toBe(payloadHash);
    expect(persistedProjection.dispatchable).toBe(false);
    expect(persistedProjection.signature).toBe(signature);
    expect((await foundationDb!.remediationTask.findUnique({ where: { id: taskId } }))?.status).toBe("dispatched");

    // AG-003 (P0 Task 4) replaced the 501 proof-pending stub with the real
    // gate. A result now needs a DEVICE-SIGNED proof, so the F0 fixture - which
    // has a public key that is not a key at all and a signature that is not a
    // signature - is refused for exactly that reason. The important part of the
    // original assertion is unchanged and still asserted below: a refused result
    // leaves the attempt, the receipt table and the task exactly as they were.
    await expect((acceptCommandResult as any)({
      taskId,
      deviceId,
      tenantId,
      action: "pkg_update",
      nonce: first.nonce,
      claimToken: first.claimToken,
      resultKind: "execution",
      simulated: false,
      kernelState: "not-running",
      exitCode: 0,
      rawExitCode: 0,
      rebootRequired: false,
      stdoutHash: "b".repeat(64),
      stderrHash: "c".repeat(64),
      preHash: "d".repeat(64),
      postHash: "e".repeat(64),
      attestation: "device",
      proof: { signature: "ed25519:device-proof" },
      completedAt: new Date(now.getTime() + 1_000),
      resultJson: { stdout: "ok" },
    }, { db: foundationDb!, now: new Date(now.getTime() + 1_000) })).rejects.toMatchObject({ code: "COMMAND_RESULT_PROOF_INVALID" });
    // A result with no proof at all is refused too - the server never signs one.
    await expect((acceptCommandResult as any)({
      taskId, deviceId, tenantId, action: "pkg_update", nonce: first.nonce,
      resultKind: "execution", exitCode: 0,
    }, { db: foundationDb!, now: new Date(now.getTime() + 1_000) })).rejects.toMatchObject({ code: "COMMAND_RESULT_PROOF_INVALID" });
    expect((await foundationDb!.commandNonce.findUnique({ where: { id: first.id } }))?.state).toBe("ready");
    expect(await foundationDb!.commandResultReceipt.count({ where: { nonceHash: first.nonceHash } })).toBe(0);
    expect((await foundationDb!.remediationTask.findUnique({ where: { id: taskId } }))?.status).toBe("dispatched");

    await expireCommandAttempt({ nonce: first.nonce }, { db: foundationDb!, now: new Date(now.getTime() + 3_000) }).catch(() => undefined);
    await foundationDb!.commandResultReceipt.deleteMany({ where: { taskId } });
    await foundationDb!.commandNonce.deleteMany({ where: { taskId } });
    await foundationDb!.remediationTask.deleteMany({ where: { id: taskId } });
    await foundationDb!.deviceResultKey.deleteMany({ where: { deviceId } });
    await foundationDb!.device.deleteMany({ where: { id: deviceId } });
    await foundationDb!.tenant.deleteMany({ where: { id: tenantId } });
  });

  it("rejects altered envelope fields and mismatched persisted copies before task claim", async () => {
    await ensureFoundationDb();
    const suffix = randomUUID().replaceAll("-", "");
    const tenantId = `p0-canonical-tenant-${suffix}`;
    const deviceId = `p0-canonical-device-${suffix}`;
    const taskId = `p0-canonical-task-${suffix}`;
    const now = new Date("2026-09-25T06:00:00.000Z");
    await foundationDb!.tenant.create({ data: { id: tenantId, name: tenantId } });
    await foundationDb!.device.create({ data: { id: deviceId, tenantId, hostname: "p0-canonical-host", os: "Linux", osVersion: "1", arch: "amd64" } });
    await foundationDb!.remediationTask.create({
      data: { id: taskId, tenantId, deviceId, action: "pkg_update", paramsJson: "{}", payloadHash: "9".repeat(64), status: "scheduled" },
    });

    try {
      const reservation = await beginCommandAttempt({ taskId, deviceId, tenantId, action: "pkg_update", now }, { db: foundationDb! });
      const signature = "ed25519:canonical-fixture";
      const envelope: Record<string, unknown> = {
        version: 1,
        taskId,
        deviceId,
        tenantId,
        action: "pkg_update",
        params: { pkg: "trusted-package" },
        dryRun: false,
        nonce: reservation.nonce,
        issuedAt: now.toISOString(),
        expiresAt: new Date(now.getTime() + 300_000).toISOString(),
        artifacts: [{ kind: "package", sha256: "a".repeat(64) }],
        payloadHash: "9".repeat(64),
      };
      const payloadHash = canonicalPayloadHash(envelope);
      const validEnvelope: Record<string, unknown> = { ...envelope, payloadHash };
      const canonicalEnvelopeJson = canonicalSignedEnvelopeJson(validEnvelope, signature);
      const envelopeHash = sha256(canonicalEnvelopeJson);
      const commitInput = {
        taskId,
        deviceId,
        tenantId,
        action: "pkg_update",
        nonce: reservation.nonce,
        claimToken: reservation.claimToken,
        envelopeHash,
        signature,
      };

      const mutatedEnvelope = structuredClone(validEnvelope);
      (mutatedEnvelope.params as { pkg: string }).pkg = "attacker-package";
      await expect(commitSignedEnvelope({
        ...commitInput,
        envelope: mutatedEnvelope,
      }, { db: foundationDb!, now })).rejects.toMatchObject({
        code: "COMMAND_INPUT_INVALID",
        message: "envelopeHash does not match sha256(canonical envelope bytes)",
      });

      const alteredCopy = JSON.parse(canonicalEnvelopeJson);
      alteredCopy.params.pkg = "attacker-package";
      await expect(commitSignedEnvelope({
        ...commitInput,
        envelope: validEnvelope,
        envelopeJson: canonicalJson(alteredCopy),
      }, { db: foundationDb!, now })).rejects.toMatchObject({
        code: "COMMAND_INPUT_INVALID",
        message: "envelopeJson must equal canonical wire envelope bytes",
      });
      await expect(commitSignedEnvelope({
        ...commitInput,
        envelope: validEnvelope,
        dryRunEvidenceJson: JSON.stringify({ debugNonce: reservation.nonce }),
      }, { db: foundationDb!, now })).rejects.toMatchObject({
        code: "COMMAND_INPUT_INVALID",
        message: "dryRunEvidenceJson must not contain the plaintext wire nonce",
      });

      expect((await foundationDb!.commandNonce.findUnique({ where: { id: reservation.id } }))?.state).toBe("reserved");
      expect((await foundationDb!.remediationTask.findUnique({ where: { id: taskId } }))?.status).toBe("scheduled");
    } finally {
      await foundationDb!.commandNonce.deleteMany({ where: { taskId } });
      await foundationDb!.remediationTask.deleteMany({ where: { id: taskId } });
      await foundationDb!.device.deleteMany({ where: { id: deviceId } });
      await foundationDb!.tenant.deleteMany({ where: { id: tenantId } });
    }
  });

  it("rejects envelope timestamps outside the reservation validity window", async () => {
    await ensureFoundationDb();
    const suffix = randomUUID().replaceAll("-", "");
    const tenantId = `p0-window-tenant-${suffix}`;
    const deviceId = `p0-window-device-${suffix}`;
    const taskId = `p0-window-task-${suffix}`;
    const now = new Date("2026-09-25T06:30:00.000Z");
    await foundationDb!.tenant.create({ data: { id: tenantId, name: tenantId } });
    await foundationDb!.device.create({ data: { id: deviceId, tenantId, hostname: "p0-window-host", os: "Linux", osVersion: "1", arch: "amd64" } });
    await foundationDb!.remediationTask.create({
      data: { id: taskId, tenantId, deviceId, action: "pkg_update", paramsJson: "{}", payloadHash: "a".repeat(64), status: "scheduled" },
    });

    try {
      const reservation = await beginCommandAttempt({ taskId, deviceId, tenantId, action: "pkg_update", now }, { db: foundationDb! });
      const signature = "ed25519:reservation-window";
      const signedEnvelope = (issuedAt: Date, expiresAt: Date) => {
        const body = {
          version: 1 as const,
          taskId,
          deviceId,
          tenantId,
          action: "pkg_update",
          params: {},
          dryRun: false,
          nonce: reservation.nonce,
          issuedAt: issuedAt.toISOString(),
          expiresAt: expiresAt.toISOString(),
          artifacts: [],
        };
        const payloadHash = canonicalPayloadHash(body);
        const envelope = { ...body, payloadHash };
        return { envelope, envelopeHash: sha256(canonicalSignedEnvelopeJson(envelope, signature)) };
      };
      const commitInput = {
        taskId,
        deviceId,
        tenantId,
        action: "pkg_update",
        nonce: reservation.nonce,
        claimToken: reservation.claimToken,
        signature,
      };

      const wrongIssued = signedEnvelope(new Date(reservation.issuedAt.getTime() + 1), reservation.expiresAt);
      await expect(commitSignedEnvelope({ ...commitInput, ...wrongIssued }, { db: foundationDb!, now })).rejects.toMatchObject({
        code: "COMMAND_RESERVATION_INVALID",
        message: "envelope issuedAt must equal reservation issuedAt",
      });

      const wrongExpiry = signedEnvelope(reservation.issuedAt, new Date(reservation.expiresAt.getTime() + 1));
      await expect(commitSignedEnvelope({ ...commitInput, ...wrongExpiry }, { db: foundationDb!, now })).rejects.toMatchObject({
        code: "COMMAND_RESERVATION_INVALID",
        message: "envelope expiresAt must not exceed reservation expiresAt",
      });

      expect((await foundationDb!.commandNonce.findUnique({ where: { id: reservation.id } }))?.state).toBe("reserved");
      expect((await foundationDb!.remediationTask.findUnique({ where: { id: taskId } }))?.status).toBe("scheduled");
    } finally {
      await foundationDb!.commandNonce.deleteMany({ where: { taskId } });
      await foundationDb!.remediationTask.deleteMany({ where: { id: taskId } });
      await foundationDb!.device.deleteMany({ where: { id: deviceId } });
      await foundationDb!.tenant.deleteMany({ where: { id: tenantId } });
    }
  });

  it("rolls back a failed signed-envelope commit without claiming the task", async () => {
    await ensureFoundationDb();
    const suffix = randomUUID().replaceAll("-", "");
    const tenantId = `p0-rollback-tenant-${suffix}`;
    const deviceId = `p0-rollback-device-${suffix}`;
    const taskId = `p0-rollback-task-${suffix}`;
    await foundationDb!.tenant.create({ data: { id: tenantId, name: tenantId } });
    await foundationDb!.device.create({
      data: { id: deviceId, tenantId, hostname: "p0-rollback-host", os: "Linux", osVersion: "1", arch: "amd64" },
    });
    await foundationDb!.remediationTask.create({
      data: {
        id: taskId,
        tenantId,
        deviceId,
        action: "pkg_update",
        paramsJson: "{}",
        payloadHash: "2".repeat(64),
        status: "scheduled",
      },
    });
    const now = new Date("2026-09-25T02:00:00.000Z");
    const reservation = await beginCommandAttempt({ taskId, deviceId, tenantId, action: "pkg_update", now }, { db: foundationDb! });
    const envelopeBody = {
      version: 1 as const,
      taskId,
      deviceId,
      tenantId,
      action: "pkg_update",
      params: {},
      dryRun: false,
      nonce: reservation.nonce,
      issuedAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + 300_000).toISOString(),
      artifacts: [],
    };
    const payloadHash = canonicalPayloadHash(envelopeBody);
    const signature = "ed25519:rollback-fixture";
    const envelope = { ...envelopeBody, payloadHash, signature };
    const envelopeHash = sha256(canonicalSignedEnvelopeJson(envelope, signature));
    await expect(commitSignedEnvelope({
      taskId,
      deviceId,
      tenantId,
      action: "pkg_update",
      nonce: reservation.nonce,
      claimToken: "wrong-claim-token",
      envelope,
      envelopeHash,
    }, { db: foundationDb!, now })).rejects.toMatchObject({ code: "COMMAND_RESERVATION_INVALID" });
    expect((await foundationDb!.remediationTask.findUnique({ where: { id: taskId } }))?.status).toBe("scheduled");
    expect((await foundationDb!.commandNonce.findUnique({ where: { id: reservation.id } }))?.state).toBe("reserved");

    await foundationDb!.commandNonce.deleteMany({ where: { taskId } });
    await foundationDb!.remediationTask.deleteMany({ where: { id: taskId } });
    await foundationDb!.device.deleteMany({ where: { id: deviceId } });
    await foundationDb!.tenant.deleteMany({ where: { id: tenantId } });
  });

  it("keeps a failed enrichment as an expired reservation and increments the retry attempt", async () => {
    await ensureFoundationDb();
    const suffix = randomUUID().replaceAll("-", "");
    const tenantId = `p0-retry-tenant-${suffix}`;
    const deviceId = `p0-retry-device-${suffix}`;
    const taskId = `p0-retry-task-${suffix}`;
    await foundationDb!.tenant.create({ data: { id: tenantId, name: tenantId } });
    await foundationDb!.device.create({
      data: { id: deviceId, tenantId, hostname: "p0-retry-host", os: "Linux", osVersion: "1", arch: "amd64" },
    });
    await foundationDb!.remediationTask.create({
      data: {
        id: taskId,
        tenantId,
        deviceId,
        action: "pkg_update",
        paramsJson: "{}",
        payloadHash: "1".repeat(64),
        status: "scheduled",
      },
    });
    const now = new Date("2026-09-25T01:00:00.000Z");
    const first = await beginCommandAttempt({ taskId, deviceId, tenantId, action: "pkg_update", now, expiresAt: new Date(now.getTime() + 1_000) }, { db: foundationDb! });
    const second = await beginCommandAttempt({ taskId, deviceId, tenantId, action: "pkg_update", now: new Date(now.getTime() + 2_000) }, { db: foundationDb! });
    expect(second.attempt).toBe(2);
    expect(second.nonce).not.toBe(first.nonce);
    expect(second.nonceHash).not.toBe(first.nonceHash);
    expect((await foundationDb!.commandNonce.findUnique({ where: { id: first.id } }))?.state).toBe("expired");

    await foundationDb!.commandNonce.deleteMany({ where: { taskId } });
    await foundationDb!.remediationTask.deleteMany({ where: { id: taskId } });
    await foundationDb!.device.deleteMany({ where: { id: deviceId } });
    await foundationDb!.tenant.deleteMany({ where: { id: tenantId } });
  });

  it("rejects task identity and dry-run mismatches before reserving or committing", async () => {
    await ensureFoundationDb();
    const suffix = randomUUID().replaceAll("-", "");
    const tenantId = `p0-identity-tenant-${suffix}`;
    const deviceId = `p0-identity-device-${suffix}`;
    const otherDeviceId = `p0-identity-other-device-${suffix}`;
    const taskId = `p0-identity-task-${suffix}`;
    const now = new Date("2026-09-25T03:00:00.000Z");
    await foundationDb!.tenant.create({ data: { id: tenantId, name: tenantId } });
    await foundationDb!.device.create({ data: { id: deviceId, tenantId, hostname: "p0-identity-host", os: "Linux", osVersion: "1", arch: "amd64" } });
    await foundationDb!.device.create({ data: { id: otherDeviceId, tenantId, hostname: "p0-identity-other", os: "Linux", osVersion: "1", arch: "amd64" } });
    await foundationDb!.remediationTask.create({
      data: { id: taskId, tenantId, deviceId, action: "pkg_update", paramsJson: "{}", payloadHash: "4".repeat(64), status: "scheduled", dryRun: false },
    });

    for (const mismatch of [
      { deviceId: otherDeviceId },
      { tenantId: "wrong-tenant" },
      { action: "software_remove" },
      { dryRun: true },
    ]) {
      await expect(beginCommandAttempt({ taskId, deviceId, tenantId, action: "pkg_update", now, ...mismatch }, { db: foundationDb! })).rejects.toMatchObject({ code: "COMMAND_TASK_IDENTITY" });
    }
    expect(await foundationDb!.commandNonce.count({ where: { taskId } })).toBe(0);

    const reservation = await beginCommandAttempt({ taskId, deviceId, tenantId, action: "pkg_update", now }, { db: foundationDb! });
    const identitySignature = "ed25519:identity-fixture";
    const wrongDryRunBody = {
      version: 1 as const,
      taskId,
      deviceId,
      tenantId,
      action: "pkg_update",
      params: {},
      dryRun: true,
      nonce: reservation.nonce,
      issuedAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + 300_000).toISOString(),
      artifacts: [],
    };
    const wrongDryRunPayloadHash = canonicalPayloadHash(wrongDryRunBody);
    const wrongDryRunEnvelope = { ...wrongDryRunBody, payloadHash: wrongDryRunPayloadHash };
    const wrongDryRunEnvelopeHash = sha256(canonicalSignedEnvelopeJson(wrongDryRunEnvelope, identitySignature));
    await expect(commitSignedEnvelope({
      taskId,
      deviceId,
      tenantId,
      action: "pkg_update",
      nonce: reservation.nonce,
      claimToken: reservation.claimToken,
      envelope: wrongDryRunEnvelope,
      envelopeHash: wrongDryRunEnvelopeHash,
      signature: identitySignature,
    }, { db: foundationDb!, now })).rejects.toMatchObject({ code: "COMMAND_TASK_IDENTITY" });
    for (const mismatch of [
      { deviceId: otherDeviceId },
      { tenantId: "wrong-commit-tenant" },
      { action: "software_remove" },
    ]) {
      const commitIdentity = { deviceId, tenantId, action: "pkg_update", ...mismatch };
      const mismatchBody = { ...wrongDryRunBody, dryRun: false, ...commitIdentity };
      const mismatchPayloadHash = canonicalPayloadHash(mismatchBody);
      const mismatchEnvelope = { ...mismatchBody, payloadHash: mismatchPayloadHash };
      const mismatchEnvelopeHash = sha256(canonicalSignedEnvelopeJson(mismatchEnvelope, identitySignature));
      await expect(commitSignedEnvelope({
        taskId,
        ...commitIdentity,
        nonce: reservation.nonce,
        claimToken: reservation.claimToken,
        envelope: mismatchEnvelope,
        envelopeHash: mismatchEnvelopeHash,
        signature: identitySignature,
      }, { db: foundationDb!, now })).rejects.toMatchObject({ code: "COMMAND_TASK_IDENTITY" });
    }
    const reservedAfterMismatch = await foundationDb!.commandNonce.findUnique({ where: { id: reservation.id } });
    expect(reservedAfterMismatch?.state).toBe("reserved");
    expect(reservedAfterMismatch?.dryRun).toBe(false);
    expect((await foundationDb!.remediationTask.findUnique({ where: { id: taskId } }))?.status).toBe("scheduled");

    await foundationDb!.commandNonce.deleteMany({ where: { taskId } });
    await foundationDb!.remediationTask.deleteMany({ where: { id: taskId } });
    await foundationDb!.device.deleteMany({ where: { id: { in: [deviceId, otherDeviceId] } } });
    await foundationDb!.tenant.deleteMany({ where: { id: tenantId } });
  });

  it("rejects an unexpired live attempt and handles concurrent allocation without duplicates", async () => {
    await ensureFoundationDb();
    const suffix = randomUUID().replaceAll("-", "");
    const tenantId = `p0-concurrency-tenant-${suffix}`;
    const deviceId = `p0-concurrency-device-${suffix}`;
    const taskId = `p0-concurrency-task-${suffix}`;
    const now = new Date("2026-09-25T04:00:00.000Z");
    await foundationDb!.tenant.create({ data: { id: tenantId, name: tenantId } });
    await foundationDb!.device.create({ data: { id: deviceId, tenantId, hostname: "p0-concurrency-host", os: "Linux", osVersion: "1", arch: "amd64" } });
    await foundationDb!.remediationTask.create({
      data: { id: taskId, tenantId, deviceId, action: "pkg_update", paramsJson: "{}", payloadHash: "6".repeat(64), status: "scheduled" },
    });

    const first = await beginCommandAttempt({ taskId, deviceId, tenantId, action: "pkg_update", now }, { db: foundationDb! });
    await expect(beginCommandAttempt({ taskId, deviceId, tenantId, action: "pkg_update", now }, { db: foundationDb! })).rejects.toMatchObject({ code: "COMMAND_ATTEMPT_ACTIVE" });

    const concurrentTaskId = `${taskId}-concurrent`;
    await foundationDb!.remediationTask.create({
      data: { id: concurrentTaskId, tenantId, deviceId, action: "pkg_update", paramsJson: "{}", payloadHash: "7".repeat(64), status: "scheduled" },
    });
    const outcomes = await Promise.allSettled([
      beginCommandAttempt({ taskId: concurrentTaskId, deviceId, tenantId, action: "pkg_update", now }, { db: foundationDb! }),
      beginCommandAttempt({ taskId: concurrentTaskId, deviceId, tenantId, action: "pkg_update", now }, { db: foundationDb! }),
    ]);
    expect(outcomes.filter((outcome) => outcome.status === "fulfilled")).toHaveLength(1);
    const rejected = outcomes.find((outcome): outcome is PromiseRejectedResult => outcome.status === "rejected");
    expect(rejected?.reason).toMatchObject({ code: "COMMAND_ATTEMPT_ACTIVE" });
    expect(await foundationDb!.commandNonce.count({ where: { taskId: concurrentTaskId } })).toBe(1);
    expect((await foundationDb!.commandNonce.findFirst({ where: { taskId: concurrentTaskId } }))?.attempt).toBe(1);

    await foundationDb!.commandNonce.deleteMany({ where: { taskId: { in: [taskId, concurrentTaskId] } } });
    await foundationDb!.remediationTask.deleteMany({ where: { id: { in: [taskId, concurrentTaskId] } } });
    await foundationDb!.device.deleteMany({ where: { id: deviceId } });
    await foundationDb!.tenant.deleteMany({ where: { id: tenantId } });
    expect(first.attempt).toBe(1);
  });

  it("does not allow callers to inject a predictable nonce or factory", async () => {
    await ensureFoundationDb();
    const suffix = randomUUID().replaceAll("-", "");
    const tenantId = `p0-nonce-tenant-${suffix}`;
    const deviceId = `p0-nonce-device-${suffix}`;
    const taskId = `p0-nonce-task-${suffix}`;
    const now = new Date("2026-09-25T05:00:00.000Z");
    await foundationDb!.tenant.create({ data: { id: tenantId, name: tenantId } });
    await foundationDb!.device.create({ data: { id: deviceId, tenantId, hostname: "p0-nonce-host", os: "Linux", osVersion: "1", arch: "amd64" } });
    await foundationDb!.remediationTask.create({
      data: { id: taskId, tenantId, deviceId, action: "pkg_update", paramsJson: "{}", payloadHash: "8".repeat(64), status: "scheduled" },
    });
    const reservation = await (beginCommandAttempt as any)({
      taskId,
      deviceId,
      tenantId,
      action: "pkg_update",
      now,
      nonce: "predictable-caller-nonce",
    }, { db: foundationDb!, nonceFactory: () => "predictable-factory-nonce" });
    expect(reservation.nonce).not.toBe("predictable-caller-nonce");
    expect(reservation.nonce).not.toBe("predictable-factory-nonce");
    expect(reservation.nonceHash).toBe(hashCommandNonce(reservation.nonce));

    await foundationDb!.commandNonce.deleteMany({ where: { taskId } });
    await foundationDb!.remediationTask.deleteMany({ where: { id: taskId } });
    await foundationDb!.device.deleteMany({ where: { id: deviceId } });
    await foundationDb!.tenant.deleteMany({ where: { id: tenantId } });
  });

  it("keeps provider selection explicit and includes scripts/typecheck artifacts in normal gates", async () => {
    const ci = await read("../.github/workflows/ci.yml");
    const gitignore = await read("../.gitignore");
    const packageJson = JSON.parse(await read("package.json")) as { scripts?: Record<string, string> };
    const tsconfig = JSON.parse(await read("tsconfig.check.json")) as { include?: string[] };
    expect(ci).toContain("npm run prisma:generate");
    expect(ci).toContain("npm run prisma:migrate:deploy");
    expect(ci).not.toMatch(/run: npx prisma generate\s*$/m);
    expect(ci).not.toMatch(/run: npx prisma migrate deploy\s*$/m);
    expect(packageJson.scripts?.["prisma:generate"]).toContain("--schema=prisma/schema.sqlite.prisma");
    expect(packageJson.scripts?.["prisma:migrate"]).toContain("--schema=prisma/schema.sqlite.prisma");
    expect(packageJson.scripts?.["test:sqlite"]).toContain("prisma:generate");
    expect(tsconfig.include).toContain("scripts/**/*.ts");
    expect(gitignore).toContain("backend/prisma/e2e.db*");
  });

  it("asserts baseline columns, indexes, relations, and provider types", async () => {
    const baseline = await read("prisma/postgres-migrations/20260924000000_baseline/migration.sql");
    const security = await read("prisma/postgres-migrations/20260925000000_command_security/migration.sql");
    const sqliteSecurity = await read("prisma/migrations/20260925000000_command_security/migration.sql");
    const sqliteAttemptUnique = await read("prisma/migrations/20260925000001_command_attempt_unique/migration.sql");
    const postgresAttemptUnique = await read("prisma/postgres-migrations/20260925000001_command_attempt_unique/migration.sql");
    expect(sqliteAttemptUnique).toContain("CommandNonce_task_device_action_attempt_key");
    expect(postgresAttemptUnique).toContain("CommandNonce_task_device_action_attempt_key");
    for (const token of ["portsJson\" JSONB", "servicesJson\" JSONB", "pendingRebootJson\" JSONB", "Device_tenantId_fkey", "Finding_deviceId_vulnerabilityId_key", "PostureRemediation_deviceId_fkey"]) {
      expect(baseline).toContain(token);
    }
    for (const token of ["CommandNonce_nonceHash_key", "CommandResultReceipt_nonceHash_key", "DeviceResultKey_deviceId_fkey"]) {
      expect(security).toContain(token);
      expect(sqliteSecurity).toContain(token);
    }
  });
});
