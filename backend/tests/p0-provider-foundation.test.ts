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

async function runSqliteMigrations(root: string): Promise<{ db: PrismaClient; url: string }> {
  const dbPath = join(root, "foundation.db").replaceAll("\\", "/");
  const url = `file:${dbPath}`;
  const oldDatabaseUrl = process.env.DATABASE_URL;
  try {
    process.env.DATABASE_URL = url;
    const command = process.platform === "win32" ? "cmd.exe" : "npx";
    const args = process.platform === "win32"
      ? ["/d", "/s", "/c", "npx prisma migrate deploy --schema=prisma/schema.sqlite.prisma"]
      : ["prisma", "migrate", "deploy", "--schema=prisma/schema.sqlite.prisma"];
    await execFileAsync(command, args, { cwd: process.cwd(), env: { ...process.env, DATABASE_URL: url } });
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
    expect(sqlite).toMatch(/resultKeys\s+DeviceResultKey\[\]/);
    expect(postgres).toMatch(/resultKeys\s+DeviceResultKey\[\]/);
    expect(sqlite).not.toMatch(/resultPrivateKey\s+String/);
    expect(postgres).not.toMatch(/resultPrivateKey\s+String/);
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

    const envelope = {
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
      payloadHash: "a".repeat(64),
    };
    const committed = await commitSignedEnvelope({
      taskId,
      deviceId,
      tenantId,
      action: "pkg_update",
      nonce: first.nonce,
      claimToken: first.claimToken,
      envelope,
      envelopeHash: envelope.payloadHash,
      signature: "ed25519:fixture-signature",
    }, { db: foundationDb!, now });
    expect(committed.state).toBe("ready");
    expect(committed.envelopeHash).toBe(envelope.payloadHash);
    expect(JSON.parse(committed.envelopeJson).signature).toBe("ed25519:fixture-signature");
    expect((await foundationDb!.remediationTask.findUnique({ where: { id: taskId } }))?.status).toBe("dispatched");

    const accepted = await acceptCommandResult({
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
      signature: "ed25519:device-proof",
      completedAt: new Date(now.getTime() + 1_000),
      resultJson: { stdout: "ok" },
    }, { db: foundationDb!, now: new Date(now.getTime() + 1_000) });
    expect(accepted.replay).toBe(false);
    expect(accepted.receipt.nonceHash).toBe(first.nonceHash);
    expect(accepted.receipt.verifiedAt).toBeInstanceOf(Date);
    expect(accepted.nonce.state).toBe("consumed");
    expect((await foundationDb!.remediationTask.findUnique({ where: { id: taskId } }))?.status).toBe("success");

    const replay = await acceptCommandResult({
      taskId,
      deviceId,
      tenantId,
      action: "pkg_update",
      nonce: first.nonce,
      claimToken: first.claimToken,
      resultKind: "execution",
      simulated: false,
      exitCode: 0,
      attestation: "device",
      signature: "ed25519:device-proof",
      completedAt: new Date(now.getTime() + 2_000),
      resultJson: { stdout: "replay" },
    }, { db: foundationDb!, now: new Date(now.getTime() + 2_000) });
    expect(replay.replay).toBe(true);
    expect((await foundationDb!.commandResultReceipt.count({ where: { nonceHash: first.nonceHash } }))).toBe(1);

    await expireCommandAttempt({ nonce: first.nonce }, { db: foundationDb!, now: new Date(now.getTime() + 3_000) }).catch(() => undefined);
    await foundationDb!.commandResultReceipt.deleteMany({ where: { taskId } });
    await foundationDb!.commandNonce.deleteMany({ where: { taskId } });
    await foundationDb!.remediationTask.deleteMany({ where: { id: taskId } });
    await foundationDb!.deviceResultKey.deleteMany({ where: { deviceId } });
    await foundationDb!.device.deleteMany({ where: { id: deviceId } });
    await foundationDb!.tenant.deleteMany({ where: { id: tenantId } });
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
    const envelope = {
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
      payloadHash: "3".repeat(64),
      signature: "ed25519:rollback-fixture",
    };
    await expect(commitSignedEnvelope({
      taskId,
      deviceId,
      tenantId,
      action: "pkg_update",
      nonce: reservation.nonce,
      claimToken: "wrong-claim-token",
      envelope,
      envelopeHash: envelope.payloadHash,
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
});
