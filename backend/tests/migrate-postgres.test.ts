import { describe, expect, it } from "vitest";
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";
import { createHash } from "node:crypto";
import {
  MigrationError,
  migratePostgres,
  migrationExitCode,
  orderedMigrationFiles,
  verifyMigrationChecksums,
} from "../scripts/migrate-postgres.js";

// The REAL migration history, located from THIS FILE. `process.cwd()` names a different
// directory per invocation, and this suite is collected by the repo-root vitest config as well
// as by backend's own, so the two answers disagree. MEASURED: `npx vitest run` from the repo
// root failed 26 of this file's tests with
//
//     ENOENT: no such file or directory, scandir '<repoRoot>/prisma/postgres-migrations'
//
// while the identical run from backend/ passed. The path is right or the module is not where it
// thinks it is - the same rule stale-test-db.ts and postgres-migration-wiring.test.ts follow.
const migrationRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "prisma", "postgres-migrations");

function checksum(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

type QueryRows = Record<string, unknown>;

const POSTGRES_CONNECTION_FAILURE_CODES = [
  "P1001",
  "P1002",
  "ECONNRESET",
  "ENOTFOUND",
  "EAI_AGAIN",
  "EHOSTUNREACH",
  "ENETUNREACH",
  "ECONNABORTED",
  "57014",
] as const;

class StatefulFakeSession {
  readonly sessionId = "fake-session-1";
  readonly events: Array<{ kind: string; sql?: string; sessionId: string }> = [];
  history = new Map<string, string>();
  objects: Array<{ schema_name: string; object_name: string; object_type: string }> = [];
  failOn = "";
  failConnectionOn = "";
  connectionCode = "P1001";
  connectionMessage = "fake database failure";
  connectFailureCode = "";
  connected = false;
  ended = false;
  private transaction: { history: Map<string, string> } | null = null;

  async connect(): Promise<void> {
    this.events.push({ kind: "connect", sessionId: this.sessionId });
    if (this.connectFailureCode) throw Object.assign(new Error(this.connectionMessage), { code: this.connectFailureCode });
    this.connected = true;
  }

  async end(): Promise<void> {
    this.ended = true;
    this.events.push({ kind: "end", sessionId: this.sessionId });
  }

  private record(kind: string, sql?: string): void {
    this.events.push({ kind, sql, sessionId: this.sessionId });
    if (!this.connected || this.ended) throw new Error("fake session used after end");
  }

  async query(sql: string, values: unknown[] = []): Promise<{ rows: QueryRows[] }> {
    this.record("query", sql);
    const normalized = sql.trim();
    if (normalized === "BEGIN") {
      this.transaction = { history: new Map(this.history) };
      return { rows: [] };
    }
    if (normalized === "COMMIT") {
      if (!this.transaction) throw new Error("fake COMMIT without BEGIN");
      this.history = new Map(this.transaction.history);
      this.transaction = null;
      return { rows: [] };
    }
    if (normalized === "ROLLBACK") {
      this.transaction = null;
      return { rows: [] };
    }
    if (this.failConnectionOn && normalized.includes(this.failConnectionOn)) {
      throw Object.assign(new Error(this.connectionMessage), { code: this.connectionCode });
    }
    if (this.failOn && normalized.includes(this.failOn)) {
      throw new Error(`fake SQL failure: ${this.failOn}`);
    }
    if (normalized.includes("FROM pg_namespace") || normalized.includes("FROM pg_class")) {
      return { rows: this.objects.map((row) => ({ ...row })) };
    }
    if (normalized.includes("vmr_schema_migrations") && normalized.toLowerCase().startsWith("select")) {
      const source = this.transaction?.history || this.history;
      return { rows: [...source.entries()].map(([name, storedChecksum]) => ({ name, checksum: storedChecksum })) };
    }
    if (normalized.startsWith("INSERT INTO") && normalized.includes("vmr_schema_migrations")) {
      const [name, storedChecksum] = values;
      if (typeof name !== "string" || typeof storedChecksum !== "string") throw new Error("history insert values missing");
      const target = this.transaction ? this.transaction.history : this.history;
      target.set(name, storedChecksum);
      return { rows: [] };
    }
    return { rows: [] };
  }
}

function options(client: StatefulFakeSession) {
  return {
    databaseUrl: "postgresql://fixture/vmr",
    dir: migrationRoot,
    baseline: join(migrationRoot, "20260924000000_baseline", "migration.sql"),
    client: client as any,
  };
}

describe("P0 PostgreSQL migration history", () => {
  it("sorts the baseline and security migration before the hardening migration", async () => {
    const names = (await orderedMigrationFiles(migrationRoot)).map((entry) => entry.name);
    expect(names.indexOf("20260924000000_baseline")).toBeLessThan(names.indexOf("20260925000000_command_security"));
    expect(names[0]).toBe("20260924000000_baseline");
    expect(names).toEqual(expect.arrayContaining([
      "20260924000000_baseline",
      "20260925000000_command_security",
      "20260925000001_command_attempt_unique",
    ]));
  });

  it("rejects a changed applied checksum before executing migration SQL", async () => {
    const files = await orderedMigrationFiles(migrationRoot);
    const baseline = files.find((entry) => entry.name === "20260924000000_baseline");
    expect(baseline).toBeDefined();
    const sql = await readFile(join(migrationRoot, baseline!.name, "migration.sql"), "utf8");
    expect(verifyMigrationChecksums([{ name: baseline!.name, checksum: checksum(sql) }], new Map([[baseline!.name, "0".repeat(64)]]))).toMatchObject({ ok: false, code: "MIGRATION_CHECKSUM_MISMATCH" });
  });

  it("rejects malformed or misspelled migration directories instead of skipping them", async () => {
    const root = await mkdtemp(join(tmpdir(), "vmr-p0-discovery-"));
    try {
      await mkdir(join(root, "2026092500000_misspelled"), { recursive: true });
      await writeFile(join(root, "2026092500000_misspelled", "migration.sql"), "SELECT 1;", "utf8");
      await expect(orderedMigrationFiles(root)).rejects.toMatchObject({ code: "MIGRATION_DISCOVERY_INVALID" });
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it.each([
    ["comment-only", "-- no executable statement\n/* still no statement */\n"],
    ["semicolon-only", ";;\n; \n"],
  ])("rejects a %s migration before connecting or inserting history", async (_label, sql) => {
    const root = await mkdtemp(join(tmpdir(), "vmr-p0-noop-migration-"));
    const migrationName = "20260924000000_baseline";
    const migrationDir = join(root, migrationName);
    try {
      await mkdir(migrationDir, { recursive: true });
      await writeFile(join(migrationDir, "migration.sql"), sql, "utf8");
      const client = new StatefulFakeSession();
      await expect(migratePostgres({
        databaseUrl: "postgresql://fixture/vmr",
        dir: root,
        baseline: join(migrationDir, "migration.sql"),
        client: client as any,
      })).rejects.toMatchObject({ code: "MIGRATION_DISCOVERY_INVALID" });
      expect(client.connected).toBe(false);
      expect(client.history.size).toBe(0);
      expect(client.events.some((event) => event.sql?.includes("INSERT INTO \"vmr_schema_migrations\""))).toBe(false);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("keeps lock, transactions, and unlock on one pinned session and commits history state", async () => {
    const client = new StatefulFakeSession();
    // Every file in the provider migration root is applied exactly once, in
    // lexical order. Derived from the directory rather than a hardcoded list so
    // each new forward-only migration is additive instead of breaking this
    // assertion; the baseline/security pins stay in the ordering test above.
    const expected = (await orderedMigrationFiles(migrationRoot)).map((entry) => entry.name);
    const result = await migratePostgres(options(client));
    expect(result.applied).toEqual(expected);
    expect(client.history.size).toBe(expected.length);
    for (const storedChecksum of client.history.values()) expect(storedChecksum).toMatch(/^[0-9a-f]{64}$/);
    expect(new Set(client.events.map((event) => event.sessionId))).toEqual(new Set(["fake-session-1"]));
    const lock = client.events.findIndex((event) => event.sql?.includes("pg_advisory_lock"));
    const firstBegin = client.events.findIndex((event) => event.kind === "query" && event.sql?.trim() === "BEGIN");
    const lastCommit = client.events.map((event) => event.kind === "query" && event.sql?.trim() === "COMMIT").lastIndexOf(true);
    const unlock = client.events.findIndex((event) => event.sql?.includes("pg_advisory_unlock"));
    expect(lock).toBeLessThan(firstBegin);
    expect(lastCommit).toBeLessThan(unlock);
    expect(client.events.filter((event) => event.sql?.trim() === "BEGIN")).toHaveLength(expected.length);
    expect(client.events.filter((event) => event.sql?.trim() === "COMMIT")).toHaveLength(expected.length);
  });

  it("checks an applied checksum before opening any migration transaction", async () => {
    const client = new StatefulFakeSession();
    client.history.set("20260924000000_baseline", "0".repeat(64));
    await expect(migratePostgres(options(client))).rejects.toMatchObject({ code: "MIGRATION_CHECKSUM_MISMATCH" });
    expect(client.events.some((event) => event.sql?.trim() === "BEGIN")).toBe(false);
    expect(client.events.some((event) => event.sql?.includes("CommandResultReceipt"))).toBe(false);
  });

  it("maps blocked failures to exit 2 and deterministic failures to exit 1", () => {
    expect(migrationExitCode(new MigrationError("MIGRATION_BLOCKED", "blocked"))).toBe(2);
    expect(migrationExitCode(new MigrationError("MIGRATION_SQL_FAILED", "sql"))).toBe(1);
    expect(migrationExitCode(Object.assign(new Error("connection closed"), { code: "ECONNRESET" }))).toBe(2);
  });

  it("rolls back only the failed history row, preserves prior history, and skips it on rerun", async () => {
    const all = (await orderedMigrationFiles(migrationRoot)).map((entry) => entry.name);
    const afterFailure = all.filter((name) => name !== "20260924000000_baseline");
    const client = new StatefulFakeSession();
    client.failOn = "CommandResultReceipt";
    await expect(migratePostgres(options(client))).rejects.toMatchObject({ code: "MIGRATION_SQL_FAILED" });
    expect([...client.history.keys()]).toEqual(["20260924000000_baseline"]);

    const rerunClient = new StatefulFakeSession();
    for (const [name, storedChecksum] of client.history) rerunClient.history.set(name, storedChecksum);
    const rerun = await migratePostgres(options(rerunClient));
    expect(rerun.skipped).toEqual(["20260924000000_baseline"]);
    expect(rerun.applied).toEqual(afterFailure);
    expect([...rerunClient.history.keys()]).toEqual(all);
  });

  it.each(POSTGRES_CONNECTION_FAILURE_CODES)("classifies %s connection loss during file execution as MIGRATION_BLOCKED", async (connectionCode) => {
    const client = new StatefulFakeSession();
    client.connectionCode = connectionCode;
    client.failConnectionOn = "CommandResultReceipt";
    await expect(migratePostgres(options(client))).rejects.toMatchObject({ code: "MIGRATION_BLOCKED" });
    expect([...client.history.keys()]).toEqual(["20260924000000_baseline"]);
  });

  it.each(POSTGRES_CONNECTION_FAILURE_CODES)("classifies %s connection-establishment failure as MIGRATION_BLOCKED", async (connectionCode) => {
    const client = new StatefulFakeSession();
    client.connectFailureCode = connectionCode;
    await expect(migratePostgres(options(client))).rejects.toMatchObject({ code: "MIGRATION_BLOCKED" });
    expect(client.history.size).toBe(0);
    expect(client.ended).toBe(true);
  });

  it("allows only the runner-owned history table objects on an otherwise empty database", async () => {
    const client = new StatefulFakeSession();
    client.objects = [
      { schema_name: "public", object_name: "vmr_schema_migrations", object_type: "r" },
      { schema_name: "public", object_name: "vmr_schema_migrations", object_type: "TYPE" },
      { schema_name: "public", object_name: "vmr_schema_migrations_pkey", object_type: "i" },
    ];
    await expect(migratePostgres(options(client))).resolves.toMatchObject({ applied: expect.arrayContaining(["20260924000000_baseline"]) });
  });

  it("refuses non-empty non-system database objects without a matching baseline", async () => {
    const client = new StatefulFakeSession();
    client.objects = [{ schema_name: "public", object_name: "Tenant", object_type: "r" }];
    await expect(migratePostgres(options(client))).rejects.toMatchObject({ code: "MIGRATION_BASELINE_REQUIRED" });
  });

  it("detects a non-system schema even when it has no tables", async () => {
    const client = new StatefulFakeSession();
    client.objects = [{ schema_name: "shadow", object_name: "", object_type: "SCHEMA" }];
    await expect(migratePostgres(options(client))).rejects.toMatchObject({ code: "MIGRATION_BASELINE_REQUIRED" });
  });

  it("does not silently skip an unrelated file in the migration root", async () => {
    const root = await mkdtemp(join(tmpdir(), "vmr-p0-discovery-file-"));
    try {
      await writeFile(join(root, "README.txt"), "not a migration", "utf8");
      await expect(orderedMigrationFiles(root)).rejects.toMatchObject({ code: "MIGRATION_DISCOVERY_INVALID" });
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});
