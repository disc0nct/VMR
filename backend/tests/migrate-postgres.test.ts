import { describe, expect, it } from "vitest";
import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { createHash } from "node:crypto";
import {
  migratePostgres,
  orderedMigrationFiles,
  verifyMigrationChecksums,
} from "../scripts/migrate-postgres.js";

const migrationRoot = join(process.cwd(), "prisma", "postgres-migrations");

function checksum(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

class FakeMigrationClient {
  readonly events: Array<{ kind: string; sql?: string }> = [];
  readonly history = new Map<string, string>();
  tables: string[] = [];
  failOn = "";

  async $queryRawUnsafe(sql: string): Promise<unknown[]> {
    this.events.push({ kind: "query", sql });
    if (sql.includes("information_schema.tables")) {
      return this.tables.map((table_name) => ({ table_name }));
    }
    if (sql.includes("vmr_schema_migrations")) {
      return [...this.history.entries()].map(([name, storedChecksum]) => ({ name, checksum: storedChecksum }));
    }
    return [];
  }

  async $executeRawUnsafe(sql: string): Promise<number> {
    this.events.push({ kind: "execute", sql });
    if (this.failOn && sql.includes(this.failOn)) throw new Error(`fake SQL failure: ${this.failOn}`);
    return 1;
  }

  async $transaction<T>(fn: (tx: FakeMigrationClient) => Promise<T>): Promise<T> {
    this.events.push({ kind: "transaction-begin" });
    try {
      const result = await fn(this);
      this.events.push({ kind: "transaction-commit" });
      return result;
    } catch (error) {
      this.events.push({ kind: "transaction-rollback" });
      throw error;
    }
  }

  async $disconnect(): Promise<void> {}
}

describe("P0 PostgreSQL migration history", () => {
  it("sorts the baseline before the security migration", async () => {
    const names = (await orderedMigrationFiles(migrationRoot)).map((entry) => entry.name);
    expect(names.indexOf("20260924000000_baseline")).toBeLessThan(names.indexOf("20260925000000_command_security"));
    expect(names[0]).toBe("20260924000000_baseline");
    expect(names).toEqual(expect.arrayContaining(["20260924000000_baseline", "20260925000000_command_security"]));
  });

  it("rejects a changed applied checksum before executing SQL", async () => {
    const files = await orderedMigrationFiles(migrationRoot);
    const baseline = files.find((entry) => entry.name === "20260924000000_baseline");
    expect(baseline).toBeDefined();
    const sql = await readFile(join(migrationRoot, baseline!.name, "migration.sql"), "utf8");
    expect(verifyMigrationChecksums([{ name: baseline!.name, checksum: checksum(sql) }], new Map([[baseline!.name, "0".repeat(64)]]))).toMatchObject({ ok: false, code: "MIGRATION_CHECKSUM_MISMATCH" });
    expect((await readdir(migrationRoot)).sort()).toEqual(expect.arrayContaining(["20260924000000_baseline", "20260925000000_command_security", "migration_lock.toml"]));
  });

  it("takes the advisory lock, verifies an empty baseline boundary, and commits each file separately", async () => {
    const client = new FakeMigrationClient();
    const result = await migratePostgres({
      databaseUrl: "postgresql://fixture/vmr",
      dir: migrationRoot,
      baseline: join(migrationRoot, "20260924000000_baseline", "migration.sql"),
      client,
    });
    expect(result.applied).toEqual(["20260924000000_baseline", "20260925000000_command_security"]);
    expect(client.events.some((event) => event.sql?.includes("pg_advisory_lock"))).toBe(true);
    expect(client.events.some((event) => event.sql?.includes("pg_advisory_unlock"))).toBe(true);
    expect(client.events.filter((event) => event.kind === "transaction-commit")).toHaveLength(2);
    expect(client.events.filter((event) => event.kind === "transaction-rollback")).toHaveLength(0);
    expect(client.events.findIndex((event) => event.sql?.includes("pg_advisory_lock"))).toBeLessThan(
      client.events.findIndex((event) => event.kind === "transaction-begin"),
    );
  });

  it("rolls back only the failing file and preserves prior committed history", async () => {
    const client = new FakeMigrationClient();
    client.failOn = "CommandResultReceipt";
    await expect(migratePostgres({
      databaseUrl: "postgresql://fixture/vmr",
      dir: migrationRoot,
      baseline: join(migrationRoot, "20260924000000_baseline", "migration.sql"),
      client,
    })).rejects.toMatchObject({ code: "MIGRATION_SQL_FAILED" });
    expect(client.events.filter((event) => event.kind === "transaction-commit")).toHaveLength(1);
    expect(client.events.filter((event) => event.kind === "transaction-rollback")).toHaveLength(1);
    expect(client.events.some((event) => event.kind === "transaction-begin")).toBe(true);
  });

  it("checks an applied checksum before opening a migration transaction", async () => {
    const client = new FakeMigrationClient();
    client.history.set("20260924000000_baseline", "0".repeat(64));
    await expect(migratePostgres({
      databaseUrl: "postgresql://fixture/vmr",
      dir: migrationRoot,
      baseline: join(migrationRoot, "20260924000000_baseline", "migration.sql"),
      client,
    })).rejects.toMatchObject({ code: "MIGRATION_CHECKSUM_MISMATCH" });
    expect(client.events.some((event) => event.kind === "transaction-begin")).toBe(false);
    expect(client.events.some((event) => event.sql?.includes("CommandResultReceipt"))).toBe(false);
  });

  it("refuses a non-empty database that has no matching baseline", async () => {
    const client = new FakeMigrationClient();
    client.tables = ["Tenant"];
    await expect(migratePostgres({
      databaseUrl: "postgresql://fixture/vmr",
      dir: migrationRoot,
      baseline: join(migrationRoot, "20260924000000_baseline", "migration.sql"),
      client,
    })).rejects.toMatchObject({ code: "MIGRATION_BASELINE_REQUIRED" });
    expect(client.events.some((event) => event.kind === "transaction-begin")).toBe(false);
  });
});
