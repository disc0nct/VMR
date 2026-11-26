/**
 * The migration and the runtime must derive the SAME Host ID.
 *
 * The backfill runs as SQL before the application exists, while `deriveHostId`
 * is TypeScript. This test executes the real SQLite migration file against
 * fixture rows and compares every result to the runtime derivation, so a
 * divergence (trim, cap, suffix padding, fallback, separator handling) fails
 * here instead of producing two different IDs for the same fleet.
 *
 * It also proves the unique index is present: a duplicate Host ID is refused.
 */
import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { deriveHostId } from '../src/lib/host-id.js';

/** Reached through a NON-LITERAL specifier: @types/node here predates node:sqlite. */
type SqliteStatement = {
  run(...args: unknown[]): unknown;
  all(): Array<{ id: string; hostname: string; hostId: string | null }>;
};
type SqliteHandle = {
  exec(sql: string): void;
  prepare(sql: string): SqliteStatement;
  close(): void;
};
async function openSqlite(): Promise<SqliteHandle> {
  const specifier = 'node:sqlite';
  const mod = (await import(specifier)) as {
    DatabaseSync: new (path: string) => SqliteHandle;
  };
  return new mod.DatabaseSync(':memory:');
}

const here = path.dirname(fileURLToPath(import.meta.url));
const migration = fs.readFileSync(
  path.join(here, '..', 'prisma', 'migrations', '20261126214500_device_host_id', 'migration.sql'),
  'utf8',
);

describe('Device.hostId migration backfill', () => {
  it('backfills every row with the runtime derivation and enforces uniqueness', async () => {
    const db = await openSqlite();
    try {
      db.exec('CREATE TABLE "Device" (id TEXT PRIMARY KEY, hostname TEXT NOT NULL);');
      const rows = [
        ['cmwv4mhha000cvoetwygm1z1c', 'debian'],
        ['cmwv4mgw30003voet8r4470oq', 'ubuntu-server'],
        ['dev_1', 'web'],
        ['abc', '  --  '],
        ['longid0000000000000000000', 'a'.repeat(30)],
        ['webid00000000000000000001', 'web_01'],
        ['webid00000000000000000002', 'Ubuntu-Server.local'],
      ];
      const insert = db.prepare('INSERT INTO "Device" (id, hostname) VALUES (?, ?)');
      for (const [id, hostname] of rows) insert.run(id, hostname);

      db.exec(migration);

      const stored = db.prepare('SELECT id, hostname, hostId FROM "Device" ORDER BY id').all();
      expect(stored).toHaveLength(rows.length);
      for (const row of stored) {
        expect(row.hostId, `${row.hostname} / ${row.id}`).toBe(deriveHostId(row.hostname, row.id));
      }
      expect(stored.some((r) => !r.hostId || r.hostId.includes('--'))).toBe(false);

      // Positive control for the index: reusing an existing value must fail.
      const existing = String(stored[0].hostId);
      let refused = false;
      try {
        db.exec(`INSERT INTO "Device" (id, hostname, hostId) VALUES ('duplicate', 'other', '${existing}');`);
      } catch {
        refused = true;
      }
      expect(refused).toBe(true);
    } finally {
      db.close();
    }
  });
});
