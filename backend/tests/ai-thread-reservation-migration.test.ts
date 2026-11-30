import { randomUUID } from 'node:crypto';
import { existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, afterEach, describe, expect, it } from 'vitest';
import { migratePostgres } from '../scripts/migrate-postgres.js';
import {
  applySqliteHistory,
  BACKEND_DIR,
  disconnectAll,
  disposablePostgresUrl,
  dropAllDisposablePostgresDatabases,
  execute,
  makeTemporaryRoot,
  postgresQuery,
  probePostgresAvailability,
  releaseTemporaryRoot,
  runPrisma,
  sql,
  standDownPostgresTest,
} from './migration-fixtures.js';

const roots: string[] = [];
const SQLITE_MIGRATIONS = join(BACKEND_DIR, 'prisma', 'migrations');
const POSTGRES_MIGRATIONS = join(BACKEND_DIR, 'prisma', 'postgres-migrations');
const MIGRATION = '20261129020000_ai_thread_reservations';

function scratch(): string {
  const root = makeTemporaryRoot('vmr-ai-reservation-migration-');
  roots.push(root);
  return join(root, 'reservations.db');
}

afterEach(async () => {
  await disconnectAll();
  for (const root of roots.splice(0)) releaseTemporaryRoot(root);
});

afterAll(async () => {
  await dropAllDisposablePostgresDatabases();
  await disconnectAll();
});

describe('AI thread reservation migration', () => {
  it('ships the same validated provider migration and adds nullable lease columns plus an expiry index', async () => {
    expect(existsSync(join(SQLITE_MIGRATIONS, MIGRATION, 'migration.sql'))).toBe(true);
    expect(existsSync(join(POSTGRES_MIGRATIONS, MIGRATION, 'migration.sql'))).toBe(true);
    expect(readdirSync(SQLITE_MIGRATIONS)).toContain(MIGRATION);
    expect(readdirSync(POSTGRES_MIGRATIONS)).toContain(MIGRATION);
    expect(runPrisma(['validate', '--schema=prisma/schema.sqlite.prisma'])).toContain('is valid');
    expect(runPrisma(['validate', '--schema=prisma/schema.prisma'], {
      databaseUrl: 'postgresql://fixture:fixture@127.0.0.1:1/fixture',
    })).toContain('is valid');

    const dbPath = applySqliteHistory(scratch());
    const columns = await sql(dbPath, `PRAGMA table_info('AiThreadMessage')`) as Array<{
      name: string; type: string; notnull: number; dflt_value: unknown;
    }>;
    expect(columns.filter((column) => column.name === 'reservedAt' || column.name === 'expiresAt')
      .map((column) => ({ ...column, notnull: Number(column.notnull) })))
      .toEqual(expect.arrayContaining([
        expect.objectContaining({ name: 'reservedAt', type: 'DATETIME', notnull: 0, dflt_value: null }),
        expect.objectContaining({ name: 'expiresAt', type: 'DATETIME', notnull: 0, dflt_value: null }),
      ]));
    const indexes = await sql(dbPath, `PRAGMA index_list('AiThreadMessage')`) as Array<{ name: string }>;
    expect(indexes.map((index) => index.name)).toContain('AiThreadMessage_expiresAt_idx');

    const suffix = randomUUID().replaceAll('-', '');
    const tenantId = `reservation-tenant-${suffix}`;
    const userId = `reservation-user-${suffix}`;
    const threadId = `reservation-thread-${suffix}`;
    const messageId = `reservation-message-${suffix}`;
    await execute(dbPath, `INSERT INTO "Tenant" ("id","name","createdAt") VALUES ('${tenantId}','reservation fixture',CURRENT_TIMESTAMP)`);
    await execute(dbPath, `INSERT INTO "User" ("id","tenantId","email","passwordHash","role","sessionVersion","enabled","createdAt") VALUES ('${userId}','${tenantId}','${userId}@test.local','fixture','Analyst',1,true,CURRENT_TIMESTAMP)`);
    await execute(dbPath, `INSERT INTO "AiThread" ("id","tenantId","userId","titleEnc","createdAt","updatedAt") VALUES ('${threadId}','${tenantId}','${userId}','v2.fixture.title',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`);
    await execute(dbPath, `INSERT INTO "AiThreadMessage" ("id","threadId","role","textEnc","createdAt") VALUES ('${messageId}','${threadId}','user','v2.fixture.text',CURRENT_TIMESTAMP)`);
    const rows = await sql(dbPath, `SELECT "reservedAt","expiresAt" FROM "AiThreadMessage" WHERE "id"='${messageId}'`) as Array<{
      reservedAt: Date | null; expiresAt: Date | null;
    }>;
    expect(rows).toEqual([{ reservedAt: null, expiresAt: null }]);
  }, 120_000);

  it('creates the same nullable lease columns and expiry index in PostgreSQL', async (ctx) => {
    const availability = await probePostgresAvailability();
    if (!availability.available) {
      standDownPostgresTest('AI thread reservation PostgreSQL migration', availability.reason);
      ctx.skip();
      return;
    }
    const url = await disposablePostgresUrl('vmr_ai_reservation_migration');
    const result = await migratePostgres({
      databaseUrl: url,
      dir: POSTGRES_MIGRATIONS,
      baseline: join(POSTGRES_MIGRATIONS, '20260924000000_baseline', 'migration.sql'),
    });
    expect(result.applied).toContain(MIGRATION);
    const columns = await postgresQuery(url, `
      SELECT column_name, data_type, is_nullable, column_default
      FROM information_schema.columns
      WHERE table_schema = current_schema() AND table_name = 'AiThreadMessage'
        AND column_name IN ('reservedAt','expiresAt')
    `);
    expect(columns).toEqual(expect.arrayContaining([
      expect.objectContaining({ column_name: 'reservedAt', is_nullable: 'YES', column_default: null }),
      expect.objectContaining({ column_name: 'expiresAt', is_nullable: 'YES', column_default: null }),
    ]));
    const indexes = await postgresQuery(url, `
      SELECT indexname FROM pg_indexes
      WHERE schemaname = current_schema() AND tablename = 'AiThreadMessage'
    `);
    expect(indexes.map((row) => String(row.indexname))).toContain('AiThreadMessage_expiresAt_idx');
  }, 300_000);
});
