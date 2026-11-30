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
const MIGRATION = '20261129030000_ai_thread_context_preview';

function scratch(): string {
  const root = makeTemporaryRoot('vmr-ai-context-preview-migration-');
  roots.push(root);
  return join(root, 'context-preview.db');
}

afterEach(async () => {
  await disconnectAll();
  for (const root of roots.splice(0)) releaseTemporaryRoot(root);
});

afterAll(async () => {
  await dropAllDisposablePostgresDatabases();
  await disconnectAll();
});

describe('AI thread context-preview migration', () => {
  it('ships matching provider migrations and adds a nullable text column with a null default', async () => {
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
    expect(columns.filter((column) => column.name === 'contextPreviewJson')
      .map((column) => ({ ...column, notnull: Number(column.notnull) })))
      .toEqual([expect.objectContaining({ name: 'contextPreviewJson', type: 'TEXT', notnull: 0, dflt_value: null })]);

    const suffix = randomUUID().replaceAll('-', '');
    const tenantId = `preview-tenant-${suffix}`;
    const userId = `preview-user-${suffix}`;
    const threadId = `preview-thread-${suffix}`;
    const messageId = `preview-message-${suffix}`;
    await execute(dbPath, `INSERT INTO "Tenant" ("id","name","createdAt") VALUES ('${tenantId}','preview fixture',CURRENT_TIMESTAMP)`);
    await execute(dbPath, `INSERT INTO "User" ("id","tenantId","email","passwordHash","role","sessionVersion","enabled","createdAt") VALUES ('${userId}','${tenantId}','${userId}@test.local','fixture','Analyst',1,true,CURRENT_TIMESTAMP)`);
    await execute(dbPath, `INSERT INTO "AiThread" ("id","tenantId","userId","titleEnc","createdAt","updatedAt") VALUES ('${threadId}','${tenantId}','${userId}','v2.fixture.title',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`);
    await execute(dbPath, `INSERT INTO "AiThreadMessage" ("id","threadId","role","textEnc","createdAt") VALUES ('${messageId}','${threadId}','user','v2.fixture.text',CURRENT_TIMESTAMP)`);
    const rows = await sql(dbPath, `SELECT "contextPreviewJson" FROM "AiThreadMessage" WHERE "id"='${messageId}'`) as Array<{
      contextPreviewJson: string | null;
    }>;
    expect(rows).toEqual([{ contextPreviewJson: null }]);
  }, 120_000);

  it('creates the same nullable text column in PostgreSQL', async (ctx) => {
    const availability = await probePostgresAvailability();
    if (!availability.available) {
      standDownPostgresTest('AI thread context-preview PostgreSQL migration', availability.reason);
      ctx.skip();
      return;
    }
    const url = await disposablePostgresUrl('vmr_ai_context_preview_migration');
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
        AND column_name = 'contextPreviewJson'
    `);
    expect(columns).toEqual([
      expect.objectContaining({ column_name: 'contextPreviewJson', data_type: 'text', is_nullable: 'YES', column_default: null }),
    ]);
  }, 300_000);
});
