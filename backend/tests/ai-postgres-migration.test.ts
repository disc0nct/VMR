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
  makeTemporaryRoot,
  postgresAppliedMigrations,
  postgresHasTable,
  postgresQuery,
  probePostgresAvailability,
  releaseAllTemporaryRoots,
  releaseTemporaryRoot,
  runPrisma,
  sql,
  standDownPostgresTest,
  withSqliteClient,
} from './migration-fixtures.js';

const roots: string[] = [];
const SQLITE_MIGRATIONS = join(BACKEND_DIR, 'prisma', 'migrations');
const POSTGRES_MIGRATIONS = join(BACKEND_DIR, 'prisma', 'postgres-migrations');
const AI_MIGRATION_SUFFIXES = [
  'ask_ai',
  'ai_threads',
  'ai_thread_reservations',
  'ai_thread_context_preview',
  'ai_usage_pricing',
] as const;
const AI_TABLES = [
  'AiCredential',
  'AiTenantConfig',
  'AiUsageDaily',
  'AiModelPrice',
  'AiThread',
  'AiThreadMessage',
] as const;

function scratch(label: string): string {
  const root = makeTemporaryRoot(`vmr-ai-${label}-`);
  roots.push(root);
  return join(root, 'ai.db');
}

/**
 * Every AI migration in one tree, in timestamp order. Exactly five pairs exist:
 * the provider fixture cannot silently omit a thread migration, and the twin
 * tree must use the same timestamps.
 */
function aiMigrations(dir: string): string[] {
  const matches = readdirSync(dir)
    .filter((name) => /^\d{14}_(?:ask_ai|ai_threads|ai_thread_reservations|ai_thread_context_preview|ai_usage_pricing)$/.test(name))
    .sort();
  expect(matches, `exactly five AI migrations must exist in ${dir}`).toHaveLength(AI_MIGRATION_SUFFIXES.length);
  expect(matches.map((name) => name.replace(/^\d{14}_/, ''))).toEqual([...AI_MIGRATION_SUFFIXES]);
  for (const name of matches) {
    expect(existsSync(join(dir, name, 'migration.sql')), `${name}/migration.sql must exist`).toBe(true);
  }
  return matches;
}

afterEach(async () => {
  await disconnectAll();
  for (const root of roots.splice(0)) releaseTemporaryRoot(root);
});

afterAll(async () => {
  await dropAllDisposablePostgresDatabases();
  await releaseAllTemporaryRoots();
  await disconnectAll();
});

describe('Ask AI persistence and thread migrations', () => {
  it('validates both provider schemas and ships matching AI migration timestamps', () => {
    expect(runPrisma(['validate', '--schema=prisma/schema.sqlite.prisma'])).toContain('is valid');
    expect(runPrisma(['validate', '--schema=prisma/schema.prisma'], {
      databaseUrl: 'postgresql://fixture:fixture@127.0.0.1:1/fixture',
    })).toContain('is valid');
    expect(aiMigrations(POSTGRES_MIGRATIONS)).toEqual(aiMigrations(SQLITE_MIGRATIONS));
  }, 120_000);

  it('applies the full SQLite history with AI tables, usage counters, thread columns, indexes and cascades', async () => {
    const dbPath = applySqliteHistory(scratch('sqlite'));
    const suffix = randomUUID();
    const tenantId = `ai-tenant-${suffix}`;
    const userId = `ai-user-${suffix}`;
    const threadId = `ai-thread-${suffix}`;
    const messageId = `ai-message-${suffix}`;
    const cascadedThreadId = `ai-thread-cascade-${suffix}`;
    const cascadedMessageId = `ai-message-cascade-${suffix}`;

    await withSqliteClient(dbPath, async (db) => {
      await db.tenant.create({ data: { id: tenantId, name: `AI ${suffix}` } });
      await db.user.create({
        data: { id: userId, tenantId, email: `${userId}@test.local`, passwordHash: 'fixture', role: 'Analyst' },
      });
      const personal = await db.aiCredential.create({
        data: {
          id: `ai-personal-${suffix}`, tenantId, userId, scopeKey: `user:${tenantId}:${userId}`,
          provider: 'openai', model: 'gpt-test', secretEnc: 'v2.test.payload', keyRef: `personal-${suffix}`,
        },
      });
      await db.aiCredential.create({
        data: {
          id: `ai-team-${suffix}`, tenantId, scopeKey: `tenant:${tenantId}`,
          provider: 'ollama', model: 'local-test', secretEnc: null, keyRef: `team-${suffix}`,
        },
      });
      await db.aiTenantConfig.create({ data: { tenantId } });
      const usage = await db.aiUsageDaily.create({
        data: { tenantId, userId, day: '2026-11-27', provider: 'openai', model: 'gpt-test', promptTokens: 3 },
      });
      expect(usage.requests).toBe(0);
      await db.aiModelPrice.create({
        data: {
          tenantId, provider: 'openai', model: 'gpt-test',
          promptRateMicroUsdPerMillion: 3_000_000,
          completionRateMicroUsdPerMillion: 15_000_000,
          updatedBy: userId,
        },
      });
      await expect(db.aiModelPrice.create({
        data: {
          tenantId, provider: 'openai', model: 'gpt-test',
          promptRateMicroUsdPerMillion: 1,
          completionRateMicroUsdPerMillion: 1,
        },
      })).rejects.toMatchObject({ code: 'P2002' });

      const config = await db.aiTenantConfig.findUniqueOrThrow({ where: { tenantId } });
      expect(config).toMatchObject({
        assistantEnabled: true, contextEnabled: true, navigationHelpEnabled: true,
        remediationGuidanceEnabled: true, actionChipsEnabled: true, historyEnabled: false,
        contextPolicy: 'metadata_only', monthlyTokenCap: null,
      });
      await expect(db.aiCredential.create({
        data: {
          tenantId, userId, scopeKey: personal.scopeKey, provider: 'openai', model: 'duplicate', keyRef: randomUUID(),
        },
      })).rejects.toMatchObject({ code: 'P2002' });
      await expect(db.aiCredential.create({
        data: {
          tenantId, userId, scopeKey: `user:${tenantId}:other`, provider: 'openai', model: 'duplicate', keyRef: personal.keyRef,
        },
      })).rejects.toMatchObject({ code: 'P2002' });

      await db.aiThread.create({
        data: {
          id: threadId, tenantId, userId, titleEnc: 'v2.thread.title',
          messages: {
            create: {
              id: messageId, role: 'assistant', textEnc: 'v2.thread.message',
              reservedAt: new Date('2026-11-29T00:00:00.000Z'),
              expiresAt: new Date('2026-11-29T00:10:00.000Z'),
              contextPreviewJson: JSON.stringify({ fields: ['cveId'] }),
            },
          },
        },
      });
      const threadMessage = await db.aiThreadMessage.findUniqueOrThrow({ where: { id: messageId } });
      expect(threadMessage).toMatchObject({ threadId, contextPreviewJson: JSON.stringify({ fields: ['cveId'] }) });
      expect(threadMessage.reservedAt).toEqual(new Date('2026-11-29T00:00:00.000Z'));
      expect(threadMessage.expiresAt).toEqual(new Date('2026-11-29T00:10:00.000Z'));
      await expect(db.aiThread.create({
        data: { id: threadId, tenantId, userId, titleEnc: 'v2.duplicate.title' },
      })).rejects.toMatchObject({ code: 'P2002' });
      await expect(db.aiThreadMessage.create({
        data: { id: messageId, threadId, role: 'user', textEnc: 'v2.duplicate.message' },
      })).rejects.toMatchObject({ code: 'P2002' });

      await db.aiThread.delete({ where: { id: threadId } });
      expect(await db.aiThreadMessage.findUnique({ where: { id: messageId } })).toBeNull();

      await db.aiThread.create({
        data: {
          id: cascadedThreadId, tenantId, userId, titleEnc: 'v2.cascade.title',
          messages: { create: { id: cascadedMessageId, role: 'user', textEnc: 'v2.cascade.message' } },
        },
      });
      await db.user.delete({ where: { id: userId } });
      expect(await db.aiCredential.findUnique({ where: { id: personal.id } })).toBeNull();
      expect(await db.aiUsageDaily.count({ where: { tenantId, userId } })).toBe(0);
      expect(await db.aiThread.count({ where: { tenantId } })).toBe(0);
      expect(await db.aiThreadMessage.count({ where: { threadId: cascadedThreadId } })).toBe(0);
      expect(await db.aiCredential.count({ where: { tenantId } })).toBe(1);
      expect(await db.aiModelPrice.count({ where: { tenantId } })).toBe(1);
      await db.tenant.delete({ where: { id: tenantId } });
      expect(await db.aiCredential.count({ where: { tenantId } })).toBe(0);
      expect(await db.aiTenantConfig.count({ where: { tenantId } })).toBe(0);
      expect(await db.aiModelPrice.count({ where: { tenantId } })).toBe(0);
    });

    const indexes = await sql(dbPath, `PRAGMA index_list('AiCredential')`) as Array<{ name: string }>;
    expect(indexes.map((row) => row.name)).toEqual(expect.arrayContaining([
      'AiCredential_scopeKey_key', 'AiCredential_keyRef_key',
      'AiCredential_tenantId_userId_idx', 'AiCredential_tenantId_enabled_idx',
    ]));
    for (const [table, expected] of [
      ['AiThread', ['AiThread_tenantId_userId_updatedAt_idx']],
      ['AiThreadMessage', ['AiThreadMessage_threadId_createdAt_idx', 'AiThreadMessage_expiresAt_idx']],
      ['AiModelPrice', ['AiModelPrice_tenantId_idx']],
    ] as const) {
      const threadIndexes = await sql(dbPath, `PRAGMA index_list('${table}')`) as Array<{ name: string }>;
      expect(threadIndexes.map((row) => row.name)).toEqual(expect.arrayContaining([...expected]));
    }
    const threadTableColumns = await sql(dbPath, `PRAGMA table_info('AiThread')`) as Array<{ name: string }>;
    expect(threadTableColumns.map((column) => column.name)).toEqual(expect.arrayContaining([
      'id', 'tenantId', 'userId', 'titleEnc', 'createdAt', 'updatedAt',
    ]));
    const usageColumns = (await sql(dbPath, `PRAGMA table_info('AiUsageDaily')`) as Array<{
      name: string; type: string; notnull: bigint; dflt_value: unknown;
    }>).map((column) => ({ ...column, notnull: Number(column.notnull) }));
    expect(usageColumns.find((column) => column.name === 'requests')).toMatchObject({
      name: 'requests', type: 'INTEGER', notnull: 1,
    });
    const priceColumns = await sql(dbPath, `PRAGMA table_info('AiModelPrice')`) as Array<{ name: string; type: string }>;
    expect(priceColumns.map((column) => column.name)).toEqual([
      'tenantId', 'provider', 'model', 'promptRateMicroUsdPerMillion',
      'completionRateMicroUsdPerMillion', 'updatedAt', 'updatedBy',
    ]);

    const relations: string[] = [];
    for (const table of AI_TABLES) {
      const foreignKeys = await sql(dbPath, `PRAGMA foreign_key_list('${table}')`) as Array<{ table: string; on_delete: string }>;
      for (const foreignKey of foreignKeys) {
        relations.push(`${table}->${foreignKey.table}`);
        expect(foreignKey.on_delete, `${table}->${foreignKey.table}`).toBe('CASCADE');
      }
    }
    expect(relations.sort()).toEqual([
      'AiCredential->Tenant', 'AiCredential->User',
      'AiTenantConfig->Tenant',
      'AiUsageDaily->Tenant', 'AiUsageDaily->User',
      'AiModelPrice->Tenant',
      'AiThread->Tenant', 'AiThread->User',
      'AiThreadMessage->AiThread',
    ].sort());

    const configColumns = (await sql(dbPath, `PRAGMA table_info('AiTenantConfig')`) as Array<{
      name: string; type: string; notnull: bigint; dflt_value: unknown;
    }>).map((column) => ({ ...column, notnull: Number(column.notnull) }));
    expect(configColumns.find((column) => column.name === 'historyEnabled')).toMatchObject({
      name: 'historyEnabled', type: 'BOOLEAN', notnull: 1,
    });
    const threadColumns = (await sql(dbPath, `PRAGMA table_info('AiThreadMessage')`) as Array<{
      name: string; type: string; notnull: bigint; dflt_value: unknown;
    }>).map((column) => ({ ...column, notnull: Number(column.notnull) }));
    expect(threadColumns).toEqual(expect.arrayContaining([
      expect.objectContaining({ name: 'reservedAt', type: 'DATETIME', notnull: 0, dflt_value: null }),
      expect.objectContaining({ name: 'expiresAt', type: 'DATETIME', notnull: 0, dflt_value: null }),
      expect.objectContaining({ name: 'contextPreviewJson', type: 'TEXT', notnull: 0, dflt_value: null }),
    ]));
    for (const table of AI_TABLES) {
      const columns = await sql(dbPath, `PRAGMA table_info('${table}')`) as Array<{ type: string }>;
      expect(columns.length, `${table} must exist`).toBeGreaterThan(0);
      expect(columns.every((column) => !/JSON/i.test(column.type)), `${table} must not use a JSON column`).toBe(true);
    }
  }, 120_000);

  it('creates the full PostgreSQL AI schema in a disposable database with pricing, counters, indexes and cascades', async (ctx) => {
    const availability = await probePostgresAvailability();
    if (!availability.available) {
      standDownPostgresTest('Ask AI persistence, threads and pricing PostgreSQL migration', availability.reason);
      ctx.skip();
      return;
    }

    const url = await disposablePostgresUrl('vmr_ai_migration');
    const migrations = aiMigrations(POSTGRES_MIGRATIONS);
    const result = await migratePostgres({
      databaseUrl: url,
      dir: POSTGRES_MIGRATIONS,
      baseline: join(POSTGRES_MIGRATIONS, '20260924000000_baseline', 'migration.sql'),
    });
    expect(result.applied).toEqual(expect.arrayContaining(migrations));
    expect(await postgresAppliedMigrations(url)).toEqual(expect.arrayContaining(migrations));
    for (const table of AI_TABLES) {
      expect(await postgresHasTable(url, table), `${table} must exist`).toBe(true);
    }

    const indexes = await postgresQuery(url, `
      SELECT indexname FROM pg_indexes WHERE schemaname = current_schema()
        AND tablename = ANY($1::text[])
    `, [AI_TABLES]);
    expect(indexes.map((row) => String(row.indexname))).toEqual(expect.arrayContaining([
      'AiCredential_pkey', 'AiCredential_scopeKey_key', 'AiCredential_keyRef_key',
      'AiCredential_tenantId_userId_idx', 'AiCredential_tenantId_enabled_idx',
      'AiTenantConfig_pkey', 'AiUsageDaily_pkey', 'AiUsageDaily_tenantId_day_idx',
      'AiModelPrice_pkey', 'AiModelPrice_tenantId_idx',
      'AiThread_pkey', 'AiThread_tenantId_userId_updatedAt_idx',
      'AiThreadMessage_pkey', 'AiThreadMessage_threadId_createdAt_idx', 'AiThreadMessage_expiresAt_idx',
    ]));

    const foreignKeys = await postgresQuery(url, `
      SELECT con.conname, parent.relname AS child, referenced.relname AS parent, con.confdeltype
      FROM pg_constraint con
      JOIN pg_class parent ON parent.oid = con.conrelid
      JOIN pg_class referenced ON referenced.oid = con.confrelid
      WHERE con.contype = 'f' AND parent.relname = ANY($1::text[])
    `, [AI_TABLES]);
    expect(foreignKeys).toHaveLength(9);
    expect(foreignKeys.every((row) => row.confdeltype === 'c')).toBe(true);
    expect(foreignKeys.map((row) => `${String(row.child)}.${String(row.conname)}->${String(row.parent)}`).sort()).toEqual([
      'AiCredential.AiCredential_tenantId_fkey->Tenant',
      'AiCredential.AiCredential_userId_fkey->User',
      'AiTenantConfig.AiTenantConfig_tenantId_fkey->Tenant',
      'AiUsageDaily.AiUsageDaily_tenantId_fkey->Tenant',
      'AiUsageDaily.AiUsageDaily_userId_fkey->User',
      'AiModelPrice.AiModelPrice_tenantId_fkey->Tenant',
      'AiThread.AiThread_tenantId_fkey->Tenant',
      'AiThread.AiThread_userId_fkey->User',
      'AiThreadMessage.AiThreadMessage_threadId_fkey->AiThread',
    ].sort());

    const suffix = randomUUID();
    const tenantId = `pg-ai-tenant-${suffix}`;
    const userId = `pg-ai-user-${suffix}`;
    const threadId = `pg-ai-thread-${suffix}`;
    const messageId = `pg-ai-message-${suffix}`;
    const cascadedThreadId = `pg-ai-thread-cascade-${suffix}`;
    const cascadedMessageId = `pg-ai-message-cascade-${suffix}`;
    await postgresQuery(url, `INSERT INTO "Tenant" ("id","name","createdAt") VALUES ($1,$2,CURRENT_TIMESTAMP)`, [tenantId, `PG AI ${suffix}`]);
    await postgresQuery(url, `INSERT INTO "User" ("id","tenantId","email","passwordHash","role","sessionVersion","enabled","createdAt") VALUES ($1,$2,$3,'fixture','Analyst',1,true,CURRENT_TIMESTAMP)`, [userId, tenantId, `${userId}@test.local`]);
    await postgresQuery(url, `INSERT INTO "AiCredential" ("id","tenantId","userId","scopeKey","provider","model","keyRef","enabled","createdAt","updatedAt") VALUES ($1,$2,$3,$4,'openai','gpt-test',$5,true,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`, [`credential-${suffix}`, tenantId, userId, `user:${tenantId}:${userId}`, `key-${suffix}`]);
    await postgresQuery(url, `INSERT INTO "AiTenantConfig" ("tenantId","updatedAt") VALUES ($1,CURRENT_TIMESTAMP)`, [tenantId]);
    await postgresQuery(url, `INSERT INTO "AiUsageDaily" ("tenantId","userId","day","provider","model","promptTokens","completionTokens","requests","estimated") VALUES ($1,$2,'2026-11-27','openai','gpt-test',1,1,1,false)`, [tenantId, userId]);
    await postgresQuery(url, `INSERT INTO "AiModelPrice" ("tenantId","provider","model","promptRateMicroUsdPerMillion","completionRateMicroUsdPerMillion","updatedAt","updatedBy") VALUES ($1,'openai','gpt-test',3000000,15000000,CURRENT_TIMESTAMP,$2)`, [tenantId, userId]);
    const usage = await postgresQuery(url, `SELECT "requests" FROM "AiUsageDaily" WHERE "tenantId"=$1`, [tenantId]);
    expect(usage).toEqual([{ requests: 1 }]);
    const price = await postgresQuery(url, `SELECT * FROM "AiModelPrice" WHERE "tenantId"=$1`, [tenantId]);
    expect(price[0]).toMatchObject({
      provider: 'openai', model: 'gpt-test',
      promptRateMicroUsdPerMillion: 3_000_000,
      completionRateMicroUsdPerMillion: 15_000_000,
      updatedBy: userId,
    });
    await expect(postgresQuery(url, `INSERT INTO "AiModelPrice" ("tenantId","provider","model","promptRateMicroUsdPerMillion","completionRateMicroUsdPerMillion","updatedAt") VALUES ($1,'openai','gpt-test',1,1,CURRENT_TIMESTAMP)`, [tenantId]))
      .rejects.toMatchObject({ code: '23505' });

    const config = await postgresQuery(url, `SELECT * FROM "AiTenantConfig" WHERE "tenantId"=$1`, [tenantId]);
    expect(config[0]).toMatchObject({
      assistantEnabled: true, contextEnabled: true, navigationHelpEnabled: true,
      remediationGuidanceEnabled: true, actionChipsEnabled: true, historyEnabled: false,
      contextPolicy: 'metadata_only', monthlyTokenCap: null,
    });
    const configColumns = await postgresQuery(url, `
      SELECT column_name, data_type, is_nullable, column_default
      FROM information_schema.columns
      WHERE table_schema = current_schema() AND table_name = 'AiTenantConfig' AND column_name = 'historyEnabled'
    `);
    expect(configColumns).toEqual([{
      column_name: 'historyEnabled', data_type: 'boolean', is_nullable: 'NO',
      column_default: expect.stringMatching(/^false(?:\(\))?(?:::boolean)?$/),
    }]);

    const threadTableColumns = await postgresQuery(url, `
      SELECT column_name, data_type, is_nullable
      FROM information_schema.columns
      WHERE table_schema = current_schema() AND table_name = 'AiThread'
      ORDER BY ordinal_position
    `);
    expect(threadTableColumns).toEqual([
      { column_name: 'id', data_type: 'text', is_nullable: 'NO' },
      { column_name: 'tenantId', data_type: 'text', is_nullable: 'NO' },
      { column_name: 'userId', data_type: 'text', is_nullable: 'NO' },
      { column_name: 'titleEnc', data_type: 'text', is_nullable: 'NO' },
      { column_name: 'createdAt', data_type: 'timestamp without time zone', is_nullable: 'NO' },
      { column_name: 'updatedAt', data_type: 'timestamp without time zone', is_nullable: 'NO' },
    ]);

    const threadColumns = await postgresQuery(url, `
      SELECT column_name, data_type, is_nullable, column_default
      FROM information_schema.columns
      WHERE table_schema = current_schema() AND table_name = 'AiThreadMessage'
        AND column_name IN ('reservedAt','expiresAt','contextPreviewJson')
      ORDER BY column_name
    `);
    expect(threadColumns).toEqual([
      { column_name: 'contextPreviewJson', data_type: 'text', is_nullable: 'YES', column_default: null },
      { column_name: 'expiresAt', data_type: 'timestamp without time zone', is_nullable: 'YES', column_default: null },
      { column_name: 'reservedAt', data_type: 'timestamp without time zone', is_nullable: 'YES', column_default: null },
    ]);

    const usageRequestColumns = await postgresQuery(url, `
      SELECT column_name, data_type, is_nullable, column_default
      FROM information_schema.columns
      WHERE table_schema = current_schema() AND table_name = 'AiUsageDaily' AND column_name = 'requests'
    `);
    expect(usageRequestColumns).toEqual([{
      column_name: 'requests', data_type: 'integer', is_nullable: 'NO',
      column_default: expect.stringMatching(/^0(?:::integer)?$/),
    }]);
    const priceColumns = await postgresQuery(url, `
      SELECT column_name, data_type, is_nullable
      FROM information_schema.columns
      WHERE table_schema = current_schema() AND table_name = 'AiModelPrice'
      ORDER BY ordinal_position
    `);
    expect(priceColumns.map((row) => row.column_name)).toEqual([
      'tenantId', 'provider', 'model', 'promptRateMicroUsdPerMillion',
      'completionRateMicroUsdPerMillion', 'updatedAt', 'updatedBy',
    ]);
    expect(priceColumns.filter((row) => String(row.column_name).endsWith('RateMicroUsdPerMillion'))
      .every((row) => row.data_type === 'integer' && row.is_nullable === 'NO')).toBe(true);

    await expect(postgresQuery(url, `INSERT INTO "AiCredential" ("id","tenantId","userId","scopeKey","provider","model","keyRef","enabled","createdAt","updatedAt") VALUES ($1,$2,$3,$4,'openai','duplicate',$5,true,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`, [`duplicate-${suffix}`, tenantId, userId, `user:${tenantId}:${userId}`, `duplicate-key-${suffix}`]))
      .rejects.toMatchObject({ code: '23505' });

    await postgresQuery(url, `INSERT INTO "AiThread" ("id","tenantId","userId","titleEnc","createdAt","updatedAt") VALUES ($1,$2,$3,'v2.pg.thread',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`, [threadId, tenantId, userId]);
    await postgresQuery(url, `INSERT INTO "AiThreadMessage" ("id","threadId","role","textEnc","reservedAt","expiresAt","contextPreviewJson","createdAt") VALUES ($1,$2,'assistant','v2.pg.message',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP + INTERVAL '10 minutes',$3,CURRENT_TIMESTAMP)`, [messageId, threadId, JSON.stringify({ fields: ['cveId'] })]);
    const threadMessage = await postgresQuery(url, `SELECT "threadId","reservedAt","expiresAt","contextPreviewJson" FROM "AiThreadMessage" WHERE "id"=$1`, [messageId]);
    expect(threadMessage[0]).toMatchObject({
      threadId,
      contextPreviewJson: JSON.stringify({ fields: ['cveId'] }),
    });
    expect(threadMessage[0].reservedAt).toBeInstanceOf(Date);
    expect(threadMessage[0].expiresAt).toBeInstanceOf(Date);
    await expect(postgresQuery(url, `INSERT INTO "AiThread" ("id","tenantId","userId","titleEnc","createdAt","updatedAt") VALUES ($1,$2,$3,'v2.pg.duplicate',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`, [threadId, tenantId, userId]))
      .rejects.toMatchObject({ code: '23505' });
    await expect(postgresQuery(url, `INSERT INTO "AiThreadMessage" ("id","threadId","role","textEnc","createdAt") VALUES ($1,$2,'user','v2.pg.duplicate',CURRENT_TIMESTAMP)`, [messageId, threadId]))
      .rejects.toMatchObject({ code: '23505' });
    await expect(postgresQuery(url, `INSERT INTO "AiThreadMessage" ("id","threadId","role","textEnc","createdAt") VALUES ($1,$2,'user','v2.pg.orphan',CURRENT_TIMESTAMP)`, [`orphan-${suffix}`, `missing-thread-${suffix}`]))
      .rejects.toMatchObject({ code: '23503' });

    await postgresQuery(url, `DELETE FROM "AiThread" WHERE "id"=$1`, [threadId]);
    expect(await postgresQuery(url, `SELECT COUNT(*)::int AS n FROM "AiThreadMessage" WHERE "threadId"=$1`, [threadId])).toEqual([{ n: 0 }]);

    await postgresQuery(url, `INSERT INTO "AiThread" ("id","tenantId","userId","titleEnc","createdAt","updatedAt") VALUES ($1,$2,$3,'v2.pg.cascade',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`, [cascadedThreadId, tenantId, userId]);
    await postgresQuery(url, `INSERT INTO "AiThreadMessage" ("id","threadId","role","textEnc","createdAt") VALUES ($1,$2,'user','v2.pg.cascade.message',CURRENT_TIMESTAMP)`, [cascadedMessageId, cascadedThreadId]);
    await postgresQuery(url, `DELETE FROM "User" WHERE "id"=$1`, [userId]);
    expect(await postgresQuery(url, `SELECT COUNT(*)::int AS n FROM "AiCredential" WHERE "tenantId"=$1`, [tenantId])).toEqual([{ n: 0 }]);
    expect(await postgresQuery(url, `SELECT COUNT(*)::int AS n FROM "AiUsageDaily" WHERE "tenantId"=$1`, [tenantId])).toEqual([{ n: 0 }]);
    expect(await postgresQuery(url, `SELECT COUNT(*)::int AS n FROM "AiThread" WHERE "tenantId"=$1`, [tenantId])).toEqual([{ n: 0 }]);
    expect(await postgresQuery(url, `SELECT COUNT(*)::int AS n FROM "AiThreadMessage" WHERE "threadId"=$1`, [cascadedThreadId])).toEqual([{ n: 0 }]);
    expect(await postgresQuery(url, `SELECT COUNT(*)::int AS n FROM "AiTenantConfig" WHERE "tenantId"=$1`, [tenantId])).toEqual([{ n: 1 }]);
    expect(await postgresQuery(url, `SELECT COUNT(*)::int AS n FROM "AiModelPrice" WHERE "tenantId"=$1`, [tenantId])).toEqual([{ n: 1 }]);
    await postgresQuery(url, `DELETE FROM "Tenant" WHERE "id"=$1`, [tenantId]);
    expect(await postgresQuery(url, `SELECT COUNT(*)::int AS n FROM "AiTenantConfig" WHERE "tenantId"=$1`, [tenantId])).toEqual([{ n: 0 }]);
    expect(await postgresQuery(url, `SELECT COUNT(*)::int AS n FROM "AiModelPrice" WHERE "tenantId"=$1`, [tenantId])).toEqual([{ n: 0 }]);
  }, 300_000);
});
