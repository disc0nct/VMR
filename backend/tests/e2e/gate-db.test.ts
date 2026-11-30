/**
 * The 10/10 gate's PRECONDITION is tested here, against REAL databases and a REAL Prisma
 * client. Nothing is mocked, and nothing is read from a source file.
 *
 * WHY A UNIT TEST AND NOT ONLY A CHILD-PROCESS RUN
 * `tests/e2e-gate-locked.test.ts` proves the whole process contract: a run of the suite against
 * an unusable database fails, and names why. That is the lock, and it is the claim that matters.
 * It is also slow, and it fails as one undifferentiated red blob — so the *reason* the gate now
 * can fire is pinned here, at the level where it can be read, and where each half carries its
 * own control.
 *
 * THE DEFECT BEING PINNED, IN ONE LINE
 * `isDbAvailable()` is a CONNECTIVITY probe, and sqlite CREATES the file it opens, so a
 * connected, empty, completely unmigrated database satisfies it. The gate at
 * `t01-t10.e2e.test.ts` therefore reported its precondition met on a database with no schema.
 *
 * THE SHAPE OF THE EVIDENCE
 * Every negative below is paired with a positive in the SAME `it`, because "the gate refused"
 * and "the harness could not connect" produce the same output otherwise:
 *
 *   1. the run's own PROVISIONED database passes  -> the probe is not always-false;
 *   2. an EMPTY file still answers `SELECT 1`    -> the refusal is about READINESS, not reach;
 *   3. an empty file is refused, naming tables   -> the gate now fires where it used not to;
 *   4. a ONE-TABLE file is refused, naming the
 *      tables still missing and not naming the
 *      one that exists                           -> the check is a set, not a boolean, and a
 *                                                     partial migration cannot slip through.
 *
 * The databases under test are disposable files in a `mkdtemp` directory that this file
 * removes in `afterAll`. The passing case uses the per-run database **derived from the
 * provisioner** (`resolveTestDatabase`/`testDatabaseUrl`) rather than the spelling of a
 * filename, exactly like `tests/destructive-db.ts` — `resolveTestDatabase` also refuses
 * `dev.db`, so this file cannot reach the operator's live database even by accident.
 */
import { describe, it, expect, afterAll } from 'vitest';
import { PrismaClient } from '@prisma/client';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { resolveTestDatabase, testDatabaseUrl } from '../provision-isolated-db.mjs';
import {
  GATE_DB_REFUSED,
  GateDatabaseRefused,
  gateModelNames,
  missingGateTables,
  requireGateDatabase,
} from './gate-db.js';

/** Disposable sqlite files created by this file, removed in `afterAll`. */
const scratch: string[] = [];

function scratchClient(label: string): { client: PrismaClient; url: string } {
  const dir = mkdtempSync(join(tmpdir(), `vm-gate-${label}-`));
  scratch.push(dir);
  // Absolute `file:` URL, because a relative one resolves against the SCHEMA's directory
  // (backend/prisma/) and this file must not put anything in the checkout.
  const url = `file:${join(dir, 'db.sqlite').replace(/\\/g, '/')}`;
  return { client: new PrismaClient({ datasources: { db: { url } } }), url };
}

afterAll(() => {
  for (const dir of scratch) {
    try { rmSync(dir, { recursive: true, force: true }); } catch { /* temp will do */ }
  }
});

describe('the 10/10 gate precondition: reachable is not ready', () => {
  it('POSITIVE CONTROL: the run\'s own provisioned database PASSES — the probe is not always-false', async () => {
    // Without this, every refusal below would be equally consistent with a probe that simply
    // says no to everything, and the whole file would be a tautology.
    const { dbPath, root } = resolveTestDatabase();
    const client = new PrismaClient({ datasources: { db: { url: testDatabaseUrl({ dbPath, root }) } } });
    try {
      const models = gateModelNames();
      expect(models.length, 'the client declared no models, so the probe would be vacuous').toBeGreaterThan(0);
      expect(await missingGateTables(client), `${dbPath} is this run\'s database and must be migrated`).toEqual([]);
      const ready = await requireGateDatabase(client, testDatabaseUrl({ dbPath, root }));
      expect(ready.models).toBe(models.length);
    } finally {
      await client.$disconnect();
    }
  }, 30_000);

  it('an empty sqlite file is CONNECTED and still REFUSED — the case the old gate passed', async () => {
    const { client, url } = scratchClient('empty');

    // POSITIVE CONTROL for the negative. SQLite creates the file on open, so the database is
    // genuinely reachable: this is `isDbAvailable()`'s own answer, obtained the way
    // `isDbAvailable()` obtains it. If this ever stopped succeeding, the refusal below would
    // be measuring "cannot connect", which is a different and much easier claim.
    await expect(client.$queryRaw`SELECT 1`).resolves.toBeTruthy();

    let thrown: unknown;
    try {
      await requireGateDatabase(client, url);
    } catch (e) {
      thrown = e;
    }
    expect(
      thrown,
      'requireGateDatabase() ACCEPTED a connected database with zero tables. That is the exact ' +
        'defect: isDbAvailable() answers true for this file, so the 10/10 gate at ' +
        't01-t10.e2e.test.ts:180 reported its precondition met on a database with no schema.',
    ).toBeInstanceOf(GateDatabaseRefused);
    expect((thrown as GateDatabaseRefused).code).toBe(GATE_DB_REFUSED);
    expect((thrown as GateDatabaseRefused).message).toContain(GATE_DB_REFUSED);

    // And the refusal names WHAT is missing, so the failure is diagnosable from CI output alone.
    const missing = await missingGateTables(client);
    expect(missing).toContain('Tenant');
    expect(missing).toHaveLength(gateModelNames().length);
    expect((thrown as GateDatabaseRefused).missing).toEqual(missing);

    await client.$disconnect();
  }, 30_000);

  it('a PARTIALLY migrated database is refused, and the message names only what is still missing', async () => {
    const { client, url } = scratchClient('partial');
    try {
      // One real table, created by hand. A boolean "is the schema there?" probe is satisfied by
      // this; a set comparison is not, which is the whole point of deriving the required list
      // from the client instead of testing one convenient model.
      await client.$executeRawUnsafe('CREATE TABLE "Tenant" ("id" TEXT PRIMARY KEY)');

      const missing = await missingGateTables(client);
      expect(missing, 'the one table that exists must not be reported missing').not.toContain('Tenant');
      expect(missing, 'everything else is still missing').toContain('Finding');
      expect(missing).toHaveLength(gateModelNames().length - 1);

      let thrown: unknown;
      try {
        await requireGateDatabase(client, url);
      } catch (e) {
        thrown = e;
      }
      expect(thrown, 'a half-migrated database was accepted by the release gate').toBeInstanceOf(GateDatabaseRefused);
      const message = (thrown as GateDatabaseRefused).message;
      expect(message).toContain('Finding');
      const listed = /All missing: ([^.]+)\./.exec(message)?.[1].split(', ');
      expect(listed, 'the refusal must enumerate the missing models').toEqual(missing);
      expect(
        listed,
        'the refusal listed a table that DOES exist, so the message cannot be used to diagnose the run',
      ).not.toContain('Tenant');
    } finally {
      await client.$disconnect();
    }
  }, 30_000);

  it('a non-sqlite DATABASE_URL is REFUSED rather than answered by a guess', async () => {
    // A second, silent answer to "is the database ready" is the defect all over again, so the
    // probe says what it can and cannot do instead of returning a guess.
    const { client } = scratchClient('provider');
    try {
      let thrown: unknown;
      try {
        await requireGateDatabase(client, 'postgresql://user:pw@localhost:5432/vmr');
      } catch (e) {
        thrown = e;
      }
      expect(thrown, 'a postgres URL was silently accepted by a sqlite probe').toBeInstanceOf(GateDatabaseRefused);
      expect((thrown as GateDatabaseRefused).message).toContain('sqlite_master');
    } finally {
      await client.$disconnect();
    }
  }, 30_000);
});
