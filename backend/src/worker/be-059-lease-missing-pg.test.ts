/**
 * BE-059 wave-10, item 3: `leaseMissing` had never run on PostgreSQL.
 *
 * WHAT THIS IS, PRECISELY, AND WHAT IT IS NOT.
 *
 * `leaseMissing` exists for one row shape and no other:
 * `{ state: 'running', leaseExpiresAt: null }` - a run with no lease at all,
 * which the reclaim predicate `{ state: 'running', leaseExpiresAt: { lt: cutoff } }`
 * cannot match, because a comparison against NULL is never true in either
 * provider. It is the only counter in the sweeper that reports a row the sweeper
 * provably CANNOT act on, and the sweeper's own header says a zero that is never
 * printed cannot be told apart from a query that did not run.
 *
 * Until this case, all four of the sweeper's queries were exercised on SQLite
 * only, in a repository that ships a PostgreSQL twin and runs its Docker deploy
 * on it. So `IS NULL` and the `lt`/`gte`/`lte` range bounds - the constructs most
 * likely to compile or compare differently across the two providers - had never
 * executed on the dialect an operator actually deploys.
 *
 * THIS IS A COVERAGE GAP AND NOT A BEHAVIOURAL ONE. MEASURED 2026-09-29 by
 * extracting the `model OperationRun` block from both schemas and stripping
 * `//` comments: the two are IDENTICAL, 21 declaration lines each, same columns,
 * same types, same nullability, same three indexes including
 * `@@index([state, leaseExpiresAt])` that the reclaim predicate rides. So the
 * queries cannot DISAGREE between the providers - they have simply never been
 * RUN on the other one, which is a different and smaller claim than "they are
 * wrong". The distinction matters because it decides what could still be found:
 * not a mismatch, but a statement that one provider accepts and the other does
 * not, or accepts with different NULL semantics. That is only answerable by
 * executing it, which is what the first describe block does.
 *
 * THE POSTGRESQL DEPENDENCY, AND WHAT HAPPENS WITHOUT ONE. The PostgreSQL half
 * goes through the SHIPPED seam - `probePostgresAvailability`,
 * `standDownPostgresTest`, `disposablePostgresUrl` from
 * `backend/tests/migration-fixtures.ts` - not a hand-rolled probe. It PROBES
 * rather than assumes, it creates and drops its OWN disposable database, and it
 * stands down LOUDLY: the stand-down is recorded, printed as a block that says
 * THIS IS NOT A PASS, reported as skipped by the runner, and it THROWS in any
 * environment that declared a PostgreSQL mandatory (`CI`, or
 * `VMR_REQUIRE_POSTGRES=1`). The `backend` job in `.github/workflows/ci.yml`
 * sets `VMR_TEST_POSTGRES_URL` from a `postgres:16-alpine` service, so the half
 * runs there.
 *
 * MEASURED 2026-12-05, AND HOW TO RE-READ IT. The PostgreSQL half now runs the
 * REAL sweeper against a disposable PostgreSQL 16.16 (server_version_num=160016)
 * with a temporary PostgreSQL client generated under an ignored `node_modules`
 * directory and passed through the sweeper's `db` injection seam. That run passed
 * 4/4 in this file; the full `npm run test:pg` gate passed 73/73 with the report
 * verifier accepting Vitest's Windows forward-slash paths. Without a server the
 * half still stands down LOUDLY (recorded, printed as THIS IS NOT A PASS, counted
 * as skipped, and a hard failure under `CI`/`VMR_REQUIRE_POSTGRES=1`), so a green
 * run of this file on a machine with no PostgreSQL still says nothing about the
 * PostgreSQL half. The second describe block pins the four-way accounting on the
 * dialect such a lane CAN execute, using the same fixture shape and the same
 * expected numbers the PostgreSQL half asserts.
 */
import { describe, it, expect, afterAll, vi } from 'vitest';
import { randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { prisma } from '../lib/prisma.js';
import { getRun } from '../lib/operation-run.js';
import { requireDb } from '../../tests/require-db.js';
import {
  disposablePostgresUrl,
  dropAllDisposablePostgresDatabases,
  probePostgresAvailability,
  standDownPostgresTest,
} from '../../tests/migration-fixtures.js';
import { migratePostgres } from '../../scripts/migrate-postgres.js';
import { abandonedRunsOutcomeLine, sweepAbandonedRuns } from './abandoned-runs-sweep.js';

// From import.meta.url, never process.cwd(): the root and per-workspace vitest
// configs both collect this file, and a cwd-derived path has two answers for one
// file.
const here = path.dirname(fileURLToPath(import.meta.url));
const backendDir = path.resolve(here, '..', '..');
const repoRoot = path.resolve(backendDir, '..');

afterAll(async () => {
  await dropAllDisposablePostgresDatabases().catch(() => undefined);
});

/**
 * THE FIXTURE, AND THE FOUR NUMBERS BOTH HALVES ASSERT.
 *
 * Four rows, one per counter, so every counter is pinned to its OWN shape and no
 * two can be satisfied by the same row:
 *
 *   dead     running, lease expired 2 h ago      -> `abandoned`   (reclaimed)
 *   inGrace  running, lease expired 1 min ago    -> `deferredInGrace` (a HOLD)
 *   live     running, lease 10 min in the future -> nothing        (left alone)
 *   noLease  running, lease NULL                 -> `leaseMissing` ONLY
 *
 * `noLease` is the row this whole file is about: the reclaim predicate's `lt`
 * cannot match NULL, so it is counted and NOT touched.
 */
const FIXTURE = {
  dead: { leaseAgeMs: 2 * 60 * 60_000 },
  inGrace: { leaseAgeMs: 60_000 },
  live: { leaseAgeMs: -10 * 60_000 },
  noLease: { leaseAgeMs: null },
} as const;

async function plantFourRows(at: number, prefix: string): Promise<Record<keyof typeof FIXTURE, string>> {
  const ids = {} as Record<keyof typeof FIXTURE, string>;
  for (const [key, shape] of Object.entries(FIXTURE) as Array<[keyof typeof FIXTURE, { leaseAgeMs: number | null }]>) {
    const id = `${prefix}_${key}:${randomUUID().replace(/-/g, '').slice(0, 12)}`;
    ids[key] = id;
    await prisma.operationRun.create({
      data: {
        id,
        kind: 'inventory_ingest',
        targetId: `${prefix}_dev_${key}`,
        tenantId: null,
        state: 'running',
        attempt: 1,
        owner: `${prefix}-dead-process`,
        leaseExpiresAt: shape.leaseAgeMs == null ? null : new Date(at - shape.leaseAgeMs),
        startedAt: new Date(at - (shape.leaseAgeMs ?? 0) - 60_000),
      } as any,
    });
  }
  return ids;
}

async function dropRows(ids: string[]): Promise<void> {
  for (const id of ids) {
    await prisma.operationRun.deleteMany({ where: { id } }).catch(() => {});
  }
}

describe('BE-059 w10: the four counters account for their own row shapes, on the dialect that ran', () => {
  // THIS IS THE EXECUTABLE HALF, and it is the positive control for the
  // PostgreSQL half below. It asserts the same four numbers from the same fixture,
  // and it tightens what the existing `leaseMissing` case leaves open: that case
  // proves `leaseMissing >= 1` and that the NULL-lease row survives, but it does
  // NOT prove the other three counters EXCLUDE that row - which is precisely the
  // claim a provider that mishandles NULL would break.
  it('a NULL-lease run is counted by `leaseMissing` and by nothing else', async () => {
    await requireDb('w10/lease-missing-accounting');

    const at = Date.now();
    const ids = await plantFourRows(at, 'w10acct');
    try {
      // POSITIVE CONTROL, before any counter is read: the fixture exists, all
      // four read as work in progress, and the NULL one really has no lease.
      // Without it, "leaseMissing: 0" and "leaseMissing: 1" are both satisfied by
      // a table the sweep never looked at.
      for (const [key, id] of Object.entries(ids) as Array<[string, string]>) {
        const row: any = await getRun(id);
        expect(row, `fixture ${key} was never written`).toBeTruthy();
        expect(row.state, `fixture ${key} was not in the crashed state`).toBe('running');
        if (key === 'noLease') {
          expect(row.leaseExpiresAt, 'the no-lease fixture HAS a lease, so the case is not the case').toBeNull();
        } else {
          expect(row.leaseExpiresAt, `fixture ${key} has no lease either, so every row is testing the same thing`).toBeTruthy();
        }
      }

      const out = await sweepAbandonedRuns(at);
      expect(out.status, `the sweep did not run: ${out.error ?? ''}`).toBe('ran');

      // ONE ROW PER COUNTER. Each is asserted to be present AND to be the only
      // thing that can explain it, which is the part the existing case omits.
      expect(out.abandoned, 'the sweep reclaimed nothing, so the exclusion assertions below prove nothing').toBeGreaterThanOrEqual(1);
      expect(out.abandonedIds, 'the past-lease run was not reclaimed').toContain(ids.dead);
      expect(out.abandonedIds, 'the in-grace run was reclaimed instead of being held').not.toContain(ids.inGrace);
      expect(out.abandonedIds, 'the live-lease run was reclaimed out from under its owner').not.toContain(ids.live);
      expect(out.abandonedIds, 'the NULL-lease run was reclaimed, and no predicate can match NULL').not.toContain(ids.noLease);

      // AN EXACT COUNT, AND THAT IS THE POINT OF THIS CASE. `leaseMissing >= 1`
      // is satisfied by `{ state: 'running' }` with the NULL filter deleted -
      // MEASURED 2026-09-29: that revert leaves the whole suite green, because
      // the existing `leaseMissing` case plants only a reclaimable row and a
      // NULL-lease row, and after the reclaim the FIRST is no longer `running`,
      // so both queries answer 1. A counter that reported every hold as an
      // invisible row would read as a healthy pass.
      //
      // This fixture has the rows the loose form cannot distinguish: `inGrace`
      // and `live` are still `running` WITH a lease when the count runs, so the
      // correct query answers 1 and the loose one answers 3. The four-row
      // fixture is not decoration; it is what makes the filter observable.
      expect(out.leaseMissing, 'the NULL filter is not being applied - this counter is reporting lease-bearing runs too').toBe(1);
      expect(out.deferredInGrace, 'the in-grace run was held with no count').toBeGreaterThanOrEqual(1);

      // AND THE ROW OUTCOMES, read back from the database rather than from the
      // counters: a counter can be right about a row the writer still touched.
      expect((await getRun(ids.dead)).state).toBe('abandoned');
      expect((await getRun(ids.inGrace)).state, 'an in-grace run was reclaimed').toBe('running');
      expect((await getRun(ids.live)).state, 'a run with a LIVE lease was reclaimed').toBe('running');
      expect((await getRun(ids.noLease)).state, 'a run with NO lease was reclaimed on no evidence').toBe('running');

      // The line an operator reads names the invisible class, so a non-zero
      // `leaseMissing` is not a counter only a test can see.
      const line = abandonedRunsOutcomeLine(out);
      expect(line, 'a sweep that found an invisible row printed nothing').toBeTruthy();
      expect(line).toContain('leaseMissing=');
    } finally {
      await dropRows(Object.values(ids));
    }
  // MEASUREMENT 2026-09-29: 63 ms - one pass and five read-backs against the
  // provisioned per-run SQLite file. 30 s is a >400x margin; declared because the
  // bare 5 s default is a fifteenth of this and a loaded lane flake on it would
  // be indistinguishable from a real failure.
  }, 30_000);
});

describe('BE-059 w10: the sweep uses its injected operation-run store', () => {
  it('accounts for and mutates the injected rows instead of the module-level SQLite client', async () => {
    const at = Date.now();
    const rows = [
      { id: 'injected-dead', kind: 'inventory_ingest', targetId: 'dead', tenantId: null, owner: 'dead', attempt: 1, startedAt: new Date(at - 3_600_000), leaseExpiresAt: new Date(at - 2 * 3_600_000), state: 'running' },
      { id: 'injected-grace', kind: 'inventory_ingest', targetId: 'grace', tenantId: null, owner: 'grace', attempt: 1, startedAt: new Date(at - 120_000), leaseExpiresAt: new Date(at - 60_000), state: 'running' },
      { id: 'injected-live', kind: 'inventory_ingest', targetId: 'live', tenantId: null, owner: 'live', attempt: 1, startedAt: new Date(at - 60_000), leaseExpiresAt: new Date(at + 600_000), state: 'running' },
      { id: 'injected-none', kind: 'inventory_ingest', targetId: 'none', tenantId: null, owner: 'none', attempt: 1, startedAt: new Date(at - 60_000), leaseExpiresAt: null, state: 'running' },
    ];
    const db = {
      operationRun: {
        findMany: async ({ where, take }: any) => rows.filter((row) => {
          if (where.id?.in) return where.id.in.includes(row.id) && row.state === where.state;
          return row.state === where.state && row.leaseExpiresAt && row.leaseExpiresAt < where.leaseExpiresAt.lt;
        }).slice(0, take),
        count: async ({ where }: any) => rows.filter((row) => {
          if (row.state !== where.state) return false;
          // The sweep passes `leaseExpiresAt: null` for the invisible-row
          // counter; the in-grace counter passes `{ gte, lte }`. Both shapes
          // are real, and treating the first as an object threw
          // "Cannot convert undefined or null to object".
          if (where.leaseExpiresAt === null) return row.leaseExpiresAt === null;
          return row.leaseExpiresAt !== null && row.leaseExpiresAt >= where.leaseExpiresAt.gte && row.leaseExpiresAt <= where.leaseExpiresAt.lte;
        }).length,
        updateMany: async ({ where, data }: any) => {
          const matched = rows.filter((row) => row.state === where.state && row.leaseExpiresAt && row.leaseExpiresAt < where.leaseExpiresAt.lt);
          for (const row of matched) row.state = data.state;
          return { count: matched.length };
        },
      },
    };

    const out = await sweepAbandonedRuns(at, { db: db as any, auditBudgetMs: 0 });
    expect(out.status, out.error).toBe('ran');
    expect(out.abandoned).toBe(1);
    expect(out.leaseMissing).toBe(1);
    expect(out.deferredInGrace).toBe(1);
    expect(rows.find((row) => row.id === 'injected-dead')?.state).toBe('abandoned');
    expect(rows.find((row) => row.id === 'injected-grace')?.state).toBe('running');
    expect(rows.find((row) => row.id === 'injected-live')?.state).toBe('running');
    expect(rows.find((row) => row.id === 'injected-none')?.state).toBe('running');
    expect(await prisma.operationRun.findUnique({ where: { id: 'injected-dead' } })).toBeNull();
  });

  it('an injected store is not gated by the SQLite availability probe', async () => {
    await requireDb('w10/injected-not-gated');

    const emptyStore = {
      operationRun: {
        findMany: async () => [],
        count: async () => 0,
        updateMany: async () => ({ count: 0 }),
      },
    };

    // POSITIVE CONTROL AND THE INJECTION IN ONE CASE. The first pass proves the
    // probe is genuinely broken (it is the probe, not a missing DATABASE_URL,
    // that answers `unavailable`); the second passes a working store while the
    // probe stays broken. Before the gate was `if (!opts.db && !(await
    // isDbAvailable()))`, the second pass also answered `unavailable` and this
    // call count would be 2 - so the assertion on the spy distinguishes a
    // correctly conditioned gate from one that consults SQLite regardless.
    const probe = vi.spyOn(prisma as any, '$queryRaw').mockRejectedValue(new Error('w10 gate probe unavailable'));
    try {
      const control = await sweepAbandonedRuns(Date.now());
      expect(control.status, 'the unavailable probe still produced a pass, so the counterweight below proves nothing').toBe('unavailable');
      expect(probe, 'the availability probe was never called').toHaveBeenCalled();

      const injected = await sweepAbandonedRuns(Date.now(), { db: emptyStore as any, auditBudgetMs: 0 });
      expect(injected.status, 'an injected store was refused because the SQLite singleton was unreachable').toBe('ran');
      expect(injected.abandoned).toBe(0);
      expect(probe, 'the injected pass consulted the SQLite availability probe').toHaveBeenCalledTimes(1);
    } finally {
      probe.mockRestore();
    }
  });
});

describe('BE-059 w10: the same four counters, executed on PostgreSQL', () => {
  /**
   * The PostgreSQL client is GENERATED INTO AN IGNORED TEMPORARY DIRECTORY, not
   * swapped into the checkout.
   *
   * `prisma generate` has ONE destination per checkout by default
   * (`node_modules/.prisma/client`), and replacing it makes every later SQLite
   * suite in the same tree talk to a client that cannot open `dev.db` - a false
   * red with no visible cause. An explicit `output` in a copy of the schema keeps
   * this client local to the test, and that same copy is the evidence that the
   * generated client really is the PostgreSQL dialect: `schemaText` is asserted
   * to contain `provider = "postgresql"` before it is used.
   *
   * The directory lives under `node_modules` (ignored, and not source) because
   * the generated client resolves `@prisma/client/runtime/*` upward from its own
   * location. A directory under the OS temp root would not resolve it.
   */
  function prismaCliPath(): string {
    const requireFromBackend = createRequire(path.join(backendDir, 'noop.js'));
    const packagePath = requireFromBackend.resolve('prisma/package.json');
    const pkg = JSON.parse(fs.readFileSync(packagePath, 'utf8')) as { bin?: string | Record<string, string> };
    const bin = typeof pkg.bin === 'string' ? pkg.bin : pkg.bin?.prisma;
    if (!bin) throw new Error('could not resolve the prisma CLI entry');
    return path.join(path.dirname(packagePath), bin);
  }

  function generateDisposablePostgresClient(databaseUrl: string): { PrismaClient: any; directory: string; schemaText: string } {
    const directory = fs.mkdtempSync(path.join(repoRoot, 'node_modules', '.vmr-pg-client-'));
    try {
      const source = fs.readFileSync(path.join(backendDir, 'prisma', 'schema.prisma'), 'utf8');
      const output = directory.replace(/\\/g, '/');
      const schemaText = source.replace(
        /generator\s+client\s*\{[^}]*\}/,
        // `engineType = "binary"` is load-bearing ON WINDOWS: the default
        // library engine maps a `.dll.node` into this process, and Windows
        // refuses to delete a mapped file, so the `finally` cleanup below
        // cannot remove the generated directory. The binary engine runs as a
        // child process that `$disconnect()` stops, and the directory is then
        // removable.
        `generator client {\n  provider = "prisma-client-js"\n  engineType = "binary"\n  output   = "${output}"\n}`,
      );
      if (schemaText === source) throw new Error('the PostgreSQL schema has no generator client block to redirect');
      const schemaPath = path.join(directory, 'schema.prisma');
      fs.writeFileSync(schemaPath, schemaText, 'utf8');
      const result = spawnSync(process.execPath, [prismaCliPath(), 'generate', `--schema=${schemaPath}`], {
        cwd: backendDir,
        encoding: 'utf8',
        timeout: 300_000,
        env: { ...process.env, DATABASE_URL: databaseUrl },
      });
      if (result.status !== 0) {
        throw new Error(
          `temporary PostgreSQL client generation failed (exit ${result.status})\n` +
          `${(result.stderr || result.stdout || '').slice(-1200)}`,
        );
      }
      const requireFromOutput = createRequire(path.join(directory, 'noop.js'));
      const generated = requireFromOutput(path.join(directory, 'index.js'));
      if (typeof generated?.PrismaClient !== 'function') {
        throw new Error('the temporary generated client did not export PrismaClient');
      }
      return { PrismaClient: generated.PrismaClient, directory, schemaText };
    } catch (error) {
      fs.rmSync(directory, { recursive: true, force: true });
      throw error;
    }
  }

  async function removeGeneratedClient(directory: string): Promise<void> {
    // Windows releases the binary engine's file handles just after
    // `$disconnect()` resolves; a single immediate `rmSync` can still see
    // EPERM. Bound the retry so a genuinely undeletable directory fails the
    // test instead of being swallowed.
    for (let attempt = 0; ; attempt += 1) {
      try {
        fs.rmSync(directory, { recursive: true, force: true });
        return;
      } catch (error) {
        if (attempt >= 19) throw error;
        await new Promise((resolvePromise) => setTimeout(resolvePromise, 100));
      }
    }
  }

  it('counts a NULL-lease run the same way, and never reclaims it', async (ctx) => {
    const name = 'BE-059 w10: the same four counters, executed on PostgreSQL > counts a NULL-lease run the same way, and never reclaims it';
    // THE SHIPPED SEAM, not a hand-rolled probe: a URL that parses is not a
    // database, and this repository has already shipped a gate that reported
    // coverage it did not have.
    const availability = await probePostgresAvailability();
    if (!availability.available) {
      standDownPostgresTest(name, availability.reason);
      ctx.skip();
      return;
    }

    // A DISPOSABLE database of our own. A shared one would let another test's
    // migration history decide this test's verdict.
    const pgUrl = await disposablePostgresUrl('vmr_w10_lease');
    // Build the tables with the NATIVE history, through the shipped runner
    // directly - NOT `runProviderGate`: that command runs `prisma generate`
    // against the checkout's one destination, which is exactly the client swap
    // this case exists to avoid.
    await migratePostgres({
      databaseUrl: pgUrl,
      dir: path.join(backendDir, 'prisma', 'postgres-migrations'),
      baseline: path.join(backendDir, 'prisma', 'postgres-migrations', '20260924000000_baseline', 'migration.sql'),
    });

    const checkoutClientSchema = path.join(repoRoot, 'node_modules', '.prisma', 'client', 'schema.prisma');
    const checkoutClientBefore = fs.readFileSync(checkoutClientSchema, 'utf8');
    let generated: { PrismaClient: any; directory: string; schemaText: string } | null = null;
    let pg: any = null;
    const ids: string[] = [];
    try {
      generated = generateDisposablePostgresClient(pgUrl);
      expect(generated.schemaText, 'the temporary client was not generated from the PostgreSQL schema').toContain('provider = "postgresql"');
      // The end state is the requirement: the checkout's client is BYTE-IDENTICAL
      // after generation. A future edit that drops the explicit `output` would
      // replace it and this test would say so, rather than letting every later
      // SQLite suite fail for an unexplained reason.
      expect(
        fs.readFileSync(checkoutClientSchema, 'utf8'),
        'the temporary PostgreSQL generation replaced the checkout Prisma client',
      ).toBe(checkoutClientBefore);

      pg = new generated.PrismaClient({ datasources: { db: { url: pgUrl } } });
      await pg.$connect();

      const now = Date.now();
      const tag = randomUUID().replace(/-/g, '').slice(0, 12);
      const rows = [
        { key: 'dead', id: `w10pg_dead:${tag}`, state: 'running', leaseExpiresAt: new Date(now - 2 * 60 * 60_000) },
        { key: 'inGrace', id: `w10pg_grace:${tag}`, state: 'running', leaseExpiresAt: new Date(now - 60_000) },
        { key: 'live', id: `w10pg_live:${tag}`, state: 'running', leaseExpiresAt: new Date(now + 10 * 60_000) },
        { key: 'noLease', id: `w10pg_none:${tag}`, state: 'running', leaseExpiresAt: null },
      ];
      for (const row of rows) {
        ids.push(row.id);
        await pg.operationRun.create({
          data: {
            id: row.id,
            kind: 'inventory_ingest',
            targetId: `w10pg_dev_${row.key}`,
            tenantId: null,
            state: row.state,
            attempt: 1,
            owner: 'w10pg-dead-process',
            leaseExpiresAt: row.leaseExpiresAt,
            startedAt: new Date(now - 60_000),
          },
        });
      }
      // Positive control: PostgreSQL really holds the four rows before the
      // sweep is asked anything, so a counter can never be explained by an
      // empty database.
      expect(await pg.operationRun.count({ where: { id: { in: ids } } })).toBe(4);

      // THE INJECTED PATH. No DATABASE_URL swap and no module singleton: the
      // sweeper is handed this client directly. `auditBudgetMs: 0` is
      // deliberate - the audit module writes through the SQLite singleton in a
      // test process, and this case is about the PostgreSQL read/write/range
      // semantics, not the audit chain. The reclaim is still fully reported
      // (`abandoned`, `unaudited`), so nothing is hidden by it.
      const out = await sweepAbandonedRuns(now, { db: pg as any, auditBudgetMs: 0 });

      const after: Record<string, { state: string | null; leaseNull: boolean | null }> = {};
      for (const row of rows) {
        const read = await pg.operationRun.findUnique({
          where: { id: row.id },
          select: { state: true, leaseExpiresAt: true },
        });
        after[row.key] = { state: read?.state ?? null, leaseNull: read ? read.leaseExpiresAt === null : null };
      }

      // THE SAME FOUR NUMBERS the SQLite half above asserts. Positive control
      // first: the pass really ran and really did work, so a `leaseMissing` of 1
      // cannot be satisfied by a sweep that read an empty table.
      expect(out.status, `the PostgreSQL pass did not run: ${out.error ?? ''}`).toBe('ran');
      expect(out.abandoned, 'the PostgreSQL pass did not reclaim exactly the one dead run').toBe(1);
      // `leaseMissing` is THE case. On SQLite it is a number; on PostgreSQL it is
      // an `IS NULL` the provider compiled itself, and this case is the execution
      // that proves it. EXACT, for the reason the SQLite half above sets
      // out: a `>= 1` here would be satisfied by a query with no NULL filter at
      // all, and would then be a second unfailable test inside the same row.
      expect(out.leaseMissing, 'the NULL filter is not being applied on PostgreSQL - this counter is reporting lease-bearing runs too').toBe(1);
      // The in-grace HOLD, which is the `gte`/`lte` range - the other construct the
      // two providers could have compiled differently.
      expect(out.deferredInGrace, 'the in-grace run was held with no count on PostgreSQL').toBe(1);
      // The budget was zero, so the reclaim is reported but its narration is
      // deliberately suppressed; the two counters must still add up.
      expect(out.audited).toBe(0);
      expect(out.auditBudgetExhausted, 'a zero audit budget did not report which bound bit').toBe(true);
      expect(out.unaudited, 'the PostgreSQL reclaim was not reported as an unaudited row').toBe(1);
      expect(out.abandonedIds).toEqual([]);

      // AND THE ROWS, read back from PostgreSQL itself.
      expect(after.dead.state, 'the past-lease run was not reclaimed on PostgreSQL').toBe('abandoned');
      expect(after.inGrace.state, 'an in-grace run was reclaimed on PostgreSQL').toBe('running');
      expect(after.live.state, 'a run with a LIVE lease was reclaimed on PostgreSQL').toBe('running');
      // THE POINT OF THE FILE. `lt` against NULL is not true in PostgreSQL, so
      // this row must survive - and a provider that quietly turned the NULL into a
      // match would abandon a run on no evidence, which is the defect class this
      // whole sweeper was filed for.
      expect(after.noLease.state, 'a run with NO lease was reclaimed on PostgreSQL, and no predicate can match NULL').toBe('running');
      expect(after.noLease.leaseNull, 'the NULL-lease row did not stay NULL, so the case is not the case').toBe(true);

      // THE INJECTION IS REAL, not the SQLite singleton wearing a different
      // database's rows: the same id must not exist in the test process's own
      // SQLite file.
      expect(
        await prisma.operationRun.findUnique({ where: { id: rows[0].id } }),
        'the injected PostgreSQL pass wrote the module-level SQLite client',
      ).toBeNull();
    } finally {
      if (pg && ids.length) {
        await pg.operationRun.deleteMany({ where: { id: { in: ids } } }).catch(() => undefined);
      }
      if (pg) await pg.$disconnect().catch(() => undefined);
      if (generated) await removeGeneratedClient(generated.directory);
    }
  // MEASUREMENT: NOT AVAILABLE. This case stood down on the machine it was
  // written on (no Docker, no local PostgreSQL), so there is no local timing to
  // record and none is invented. The 300 s is a ceiling, not a budget: a
  // disposable CREATE DATABASE, the full native history, one `prisma generate`
  // into a temp output, and the four-row sweep. A hang here fails the test
  // rather than being reported as a slow pass.
  }, 300_000);
});
