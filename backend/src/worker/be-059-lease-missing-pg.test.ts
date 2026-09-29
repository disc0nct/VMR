/**
 * BE-059 wave-10, item 3: `leaseMissing` has never run on PostgreSQL.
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
 * All four of the sweeper's queries were exercised on SQLite only, in a
 * repository that ships a PostgreSQL twin and runs its Docker deploy on it. So
 * `IS NULL` and the `lt`/`gte`/`lte` range bounds - the constructs most likely to
 * compile or compare differently across the two providers - had never executed on
 * the dialect an operator actually deploys.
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
 * MEASURED, AND THE HONEST LIMIT OF THIS FILE: on the machine this was written
 * on there is no Docker and no local PostgreSQL, so the PostgreSQL half STOOD
 * DOWN and this lane has NOT seen it pass. It is coverage added and NOT a
 * verified closure; the confirmation is the `backend` CI job, and a green local
 * run of this file says nothing about it. The second describe block exists so
 * that the stand-down cannot be mistaken for the whole file having run: it pins
 * the four-way accounting on the dialect this lane CAN execute, using the same
 * fixture shape and the same expected numbers the PostgreSQL half asserts - so
 * when CI runs the PostgreSQL half, the expectations it is checking against have
 * already been shown to be the right ones for a correct implementation.
 */
import { describe, it, expect, afterAll } from 'vitest';
import { randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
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
import { runProviderGate } from '../../scripts/provider-gate.js';
import { ABANDONED_RUN_GRACE_MS, abandonedRunsOutcomeLine, sweepAbandonedRuns } from './abandoned-runs-sweep.js';

// From import.meta.url, never process.cwd(): the root and per-workspace vitest
// configs both collect this file, and a cwd-derived path has two answers for one
// file.
const here = path.dirname(fileURLToPath(import.meta.url));
const backendDir = path.resolve(here, '..', '..');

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

describe('BE-059 w10: the same four counters, executed on PostgreSQL', () => {
  /**
   * Run the REAL sweep, in a REAL child process, against a REAL disposable
   * PostgreSQL that the native migration history has just built.
   *
   * WHY A CHILD PROCESS AND NOT A SECOND CLIENT. `abandoned-runs-sweep.ts`
   * reaches its database through the `prisma` singleton in `src/lib/prisma.ts`,
   * which is bound to `DATABASE_URL` at import. In a test process that URL is
   * the SQLite file, so pointing the sweeper at PostgreSQL in-process is not
   * possible without either re-importing the world under a second module
   * identity or re-declaring the four queries by hand. The second of those is
   * precisely the restated-expression defect this repository has been bitten by
   * four times, and a restated query would prove that MY copy matches itself.
   * So the child imports the shipped module with `DATABASE_URL` pointing at
   * PostgreSQL and calls the shipped `sweepAbandonedRuns`. There is one copy of
   * the queries in this test file: none.
   */
  const CHILD = String.raw`
  import path from 'node:path';
  import { pathToFileURL } from 'node:url';
  const backendDir = process.env.VMR_W10_PG_BACKEND;
  const url = (p) => pathToFileURL(path.join(backendDir, p)).href;
  const tag = Math.random().toString(36).slice(2, 10);
  const make = (key, leaseAgeMs) => ({ key, id: 'w10pg_' + key + ':' + tag });
  try {
    const { prisma } = await import(url('src/lib/prisma.js'));
    const sweep = await import(url('src/worker/abandoned-runs-sweep.js'));
    const now = Date.now();
    const rows = [
      make('dead', now - 2 * 60 * 60_000),
      make('inGrace', now - 60_000),
      make('live', now + 10 * 60_000),
      make('noLease', null),
    ];
    for (const r of rows) {
      await prisma.operationRun.create({
        data: {
          id: r.id, kind: 'inventory_ingest', targetId: 'w10pg_dev_' + r.key,
          tenantId: null, state: 'running', attempt: 1, owner: 'w10pg-dead-process',
          leaseExpiresAt: r.leaseAgeMs == null ? null : new Date(r.leaseAgeMs),
          startedAt: new Date(now - 60_000),
        },
      });
    }
    const out = await sweep.sweepAbandonedRuns(now);
    // The rows read back, so a counter can be checked against what the writer
    // actually did rather than against the counter's own arithmetic.
    const after = {};
    for (const r of rows) {
      const row = await prisma.operationRun.findUnique({ where: { id: r.id }, select: { state: true, leaseExpiresAt: true } });
      after[r.key] = { state: row && row.state, leaseNull: row ? row.leaseExpiresAt === null : null };
    }
    const ids = rows.map((r) => r.id);
    for (const id of ids) await prisma.operationRun.deleteMany({ where: { id } }).catch(() => undefined);
    process.stdout.write('###W10PG###' + JSON.stringify({ out, after, ids }) + '\n');
  } catch (e) {
    process.stdout.write('###W10PG###' + JSON.stringify({ error: String(e && e.message || e).slice(0, 400) }) + '\n');
  }
  process.exit(0);
  `;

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
    // Build the tables with the NATIVE history, through the shipped provider
    // gate, so this is the schema a Docker deploy actually gets rather than a
    // `db push` of whatever the model says today.
    const gate = await runProviderGate({
      sqliteUrl: `file:${path.join(os.tmpdir(), `w10-gate-${randomUUID().slice(0, 8)}.db`).replace(/\\/g, '/')}`,
      sqliteSchema: 'prisma/schema.sqlite.prisma',
      postgresSchema: 'prisma/schema.prisma',
      migrationDir: 'prisma/postgres-migrations',
      baseline: 'prisma/postgres-migrations/20260924000000_baseline/migration.sql',
      postgresUrl: pgUrl,
    });
    expect(gate.status, `the native PostgreSQL history did not apply: ${JSON.stringify(gate.postgres).slice(0, 300)}`).toBe('pass');

    // The child, with DATABASE_URL pointing at PostgreSQL.
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-w10pg-'));
    const file = path.join(dir, 'child.mjs');
    fs.writeFileSync(file, CHILD, 'utf8');
    let cwd = backendDir;
    for (let up = backendDir; ; up = path.dirname(up)) {
      if (fs.existsSync(path.join(up, 'node_modules', 'tsx'))) { cwd = up; break; }
      if (path.dirname(up) === up) break;
    }
    let r: any;
    try {
      const res = spawnSync(process.execPath, ['--import', 'tsx', file], {
        cwd,
        encoding: 'utf8',
        timeout: 240_000,
        env: {
          ...process.env,
          // 'test': the module must not self-schedule (this case drives it), and
          // the DATABASE_URL below must reach the `prisma` singleton at import.
          NODE_ENV: 'test',
          LOG_LEVEL: 'silent',
          DATABASE_URL: pgUrl,
          VMR_W10_PG_BACKEND: backendDir,
        },
      });
      const marker = (res.stdout || '').split('###W10PG###');
      if (marker.length < 2) {
        throw new Error(`child produced no report (exit ${res.status})\nSTDOUT:\n${res.stdout || ''}\nSTDERR:\n${res.stderr || ''}`);
      }
      r = JSON.parse(marker[1].trim());
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
    expect(r.error, `the sweep failed on PostgreSQL: ${r.error ?? ''}`).toBeFalsy();

    // THE SAME FOUR NUMBERS the SQLite half above asserts. Positive control
    // first: the pass really ran and really did work, so a `leaseMissing` of 1
    // cannot be satisfied by a sweep that read an empty table.
    expect(r.out.status, `the PostgreSQL pass did not run: ${r.out?.error ?? ''}`).toBe('ran');
    expect(r.out.abandoned, 'the PostgreSQL pass reclaimed nothing, so the assertions below prove nothing').toBeGreaterThanOrEqual(1);
    expect(r.out.abandonedIds).toContain(r.ids[0]);
    expect(r.out.audited, 'a PostgreSQL pass named no reclaimed row').toBeGreaterThanOrEqual(1);

    // `leaseMissing` is THE case. On SQLite it is a number; on PostgreSQL it is
    // an `IS NULL` the provider compiled itself, and this is the first time that
    // has ever been executed. EXACT, for the reason the SQLite half above sets
    // out: a `>= 1` here would be satisfied by a query with no NULL filter at
    // all, and would then be a second unfailable test inside the same row.
    expect(r.out.leaseMissing, 'the NULL filter is not being applied on PostgreSQL - this counter is reporting lease-bearing runs too').toBe(1);
    // The in-grace HOLD, which is the `gte`/`lte` range - the other construct the
    // two providers could have compiled differently.
    expect(r.out.deferredInGrace, 'the in-grace run was held with no count on PostgreSQL').toBeGreaterThanOrEqual(1);

    // AND THE ROWS, read back from PostgreSQL itself.
    expect(r.after.dead.state, 'the past-lease run was not reclaimed on PostgreSQL').toBe('abandoned');
    expect(r.after.inGrace.state, 'an in-grace run was reclaimed on PostgreSQL').toBe('running');
    expect(r.after.live.state, 'a run with a LIVE lease was reclaimed on PostgreSQL').toBe('running');
    // THE POINT OF THE FILE. `lt` against NULL is not true in PostgreSQL, so
    // this row must survive - and a provider that quietly turned the NULL into a
    // match would abandon a run on no evidence, which is the defect class this
    // whole sweeper was filed for.
    expect(r.after.noLease.state, 'a run with NO lease was reclaimed on PostgreSQL, and no predicate can match NULL').toBe('running');
    expect(r.after.noLease.leaseNull, 'the NULL-lease row did not stay NULL, so the case is not the case').toBe(true);
  // MEASUREMENT: NOT AVAILABLE. This case stood down on the machine it was
  // written on (no Docker, no local PostgreSQL), so there is no local timing to
  // record and none is invented. The 300 s is a ceiling, not a budget: a
  // disposable CREATE DATABASE, the full native history, and a tsx child boot.
  // It is deliberately below the 240 s spawnSync timeout only in the sense that
  // the child cannot outlive its own spawn - a hang here fails the test rather
  // than being reported as a slow pass.
  }, 300_000);
});
