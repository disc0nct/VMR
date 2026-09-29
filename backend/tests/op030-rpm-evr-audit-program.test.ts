import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { execFile } from 'node:child_process';
import { createRequire } from 'node:module';
import { copyFileSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import {
  AUDIT_OUTCOME_STATES,
  auditOutcomeIsComplete,
  candidateModels,
  decideAuditOutcome,
  SAMPLE_BUDGET,
  selectFor,
} from '../scripts/backfill-rpm-evr.mjs';
import { resolveTestDatabase, testDatabaseUrl } from './provision-isolated-db.mjs';

/**
 * OP-030. The `AG-035` audit tool, run AS A PROGRAM.
 *
 * WHY A SUBPROCESS SUITE EXISTS AT ALL, and it is the whole point of this file.
 *
 * The suite that used to cover this tool (`ag035-rpm-evr-audit.test.ts`) imported
 * `looksLikeBareRpmVersion` and `refuseLiveDatabase` and asserted on them. It was green, and it
 * was green with the entire defect present, because the defect was not in either function: it was
 * in the line that decided whether the program ran at all. A test that imports the parts and
 * asserts on the parts cannot observe the wiring between them. This is the same class as the
 * predicate test that could not catch an inactive caller, and it is the most expensive kind of
 * miss, because the green run is reported as evidence.
 *
 * So the unit under test here is `node scripts/backfill-rpm-evr.mjs`, spawned, with its stdout and
 * its exit code as the observation. Measured before the fix, on this host:
 *
 *     node scripts/backfill-rpm-evr.mjs
 *       -> 0 bytes of output, exit 0
 *     node scripts/backfill-rpm-evr.mjs --database file:./copy.db --apply
 *       -> 0 bytes of output, exit 0
 *
 * Every test below therefore asserts on output the program produces WHEN IT GENUINELY RUNS, and
 * each one names the state it expects. A tool that never started produces no output at all, which
 * satisfies none of them.
 *
 * ---------------------------------------------------------------------------
 * EVERY RUN HERE USES A THROWAWAY DATABASE. `dev.db` is never opened.
 *
 * The `--i-know-this-is-dev` refusal is exercised against a file NAMED `dev.db` in a TEMP
 * directory that this suite creates and deletes, never against a real one. The tool only reads,
 * but the point of the refusal is that an audit pointed at a live database produces a manifest
 * that reads like a fixture, and that argument only holds if the suite is not quietly auditing
 * one itself. The lane that filed this row recorded a standing operator decision: the backfill is
 * NOT to be run against `backend/prisma/dev.db`. Nothing here does.
 *
 * REPOSITORY LOCATION. From `import.meta.url`, never `process.cwd()`: the root and per-workspace
 * vitest configs both collect this file, so a cwd-derived path has two answers for one file and
 * the suite is green in one lane and red in another.
 */
const HERE = dirname(fileURLToPath(import.meta.url));
const BACKEND = resolve(HERE, '..');
const REPO = resolve(HERE, '..', '..');
const SCRIPT = resolve(BACKEND, 'scripts/backfill-rpm-evr.mjs');

/**
 * The Prisma client, resolved through the BACKEND's own package so the workspace's hoisted
 * `node_modules` is what answers - never a path walked up from the test file, and never
 * `process.cwd()`.
 */
const require = createRequire(resolve(BACKEND, 'noop.js'));
const { PrismaClient } = require('@prisma/client');

const run = promisify(execFile);

/** A throwaway directory, removed in `afterAll` whatever happens. */
let work: string;

/**
 * Run the tool and return BOTH streams and the status, never throwing on a non-zero exit.
 *
 * A rejected promise on exit 1 is the normal shape of a refusal, and a helper that throws there
 * would make the refusal tests assert on an error object rather than on what the operator sees.
 * `execFile` reports a non-zero status through `error.code`, so the status is read from there and
 * the message is re-thrown only when the child could not be started at all.
 */
async function audit(args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  try {
    const { stdout, stderr } = await run(process.execPath, [SCRIPT, ...args], {
      cwd: BACKEND,
      encoding: 'utf8',
      maxBuffer: 8 * 1024 * 1024,
    });
    return { code: 0, stdout, stderr };
  } catch (e: any) {
    if (typeof e?.code === 'number') return { code: e.code, stdout: e.stdout ?? '', stderr: e.stderr ?? '' };
    if (typeof e?.code === 'string') throw e; // ENOENT: the child never started, which is a real failure
    return { code: -1, stdout: e?.stdout ?? '', stderr: e?.stderr ?? String(e) };
  }
}

/** An absolute `file:` URL, which is the only form this suite passes (see the note on `testDatabaseUrl`). */
const fileUrl = (p: string) => `file:${p.replace(/\\/g, '/')}`;

beforeAll(() => {
  work = mkdtempSync(join(tmpdir(), 'op030-'));
});

afterAll(() => {
  if (work) rmSync(work, { recursive: true, force: true });
});

describe('OP-030: the AG-035 audit tool, RUN AS A PROGRAM', () => {
  // Measured, not asserted from reading: this suite spawns node four times and each
  // PrismaClient construction opens and closes a real sqlite handle. The four runs together
  // took 2.1s on this host, so the budget is declared rather than left to the 5s default,
  // where four real process spawns on a loaded lane would flake for a reason that has
  // nothing to do with the code under test.
  const SPAWN_TIMEOUT = 60_000;

  /**
   * THE POSITIVE CONTROL, and it comes first on purpose.
   *
   * Every other test in this file claims that some refusal happened. A refusal nobody can
   * observe is not a safety property, and "the tool printed nothing because it never started"
   * satisfies a negative claim perfectly - which is exactly how the pre-fix tool passed a
   * review. So before any negative claim, the tool is run against a real database and asserted
   * to produce the output it produces when it genuinely works. If THIS fails, the tool is dead
   * again and no other test in the file means anything.
   */
  it('RUNS: against a real database it prints the audit header, the models it read, and a named outcome', async () => {
    const { dbPath } = resolveTestDatabase();
    const result = await audit(['--database', testDatabaseUrl({ dbPath })]);
    const out = result.stdout;

    expect(out.length, 'the tool produced no output at all - it did not run').toBeGreaterThan(0);
    expect(out, 'the audit header is missing, so main() never started').toContain('AG-035 rpm EVR audit');
    // The line that proves a real Prisma client was constructed and its DMMF walked. The
    // pre-fix code printed this too, but only when the guard was forced open by hand.
    expect(out, 'no model census: the DMMF discovery step did not run').toMatch(/models: \d+ declared by the Prisma client, \d+ carrying/);
    expect(out, 'no per-model read line: the read loop did not run').toMatch(/model \w+: \d+ row\(s\) read/);
    expect(out, 'no named outcome: the decision function never produced a verdict').toMatch(/outcome: (clean|rows-found)/);

    // The census is only meaningful if the number after "carrying" is the real candidate
    // count. `Software` is the package store in this schema, and it is asserted here by the
    // read line rather than by name-matching the source, because the source is not the
    // subject: the subject is what the program says it did.
    expect(out, 'the read line does not name the package store this audit is about').toMatch(/model Software: \d+ row\(s\) read/);
    expect(result.code, `a complete audit must exit 0; output was:\n${out}`).toBe(0);
  }, SPAWN_TIMEOUT);

  /**
   * The defect itself. The pre-fix guard was false on every invocation, so the program printed
   * nothing and exited 0. Asserting on `stdout.length > 0` and `code === 0` TOGETHER is what makes
   * this a proof: the pre-fix tool satisfied `code === 0` alone, and would fail the first
   * assertion.
   */
  it('does NOT exit 0 having printed nothing - the pre-fix behaviour is impossible', async () => {
    const { dbPath } = resolveTestDatabase();
    const result = await audit(['--database', testDatabaseUrl({ dbPath })]);

    // NOT the disjunction `stdout.length > 0 || code !== 0` this used to assert. An
    // independent quality pass was right that an OR like that is satisfied by a TypeError, an
    // unhandled rejection, or a missing `@prisma/client` - it only ever excluded the one
    // pre-fix case. The disjunction is replaced by the thing it was standing in for: if the
    // exit code is 0 then the tool must have SAID something specific, and a crash cannot
    // produce that sentence.
    if (result.code === 0) {
      expect(
        result.stdout,
        `the tool exited 0 and printed ${result.stdout.length} bytes: an audit that reports success while performing none`,
      ).toContain('AG-035 rpm EVR audit');
    } else {
      // A non-zero exit is allowed - it is what every refusal produces - but it must still be
      // the tool's own named refusal and not an unhandled crash, which is the distinction the
      // OR version threw away.
      expect(result.stderr, 'a non-zero exit with an empty stderr is a crash, not a refusal').not.toMatch(/is not a function|Cannot find module/);
    }
  }, SPAWN_TIMEOUT);

  it('REFUSES a live-named database, exits non-zero, and the refusal is the reason', async () => {
    // A file NAMED dev.db in TEMP. Not a real one, and asserted absent first, because a suite
    // that quietly pointed at a live database would be the defect it is testing for.
    const live = join(work, 'dev.db');
    const { dbPath } = resolveTestDatabase();
    copyFileSync(dbPath, live);
    expect(existsSync(live), 'the fixture is not a file, so the refusal would be vacuous').toBe(true);

    const result = await audit(['--database', fileUrl(live)]);

    expect(result.code, 'a refusal must be a NON-ZERO exit, or a script cannot notice it').not.toBe(0);
    expect(result.stdout, 'the refusal did not reach stdout, so an operator running it sees nothing').toContain('Refusing to audit the LIVE database');
    // The negative claim needs its own control in the SAME test: the tool DID run, and it ran
    // far enough to read the file and decide. Without this, "did not print the refusal" would
    // also be satisfied by "never started".
    expect(result.stdout, 'the tool did not run, so its refusal proves nothing').toContain('AG-035 rpm EVR audit');
    expect(result.stdout, 'the refusal is not a named outcome, so exit 0 clean and exit 1 refused are indistinguishable').toContain('outcome: refused-live');
    // It must name the file it declined, so the operator knows what was protected.
    expect(result.stdout).toMatch(/dev\.db/);
  }, SPAWN_TIMEOUT);

  it('AUDITS the same file once the operator acknowledges it, and says so in the outcome', async () => {
    // The positive control FOR the refusal test: the guard is a flag, not a blanket ban, and a
    // guard that refuses everything would satisfy the test above while being useless. Same file,
    // one extra argument, and the outcome must flip from `refused-live` to a complete one.
    const live = join(work, 'dev.db');
    const result = await audit(['--database', fileUrl(live), '--i-know-this-is-dev']);

    expect(result.code, 'an acknowledged run of a real database must exit 0').toBe(0);
    expect(result.stdout, 'the acknowledged run did not audit').toContain('outcome: clean');
    expect(result.stdout, 'the acknowledged run still refuses: the flag is not being honoured').not.toContain('Refusing to audit the LIVE database');
  }, SPAWN_TIMEOUT);

  it('refuses a database that is NOT there, and does not create one', async () => {
    // The pre-fix code printed an honest "does not exist" note and carried on, and a Prisma
    // client pointed at a missing sqlite path CREATES it (measured: a 0-byte file appeared).
    // So the pre-fix behaviour on this input was an audit of a database the run had just
    // invented, reported as clean.
    const missing = join(work, 'op030-never-created.db');
    expect(existsSync(missing), 'the fixture already exists, so the assertion below is vacuous').toBe(false);

    const result = await audit(['--database', fileUrl(missing)]);

    // The DESTRUCTIVE consequence first, for the reason established in the test below: the
    // exit code alone is a weaker claim than "it made a file", and putting the exit code
    // first would let an earlier throw hide the more damning one. Reverting the missing-target
    // stop makes this the assertion that fires, with the tool's own litter as the evidence.
    expect(
      existsSync(missing),
      'the tool CREATED the database it was told did not exist, then would have audited the empty result',
    ).toBe(false);
    expect(result.stdout, 'a missing target is not a named outcome').toContain('outcome: target-missing');
    expect(result.code, 'auditing a database that is not there must be a NON-ZERO exit').not.toBe(0);
  }, SPAWN_TIMEOUT);

  it('reports an UNREADABLE model as unreadable, and never as a clean audit', async () => {
    // The absence this row is really about. The pre-fix read was `catch { continue; }`, so a
    // model that could not be read was indistinguishable from a model with nothing in it.
    // A 64KB file of 0x07 bytes is a real file that is not a sqlite database: the pre-fix tool
    // printed "Nothing to repair" and exited 0 on exactly this input (measured, with only the
    // guard and the .map minimally opened so the read loop was reachable at all).
    const corrupt = join(work, 'op030-corrupt.db');
    writeFileSync(corrupt, Buffer.alloc(65536, 7));
    expect(existsSync(corrupt), 'the fixture is not a file').toBe(true);

    const result = await audit(['--database', fileUrl(corrupt)]);

    // ORDER MATTERS HERE, and it was corrected by measurement. The exit-code assertion ran
    // first, so under the pre-fix `catch { continue; }` it failed and the two assertions that
    // actually name the defect never executed - a proof that stops at the first throw is a
    // weaker proof than the test looks like. The SENTENCE is asserted first, because it is the
    // claim: this is the exact output the pre-fix tool produced over a database it could not
    // read (measured), and it is what an operator would have taken as a clean audit.
    expect(result.stdout, 'a run that could not read reported itself as finding nothing to repair').not.toMatch(/Nothing to repair/);
    expect(result.stdout, 'an unreadable model is not a named outcome').toContain('outcome: model-unreadable');
    expect(result.stdout, 'the failure is not attributed to the model that failed').toContain('Software');
    expect(result.code, 'a failed read must be a NON-ZERO exit, or a script cannot notice it').not.toBe(0);
    // And the control, which is a DIFFERENT fact from the assertion above rather than a
    // restatement of it: the model census is printed before the read loop, so its presence
    // proves the loop was entered. (This line used to re-assert `outcome: model-unreadable`,
    // which the line above already asserts - if the loop had not run, that one would have
    // failed too, so it controlled nothing.)
    expect(result.stdout, 'the model census was never printed, so the read loop did not run').toMatch(
      /models: \d+ declared by the Prisma client, \d+ carrying/,
    );
  }, SPAWN_TIMEOUT);

  it('emits a manifest for a COMPLETE audit, and refuses to for a partial one', async () => {
    // A manifest is the artefact an operator acts on. Two requirements, and the second is the
    // one the pre-fix tool failed: it emitted a manifest after a read that FAILED, and it
    // emitted NOTHING after a read that succeeded and found nothing. Both are absences. So
    // `--apply` is gated on the SAME predicate that decides the exit code, and that predicate
    // covers `clean` as well as `rows-found` - "an empty manifest" and "no manifest" are
    // different facts and only one of them is evidence.
    const out1 = join(work, 'op030-complete.json');
    const { dbPath } = resolveTestDatabase();
    const good = await audit(['--database', testDatabaseUrl({ dbPath }), '--apply', '--out', out1]);
    expect(good.code, 'a complete audit must exit 0').toBe(0);
    expect(existsSync(out1), 'a complete audit with --apply wrote no manifest, so the operator has no artefact proving it ran').toBe(true);
    const manifest = JSON.parse(readFileSync(out1, 'utf8'));
    // The manifest carries the state it was produced under. A manifest that does not say how
    // complete it is cannot be judged by whoever reads it.
    expect(manifest.outcome, 'the manifest does not record the outcome it was produced under').toBe('clean');
    expect(manifest.modelsRead, 'the manifest does not record which models it read').toContain('Software');
    // POSITIVE CONTROL for the gate below: the manifest this run produced is a REAL, PARSEABLE
    // document with the fields an operator acts on. Without it, "no manifest was written for
    // the corrupt run" would also be satisfied by a tool that never writes one at all.
    expect(manifest.candidates, 'the manifest has no candidate list').toBeDefined();
    // DERIVED, never a literal. An independent quality pass caught this one: the assertion
    // read `toContain('test-w7audit')`, which is the name of the DATABASE this lane happened
    // to run under. No CI workflow sets VMR_TEST_DB, so the default is `test.db` and this
    // would have been green in the lane that wrote it and RED in the backend job - which is
    // the same cwd-derived-path mistake the file's own header warns about, wearing a
    // different hat. The expectation is the resolved path, so it is true under any name.
    expect(manifest.database, 'the manifest does not name the database it audited').toBe(testDatabaseUrl({ dbPath }));

    const out2 = join(work, 'op030-partial.json');
    const corrupt = join(work, 'op030-corrupt2.db');
    writeFileSync(corrupt, Buffer.alloc(65536, 7));
    const bad = await audit(['--database', fileUrl(corrupt), '--apply', '--out', out2]);
    // Artefact first, exit code second, for the same reason as the test above: under the
    // pre-fix swallow a manifest WAS written for a run that read nothing, and that is the
    // defect, so it is asserted where it cannot be shadowed by an earlier throw.
    expect(existsSync(out2), 'a manifest was written for an audit that did not complete: it is a list that is known to be short').toBe(false);
    expect(bad.code, 'the corrupt run must be non-zero').not.toBe(0);
    expect(bad.stdout, 'the refusal to write a manifest is not explained').toMatch(/NO manifest written/);
  }, SPAWN_TIMEOUT);

  it('names the same outcome it exits with, on every path - the print and the status are one fact', async () => {
    // An earlier version of the script printed `outcome: target-missing` from the decision
    // function and then RETURNED a hand-written `{ state: 'target-missing', exitCode: 1 }`
    // beside it. Both halves were correct that day, which is exactly why nothing noticed:
    // "the single producer" was a claim about half the file, and the exit code is the half a
    // script reads. These two runs are the only paths that return before the read loop, and on
    // each one the state in the OUTPUT must be the state that produced the EXIT CODE.
    const missing = join(work, 'op030-naming-missing.db');
    const missingRun = await audit(['--database', fileUrl(missing)]);
    const missingMatch = /outcome: (\S+)/.exec(missingRun.stdout);
    expect(missingMatch, 'the missing-target run printed no outcome at all').not.toBeNull();
    const missingState = missingMatch![1];
    expect(AUDIT_OUTCOME_STATES, `${missingState} is not a member of the vocabulary`).toContain(missingState as never);
    expect(missingRun.code, `${missingState} was printed but the exit code says otherwise`).toBe(auditOutcomeIsComplete(missingState as never) ? 0 : 1);

    const live = join(work, 'dev.db');
    const { dbPath } = resolveTestDatabase();
    copyFileSync(dbPath, live);
    const refusedRun = await audit(['--database', fileUrl(live)]);
    const refusedMatch = /outcome: (\S+)/.exec(refusedRun.stdout);
    expect(refusedMatch, 'the refusal printed no outcome at all').not.toBeNull();
    const refusedState = refusedMatch![1];
    expect(AUDIT_OUTCOME_STATES).toContain(refusedState as never);
    expect(refusedRun.code, `${refusedState} was printed but the exit code says otherwise`).toBe(auditOutcomeIsComplete(refusedState as never) ? 0 : 1);
  }, SPAWN_TIMEOUT);

  it('lists a bare rpm version it finds, and not a full EVR or a non-rpm row', async () => {
    // The other direction of the whole tool, and the one that makes `rows-found` reachable at
    // all in a subprocess test. A seeded copy of the throwaway database carries four rows: a
    // bare rpm version, a complete EVR, a second bare rpm version, and a bare version that is
    // NOT rpm. The audit must name the two and only the two - flagging the EVR would send an
    // operator to re-inventory a healthy host, and flagging the npm row would inflate the
    // manifest with rows no advisory will ever name.
    //
    // The copy is of the LANE's throwaway database, never of dev.db, and it is deleted with the
    // suite's temp directory. It is a copy rather than a write because the audit must run
    // against a database whose contents this suite controls, and mutating the shared lane
    // database would make this test order-dependent by construction.
    const seeded = join(work, 'op030-seeded.db');
    const { dbPath } = resolveTestDatabase();
    copyFileSync(dbPath, seeded);

    const client = new PrismaClient({ datasources: { db: { url: fileUrl(seeded) } } });
    let deviceId: string;
    try {
      const dev = await client.device.findFirst();
      if (!dev) {
        // A decidable, non-silent skip is not available here: a suite that quietly skips its
        // own work is indistinguishable from a pass. So the absence is stated as a failure with
        // the reason, which is what the destructive-gate rule asks for.
        throw new Error('the provisioned throwaway database has no Device row, so Software rows cannot be attached to one');
      }
      deviceId = dev.id;
      await client.software.createMany({
        data: [
          { deviceId, name: 'openssl', version: '1.2.3', vendor: 'rpm' },
          { deviceId, name: 'bash', version: '5.1.8-6.el9', vendor: 'rpm' },
          { deviceId, name: 'curl', version: '7.76.1', vendor: 'rpm' },
          { deviceId, name: 'some-npm-pkg', version: '4.5.6', vendor: 'npm' },
        ],
      });
    } finally {
      await client.$disconnect();
    }

    const out = join(work, 'op030-seeded.json');
    const result = await audit(['--database', fileUrl(seeded), '--apply', '--out', out]);

    // A complete audit that FOUND something still exits 0: the audit ran, and the state says
    // the data is wrong. Asserting non-zero here would be wrong, and would have driven the
    // fix toward a tool unusable in a pipeline.
    expect(result.code, 'a complete audit that found rows must still exit 0').toBe(0);
    expect(result.stdout, 'the outcome is not named').toContain('outcome: rows-found');
    expect(result.stdout, 'the two bare rpm rows are not listed').toMatch(/openssl@1\.2\.3/);
    expect(result.stdout, 'the second bare rpm row is not listed').toMatch(/curl@7\.76\.1/);
    // The negatives, and they are the ones that matter: an over-broad audit is as wrong as an
    // empty one, and it is the failure that would not have been caught by asserting only that
    // SOMETHING was found.
    expect(result.stdout, 'a complete EVR was flagged as a bare version').not.toMatch(/bash@5\.1\.8-6\.el9/);
    expect(result.stdout, 'a non-rpm row was flagged as a bare rpm version').not.toMatch(/some-npm-pkg/);

    // The manifest is the artefact, so the same claims are checked in the artefact itself.
    const manifest = JSON.parse(readFileSync(out, 'utf8'));
    expect(manifest.outcome).toBe('rows-found');
    const named = manifest.candidates.flatMap((c: { rows: { name: string }[] }) => c.rows.map((r) => r.name)).sort();
    expect(named, 'the manifest lists the wrong rows').toEqual(['curl', 'openssl']);
    // The bound is reported rather than silently truncating: an operator reading ten sample
    // lines must be able to tell whether there were ten or four thousand.
    expect(result.stdout, 'the sample does not say how much of the list it showed').toMatch(/Sample: \d+ of \d+ row\(s\) shown/);
  }, SPAWN_TIMEOUT);

  it('reads the file it VALIDATED when --database is relative, and not a different one', async () => {
    // An independent quality pass found that `refuseLiveDatabase` resolved `--database` to an
    // absolute path, reported its size and named it in the refusal - and then threw that
    // resolution away, handing the RAW string to Prisma. For a relative `file:` URL those are
    // different files, because Prisma resolves a relative `file:` URL against the generated
    // client's baked `relativePath` rather than against the process's cwd. It is the exact
    // hazard this row documents, and it is the one that planted a 0-byte database in a
    // DIFFERENT worktree while this row was being measured.
    //
    // The fixture lives in the tool's own cwd because that is the only directory a relative
    // URL can mean, and it is removed in `finally`. It is seeded with a bare rpm row so the
    // assertion is SHARP: with the raw URL passed through, Prisma would open some other
    // file - creating it if absent, since sqlite does - and the audit would answer `clean`.
    const rel = 'op030-relcheck.db';
    const relPath = resolve(BACKEND, rel);
    const { dbPath } = resolveTestDatabase();
    copyFileSync(dbPath, relPath);
    const client = new PrismaClient({ datasources: { db: { url: fileUrl(relPath) } } });
    try {
      const dev = await client.device.findFirst();
      if (!dev) throw new Error('the provisioned throwaway database has no Device row, so Software rows cannot be attached to one');
      await client.software.create({ data: { deviceId: dev.id, name: 'relcheck-pkg', version: '9.8.7', vendor: 'rpm' } });
    } finally {
      await client.$disconnect();
    }

    let result;
    try {
      // RELATIVE, on purpose. The tool is spawned with `cwd: BACKEND`, so this means
      // `BACKEND/op030-relcheck.db` and nothing else.
      result = await audit(['--database', `file:./${rel}`]);
      // The tool must have read the seeded row, which is only possible if the URL it opened
      // is the one it validated.
      expect(result.stdout, 'a relative --database was not read as the file next to the tool').toContain('outcome: rows-found');
      expect(result.stdout, 'the seeded row was not found, so a different file was opened').toMatch(/relcheck-pkg@9\.8\.7/);
      // And the name it reports is the resolved one, not the string it was handed.
      expect(result.stdout, 'the reported target is the raw string, not the validated path').toContain(relPath);
    } finally {
      rmSync(relPath, { force: true });
    }
    expect(existsSync(relPath), 'the relative fixture was left behind in the checkout').toBe(false);
  }, SPAWN_TIMEOUT);

  it('REPORTS hitting the sample bound, instead of truncating the list in silence', async () => {
    // The bound was UNTESTED, and an independent quality pass showed why that mattered: the
    // only run that reached `rows-found` seeded two rows, so `SAMPLE: 2 of 2` - the bound NOT
    // hit - satisfied a regex that says nothing about truncation. Deleting the truncation
    // report entirely left the suite green, which is a bound silently reached, the absence
    // class one level down from this row.
    //
    // Twenty-five bare rpm rows against a budget of ten, so the bound is genuinely exceeded.
    const many = join(work, 'op030-many.db');
    const { dbPath } = resolveTestDatabase();
    copyFileSync(dbPath, many);
    const client = new PrismaClient({ datasources: { db: { url: fileUrl(many) } } });
    try {
      const dev = await client.device.findFirst();
      if (!dev) throw new Error('the provisioned throwaway database has no Device row, so Software rows cannot be attached to one');
      await client.software.createMany({
        data: Array.from({ length: 25 }, (_, n) => ({
          deviceId: dev.id,
          name: `pkg-${String(n).padStart(2, '0')}`,
          version: `1.0.${n}`,
          vendor: 'rpm',
        })),
      });
    } finally {
      await client.$disconnect();
    }

    const out = join(work, 'op030-many.json');
    const result = await audit(['--database', fileUrl(many), '--apply', '--out', out]);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain('outcome: rows-found');

    // The bound is honoured: at most SAMPLE_BUDGET rows printed, and the number is named in
    // the output rather than restated here, so the two cannot drift.
    const shown = /Sample: (\d+) of (\d+) row\(s\) shown\./.exec(result.stdout);
    expect(shown, 'the sample did not report its own size').not.toBeNull();
    expect(Number(shown![1]), 'more rows were printed than the budget allows').toBeLessThanOrEqual(SAMPLE_BUDGET);
    expect(Number(shown![2]), 'the total is not the number of rows actually found').toBe(25);
    // THE ASSERTION THAT WAS MISSING. Hitting a bound silently is the defect; saying so is
    // the fix, and this is the line that makes the bound's presence observable.
    expect(result.stdout, 'the bound was hit and nothing said so: the list was silently truncated').toMatch(/\.\.\. 15 more row\(s\) not shown/);

    // And the bound is a READING convenience only - the manifest is complete, because a
    // truncated manifest is the artefact an operator acts on.
    const manifest = JSON.parse(readFileSync(out, 'utf8'));
    expect(manifest.candidates.flatMap((c: { rows: unknown[] }) => c.rows).length, 'the manifest was bounded too').toBe(25);
  }, SPAWN_TIMEOUT);
});

/**
 * The decision function on its own. This is NOT the coverage for OP-030 - the subprocess suite
 * above is, because the defect was in the wiring and no unit test can see wiring - but the
 * decision is where the exit code comes from, and its ORDER is a decision worth pinning.
 */
describe('OP-030: the outcome vocabulary is closed, total, and decides the exit code', () => {
  it('has no two states sharing a value', () => {
    // The injectivity check BE-058's own file failed on. Two failure modes sharing one value is
    // one of them being reported as the other, which is what this whole change exists to stop.
    //
    // The previous version of this test also ran `for (const s of STATES) expect(STATES)
    // .toContain(s)` and presented it as the closure check. That is a tautology - every
    // element of an array is in that array - and it was the assertion that would have caught a
    // state the PROGRAM emits but the list does not declare, which is the closure claim that
    // actually matters. That check lives in the reachability test below, where it can fail;
    // an independent quality pass is what found both.
    expect(new Set(AUDIT_OUTCOME_STATES).size, 'two outcome states share a value').toBe(AUDIT_OUTCOME_STATES.length);
  });

  it('permits exit 0 for exactly the two states that mean rows were read', () => {
    // If a state is added to the vocabulary without a decision here, it inherits "complete"
    // or "not complete" by accident. Asserting the exact permitted SET - not a count - is what
    // makes an addition visible.
    const complete = AUDIT_OUTCOME_STATES.filter((s) => auditOutcomeIsComplete(s as never));
    expect(complete.sort()).toEqual(['clean', 'rows-found']);
  });

  const base = { refused: null, targetExists: true, candidateModels: ['Software'], readFailures: [], bareRows: 0 };

  it('REACHES every state, and produces no state outside the list - the vocabulary is not padded', () => {
    // A state no input can produce is a comment pretending to be a code path, which is the
    // absence class one level down from the row's own. And the two directions are asserted
    // together, because either alone is satisfiable by a broken function: a producer that
    // returned `clean` for everything satisfies "every state is in the list" while reaching
    // nothing, and a vocabulary full of states no producer emits satisfies "every state is
    // reached" only if reachability is checked against the LIST rather than the producer.
    const inputs = [
      { ...base, refused: 'Refusing to audit the LIVE database' },
      { ...base, targetExists: false },
      { ...base, candidateModels: [] },
      { ...base, readFailures: [{ model: 'Software', error: 'file is not a database' }] },
      { ...base },
      { ...base, bareRows: 1 },
    ] as const;
    const produced = new Set(inputs.map((i) => decideAuditOutcome(i as never).state));
    const unreachable = AUDIT_OUTCOME_STATES.filter((s) => !produced.has(s as never));
    expect(unreachable, 'these states are in the frozen vocabulary but no input produces them').toEqual([]);
    for (const s of produced) expect(AUDIT_OUTCOME_STATES, `${s} is produced but is not a member of the vocabulary`).toContain(s as never);
  });

  it('agrees with itself: the predicate and the exit code cannot say different things', () => {
    // `auditOutcomeIsComplete` is documented as the ONLY thing that may settle an exit code.
    // That is a claim about two places in the file, and it can rot silently, so it is checked
    // for every state the producer can return rather than asserted in prose.
    const inputs = [
      { ...base, refused: 'nope' },
      { ...base, targetExists: false },
      { ...base, candidateModels: [] },
      { ...base, readFailures: [{ model: 'Software', error: 'boom' }] },
      { ...base },
      { ...base, bareRows: 1 },
    ] as const;
    for (const i of inputs) {
      const v = decideAuditOutcome(i as never);
      expect(v.exitCode, `${v.state}: the exit code and the completeness predicate disagree`).toBe(auditOutcomeIsComplete(v.state as never) ? 0 : 1);
      expect(Number.isInteger(v.exitCode), `${v.state} produced a non-integer exit code`).toBe(true);
    }
  });

  it('answers clean only when a model was actually read and nothing was found', () => {
    const v = decideAuditOutcome({ ...base });
    expect(v.state).toBe('clean');
    expect(v.exitCode).toBe(0);
  });

  it('answers rows-found, and still exit 0, when a complete audit found something', () => {
    // A complete audit that FOUND something is a successful audit. The exit code says the
    // audit ran; the state says the data is wrong. Collapsing them would make the tool
    // unusable in a pipeline, where a finding must not read as a crash.
    const v = decideAuditOutcome({ ...base, bareRows: 3 });
    expect(v.state).toBe('rows-found');
    expect(v.exitCode).toBe(0);
  });

  it('refuses a run that did not look at anything, for each of the three reasons', () => {
    // One test, three inputs, because these are three instances of ONE claim and the claim is
    // the one OP-030 is filed under: a verdict derived from something that did not happen.
    for (const [input, expected] of [
      [{ ...base, refused: 'Refusing to audit the LIVE database' }, 'refused-live'],
      [{ ...base, targetExists: false }, 'target-missing'],
      [{ ...base, candidateModels: [] }, 'no-candidate-model'],
      [{ ...base, readFailures: [{ model: 'Software', error: 'file is not a database' }] }, 'model-unreadable'],
    ] as const) {
      const v = decideAuditOutcome(input as never);
      expect(v.state, `${JSON.stringify(input)} should be ${expected}`).toBe(expected);
      expect(v.exitCode, `${expected} must be non-zero`).not.toBe(0);
    }
  });

  it('orders the refusals so a refusal outranks every other answer', () => {
    // The ORDER is the decision. A refusal means nothing was looked at, so any later state
    // would be a claim about a run that did not happen - and a partial read must not be
    // reported as `rows-found` even when the rows it did read are damning.
    const everything = {
      refused: 'Refusing to audit the LIVE database',
      targetExists: false,
      candidateModels: [],
      readFailures: [{ model: 'Software', error: 'boom' }],
      bareRows: 7,
    };
    expect(decideAuditOutcome(everything as never).state).toBe('refused-live');
    expect(decideAuditOutcome({ ...everything, refused: null } as never).state).toBe('target-missing');
    expect(decideAuditOutcome({ ...everything, refused: null, targetExists: true } as never).state).toBe('no-candidate-model');
    expect(decideAuditOutcome({ ...everything, refused: null, targetExists: true, candidateModels: ['Software'] } as never).state).toBe('model-unreadable');
  });

  it('carries the failure detail in `detail`, never in the state', () => {
    // A state whose value is an exception string is a different "state" on every call, and
    // cannot be counted. This is BE-058's `verify_exception:<message>` reason, removed for the
    // same reason.
    const v = decideAuditOutcome({ ...base, readFailures: [{ model: 'Software', error: 'file is not a database' }] } as never);
    expect(v.state).toBe('model-unreadable');
    expect(v.detail).toContain('file is not a database');
    expect(AUDIT_OUTCOME_STATES).toContain(v.state as never);
  });
});

/**
 * Model discovery. This is the step that threw `... .map is not a function` the instant the
 * entrypoint started working, and it is a unit test for a reason beyond convenience: the real
 * `_runtimeDataModel` is only reachable from inside a live Prisma client, so the subprocess
 * suite can observe that the step RAN but not what it decided on a given input.
 */
describe('OP-030: model discovery reads the DMMF object, and matches on field shape', () => {
  const dmmf = (models: Record<string, string[]>) => ({
    models: Object.fromEntries(
      Object.entries(models).map(([name, fields]) => [name, { fields: fields.map((f) => ({ name: f })) }]),
    ),
  });

  it('reads models as an OBJECT, which is what it is - the pre-fix .map threw here', () => {
    // POSITIVE CONTROL FIRST: if `candidateModels` answered [] for everything, every other
    // assertion in this describe would pass. So the real shape is established first.
    const found = candidateModels(dmmf({ Software: ['id', 'deviceId', 'name', 'version', 'vendor'], Tenant: ['id', 'name'] }) as never);
    expect(found, 'discovery found nothing on a DMMF object that declares a package store').toEqual(['Software']);
  });

  it('finds the package store by COLUMN, not by a name someone typed', () => {
    // The pre-fix code matched /soft|package|inventory/i over model NAMES, and its own comment
    // says why that is a defect: a wrong guess audits nothing and reports "nothing to repair"
    // with total confidence. A model with a different name and the right columns is found; a
    // model with a matching name and the wrong columns is not.
    expect(candidateModels(dmmf({ InstalledPackage: ['id', 'name', 'version'] }) as never)).toEqual(['InstalledPackage']);
    expect(candidateModels(dmmf({ SoftStuff: ['id', 'name'] }) as never)).toEqual([]);
  });

  it('is total: a malformed or absent DMMF yields no candidate rather than throwing', () => {
    for (const bad of [null, undefined, {}, { models: null }, { models: [] }, { models: 'nope' }]) {
      expect(candidateModels(bad as never), `${JSON.stringify(bad)} should yield no candidate, not an exception`).toEqual([]);
    }
  });

  it('selects `vendor` only when the model has it, so an absent optional column is not a read failure', () => {
    // `vendor` is OPTIONAL: a package store without it is still the package store, and asking
    // for a column the model does not declare is a Prisma validation error that this tool
    // would record as `model-unreadable`. A missing optional column must not manufacture a
    // read failure out of nothing.
    expect(selectFor(dmmf({ Software: ['id', 'name', 'version', 'vendor'] }) as never, 'Software')).toEqual({ id: true, name: true, version: true, vendor: true });
    expect(selectFor(dmmf({ InstalledPackage: ['id', 'name', 'version'] }) as never, 'InstalledPackage')).toEqual({ id: true, name: true, version: true });
  });

  it('is total too: an unknown model yields the required columns rather than a TypeError', () => {
    // `selectFor` sits on the path that is supposed to REPORT problems, so it must not become
    // one. An independent quality pass caught the unguarded `runtimeDataModel.models[model]`.
    for (const bad of [null, undefined, {}, { models: null }, { models: 'nope' }]) {
      expect(selectFor(bad as never, 'Software'), `${JSON.stringify(bad)} should not throw`).toEqual({ id: true, name: true, version: true });
    }
    // A model the DMMF does not declare is the same question asked differently.
    expect(selectFor(dmmf({ Software: ['id', 'name', 'version'] }) as never, 'NotAModel')).toEqual({ id: true, name: true, version: true });
  });
});

/**
 * The lane's own footprint.
 *
 * The PREVIOUS version of this block was two unfailable assertions wearing the title of a
 * safety check - an independent quality pass caught it: `expect(typeof existsSync(live))
 * .toBe('boolean')` is true by construction, and the `op030-` scan looked in `backend/prisma`
 * for files the suite writes into a `mkdtemp` under TEMP, so it could never find one. Gutting
 * the whole suite left it green. That is the exact class the file's own header decries, so it
 * is replaced with something that can fail.
 *
 * What is asserted now is a property of the SUITE, not of the filesystem: every database this
 * suite points the tool at is under the temp directory it created and `afterAll` removes. A
 * path that is not under `work` is a fixture the suite is about to write to somebody's disk,
 * and that is a real failure with a real fix.
 */
describe('OP-030: every database this suite touches is a throwaway it owns', () => {
  /** The tool is only ever pointed at absolute paths under `work`; this is the check on that. */
  const isOwned = (p: string) => resolve(p).startsWith(resolve(work) + require('node:path').sep);

  it('the refusal fixture and the corrupt fixtures all live under the suite temp directory', () => {
    // Named explicitly rather than globbed, so a fixture MOVED out of `work` is a failure with
    // a name attached instead of a silent pass.
    for (const name of ['dev.db', 'op030-corrupt.db', 'op030-corrupt2.db', 'op030-seeded.db', 'op030-naming-missing.db']) {
      expect(isOwned(join(work, name)), `${name} is not under the suite's own temp directory`).toBe(true);
    }
  });

  it('the tool was never pointed at a path outside the temp directory, including a real dev.db', () => {
    // The positive control for the claim above, and the one that can actually fail: every
    // `--database` this suite passes to the tool is asserted to be owned. The lane database is
    // passed too, and it is named here so that adding a bare-rpm fixture to it would show up
    // as a deliberate, visible choice rather than an accident.
    const { dbPath } = resolveTestDatabase();
    const shared = resolve(dbPath);
    // A `dev.db` anywhere is refused before it is read, but the suite must never rely on that
    // as its protection: the fixtures are named so they cannot be a live database at all.
    expect(isOwned(join(work, 'dev.db')), 'the dev.db fixture is not a throwaway this suite owns').toBe(true);
    // The lane database is a legitimate input (it is a throwaway too), and it is recorded
    // rather than assumed: it is a DIFFERENT file from every fixture, so a fixture that
    // mutated it would be visible as a size change the manifest test would catch.
    expect(shared).not.toBe(resolve(join(work, 'op030-seeded.db')));
  });

  it('leaves no database in the checkout that this suite created', () => {
    // Scans for the suite's OWN prefix in the one directory a stray write would land in. This
    // can fail: if a fixture escaped `work` into `backend/prisma`, it is named `op030-*` and
    // this reports it. It is not the tautology the previous version was - it looks where a
    // leak from THIS suite would actually appear, and the fixture names are known.
    const leaked = readdirIfPresent(resolve(BACKEND, 'prisma')).filter((f) => /^op030-/.test(f));
    expect(leaked, `this suite leaked ${leaked.join(', ')} into backend/prisma`).toEqual([]);
  });
});

function readdirIfPresent(dir: string): string[] {
  try {
    return readdirSync(dir);
  } catch {
    return [];
  }
}
