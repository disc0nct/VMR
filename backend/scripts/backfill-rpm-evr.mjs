#!/usr/bin/env node
/**
 * AG-035 AUDIT: report every stored rpm package version that is a bare `%{VERSION}`.
 *
 * WHY THIS EXISTS. Until `collectors.go` asked rpm for `%{EPOCHNUM}` + `%{VERSION}` + `%{RELEASE}`,
 * every stored rpm package row held a strict PREFIX of the version string an advisory names
 * (`1.2.3` for `1.2.3-4.el9`). A prefix compares as "older" under every comparator, so the
 * postcheck could only conclude the update had failed - measured at 9 of 10 real package/advisory
 * pairs, including every case where the update had genuinely succeeded. Fixing the collector
 * fixes the NEXT inventory and leaves every stored row wrong, which is the same shape as BE-053:
 * correct going forward, wrong in the present.
 *
 * ---------------------------------------------------------------------------
 * IT IS AN AUDIT, NOT A REWRITER, AND THAT IS THE HONEST LIMIT.
 *
 * A stored "1.2.3" is indistinguishable, after the fact, from a genuine release-less "1.2.3". The
 * release and epoch were never collected, so they cannot be recovered, and INVENTING one would be
 * worse than leaving the row wrong: it would make the postcheck pass for the wrong reason, which
 * is the exact failure this campaign exists to remove. So this script's job is to produce the
 * authoritative LIST of rows needing a fresh inventory, and to refuse to read a live database
 * without being told to.
 *
 * There is deliberately no `--apply` that rewrites rows, because there is nothing correct to
 * write. What `--apply` does is emit the manifest, which is the artefact the repair needs.
 *
 * ---------------------------------------------------------------------------
 * OP-030: THIS PROGRAM USED TO EXIT 0 HAVING DONE NOTHING, ON EVERY PLATFORM.
 *
 * The entrypoint guard compared `import.meta.url` against `'file://' + argv[1]`. `import.meta.url`
 * is a WHATWG URL: absolute, and always three slashes (`file:///C:/...`). The concatenation is
 * two (`file://C:/...`), so the comparison never matched, `main()` never ran, and the process fell
 * off the end with status 0 and zero bytes of output. An operator-visible audit that reports
 * success while performing no audit is WORSE THAN A MISSING TOOL, because "nothing to repair"
 * then reads exactly like a real audit that found nothing - and the `--i-know-this-is-dev`
 * refusal was unreachable for the same reason, so the guard that keeps this away from a live
 * database was not bypassed by accident: it could not execute at all.
 *
 * The guard below is `pathToFileURL(resolve(argv[1])).href`, which is the same form
 * `tests/provision-isolated-db.mjs` and `tests/seed-isolated-db.mjs` already use, and it is
 * correct for a UNC path, a drive letter and a POSIX path alike. It is deliberately NOT
 * reimplemented as string surgery on `file://`.
 *
 * BEHIND THAT GUARD WERE TWO MORE ABSENCES, both fixed here, and neither was visible while the
 * guard was dead:
 *
 *  1. The per-model read was wrapped in `catch { continue; }`, so a model that could not be READ
 *     was indistinguishable from a model with nothing in it, and the run printed "Nothing to
 *     repair" and exited 0. A run that failed to read is not a run that found nothing.
 *  2. A configured database that does not exist produced an honest note and then carried on:
 *     sqlite CREATES the file it is pointed at, so a mistyped `--database` audited a brand-new
 *     empty database and reported it clean.
 *
 * `AUDIT_OUTCOME_STATES` below is the frozen vocabulary of every answer this program can give,
 * `decideAuditOutcome` is its single pure producer, and `auditOutcomeIsComplete` is the only
 * predicate that may decide the exit code. It is the same shape as `decideSignature` in
 * `src/worker/trivy-release.ts` and `INTEL_SIGNATURE_STATES` in `src/modules/intel/ingestor.ts`,
 * and it exists for the same reason: a verdict assembled outside the vocabulary is a verdict that
 * can disagree with it.
 *
 * Usage:
 *   node scripts/backfill-rpm-evr.mjs                          # read-only report
 *   node scripts/backfill-rpm-evr.mjs --database file:./copy.db --apply
 *   node scripts/backfill-rpm-evr.mjs --i-know-this-is-dev     # read the live database
 *
 * KNOWN LIMIT, STATED RATHER THAN DISCOVERED. `--database` is a `file:` URL and the
 * existence check is a filesystem check, so a non-`file:` URL (a `DATABASE_URL` inherited
 * from a postgres deployment) is resolved as a path that does not exist and answers
 * `target-missing` with a message about sqlite. That is a confusing answer rather than a
 * wrong one - nothing is read and the exit is non-zero, so no false clean is produced - but
 * it is a confusing answer, and it is recorded here instead of left for an operator to
 * work out. Teaching this tool to audit postgres is a separate change, not a fix smuggled
 * in behind a guard repair.
 */
import { existsSync, mkdirSync, statSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const argv = process.argv.slice(2);
const has = (f) => argv.includes(f);
const val = (f, d) => {
  const i = argv.indexOf(f);
  return i >= 0 && argv[i + 1] ? argv[i + 1] : d;
};

const APPLY = has('--apply');
const DB = val('--database', process.env.DATABASE_URL || 'file:./prisma/dev.db');
const OUT = val('--out', 'backups/rpm-evr-audit.json');

/**
 * Is a stored version a bare `%{VERSION}` rather than a full EVR?
 *
 * A full rpm EVR always carries a release, so a `-`. The cases that need care: an epoch
 * (`1:2.0-3`) has a `:` and is already an EVR, and `1.2.3-4.el9` is already complete. So a bare
 * version is digits and dots only.
 */
export function looksLikeBareRpmVersion(v) {
  if (typeof v !== 'string' || v === '') return false;
  if (v.includes(':') || v.includes('-')) return false;
  return /^\d+(\.\d+)*$/.test(v);
}

/**
 * Refuses the live database unless acknowledged, and reports the size it is about to read so a
 * mistyped `--database` fails on the number rather than after a long walk.
 *
 * `acknowledged` is a parameter rather than a read of `process.argv` at the call site so the
 * refusal is reachable from a test and from `main()` alike; the default is still the flag.
 */
export function refuseLiveDatabase(url, acknowledged = has('--i-know-this-is-dev')) {
  const abs = resolve(url.replace(/^file:/, ''));
  // The URL the caller must hand to Prisma. Absolute always, and derived from the SAME
  // resolution the existence check and the size report use, so the file this function
  // measured is provably the file the client opens. It is returned on every path, including
  // the two that throw, because a caller that validates one path and reads another is the
  // defect this shape exists to prevent.
  const url_ = `file:${abs.replace(/\\/g, '/')}`;
  if (!existsSync(abs)) return { exists: false, abs, url: url_, note: `${abs} does not exist; nothing to audit` };
  const mb = Math.round(statSync(abs).size / (1024 * 1024));
  if (/\bdev\.db$/.test(abs) && !acknowledged) {
    const err = new Error(
      `Refusing to audit the LIVE database at ${abs} (${mb} MB) without --i-know-this-is-dev.\n` +
        '  This script only READS, so the risk is not a write - it is that an audit pointed at\n' +
        '  dev.db produces a manifest describing production state that reads like a fixture.\n' +
        '  Same rule as destructive-db.ts: refuse loudly rather than skip quietly.',
    );
    // The resolved path rides along so the caller can still print which file it declined,
    // rather than echoing back the un-normalised `--database` string it was handed.
    err.abs = abs;
    err.mb = mb;
    err.url = url_;
    throw err;
  }
  return { exists: true, abs, url: url_, note: `${abs} (${mb} MB)` };
}

// ---------------------------------------------------------------------------
// OP-030 part two: the outcome vocabulary.
//
// FROZEN and exported so it is a value that can be enumerated, set-compared and asserted closed,
// rather than a string retyped at each `return`. `refused-live` is the state a run reaches when
// `refuseLiveDatabase` threw; it is a MEMBER rather than a special case because "the tool
// declined to look" and "the tool looked and found nothing" are different facts, and an operator
// reading one exit code cannot otherwise tell them apart.
// ---------------------------------------------------------------------------
export const AUDIT_OUTCOME_STATES = Object.freeze([
  /**
   * Every candidate model was read, and none of them stores a bare version. The ONLY state that
   * means "this database is already correct", and the only one that may be reached by a run in
   * which a read failed.
   */
  'clean',
  /**
   * Every candidate model was read, and at least one row stores a bare `%{VERSION}`. A complete
   * audit that FOUND something, which is a success of the audit and a problem with the data -
   * these are different answers, and the exit code says the audit ran.
   */
  'rows-found',
  /**
   * The run stopped before reading anything because the target is the live database and
   * `--i-know-this-is-dev` was not passed. Never a permitting state.
   */
  'refused-live',
  /**
   * The configured `--database` does not exist. It is a DISTINCT state rather than an early
   * return precisely because the pre-fix code continued past this note, and sqlite CREATES the
   * file it is given - so a mistyped path used to be audited as a brand-new empty database and
   * reported clean. An audit of a database that is not there is not an audit.
   */
  'target-missing',
  /**
   * The Prisma client declares no model carrying the columns this audit selects, so ZERO rows
   * were examined. Distinct from `clean` on purpose, and the dividing line is decidable on its
   * own: `clean` means rows were read and none was bare; this means no row was read at all.
   *
   * NOT REACHABLE IN THIS SCHEMA, and that is a measurement rather than a preference:
   * `Software` is the only model in `prisma/schema.sqlite.prisma` carrying `id` + `name` +
   * `version` (enumerated against the live DMMF: 31 models, 1 candidate). It is a member of
   * the vocabulary rather than a missing case because a schema change that renamed or removed
   * the package store must answer "I audited nothing" and NOT "nothing to repair" - which is
   * the precise failure the pre-fix name-regex discovery would have produced, silently, on
   * that day. Its coverage is the pure-function case, and the suite says so rather than
   * pretending a subprocess run reaches it.
   */
  'no-candidate-model',
  /**
   * At least one candidate model - a model that DOES carry the columns - failed to read. The
   * message is in `detail` and NOT in the state, so the state stays a countable value.
   *
   * This is the state the pre-fix `catch { continue; }` erased. A model without the columns is
   * simply not the one, and is skipped before any query is attempted; a model WITH the columns
   * that cannot be read is an audit that did not happen.
   */
  'model-unreadable',
]);

/** The two states that mean the audit actually examined the data. */
const AUDIT_OUTCOME_COMPLETE = new Set(['clean', 'rows-found']);

/**
 * Did this audit actually examine the data? The only predicate permitted to decide a
 * process status, and it is a READ of the vocabulary rather than a restatement of it -
 * `decideAuditOutcome` above is the single producer of `exitCode`, and this is the one
 * function allowed to contradict it (which is why the suite checks that they do not).
 */
export function auditOutcomeIsComplete(state) {
  return AUDIT_OUTCOME_COMPLETE.has(state);
}

/**
 * THE DECISION. Exported, pure, and the single producer of every state in
 * `AUDIT_OUTCOME_STATES`. No clock, no filesystem, no `process.env`, no Prisma.
 *
 * The ORDER of the checks is the decision, and each one is decidable on its own text:
 *
 *   1. `refused` wins over everything, because a refusal means nothing was looked at and every
 *      later state would be a claim about a run that did not happen.
 *   2. A missing target beats a clean answer, because "the file you named is not there" is the
 *      explanation for any later answer and would otherwise be hidden behind it.
 *   3. No candidate model beats `clean`, because `clean` asserts that rows were read and this
 *      says none were. Collapsing the two is the absence this file is filed under.
 *   4. An unreadable candidate beats `rows-found` for the same reason: a partial read cannot
 *      support a claim about the whole database, even when the rows it DID read are damning.
 */
export function decideAuditOutcome(input) {
  const { refused, targetExists, candidateModels, readFailures, bareRows } = input;
  if (refused) {
    return {
      state: 'refused-live',
      exitCode: 1,
      detail: refused,
    };
  }
  if (!targetExists) {
    return {
      state: 'target-missing',
      exitCode: 1,
      detail: 'the configured --database does not exist, and sqlite would have created it: a run against a path that is not there audits nothing',
    };
  }
  if (candidateModels.length === 0) {
    return {
      state: 'no-candidate-model',
      exitCode: 1,
      detail: 'the Prisma client declares no model carrying (id, name, version), so no row was examined',
    };
  }
  if (readFailures.length > 0) {
    return {
      state: 'model-unreadable',
      exitCode: 1,
      detail: `${readFailures.length} of ${candidateModels.length} candidate model(s) could not be read: ` +
        readFailures.map((f) => `${f.model} (${f.error})`).join('; '),
    };
  }
  if (bareRows > 0) {
    return { state: 'rows-found', exitCode: 0, detail: `${bareRows} row(s) store a bare %VERSION` };
  }
  return { state: 'clean', exitCode: 0, detail: 'no rpm row stores a bare version' };
}

/**
 * How many rows the human-readable sample may print, across ALL candidate models.
 *
 * A bound, so it is a named value rather than a literal buried in a loop, and exported so the
 * test that proves the truncation is REPORTED cannot drift from the number it truncates at.
 * The manifest is never bounded: the sample is a reading convenience, the manifest is the
 * artefact.
 */
export const SAMPLE_BUDGET = 10;

/**
 * The columns a model must carry to be the package store this audit is about.
 *
 * The columns are DISCOVERED from the client's own DMMF rather than matched from a hand-typed
 * list of model names. The pre-fix code did `.map` over `db._runtimeDataModel.models`, which on
 * every supported Prisma 5 build is an OBJECT keyed by model name, not an array - so the step
 * threw `... .map is not a function` the moment the entrypoint started working at all. It also
 * guessed names with a regex, and the comment above it says why that is dangerous: a wrong guess
 * audits nothing and reports "nothing to repair" with total confidence. Field shape is decidable
 * and total: a model either carries these columns or it is not the model.
 */
const REQUIRED_FIELDS = ['id', 'name', 'version'];
/** Optional: absent on a store that has no vendor column, and its absence is not a read failure. */
const OPTIONAL_FIELDS = ['vendor'];

/** Every model the client declares that carries the required columns, in a stable order. */
export function candidateModels(runtimeDataModel) {
  const models = runtimeDataModel?.models;
  if (!models || typeof models !== 'object') return [];
  return Object.keys(models)
    .filter((name) => {
      const fields = new Set((models[name]?.fields ?? []).map((f) => f.name));
      return REQUIRED_FIELDS.every((f) => fields.has(f));
    })
    .sort();
}

/**
 * The `select` for a candidate, containing `vendor` only when that model actually has it.
 *
 * Total, like `candidateModels` above and for the same reason: an unguarded
 * `runtimeDataModel.models[model]` throws a TypeError on a DMMF the caller did not shape,
 * and this function sits on the path that is supposed to REPORT problems rather than become
 * one. An unknown model yields the required columns alone, which is the conservative select.
 */
export function selectFor(runtimeDataModel, model) {
  const entry = runtimeDataModel?.models?.[model];
  const fields = new Set(Array.isArray(entry?.fields) ? entry.fields.map((f) => f.name) : []);
  const select = {};
  for (const f of REQUIRED_FIELDS) select[f] = true;
  for (const f of OPTIONAL_FIELDS) if (fields.has(f)) select[f] = true;
  return select;
}

async function main() {
  // The refusal is a THROW and stays one: `destructive-db.ts`'s rule is that a gate which
  // returns a note is not a gate. It is caught here so that every outcome of this program,
  // including the refusal, is named by AUDIT_OUTCOME_STATES and settles an exit code.
  //
  // IT RUNS BEFORE `@prisma/client` IS LOADED, and that order is the point rather than an
  // accident. An independent quality pass measured what the previous order did: with the
  // client resolved first, a run in an environment without `node_modules` printed
  // `Cannot find module '@prisma/client'` and exited 1, and the REFUSAL NEVER EXECUTED. A
  // safety gate that cannot run without the dependency it is protecting you from is not a
  // gate. Both gates below are pure filesystem work and need nothing but `node:fs`.
  let target;
  let refused = null;
  try {
    target = refuseLiveDatabase(DB);
  } catch (e) {
    refused = e instanceof Error ? e.message : String(e);
    const abs = e && typeof e === 'object' && e.abs ? String(e.abs) : DB;
    const mb = e && typeof e === 'object' && e.mb != null ? ` (${e.mb} MB)` : '';
    target = { exists: true, abs, note: `${abs}${mb}` };
  }

  // Every exit path below takes its state AND its exit code from `decideAuditOutcome`. An
  // earlier version of this file printed the state from the decision function and then
  // RETURNED a hand-written `{ state: 'target-missing', exitCode: 1 }` beside it, which made
  // "the single producer" a claim about half the file. The two could have drifted, and the
  // exit code is what an operator's script reads.
  const EMPTY = { refused: null, targetExists: true, candidateModels: [], readFailures: [], bareRows: 0 };

  if (refused) {
    console.log('AG-035 rpm EVR audit');
    console.log(`  mode:   ${APPLY ? 'emit manifest' : 'report only (writes nothing)'}`);
    console.log(`  target: ${target.note}`);
    const verdict = decideAuditOutcome({ ...EMPTY, refused });
    console.log(`\n  outcome: ${verdict.state}\n  ${verdict.detail}`);
    return verdict;
  }

  console.log('AG-035 rpm EVR audit');
  console.log(`  mode:   ${APPLY ? 'emit manifest' : 'report only (writes nothing)'}`);
  console.log(`  target: ${target.note}`);

  // A missing target stops HERE, before a Prisma client is pointed at a path sqlite would
  // create. The pre-fix code printed the note and carried on, so the audit ran against an empty
  // database it had just made and called it clean.
  if (!target.exists) {
    const verdict = decideAuditOutcome({ ...EMPTY, targetExists: false });
    console.log(`\n  outcome: ${verdict.state}\n  ${verdict.detail}`);
    return verdict;
  }

  // The ORM is loaded HERE, after both filesystem gates have already had their chance to
  // refuse - and only once the run is committed to reading something. See the note at the
  // top of this function: resolving it first meant a run without `node_modules` never
  // executed the refusal at all.
  const { createRequire } = await import('node:module');
  const require = createRequire(import.meta.url);
  const { PrismaClient } = require('@prisma/client');

  // The URL handed to the client is the one that was VALIDATED, not the string the operator
  // typed. `refuseLiveDatabase` resolves `--database` to an absolute path, and the previous
  // version threw that resolution away and passed the raw `DB` through, so for any relative
  // `file:` URL the file whose size was reported, the file the refusal named, and the file
  // Prisma opened were three different things - because Prisma resolves a relative `file:`
  // URL against the generated client's baked `relativePath`. That is the exact hazard this
  // very row documents, and it is how a 0-byte database appeared in ANOTHER worktree while
  // measuring it. Absolute in, absolute out.
  const db = new PrismaClient({ datasources: { db: { url: target.url } } });
  const candidates = [];
  const readFailures = [];
  const models = candidateModels(db._runtimeDataModel);
  const declared = Object.keys(db._runtimeDataModel?.models ?? {}).length;
  try {
    console.log(`  models: ${declared} declared by the Prisma client, ${models.length} carrying (${REQUIRED_FIELDS.join(', ')})`);
    for (const m of models) {
      let rows;
      try {
        rows = await db[m].findMany({ select: selectFor(db._runtimeDataModel, m) });
      } catch (e) {
        // A model that HAS these columns and still cannot be read is not "simply not the one".
        // Recording it is the whole point: this used to be `continue`, which turned a failed
        // read into a clean audit.
        readFailures.push({ model: m, error: e instanceof Error ? e.message : String(e) });
        continue;
      }
      const bare = rows.filter(
        (r) => String(r.vendor ?? '').toLowerCase() === 'rpm' && looksLikeBareRpmVersion(r.version),
      );
      console.log(`  model ${m}: ${rows.length} row(s) read, ${bare.length} rpm row(s) hold a bare version`);
      if (bare.length) candidates.push({ model: m, rows: bare });
    }
  } finally {
    await db.$disconnect();
  }

  const total = candidates.reduce((n, c) => n + c.rows.length, 0);
  const verdict = decideAuditOutcome({
    refused: null,
    targetExists: true,
    candidateModels: models,
    readFailures,
    bareRows: total,
  });
  console.log(`\n  outcome: ${verdict.state}\n  ${verdict.detail}`);

  // NOT an early return. The pre-fix code returned here, which meant `--apply` against a healthy
  // database wrote NOTHING: the operator asked for the manifest that proves the audit ran and
  // found nothing, and the tool declined to produce it. "No manifest" and "an empty manifest"
  // are different facts and only one of them is evidence.
  if (verdict.state === 'clean') {
    console.log('\n  Nothing to repair: every candidate model was read and no rpm row stores a bare version.');
  }

  if (verdict.state === 'rows-found') {
    console.log(`\n  ${total} row(s) store a bare %VERSION and are therefore prefixes of what an`);
    console.log('  advisory names. THEY CANNOT BE REPAIRED FROM THIS DATABASE: a stored "1.2.3" is');
    console.log('  indistinguishable from a genuine release-less "1.2.3", and inventing a release');
    console.log('  would make the postcheck pass for the WRONG REASON. The repair is a fresh');
    console.log('  inventory from each host, which collectors.go now requests in full.');
    // The sample is a BOUND, so hitting it is reported rather than silently truncating: an
    // operator reading ten rows must be able to tell there were four thousand. It is GLOBAL,
    // not per model - the earlier per-model form printed up to ten rows for EACH package store
    // and so called a twenty-line printout a ten-row sample, which is a bound that does not
    // bound. `SAMPLE_BUDGET` is exported so the test that exercises the truncation can name
    // the number instead of restating it.
    let budget = SAMPLE_BUDGET;
    let shown = 0;
    let withheld = 0;
    for (const c of candidates) {
      for (const r of c.rows) {
        if (budget > 0) {
          console.log(`    ${c.model}  ${r.name}@${r.version}`);
          shown += 1;
          budget -= 1;
        } else {
          withheld += 1;
        }
      }
    }
    if (withheld > 0) {
      // Reported, not silent. A bound silently reached is the absence class one level down.
      console.log(`    ... ${withheld} more row(s) not shown (the manifest lists every one).`);
    }
    console.log(`\n  Sample: ${shown} of ${total} row(s) shown.`);
  }

  const manifest = {
    generatedAt: new Date().toISOString(),
    kind: 'AG-035 rpm EVR audit',
    outcome: verdict.state,
    exitCode: verdict.exitCode,
    database: DB,
    modelsRead: models,
    readFailures,
    note:
      'No row was rewritten and none should be: a bare %VERSION is not reconstructible. This ' +
      'manifest lists the rows that need a fresh host inventory now that collectors.go asks rpm ' +
      'for %EPOCHNUM/%VERSION/%RELEASE.',
    candidates: candidates.map((c) => ({
      model: c.model,
      rows: c.rows.map((r) => ({ id: r.id, name: r.name, version: r.version })),
    })),
  };
  if (APPLY && auditOutcomeIsComplete(verdict.state)) {
    // A manifest is only emitted for a COMPLETE audit. Emitting one for a partial read would
    // hand the operator an authoritative-looking list of rows that is known to be short.
    mkdirSync(dirname(resolve(OUT)), { recursive: true });
    writeFileSync(resolve(OUT), JSON.stringify(manifest, null, 2), 'utf8');
    console.log(`\n  manifest written to ${OUT}. No database row was modified.`);
  } else if (APPLY) {
    console.log(`\n  NO manifest written: this audit did not complete (${verdict.state}).`);
    console.log('  A manifest from a partial read would be a list that is known to be short.');
  } else {
    console.log('\n  Report only. Nothing written. Re-run with --apply to emit the manifest.');
  }
  return verdict;
}

// OP-030: the guard. `pathToFileURL(resolve(argv[1])).href` is a WHATWG URL, so it agrees with
// `import.meta.url` character for character on a drive letter, a UNC path and a POSIX path. The
// pre-fix `'file://' + argv[1].replace(/\\/g, '/')` produced `file://C:/...` against
// `file:///C:/...`, so it was false on every invocation and this program never ran.
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main()
    .then((verdict) => {
      // `process.exitCode`, never `process.exit()`: an explicit exit truncates a piped stdout on
      // Windows, and a tool whose output is half a report is the defect this row is about.
      process.exitCode = verdict?.exitCode ?? 0;
    })
    .catch((e) => {
      console.error(`\n${e instanceof Error ? e.message : e}`);
      process.exitCode = 1;
    });
}
