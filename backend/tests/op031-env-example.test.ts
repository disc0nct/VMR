import { afterEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { unsignedImportPermitted } from '../src/modules/intel/ingestor.js';
import { epssConfigFromEnv } from '../src/worker/epss-config.js';
import { isDemoFallbackEnabled } from '../src/lib/demo-users.js';

/**
 * OP-031 — a documented escape hatch that does not exist.
 *
 * `backend/.env.example:57` shipped
 *
 *     # VMR_ALLOW_UNSIGNED_BUNDLES=      # Set to "true" to allow unsigned intel bundles (dev only)
 *
 * while `src/modules/intel/ingestor.ts` reads
 *
 *     return env.VMR_ALLOW_UNSIGNED_BUNDLES === '1';
 *
 * so the value the shipped example told an operator to use was REFUSED and the
 * bypass could not be opened the documented way. The DIRECTION of that failure
 * is safe (a stricter platform than the operator asked for), which is why the
 * row is P2 — but a documented escape hatch that does not exist is worse than an
 * undocumented one, because it sends an operator looking for a setting to
 * change and finding nothing to change.
 *
 * WHY THIS FILE IS A TABLE AND NOT A `toContain`
 *
 * The trap in fixing the DOCUMENT is that the obvious fix is to change the CODE.
 * A truthy-string test (`if (env.VMR_ALLOW_UNSIGNED_BUNDLES)`) accepts `"false"`,
 * `"0"`, `"no"` and `"off"` as ENABLING the bypass — the absence-collapse class
 * this repository has closed in four separate places. The strict equality is the
 * reason the code is safe, so the guard below asserts the strictness from BOTH
 * sides: the documented spelling must actually work, AND the spellings the
 * comment now warns about must actually not.
 *
 * The value is read out of the SHIPPED FILE, not restated here. A table that
 * carried its own copy of `1` would still be green with the file saying `true`,
 * which is the defect.
 *
 * THE ROWS THIS FILE CANNOT COVER, and why (measured, not guessed):
 *   - `DEMO_SEED` — `src/seed.ts:71` is `process.env.DEMO_SEED === '1'` inside a
 *     non-exported `seed()`, so the only way to drive it is to run the whole
 *     seeder against a database. Corrected in the example file on the strength of
 *     two independent spellings that agree (`seed.ts:71` and
 *     `setup-onprem.sh:855`), NOT on a test.
 *   - `VMR_CA_DIR` / `EVIDENCE_ROOT` — the readers resolve a module-level path
 *     constant, so a test could only assert a string against a string. That is a
 *     text assertion wearing a behavioural hat.
 *   - `SLA_CHECK_INTERVAL_MS` / `VMR_INGEST_RETRY_BASE_MS` / `VMR_SYNC_INGEST` —
 *     the behaviour is a module-LOAD side effect (`slaChecker.ts:356`,
 *     `ingest-queue.ts:969`, `inventory/routes.ts:2047`). Proving those needs a
 *     child process per spelling, not a table row.
 *
 * EVERY NEGATIVE CLAIM HAS ITS POSITIVE CONTROL IN THE SAME TEST: a reader that
 * answered `false` forever would satisfy "the documented value is refused" and
 * every refusal row below, so each one first establishes that the reader is live
 * and does open/close on the value the code wants.
 */

const BACKEND_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ENV_EXAMPLE = path.join(BACKEND_DIR, '.env.example');
const EXAMPLE = fs.readFileSync(ENV_EXAMPLE, 'utf8');

/**
 * The example value the SHIPPED file tells an operator to set for `key`, read
 * out of that file. A commented line is the normal case: the file documents its
 * optional knobs commented out, so stripping the leading `#` and reading the
 * `KEY=<token>` prefix is what an operator does with their own eyes.
 *
 * Returns `undefined` when the file assigns the key with no value at all (the
 * "set it yourself" shape, e.g. `VMR_CA_DIR=`), which is a different thing from
 * a value and must not be silently treated as one.
 */
function documentedValue(key: string): string | undefined {
  for (const raw of EXAMPLE.split(/\r?\n/)) {
    const line = raw.replace(/^#+\s*/, '');
    const m = new RegExp(`^${key}=(\\S*)`).exec(line);
    if (m) return m[1] === '' ? undefined : m[1];
  }
  return undefined;
}

/** The comment block the file ships for `key`, used to prove the value is documented. */
function documentedComment(key: string): string {
  const lines = EXAMPLE.split(/\r?\n/);
  const at = lines.findIndex((l) => new RegExp(`^#+\\s*${key}=\\S`).test(l));
  if (at < 0) return '';
  const block: string[] = [];
  for (let i = at; i < lines.length; i++) {
    if (i > at && !/^#/.test(lines[i])) break;
    block.push(lines[i]);
  }
  return block.join('\n');
}

describe('OP-031 — the shipped example opens the escape hatches it documents', () => {
  it('VMR_ALLOW_UNSIGNED_BUNDLES: the documented value opens the bypass', () => {
    // POSITIVE CONTROL, same test: the reader is live and the code's own
    // spelling opens it. Without this, "the documented value was refused" would
    // be satisfied by a reader that always answers false.
    expect(
      unsignedImportPermitted({ VMR_ALLOW_UNSIGNED_BUNDLES: '1' }),
      'POSITIVE CONTROL: the reader must open on the code\'s own spelling, or nothing below means anything',
    ).toBe(true);

    const documented = documentedValue('VMR_ALLOW_UNSIGNED_BUNDLES');
    expect(
      documented,
      'backend/.env.example must document a value for VMR_ALLOW_UNSIGNED_BUNDLES — a key with no value is not an instruction',
    ).toBeDefined();
    expect(
      unsignedImportPermitted({ VMR_ALLOW_UNSIGNED_BUNDLES: documented }),
      `backend/.env.example tells an operator to set VMR_ALLOW_UNSIGNED_BUNDLES=${JSON.stringify(documented)}, but the reader refused it — the documented escape hatch does not exist`,
    ).toBe(true);
  });

  it('VMR_ALLOW_UNSIGNED_BUNDLES: the comment says "1", not "true"', () => {
    // The comment is the part the row is about. Asserted on the shipped text
    // because there is nothing else to assert: the reader cannot see a comment.
    // The value itself is covered behaviourally by the test above.
    const comment = documentedComment('VMR_ALLOW_UNSIGNED_BUNDLES');
    expect(comment, 'the example must still document VMR_ALLOW_UNSIGNED_BUNDLES').not.toBe('');
    expect(
      /Set to "true"/i.test(comment),
      'backend/.env.example must not tell an operator to set VMR_ALLOW_UNSIGNED_BUNDLES="true"; the reader is a strict === "1"',
    ).toBe(false);
  });

  it('VMR_ALLOW_UNSIGNED_BUNDLES: the spellings the comment warns about stay refused', () => {
    // This is the guard on the CODE, written from a lane that does not own it.
    // If someone "fixes" `ingestor.ts` into a truthy-string test, this fails —
    // which is the whole reason the strict equality is there.
    for (const value of ['true', 'yes', 'on', '0', 'off', 'no', 'false', 'enabled', 'TRUE', ' 1 ']) {
      expect(
        unsignedImportPermitted({ VMR_ALLOW_UNSIGNED_BUNDLES: value }),
        `VMR_ALLOW_UNSIGNED_BUNDLES=${JSON.stringify(value)} opened the unsigned-bundle bypass; only the exact string "1" may`,
      ).toBe(false);
    }
    // …and it stays refused in production, which is where the bypass is
    // most worth having.
    for (const value of ['1', 'true']) {
      expect(
        unsignedImportPermitted({ NODE_ENV: 'production', VMR_ALLOW_UNSIGNED_BUNDLES: value }),
        `the unsigned-bundle bypass opened in production with ${JSON.stringify(value)}`,
      ).toBe(false);
    }
  });

  it('VMR_ALLOW_DEMO_USERS: the documented value closes the fallback, and only that exact string does', () => {
    const documented = documentedValue('VMR_ALLOW_DEMO_USERS');
    expect(documented, 'the example must document a value for VMR_ALLOW_DEMO_USERS').toBeDefined();

    const savedNodeEnv = process.env.NODE_ENV;
    const savedFlag = process.env.VMR_ALLOW_DEMO_USERS;
    try {
      process.env.NODE_ENV = 'development';
      // POSITIVE CONTROL, same test: the fallback is enabled in development when
      // the flag is unset, so a reader stuck on `false` cannot pass the row below.
      delete process.env.VMR_ALLOW_DEMO_USERS;
      expect(
        isDemoFallbackEnabled(),
        'POSITIVE CONTROL: the demo fallback must be available in development with the flag unset',
      ).toBe(true);

      process.env.VMR_ALLOW_DEMO_USERS = documented;
      expect(
        isDemoFallbackEnabled(),
        `the example documents VMR_ALLOW_DEMO_USERS=${JSON.stringify(documented)} and the reader did not honour it`,
      ).toBe(false);

      // The polarity is INVERSE to the line above it in the same file, and it is
      // strict the same way: every "off-looking" spelling except `false` leaves
      // the known-password users ENABLED. That is why the comment now says so.
      for (const value of ['0', 'no', 'off', 'disabled', 'FALSE']) {
        process.env.VMR_ALLOW_DEMO_USERS = value;
        expect(
          isDemoFallbackEnabled(),
          `VMR_ALLOW_DEMO_USERS=${JSON.stringify(value)} was read as "disable the demo fallback"; only the exact string "false" disables it`,
        ).toBe(true);
      }
    } finally {
      if (savedNodeEnv === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = savedNodeEnv;
      if (savedFlag === undefined) delete process.env.VMR_ALLOW_DEMO_USERS;
      else process.env.VMR_ALLOW_DEMO_USERS = savedFlag;
    }
  });
});

describe('OP-031b — the EPSS knobs the example documents are the ones the code reads', () => {
  it('EPSS_REFRESH: the documented value disables scoring, and the code\'s spelling enables it', () => {
    // POSITIVE CONTROL, same test.
    expect(
      epssConfigFromEnv({ EPSS_REFRESH: 'on' }).enabled,
      'POSITIVE CONTROL: EPSS_REFRESH="on" must enable scoring, or the row below is vacuous',
    ).toBe(true);

    const documented = documentedValue('EPSS_REFRESH');
    expect(documented, 'the example must document a value for EPSS_REFRESH').toBeDefined();
    expect(
      epssConfigFromEnv({ EPSS_REFRESH: documented }).enabled,
      `the example documents EPSS_REFRESH=${JSON.stringify(documented)} ("opt-out, not opt-in") and it did not disable scoring`,
    ).toBe(false);
  });

  it('EPSS_REFRESH_BATCH: the documented value is accepted as the batch size', () => {
    const documented = documentedValue('EPSS_REFRESH_BATCH');
    expect(documented, 'the example must document a value for EPSS_REFRESH_BATCH').toBeDefined();
    expect(
      epssConfigFromEnv({ EPSS_REFRESH: 'on', EPSS_REFRESH_BATCH: documented }).batch,
      `the example documents EPSS_REFRESH_BATCH=${JSON.stringify(documented)} and the parser did not use it`,
    ).toBe(Number(documented));
  });

  it('EPSS_REFRESH_INTERVAL_MS: the documented value is accepted as the interval', () => {
    const documented = documentedValue('EPSS_REFRESH_INTERVAL_MS');
    expect(documented, 'the example must document a value for EPSS_REFRESH_INTERVAL_MS').toBeDefined();
    expect(
      epssConfigFromEnv({ EPSS_REFRESH: 'on', EPSS_REFRESH_INTERVAL_MS: documented }).intervalMs,
      `the example documents EPSS_REFRESH_INTERVAL_MS=${JSON.stringify(documented)} and the parser did not use it`,
    ).toBe(Number(documented));
  });

  it('POSITIVE CONTROL for the two numeric rows: a value the code refuses still throws', () => {
    // If the parser had stopped bounding these, the two rows above would keep
    // passing for the wrong reason. `0` is the value the bounded-int history
    // records as "selected nothing and looked healthy".
    expect(() => epssConfigFromEnv({ EPSS_REFRESH: 'on', EPSS_REFRESH_BATCH: '0' })).toThrow(/EPSS_REFRESH_BATCH/);
    expect(() => epssConfigFromEnv({ EPSS_REFRESH: 'on', EPSS_REFRESH_INTERVAL_MS: '0' })).toThrow(/EPSS_REFRESH_INTERVAL_MS/);
  });
});
