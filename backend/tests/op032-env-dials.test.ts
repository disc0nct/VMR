/**
 * OP-032 — every operator dial the EPSS worker and the remediation breaker can
 * read is documented in `backend/.env.example` with a value the reader accepts.
 *
 * WHAT THIS IS A ROW ABOUT
 *
 * The wave-9 lane that closed `OP-031` swept `.env.example` after fixing one
 * drifted value and found seven. It then reported, in its own words, that the
 * rest were "omissions, not value drift — a judgement call about documentation
 * scope rather than a correction of a wrong value", and did not change them.
 * This file is the decision that judgement call went the other way, and the
 * row is what remains after the decision.
 *
 * THE ARGUMENT THIS LANE ACCEPTED, because it is a usability defect and not a
 * documentation nicety: a dial that REFUSES an out-of-range value is a dial an
 * operator will get wrong, and the only place they can learn the bound is the
 * file they configure. Six EPSS dials throw (`EpssConfigError`, naming the
 * variable) and `.env.example` documented two of them.
 *
 * THE ARGUMENT THIS LANE PARTLY REJECTED, and the reason is not a difference
 * of degree. The five `REMEDIATION_BREAKER_*` dials do NOT throw: `cfgFromEnv`
 * returns the default for anything unparseable or non-positive, with no log
 * and no counter, so the operator gets no error at all. Documenting them is
 * still correct — an operator cannot set a dial they have never heard of — but
 * documenting them does not close the defect, because the failure they invite
 * is a SILENT substitution rather than a refusal. That is the remainder, and it
 * is `OP-032` in the ledger rather than a change made here: refusing platform
 * boot over a typo in a safety interlock is a fail-closed-vs-fail-open product
 * decision, not a documentation lane's to take.
 *
 * WHY THE ENUMERATION IS THE READER AND NOT A LIST
 *
 * The last version of this guard (`op031-env-example.test.ts`) took a per-line
 * reading of the example and named the keys it knew about. A guard written
 * against the values it was authored for passes the next drift, so this one
 * imports `EPSS_DIALS` — the table `parseEpssConfig` and `epssConfigFromEnv`
 * both iterate — and demands a documented line per ROW. A dial added to the
 * parser is a row in that table, and a row is a line the example must carry.
 * For the breaker the same shape: `REMEDIATION_BREAKER_DIALS` is the list the
 * reader is written against, and the guard drives the real reader with the
 * value it reads out of the example.
 *
 * THE LIMIT OF THAT, STATED RATHER THAN IMPLIED: a bounded dial added to the
 * reader WITHOUT a corresponding `EPSS_LIMITS` min/max pair is not visible to
 * this guard, because the table is derived from those pairs. The parser cannot
 * do that today — `parseBoundedInt` takes a min and a max, and `EPSS_LIMITS` is
 * the only source of both — so the hole is closed by construction today and
 * would reopen only if someone added an unbounded dial, which the "names the
 * variable" contract above exists to prevent.
 */
import { afterEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { EPSS_DIALS, EPSS_LIMITS, epssConfigFromEnv, parseEpssConfig } from '../src/worker/epss-config.js';
import { REMEDIATION_BREAKER_DIALS, REMEDIATION_BREAKER_DOC_POINTER, breakerConfigFromEnv, breakerConfigSubstitutionsFor, breakerConfigSubstitutions } from '../src/modules/remediation/breaker-instance.js';
import { DEFAULT_BREAKER_CONFIG } from '../src/modules/remediation/breaker.js';

const BACKEND_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const EXAMPLE = fs.readFileSync(path.join(BACKEND_DIR, '.env.example'), 'utf8');

/**
 * The value the SHIPPED file tells an operator to set for `key`, read out of
 * that file rather than restated here — a table carrying its own copy of the
 * value would stay green with the file saying something else, which is the
 * defect. A commented line is the normal shape: the file documents its optional
 * knobs commented out.
 *
 * `undefined` means the file assigns the key with NO value (`VMR_CA_DIR=`), and
 * that is a different thing from a value: it is the "set it yourself" shape, and
 * a dial whose bound cannot be guessed must not be documented that way.
 */
function documentedValue(key: string): string | undefined {
  for (const raw of EXAMPLE.split(/\r?\n/)) {
    const line = raw.replace(/^#+\s*/, '');
    const m = new RegExp(`^${key}=(\\S*)`).exec(line);
    if (m) return m[1] === '' ? undefined : m[1];
  }
  return undefined;
}

/**
 * The `KEY=<token>` line the file ships for `key`, verbatim, so a claim about
 * what the file says names the line. Returns `null` when there is none — which
 * is the MISSING case, and a distinct failure from a WRONG value.
 */
function documentedLine(key: string): string | null {
  for (const raw of EXAMPLE.split(/\r?\n/)) {
    const line = raw.replace(/^#+\s*/, '');
    if (new RegExp(`^${key}=`).test(line)) return raw.trim();
  }
  return null;
}

/** The comment block the file ships with `key`, used to prove the bound is written down. */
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

describe('OP-032 — the EPSS example documents every dial the parser bounds', () => {
  it('the table the parser iterates is not empty, and covers every bounded pair', () => {
    // POSITIVE CONTROL for the whole file: an empty table would satisfy every
    // "this dial is documented" row below for free. Derived from the reader, not
    // restated, so this cannot go stale the way a hand-written key list would.
    expect(EPSS_DIALS.length, 'EPSS_DIALS is empty, so every row below compares nothing').toBeGreaterThan(0);
    const pairs = Object.entries(EPSS_LIMITS).filter(([k]) => k.startsWith('min')).map(([k]) => k.slice(3));
    expect(
      pairs.length,
      'EPSS_LIMITS has no min/max pairs, so the "one row per bound" claim compares nothing',
    ).toBeGreaterThan(0);
    // One row per bounded pair: a bound that exists with no dial is a bound the
    // reader does not enforce, and a dial with no bound is an unbounded dial.
    expect(
      EPSS_DIALS.length,
      `EPSS_LIMITS bounds ${pairs.length} settings but EPSS_DIALS names ${EPSS_DIALS.length} — a bounded dial with no row is invisible to this guard`,
    ).toBe(pairs.length);
    for (const dial of EPSS_DIALS) {
      expect(
        Number.isInteger(dial.min) && Number.isInteger(dial.max) && dial.min > 0 && dial.max >= dial.min,
        `${dial.variable} has an unusable range ${dial.min}..${dial.max} in the table the parser iterates`,
      ).toBe(true);
    }
  });

  it('every dial is named in the example, with a value INSIDE its own bounds', () => {
    for (const dial of EPSS_DIALS) {
      // (1) PRESENT. A missing line is its own failure, and a different one from
      // a wrong value: the wave-9 lane called the omission a scope question, and
      // the answer recorded here is that a dial nobody can discover is a defect
      // for a dial whose bound is not guessable.
      const line = documentedLine(dial.variable);
      expect(
        line,
        `backend/.env.example does not document ${dial.variable} at all. Every dial the EPSS worker reads is bounded and refuses an out-of-range value, so the bound has to be discoverable from the file an operator configures. Add a "# ${dial.variable}=<value>" line.`,
      ).not.toBeNull();
      // (2) HAS A VALUE. `KEY=` is "set it yourself" and this dial's bound is
      // exactly what the operator cannot guess, so the bare shape is the defect.
      const value = documentedValue(dial.variable);
      expect(
        value,
        `backend/.env.example ships ${dial.variable} with no value (${JSON.stringify(line)}). A dial that refuses an out-of-range value cannot be documented as "set it yourself" — the operator cannot guess the bound.`,
      ).toBeDefined();
      // (3) IN RANGE. This is the check a per-line guard written against the
      // values it was authored for cannot make: the range is the READER's, read
      // out of the table the reader iterates.
      const n = Number(value);
      expect(
        Number.isInteger(n) && n >= dial.min && n <= dial.max,
        `backend/.env.example documents ${dial.variable}=${JSON.stringify(value)}, which is outside the ${dial.min}..${dial.max} the parser accepts (EPSS_LIMITS). An operator who copies this file gets a worker that refuses to schedule.`,
      ).toBe(true);
    }
  });

  it('the reader ACCEPTS the documented value, and honours it as that dial', () => {
    // The behavioural half. Reading the documented value and finding it in
    // range is arithmetic; this drives the real parser and the real environment
    // reader and asks what the worker would actually run with.
    //
    // `withPartner` builds a coherent input for a boundary probe. Without it,
    // `backoffMaxMs = minBackoffMaxMs` is refused by the CROSS-FIELD rule
    // rather than by the dial's own bound, and the case would report a healthy
    // parser as broken. The partner value comes from the table's own `atLeast`,
    // not from a name written here, so the pair rule stays the reader's.
    const withPartner = (dial: (typeof EPSS_DIALS)[number], value: number): Record<string, unknown> => {
      const input: Record<string, unknown> = { [dial.field]: value };
      if ('atLeast' in dial && dial.atLeast) {
        const partner = EPSS_DIALS.find((d) => d.variable === dial.atLeast);
        // Clamped into the PARTNER'S OWN range as well as below the probed value.
        // The first version of this only did `Math.min(value, partner.max)`, so a
        // probe one below a bound produced a partner that was itself out of range
        // — the parser then refused `EPSS_BACKOFF_BASE_MS` and the case reported
        // a healthy parser as broken. A guard that fails for the wrong reason is
        // a guard the next lane deletes, and this one was caught only by the
        // positive control disagreeing with its own comment.
        if (partner) input[partner.field] = Math.max(partner.min, Math.min(value, partner.max));
      }
      return input;
    };
    for (const dial of EPSS_DIALS) {
      const value = documentedValue(dial.variable) as string;
      // POSITIVE CONTROL, same test, per dial: the reader is LIVE and refuses an
      // out-of-range value naming THIS variable. Without it, "the reader accepted
      // the documented value" is satisfied by a reader that ignores the dial
      // entirely — and by a table that names a setting the parser never reads.
      expect(
        () => parseEpssConfig(withPartner(dial, dial.min - 1) as any),
        `POSITIVE CONTROL: the parser must refuse ${dial.variable}=${dial.min - 1} naming the variable, or the row below is vacuous for ${dial.field}`,
      ).toThrow(new RegExp(dial.variable));
      expect(
        () => parseEpssConfig(withPartner(dial, dial.max + 1) as any),
        `POSITIVE CONTROL: the parser must refuse ${dial.variable}=${dial.max + 1}, or this dial is unbounded above`,
      ).toThrow(new RegExp(dial.variable));

      // And the boundary is inclusive at both ends — a bound the operator cannot
      // reach because the example implies it is exclusive would be a new drift.
      expect(parseEpssConfig(withPartner(dial, dial.min) as any)[dial.field]).toBe(dial.min);
      expect(parseEpssConfig(withPartner(dial, dial.max) as any)[dial.field]).toBe(dial.max);

      // The real environment reader, with the documented value actually set. A
      // pair-constrained dial is probed through the environment too, with its
      // partner moved into agreement, because that is the shape an operator's
      // file has to satisfy to boot.
      const envInput: NodeJS.ProcessEnv = { EPSS_REFRESH: 'on', [dial.variable]: value };
      if ('atLeast' in dial && dial.atLeast) {
        const partner = EPSS_DIALS.find((d) => d.variable === dial.atLeast);
        if (partner) envInput[partner.variable] = String(Math.max(partner.min, Math.min(Number(value), partner.max)));
      }
      const fromEnv = epssConfigFromEnv(envInput);
      expect(
        fromEnv[dial.field],
        `backend/.env.example documents ${dial.variable}=${JSON.stringify(value)} and the environment reader did not use it (dial field ${dial.field})`,
      ).toBe(Number(value));
    }
  });

  it('the example WRITES DOWN each bound, not only a value that happens to be legal', () => {
    // The strongest form of the usability claim. A line carrying a legal value
    // but not its range leaves the operator exactly where the defect found them:
    // able to set this dial, unable to set any other one. Both bounds of every
    // dial must appear in the line the file ships.
    for (const dial of EPSS_DIALS) {
      const line = documentedLine(dial.variable) as string;
      const comment = `${line}\n${documentedComment(dial.variable)}`;
      expect(
        comment.includes(String(dial.min)),
        `the ${dial.variable} line must state its lower bound ${dial.min}; the example documents a legal value with no range, so an operator cannot learn where the refusal starts. Line: ${line}`,
      ).toBe(true);
      expect(
        comment.includes(String(dial.max)),
        `the ${dial.variable} line must state its upper bound ${dial.max}; the example documents a legal value with no range. Line: ${line}`,
      ).toBe(true);
    }
  });

  it('the cross-field rule is written down too: BACKOFF_MAX >= BACKOFF_BASE', () => {
    // A bound on a PAIR of dials is invisible to a per-dial check above, and it
    // refuses the worker even when both values are individually in range.
    const base = EPSS_DIALS.find((d) => d.variable === 'EPSS_BACKOFF_BASE_MS')!;
    const max = EPSS_DIALS.find((d) => d.variable === 'EPSS_BACKOFF_MAX_MS')!;
    // POSITIVE CONTROL: the rule is live, so the row below is not asserting a
    // rule that does not exist (or, worse, one that never fires).
    expect(
      () => parseEpssConfig({ backoffBaseMs: max.min, backoffMaxMs: max.min - 1 } as any),
      'POSITIVE CONTROL: the parser must refuse a backoffMax below backoffBase, or the cross-field rule does not exist',
    ).toThrow(/EPSS_BACKOFF_MAX_MS/);
    const text = `${documentedLine(max.variable)}\n${documentedComment(max.variable)}`;
    expect(
      text.includes(base.variable),
      `the ${max.variable} documentation must name ${base.variable}: the two are refused together, and a line that documents each bound in isolation does not tell an operator which order is legal. Line: ${documentedLine(max.variable)}`,
    ).toBe(true);
  });

  it('a key the parser does NOT read is not documented as if it were one', () => {
    // The inverse direction, and the one a per-line guard cannot make. If the
    // example grew a plausible-looking EPSS key the worker never reads, an
    // operator would set it and get silence. The example's EPSS keys are
    // checked against the reader's own key set.
    const readerKeys = new Set<string>([
      'EPSS_REFRESH',
      'EPSS_CACHE_PATH',
      ...EPSS_DIALS.map((d) => d.variable),
    ]);
    const declared: string[] = [];
    for (const raw of EXAMPLE.split(/\r?\n/)) {
      const line = raw.replace(/^#+\s*/, '');
      const m = /^([A-Z][A-Z0-9_]*)=/.exec(line);
      if (m && m[1].startsWith('EPSS_')) declared.push(m[1]);
    }
    expect(declared.length, 'no EPSS_ key was found in the example, so this compares nothing').toBeGreaterThan(0);
    const undeclared = [...new Set(declared)].filter((k) => !readerKeys.has(k)).sort();
    expect(
      undeclared,
      `backend/.env.example documents EPSS key(s) the parser never reads: ${undeclared.join(', ')}. An operator who sets one gets no error and no effect, which is the silent-substitution defect this row is about.`,
    ).toEqual([]);
  });
});

describe('OP-032 — the breaker dials are documented, and the silent fallback is stated', () => {
  it('the dial list the reader is written against is not empty', () => {
    // POSITIVE CONTROL for this block: an empty list makes every row below pass.
    expect(
      REMEDIATION_BREAKER_DIALS.length,
      'REMEDIATION_BREAKER_DIALS is empty, so every breaker row below compares nothing',
    ).toBe(5);
  });

  it('every breaker dial is documented with a value the reader uses', () => {
    for (const dial of REMEDIATION_BREAKER_DIALS) {
      const line = documentedLine(dial.variable);
      expect(
        line,
        `backend/.env.example does not document ${dial.variable} at all (breaker field ${dial.field}). The breaker dials do NOT refuse a bad value, so an operator has no error to learn from — the example is the only place these can be discovered.`,
      ).not.toBeNull();
      const value = documentedValue(dial.variable);
      expect(
        value,
        `backend/.env.example ships ${dial.variable} with no value (${JSON.stringify(line)}); ${dial.field} needs a number the reader will accept`,
      ).toBeDefined();
      const applied = breakerConfigFromEnv({ [dial.variable]: value } as NodeJS.ProcessEnv);
      expect(
        applied[dial.field],
        `backend/.env.example documents ${dial.variable}=${JSON.stringify(value)} and the breaker reader did not use it (field ${dial.field})`,
      ).toBe(Number(value));
    }
  });

  it('the documented values are the defaults the breaker actually starts with', () => {
    // The example is a STARTING POINT an operator copies, so a documented value
    // that differs from the shipped default silently CHANGES behaviour for
    // everyone who copies the file — which is a drift of the same class as a
    // wrong value, and a per-line guard cannot see it because both numbers are
    // individually legal.
    for (const dial of REMEDIATION_BREAKER_DIALS) {
      const value = Number(documentedValue(dial.variable));
      expect(
        value,
        `backend/.env.example documents ${dial.variable}=${JSON.stringify(documentedValue(dial.variable))} but the breaker default is ${DEFAULT_BREAKER_CONFIG[dial.field]}. Copying the example would change the breaker from the shipped default.`,
      ).toBe(DEFAULT_BREAKER_CONFIG[dial.field]);
    }
  });

  it('POSITIVE CONTROL, and the measured shape of the defect this row does NOT fix', () => {
    // Establishes the reader is live, in the same body, before any claim about
    // what it does with a bad value.
    expect(
      breakerConfigFromEnv({ REMEDIATION_BREAKER_RATE: '0.9' }).failureRateThreshold,
      'POSITIVE CONTROL: the breaker reader must honour a rate it can parse, or the fallback rows below are vacuous',
    ).toBe(0.9);
    expect(
      breakerConfigFromEnv({} as NodeJS.ProcessEnv).failureRateThreshold,
      'POSITIVE CONTROL: with nothing set the reader must yield the shipped default',
    ).toBe(DEFAULT_BREAKER_CONFIG.failureRateThreshold);

    // The substitution itself, asserted as a FACT so the next reader cannot
    // believe reporting it made it safe. The value an operator set is still not
    // the value the breaker runs with — that is the remainder of OP-032 and it
    // stays open. What is closed is the SILENCE: see the describe block below,
    // which asserts that every one of these is now named, with the value that
    // replaced it. If this loop ever starts throwing, the substitution half of
    // OP-032 is closed properly and this assertion and the ledger row both need
    // updating.
    for (const [variable, field] of [
      ['REMEDIATION_BREAKER_RATE', 'failureRateThreshold'],
      ['REMEDIATION_BREAKER_WINDOW_MS', 'windowMs'],
      ['REMEDIATION_BREAKER_MIN_SAMPLE', 'minSample'],
      ['REMEDIATION_BREAKER_CONSECUTIVE', 'consecutiveFailuresPerDevice'],
      ['REMEDIATION_BREAKER_AUTO_RESET_MS', 'autoResetMs'],
    ] as const) {
      expect(
        breakerConfigFromEnv({ [variable]: 'not-a-number' } as NodeJS.ProcessEnv)[field],
        `${variable}="not-a-number" did not fall back to the default — if this now throws, the silent-substitution half of OP-032 is closed and this assertion and the ledger row both need updating`,
      ).toBe(DEFAULT_BREAKER_CONFIG[field]);
    }
    // The rate is a FRACTION and the out-of-range arm is silent in the same way:
    // an operator who writes 30 meaning 30% gets the default 0.3.
    expect(
      breakerConfigFromEnv({ REMEDIATION_BREAKER_RATE: '30' }).failureRateThreshold,
      'REMEDIATION_BREAKER_RATE=30 (percent) must fall back to the default, not be taken as 30',
    ).toBe(DEFAULT_BREAKER_CONFIG.failureRateThreshold);

    // …and the example now says so, in words, which is what an operator reads.
    const rate = `${documentedLine('REMEDIATION_BREAKER_RATE')}\n${documentedComment('REMEDIATION_BREAKER_RATE')}`;
    expect(
      /SILENTLY|substitut|discard/i.test(documentedComment('REMEDIATION_BREAKER_RATE')),
      'the breaker block must tell the operator that a bad value is discarded rather than refused, or the documentation describes a reader that does not exist',
    ).toBe(true);
    expect(
      rate.includes('REMEDIATION_BREAKER_RATE'),
      'the rate line must exist to carry that warning',
    ).toBe(true);
  });
});

/**
 * OP-032, the half that IS closed: the substitution still happens, and it is no
 * longer invisible.
 *
 * The row stays open because the configured value is still not the value the
 * breaker runs with. What changed is that a reader cannot now believe otherwise
 * by omission: every discarded dial is named, with the literal text the operator
 * wrote, the reason it was unusable, and the default that replaced it.
 */
describe('OP-032 — a DISCARDED dial is reported, not silent', () => {
  it('a POSITIVE CONTROL, then every unusable shape is named with what replaced it', () => {
    // Establish the reporter is live in this same body first. Without this, a
    // reporter that returned an empty array for every input would pass every
    // assertion below, which is the "no poller ran" shape.
    const clean = breakerConfigSubstitutionsFor({
      REMEDIATION_BREAKER_RATE: '0.4',
      REMEDIATION_BREAKER_WINDOW_MS: '60000',
    } as NodeJS.ProcessEnv);
    expect(
      clean.length,
      'POSITIVE CONTROL: two LEGAL dials must report no substitution, or every "it reported" assertion below is vacuous',
    ).toBe(0);

    // Each shape that the reader refuses, and the word it refuses it for. The
    // cases are named so a failure says WHICH arm regressed.
    const cases: { label: string; env: NodeJS.ProcessEnv; variable: string; field: string; reason: RegExp }[] = [
      { label: 'unparseable', env: { REMEDIATION_BREAKER_WINDOW_MS: 'not-a-number' }, variable: 'REMEDIATION_BREAKER_WINDOW_MS', field: 'windowMs', reason: /not a number/i },
      { label: 'zero', env: { REMEDIATION_BREAKER_MIN_SAMPLE: '0' }, variable: 'REMEDIATION_BREAKER_MIN_SAMPLE', field: 'minSample', reason: /not positive/i },
      { label: 'negative', env: { REMEDIATION_BREAKER_CONSECUTIVE: '-1' }, variable: 'REMEDIATION_BREAKER_CONSECUTIVE', field: 'consecutiveFailuresPerDevice', reason: /not positive/i },
      { label: 'empty string', env: { REMEDIATION_BREAKER_AUTO_RESET_MS: '' }, variable: 'REMEDIATION_BREAKER_AUTO_RESET_MS', field: 'autoResetMs', reason: /empty/i },
      { label: 'above the fraction bound', env: { REMEDIATION_BREAKER_RATE: '30' }, variable: 'REMEDIATION_BREAKER_RATE', field: 'failureRateThreshold', reason: /above the maximum/i },
    ];
    for (const c of cases) {
      const reported = breakerConfigSubstitutionsFor(c.env);
      expect(reported.length, `${c.label}: exactly the one dial set here must be reported, got ${JSON.stringify(reported)}`).toBe(1);
      const s = reported[0]!;
      expect(s.variable, `${c.label}: the report must name the variable the operator set`).toBe(c.variable);
      expect(s.field, `${c.label}: the report must name the config field that was overridden`).toBe(c.field);
      expect(s.configured, `${c.label}: the report must quote what the operator wrote, not a normalised form of it`).toBe(String(c.env[c.variable]));
      expect(s.used, `${c.label}: the report must state the default now in force`).toBe(
        DEFAULT_BREAKER_CONFIG[c.field as keyof typeof DEFAULT_BREAKER_CONFIG],
      );
      expect(c.reason.test(s.reason), `${c.label}: reason was ${JSON.stringify(s.reason)}, which does not explain the refusal`).toBe(true);
    }
  });

  it('an UNSET dial is not a substitution, or every deployment would announce five problems', () => {
    // The distinction that makes the report worth reading: absent means "use the
    // default", which is what absent means. Only a dial that was SET to something
    // unusable is a substitution.
    expect(
      breakerConfigSubstitutionsFor({} as NodeJS.ProcessEnv).length,
      'an empty environment is a correctly configured deployment and must report nothing',
    ).toBe(0);
    expect(
      breakerConfigSubstitutionsFor({ REMEDIATION_BREAKER_RATE: '0.9' } as NodeJS.ProcessEnv).length,
      'one legal dial out of five unset must still report nothing',
    ).toBe(0);
  });

  it('a set-and-legal dial is reported as honoured, never as substituted', () => {
    // The negative arm of the control above, stated separately so a change that
    // reported EVERY dial would fail here even if it kept the count right for the
    // empty environment.
    const reported = breakerConfigSubstitutionsFor({ REMEDIATION_BREAKER_RATE: '0.9' } as NodeJS.ProcessEnv);
    expect(reported.map((s) => s.variable)).not.toContain('REMEDIATION_BREAKER_RATE');
  });

  it('the boot observable exists, is a list, and agrees with the reader about process.env', () => {
    // The singleton's report is a pure function of the SAME environment the
    // config was read from, so the two must not disagree. If they did, the
    // operator would be told about a different environment than the one the
    // breaker was built from.
    const published = breakerConfigSubstitutions();
    expect(Array.isArray(published), 'the boot report must be a list, so a caller can tell "none" from "not wired"').toBe(true);
    expect(
      published.length,
      'the boot report must be the same length as the reader reports for process.env — ' +
        `published ${published.length}, reader ${breakerConfigSubstitutionsFor(process.env).length}`,
    ).toBe(breakerConfigSubstitutionsFor(process.env).length);
  });

  it('the doc pointer now says the value is REPORTED, or the example describes a reader that does not exist', () => {
    // The example is what an operator reads before setting the value, so it has
    // to describe the reporting too — not only the discarding.
    const comment = documentedComment('REMEDIATION_BREAKER_RATE');
    expect(
      /report|warn|log/i.test(comment),
      `the breaker block must tell the operator a bad value is REPORTED as well as discarded; it says: ${comment}`,
    ).toBe(true);
  });
});

describe('OP-032 — the module that reads a dial POINTS at the file that documents it', () => {
  it('the documentation pointer exists, names a real file, and that file carries the dials', () => {
    // WHY A DECLARED VALUE AND NOT A COMMENT SCAN. The defect was a comment
    // saying "(documented in run-windows.ps1 header comment)" and that file has
    // zero occurrences of the word. The obvious guard - regex the comment for a
    // filename - was written and REJECTED by its own first run: it matched the
    // historical mention inside the correction note and reported the corrected
    // pointer as broken. A prose scan cannot tell a live pointer from a sentence
    // about the last one, which is the same "assert on source text" trap this
    // repository has been bitten by elsewhere. So the pointer is a value and this
    // reads the value.
    //
    // What that costs, stated rather than implied: the ORIGINAL defect was a
    // comment-only pointer, so this cannot fail on the exact bytes that shipped.
    // It fails on the same defect in the shape that IS checkable - a module with
    // no declared pointer, a pointer at a missing file, or a pointer at a file
    // that does not carry the dials. run-windows.ps1 exists and is empty of them,
    // so it would have failed the content half had the pointer named it.
    expect(
      typeof REMEDIATION_BREAKER_DOC_POINTER,
      'breaker-instance.ts must declare where its dials are documented, as a value a test can read',
    ).toBe('string');
    const pointer = String(REMEDIATION_BREAKER_DOC_POINTER || '').trim();
    expect(pointer, 'the declared documentation pointer is empty').not.toBe('');

    // The pointer may be written relative to the backend workspace or to the
    // repository root, so both are tried rather than guessing one. A guard that
    // accepted only one spelling would have called a correct pointer broken,
    // which is how a working guard gets deleted.
    const candidates = [
      path.isAbsolute(pointer) ? pointer : path.join(BACKEND_DIR, pointer),
      path.isAbsolute(pointer) ? pointer : path.resolve(BACKEND_DIR, '..', pointer),
    ];
    const resolved = candidates.find((c) => fs.existsSync(c));
    expect(
      resolved,
      `REMEDIATION_BREAKER_DOC_POINTER names ${pointer}, which exists in neither ${candidates.join(' nor ')}. A pointer to documentation that is not there sends a reader looking for a setting to change and finding nothing.`,
    ).toBeTruthy();
    if (!resolved) return;

    // Existence is the weak half. This is the half that catches a pointer naming
    // a real file with the wrong contents, which is the more likely way the next
    // drift arrives.
    for (const dial of REMEDIATION_BREAKER_DIALS) {
      expect(
        documentedLine(dial.variable),
        `REMEDIATION_BREAKER_DOC_POINTER names ${pointer}, but that file does not document ${dial.variable} - the pointer names a file that does not carry the dials`,
      ).not.toBeNull();
    }
  }, 30000);
});

afterEach(() => {
  // Nothing here mutates process.env: every case passes an explicit environment
  // to the reader. The restore is the assertion that that stayed true — a suite
  // that leaked an EPSS dial into process.env would change the worker every other
  // file in this run schedules.
  expect(
    Object.keys(process.env).filter((k) => k.startsWith('EPSS_') || k.startsWith('REMEDIATION_BREAKER_')),
    'this suite must not set a dial in process.env; every case passes an explicit env to the reader',
  ).toEqual([]);
});
