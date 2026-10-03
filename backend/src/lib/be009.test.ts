import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  __resetCrlCacheForTests,
  __ageCrlCacheForTests,
  isRevoked,
  revocationStateFor,
  revocationStateForAny,
  revokeDeviceCert,
} from './pki.js';
import { deviceIdentityCheck } from '../main.js';

/**
 * BE-009 — revocation is a security decision with a DENY-ON-UNKNOWN state, not
 * an optional enrichment with a negative default.
 *
 * THE DEFECT, as found in the code. `readCrlCached()` caught every
 * stat/read/parse failure and returned a LIST: last-known-good for five seconds,
 * and after that an EMPTY one. `isRevoked()` wrapped even that in
 * `catch { return false; }`. The device gate in `main.ts` then wrapped the file
 * check in a bare `catch {}` and, on the CRL-DP path, EXPLICITLY assigned
 * `revoked = false` when the checker threw. So every way the revocation
 * authority could fail to answer — missing, unreadable, torn by a crash, DP
 * offline — produced the same verdict as a clean authority: "not revoked". A
 * revoked device certificate kept passing the gate for exactly as long as the
 * revocation source was broken.
 *
 * THE FIX is the third state (`unavailable`) plus a gate that spends it as a
 * 503. A genuine revocation still answers 401, and an absent CRL is still
 * correctly empty (a fresh install has revoked nothing).
 *
 * EVERY NEGATIVE CLAIM HERE HAS ITS POSITIVE CONTROL IN THE SAME TEST, because
 * "the gate refused" is otherwise indistinguishable from "the gate is broken",
 * and "the list says revoked" from "the helper always says revoked".
 */

let dir = '';
const crlFile = () => path.join(dir, 'crl.json');
const CLEAN_SERIAL = 'aabbccddeeff0011';
const REVOKED_SERIAL = '9988776655443322';

function writeCrl(contents: string): void {
  fs.writeFileSync(crlFile(), contents, 'utf8');
  __resetCrlCacheForTests();
}

/**
 * Break the file WITHOUT clearing the cache — i.e. the real shape of a read
 * outage, where the process still holds the last list it successfully read.
 * `writeCrl` resets, so using it here would erase the very state the bounded
 * window exists to serve.
 */
function breakCrl(contents = 'not json at all'): void {
  const before = fs.statSync(crlFile()).mtimeMs;
  fs.writeFileSync(crlFile(), contents, 'utf8');
  const after = fs.statSync(crlFile()).mtimeMs;
  if (after === before) {
    // THE REASON THIS HELPER IS NOT A ONE-LINER, and it was a real flake the lead
    // found by running this file six times, not by reading it. The reader treats a
    // cached list as fresh when the file's mtime is UNCHANGED and the 60s TTL has
    // not expired (pki.ts, `crlCache.mtimeMs === mtimeMs`), so whether this
    // helper actually broke anything depended on whether two writes straddled a
    // filesystem last-write-time tick. NTFS refreshes that stamp on a timer, so
    // the two writes share a value on a fast machine and split on a loaded one -
    // which is why the stale-window POSITIVE CONTROL failed in 2 of 6 identical
    // runs while the rest of the file was stable, and why it passed alone and
    // failed in a full suite. The state under test was always correct; the TRIGGER
    // for observing it was not deterministic.
    //
    // So the mtime is moved explicitly when the filesystem did not move it. The
    // bounded window is deliberately untouched: `crlCache.at` is the cache's own
    // timestamp, so this does NOT age the five-second failed-read window, and this
    // test still exercises "inside the window". The next test is the one that ages
    // it on purpose to prove the window is a bound.
    const nudged = new Date(after + 1000);
    fs.utimesSync(crlFile(), nudged, nudged);
  }
}

/**
 * Age the last successful read past the failed-read window, by back-dating the
 * file's mtime AND the cache stamp the reader compares against. The window is
 * five seconds of wall clock; a test must not sleep for it, so the clock the
 * reader uses is moved instead of the reader.
 */
function ageCachedRead(ms = 3_600_000): void {
  const past = new Date(Date.now() - ms);
  try { fs.utimesSync(crlFile(), past, past); } catch {}
  __ageCrlCacheForTests(past.getTime());
}

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-crl-be009-'));
  process.env.VMR_CA_DIR = dir;
  __resetCrlCacheForTests();
});

afterEach(() => {
  delete process.env.VMR_CA_DIR;
  __resetCrlCacheForTests();
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
});

describe('BE-009a — the three states, and which of them are "not revoked"', () => {
  it('POSITIVE CONTROL: a list that exists and parses answers for the serial it names', () => {
    writeCrl(JSON.stringify([REVOKED_SERIAL]));

    const revoked = revocationStateFor(REVOKED_SERIAL);
    expect(revoked.revoked, 'a named serial IS revoked').toBe(true);
    expect(revoked.source).toBe('crl');
    expect(revoked.serials).toBe(1);

    const clean = revocationStateFor(CLEAN_SERIAL);
    expect(clean.revoked, 'a serial the list does not name is not revoked').toBe(false);
    expect(clean.source, 'and that answer came from a healthy authority, not from a failure').toBe('crl');
  });

  it('an ABSENT list is a legitimately empty list, not a failure', () => {
    // `revokeDeviceCert` creates the file on its first write, so a fresh install
    // has none. Reading "nothing revoked" here is correct; conflating it with a
    // broken list is what the row is about.
    expect(fs.existsSync(crlFile())).toBe(false);
    const state = revocationStateFor(CLEAN_SERIAL);
    expect(state.revoked).toBe(false);
    expect(state.source, 'an absent CRL is the healthy empty case').toBe('crl');
  });

  it('a MALFORMED list is `unavailable`, and never "not revoked"', () => {
    // Exactly the torn-file case the atomic write was introduced to stop — and
    // exactly the case that used to resolve to an empty list.
    writeCrl('[{"serial": "truncat');

    const state = revocationStateFor(REVOKED_SERIAL);
    expect(state.source, 'a CRL that exists and cannot be parsed is an unavailable authority').toBe('unavailable');
    expect(state.reason, 'the refusal must say why, so an operator can act on it').toBeTruthy();
    // The verdict itself is still false — a boolean has nowhere to put "unknown" —
    // which is exactly why `source` is the field a caller MUST read.
    expect(typeof state.revoked).toBe('boolean');
  });

  it('a CRL that parses to a non-array is also `unavailable`', () => {
    writeCrl('{"not":"a list"}');
    expect(revocationStateFor(CLEAN_SERIAL).source).toBe('unavailable');
  });

  it('POSITIVE CONTROL for the stale window: a revoked serial stays revoked when the list goes bad', () => {
    // Read once so the cache holds the real list...
    writeCrl(JSON.stringify([REVOKED_SERIAL]));
    expect(revocationStateFor(REVOKED_SERIAL).revoked).toBe(true);

    // ...then break the file INSIDE the bounded window, with the cache left
    // alone. The last-known-good list keeps answering, and it says so.
    breakCrl();
    // A POSITIVE CONTROL for the PREMISE, and it is here because the premise is
    // the whole test. The reader keys its cache on this file's mtime and compares
    // with `===`, so if the two writes above did not produce a stamp it can tell
    // apart, "the list went bad" was never established and the reader took its
    // cache-hit path - serving `crl`, not `crl-stale`. The assertions below would
    // then be checking the healthy path under a failure-path label.
    //
    // It is deliberately NOT `expect(newMtime).not.toBe(oldMtime)`. That was the
    // first attempt and it is a guard that cannot fail: `mtimeMs` is a float and
    // no filesystem operation round-trips one exactly, so the comparison passes
    // whatever happened. Measured rather than assumed - a probe wrote, stat-ed and
    // wrote again, then read back `...528.7146` becoming `...528.715` after a
    // utimes round trip. What IS checkable without depending on timestamp
    // granularity is that a re-read cannot possibly succeed, because the bytes on
    // disk are not a list.
    expect(
      () => JSON.parse(fs.readFileSync(crlFile(), 'utf8')),
      'breakCrl must leave bytes no reader can parse, or this case asserts the ' +
        'cache-hit path under a failure-path label',
    ).toThrow();

    const stale = revocationStateFor(REVOKED_SERIAL);
    expect(stale.source).toBe('crl-stale');
    expect(stale.staleServed, 'serving stale data must be reported, not silent').toBe(true);
    expect(stale.revoked, 'the bounded window exists so a revocation survives a read outage').toBe(true);
  });

  it('outside the bounded window the authority is `unavailable`, not stale-and-silently-forever', () => {
    // The old code re-stamped the cache timestamp on every failed read, so the
    // five-second window could never expire: the stale list was served
    // indefinitely. Prove the bound is a bound by ageing the cache.
    writeCrl(JSON.stringify([REVOKED_SERIAL]));
    expect(revocationStateFor(CLEAN_SERIAL).source).toBe('crl');

    // Age the cached read past the failed-read window, then break the file.
    ageCachedRead();
    breakCrl();

    const state = revocationStateFor(REVOKED_SERIAL);
    expect(state.source, 'past the window the authority is unavailable, not quietly stale forever').toBe('unavailable');
  });

  it('revokeDeviceCert writes a list that is immediately readable back', () => {
    revokeDeviceCert(REVOKED_SERIAL);
    const state = revocationStateFor(REVOKED_SERIAL);
    expect(state.source).toBe('crl');
    expect(state.revoked).toBe(true);
    // The serial-normalisation contract: a leading zero must not be a bypass.
    revokeDeviceCert('0' + REVOKED_SERIAL);
    expect(revocationStateFor(REVOKED_SERIAL).revoked).toBe(true);
  });

  it('revocationStateForAny refuses when ANY of the identifiers cannot be checked', () => {
    writeCrl('[');
    const state = revocationStateForAny([CLEAN_SERIAL, REVOKED_SERIAL]);
    expect(state.source, 'one unanswerable question makes the whole answer unanswerable').toBe('unavailable');
  });

  it('revocationStateForAny reports a revocation on ANY of the identifiers', () => {
    writeCrl(JSON.stringify([REVOKED_SERIAL]));
    const state = revocationStateForAny([CLEAN_SERIAL, REVOKED_SERIAL]);
    expect(state.revoked).toBe(true);
    expect(state.source).toBe('crl');
    // And the healthy answer, so the two are distinguishable.
    expect(revocationStateForAny([CLEAN_SERIAL, 'another']).revoked).toBe(false);
  });
});

describe('BE-009b — the device gate spends the third state', () => {
  /** A request presenting `fingerprint` as the device-identity pin. */
  function fakeReq(fingerprint: string): any {
    // No socket: a plain-HTTP request with no TLS client certificate, which is
    // 100% of the fingerprint-pinned traffic this gate serves. The header is the
    // one the gate actually reads.
    return { headers: { 'x-vmr-cert-fingerprint': fingerprint }, socket: null };
  }

  it('the gate is reachable and says OK for a clean device on a healthy list', async () => {
    // POSITIVE CONTROL for every refusal below. Driven through the REAL gate
    // function against the REAL database, so "the gate refused" cannot be
    // confused with "the gate is missing".
    const { prisma } = await import('./prisma.js');
    writeCrl(JSON.stringify([REVOKED_SERIAL]));
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const id = `dev_be009_ok_${Math.random().toString(36).slice(2, 9)}`;
    await prisma.device.create({
      data: { id, tenantId: tenant!.id, hostname: id, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'lab', certFingerprint: CLEAN_SERIAL } as any,
    });
    try {
      const verdict = await deviceIdentityCheck(fakeReq(CLEAN_SERIAL), id);
      expect(verdict, `a clean device on a healthy list must authenticate, got ${JSON.stringify(verdict)}`).toBe('ok');
    } finally {
      await prisma.device.deleteMany({ where: { id } }).catch(() => {});
    }
  }, 60000);

  it('a REVOKED fingerprint is refused with 401', async () => {
    const { prisma } = await import('./prisma.js');
    writeCrl(JSON.stringify([REVOKED_SERIAL]));
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const id = `dev_be009_rev_${Math.random().toString(36).slice(2, 9)}`;
    await prisma.device.create({
      data: { id, tenantId: tenant!.id, hostname: id, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'lab', certFingerprint: REVOKED_SERIAL } as any,
    });
    try {
      const verdict: any = await deviceIdentityCheck(fakeReq(REVOKED_SERIAL), id);
      expect(verdict.status).toBe(401);
      expect(verdict.error).toMatch(/revoked/i);
    } finally {
      await prisma.device.deleteMany({ where: { id } }).catch(() => {});
    }
  }, 60000);

  it('a BROKEN revocation authority is a retryable 503, not a pass', async () => {
    const { prisma } = await import('./prisma.js');
    // A device whose fingerprint is NOT on any list, so the only thing that can
    // refuse this request is the broken authority itself. If the gate still
    // answers 'ok' here, the revocation check is decorative.
    writeCrl(JSON.stringify([REVOKED_SERIAL]));
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const id = `dev_be009_broken_${Math.random().toString(36).slice(2, 9)}`;
    await prisma.device.create({
      data: { id, tenantId: tenant!.id, hostname: id, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'lab', certFingerprint: CLEAN_SERIAL } as any,
    });
    try {
      // Establish the baseline on the healthy list FIRST: this same device with
      // this same fingerprint is accepted. Without that, the 503 below could be
      // the fingerprint never matching anything at all.
      expect(await deviceIdentityCheck(fakeReq(CLEAN_SERIAL), id)).toBe('ok');

      // Now break the authority, out here in the cache window's reach, and ask
      // again. The gate must refuse rather than read the failure as "clean".
      ageCachedRead();
      breakCrl();

      const verdict: any = await deviceIdentityCheck(fakeReq(CLEAN_SERIAL), id);
      expect(verdict, 'a broken revocation authority must not authenticate a device').not.toBe('ok');
      expect(verdict.status, 'an unknown revocation state is retryable, not a rejection of the credential').toBe(503);
      expect(verdict.error).toMatch(/revocation state unavailable/i);
    } finally {
      await prisma.device.deleteMany({ where: { id } }).catch(() => {});
    }
  }, 60000);
});

describe('BE-009c — the boolean form is documented as the wrong tool', () => {
  it('isRevoked still answers the happy path, and is NOT a safe authorization input', () => {
    writeCrl(JSON.stringify([REVOKED_SERIAL]));
    expect(isRevoked(REVOKED_SERIAL)).toBe(true);
    expect(isRevoked(CLEAN_SERIAL)).toBe(false);

    // On a broken authority it answers `false` — indistinguishable from clean.
    // This test exists to make that limitation a pinned, named fact rather than
    // a trap for the next caller, and it is why the gate uses the tri-state.
    ageCachedRead();
    breakCrl();
    expect(isRevoked(CLEAN_SERIAL)).toBe(false);
    expect(revocationStateFor(CLEAN_SERIAL).source, '...while the state says why').toBe('unavailable');
  });
});
