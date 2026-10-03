import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import crypto from 'node:crypto';
import {
  ingestBundle,
  verifyBundleSignature,
  intelSignatureCounts,
  signatureStateClaimsVerification,
  unsignedImportPermitted,
  INTEL_SIGNATURE_STATES,
} from './ingestor.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';

/**
 * BE-058 — the field is named `verified` and its value was a skip.
 *
 * `verifyBundleSignature` used to answer `{ verified: true, reason:
 * 'no_key_stub' }` when `INTEL_PUBLIC_KEY` was unset, behind a warning that
 * called itself a "dev/stub". It was the DEFAULT branch of a production
 * function on the default configuration, so an unsigned bundle was reported as
 * verified and could not be told apart from a checked one.
 *
 * WHAT THIS FILE IS DELIBERATELY BUILT AROUND, because the obvious version of
 * it would have been green with the whole defect present:
 *
 * 1. THE CALLER IS THE UNIT UNDER TEST. Every refusal here is driven through
 *    `ingestBundle`, not through `verifyBundleSignature` alone. The wave-1
 *    lesson is that a test of the predicate cannot catch an inactive caller —
 *    and this row's `ingestBundle` had a fully written refusal guard that was
 *    UNREACHABLE, because it branched on `!verified.verified` and the no-key
 *    verdict arrived carrying `true`. A verifier-only test would not have seen
 *    that, and neither would any existing test.
 * 2. EVERY NEGATIVE CLAIM HAS ITS POSITIVE CONTROL IN THE SAME RUN. The
 *    "unsigned bundles are refused" assertions are worthless on their own: a
 *    build that refused everything, or a build that never reached the
 *    verifier, satisfies every one of them. So the SAME BYTES are imported
 *    successfully when signed, in the same file, and `ed25519-ok` is asserted
 *    before any refusal is claimed.
 * 3. "THE VERIFIER WAS CALLED" IS ASSERTED, NOT ASSUMED. A refusal that is
 *    never reached looks identical to a refusal that works. The counter
 *    returned by `intelSignatureCounts()` is seeded with EVERY state at zero —
 *    including the states that have never occurred — so a delta of 0 after a
 *    refused import means the verdict was never produced, and the test fails
 *    rather than passing for the wrong reason. A counter that only grows when
 *    something happens cannot tell "never happened" from "not tracked".
 *
 * NO DATABASE GUARD SKIPS ANYTHING. The accept path needs a working database,
 * and it is the positive control for the whole file, so a missing database is
 * a FAILURE here (`expect(await isDbAvailable()).toBe(true)`) rather than a
 * silent return. That is the loud form, which the silent-skip ratchet does not
 * count, and it is the honest one: a run with no database would otherwise
 * report that unsigned bundles are refused, having refused nothing.
 */

const ENV_KEYS = ['INTEL_PUBLIC_KEY', 'VMR_ALLOW_UNSIGNED_BUNDLES', 'NODE_ENV'] as const;
let savedEnv: Record<string, string | undefined> = {};

function setEnv(k: string, v: string | undefined) {
  if (v === undefined) delete process.env[k];
  else process.env[k] = v;
}
function restoreEnv() {
  for (const k of ENV_KEYS) {
    const v = savedEnv[k];
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
}

let pubB64: string;
let privKey: crypto.KeyObject;
/** An RSA public key in PEM: a REAL, parseable key of the wrong type. */
let rsaPem: string;
let tenantId: string | null = null;
const createdCves: string[] = [];

/** `CVE-2099-*` is the reserved family, and the suffix is unique per call. */
function bundleBytes(cve?: string): Buffer {
  const id = cve || `CVE-2099-${1000 + Math.floor(Math.random() * 8999)}`;
  createdCves.push(id);
  return Buffer.from(JSON.stringify([{ cveId: id, cvss: 7.5, description: 'be058 fixture' }]));
}
const sign = (bytes: Buffer) => crypto.sign(null, bytes, privKey).toString('base64');

function countOf(state: string): number {
  return intelSignatureCounts().counts[state];
}

beforeAll(async () => {
  savedEnv = Object.fromEntries(ENV_KEYS.map((k) => [k, process.env[k]]));
  // The positive control of the entire file. Loud, not a skip.
  expect(await isDbAvailable(), 'BE-058 needs a real database: the accept path is the positive control every refusal here depends on').toBe(true);
  const pair = crypto.generateKeyPairSync('ed25519');
  pubB64 = (pair.publicKey.export({ format: 'jwk' }) as any).x as string;
  privKey = pair.privateKey;
  const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  rsaPem = rsa.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  // Scope the risk recompute to one tenant so the accept path is cheap; a
  // platform-wide recompute over the whole test database is not what this row
  // is measuring, and it is the only expensive thing `ingestBundle` does.
  const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  tenantId = tenant?.id ?? null;
}, 120000);

afterAll(async () => {
  restoreEnv();
  if (createdCves.length) {
    await prisma.vulnerability.deleteMany({ where: { cveId: { in: createdCves } } }).catch(() => {});
  }
}, 60000);

describe('BE-058: the outcome vocabulary is closed, and only `ed25519-ok` claims anything', () => {
  it('the vocabulary has no duplicates and is exactly the set the code can produce', () => {
    expect(new Set(INTEL_SIGNATURE_STATES).size, 'the vocabulary contains a duplicate').toBe(INTEL_SIGNATURE_STATES.length);
    expect(INTEL_SIGNATURE_STATES).toContain('ed25519-ok');
    // The row's own vocabulary: a named refusal for an unset key.
    expect(INTEL_SIGNATURE_STATES).toContain('no-key');
  });

  it('EXACTLY ONE state claims verification, and it is the one where a signature was checked', () => {
    const claiming = INTEL_SIGNATURE_STATES.filter(signatureStateClaimsVerification);
    // If this ever reads ['ed25519-ok', 'no-key'] the row is open again.
    expect(claiming, 'more than one state claims provenance').toEqual(['ed25519-ok']);
  });

  it('ONE INPUT PER FAILURE MODE, and no two modes share a state', () => {
    const good = bundleBytes();
    const rsa = crypto.createPublicKey(rsaPem); // parsed, and still the wrong type
    expect(rsa.asymmetricKeyType).toBe('rsa');
    const otherBytes = Buffer.from('a different bundle entirely');

    // One row per FAILURE MODE, not per input variation. Two unusable key
    // materials — base64 of the wrong length, and a parseable RSA public key —
    // are the SAME fact ("you provisioned something that is not an ed25519
    // public key") reached two ways, so they deliberately share a state.
    // Over-splitting them would be its own lie: two names for one fact is not
    // more information, it is two chances for one of them to drift. An earlier
    // version of this table listed them as two modes and the injectivity
    // assertion below caught the collapse rather than the code.
    const cases: Array<[string, string | undefined, Buffer, string | undefined]> = [
      // [label, key, bundle, signature]
      ['no public key provisioned', undefined, good, sign(good)],
      ['key provisioned, bundle carries no signature', pubB64, good, undefined],
      ['key is not 32 raw bytes', Buffer.alloc(16, 7).toString('base64'), good, sign(good)],
      ['key is a parseable non-ed25519 key', rsaPem, good, sign(good)],
      ['signature is not 64 bytes', pubB64, good, Buffer.alloc(3, 1).toString('base64')],
      ['signature does not verify over these bytes', pubB64, good, sign(otherBytes)],
      ['correctly signed', pubB64, good, sign(good)],
    ];

    const observed = cases.map(([label, key, bytes, sig]) => {
      const v = verifyBundleSignature(bytes, sig, key);
      expect(INTEL_SIGNATURE_STATES, `case "${label}" produced ${v.state}, which is not in the closed vocabulary`).toContain(v.state);
      return { label, state: v.state, verified: v.verified, detail: v.detail };
    });

    // Checked as a SET: one-at-a-time assertions cannot see a collapse, and a
    // collapse is the entire defect class this row is filed under.
    const distinct = new Set(observed.map((o) => o.state));
    expect(
      distinct.size,
      `these failure modes collapsed onto fewer states than inputs:\n${observed.map((o) => `  ${o.label} -> ${o.state}`).join('\n')}`,
    ).toBe(6);
    // The only two unusable-key shapes share `unusable-public-key`, on purpose.
    expect(observed.filter((o) => o.state === 'unusable-public-key').map((o) => o.label).sort()).toEqual([
      'key is a parseable non-ed25519 key',
      'key is not 32 raw bytes',
    ]);
    // Across all seven inputs, the only `verified: true` is the one where a
    // real ed25519 check ran over the real bytes.
    expect(observed.filter((o) => o.verified).map((o) => o.label)).toEqual(['correctly signed']);
    // Every refusal says something an operator can act on.
    for (const o of observed.filter((x) => !x.verified)) {
      expect(o.detail.length, `"${o.label}" refused without saying why`).toBeGreaterThan(0);
    }
  });

  it('the table above covers the vocabulary except `verify-exception`, which no input reaches — and that is measured, not assumed', () => {
    // `verify-exception` is the one member of the vocabulary with no reachable
    // input, and the reason is a measurement on this runtime (node v24.20.0),
    // not a preference:
    //
    //   verify(null, data, <ed25519 key>, <64-byte garbage>)  -> false, no throw
    //   verify(null, data, <ed25519 key>, <32-byte signature>) -> false, no throw
    //   createPublicKey(<raw base64 that is not a PEM>)        -> ERR_OSSL_UNSUPPORTED
    //
    // So with a key already proven to be ed25519 (that is what
    // `unusable-public-key` guarantees) and a signature already proven to be 64
    // bytes (that is what `bad-signature-length` guarantees), node's `verify`
    // answers a boolean. The catch is kept anyway, because a throw from a
    // foreign API must not become a 500, and because a later node could change
    // this — but the state is recorded here as DEFENSIVE rather than claimed as
    // covered, which is the difference between a test that means something and
    // a test that asserts a code path does not exist.
    //
    // What IS asserted, and is reachable: on the validated path the check RUNS
    // and answers one of the two checking states, never the defensive one. A
    // `verify-exception` here would mean the guard before it stopped guarding.
    const bytes = bundleBytes();
    expect(verifyBundleSignature(bytes, sign(bytes), pubB64).state).toBe('ed25519-ok');
    expect(verifyBundleSignature(bytes, Buffer.alloc(64, 3).toString('base64'), pubB64).state).toBe('bad-signature');
    expect(verifyBundleSignature(bytes, Buffer.alloc(63, 3).toString('base64'), pubB64).state).toBe('bad-signature-length');
    // And the vocabulary is exactly those six reachable states plus the one
    // defensive member — so a state added to the vocabulary without a case
    // here, or a case here without a state, both fail.
    const reachable = new Set(['ed25519-ok', 'no-key', 'unusable-public-key', 'missing-signature', 'bad-signature-length', 'bad-signature']);
    expect([...INTEL_SIGNATURE_STATES].filter((s) => !reachable.has(s))).toEqual(['verify-exception']);
    // A defensive state is still a non-claiming state. If this ever reads true,
    // an exception in the check has become a pass.
    expect(signatureStateClaimsVerification('verify-exception')).toBe(false);
  });
});

describe('BE-058: an ABSENCE is never turned into a VERDICT about something else', () => {
  it('an unset key is `no-key` whatever the bundle carries — the configuration gap is not reported as a property of the bundle', () => {
    // The trap, stated as a test. Two absences meet here: no key AND no
    // signature. The operator's answer is "set INTEL_PUBLIC_KEY", so that is
    // what the state has to say. Reporting `missing-signature` would send them
    // to re-sign a file that was never the problem — which is one failure mode
    // swallowing another, and `no-key` reaching `true` is how the whole row
    // started.
    const bytes = bundleBytes();
    const shapes: Array<[string, string | undefined]> = [
      ['no signature at all', undefined],
      ['a correct signature', sign(bytes)],
      ['a garbage signature', 'not base64 at all'],
      ['an empty-string signature', ''],
      ['a signature of the wrong length', Buffer.alloc(3, 1).toString('base64')],
    ];
    const savedKey = process.env.INTEL_PUBLIC_KEY;
    delete process.env.INTEL_PUBLIC_KEY;
    try {
      for (const [label, sig] of shapes) {
        const v = verifyBundleSignature(bytes, sig);
        expect(v.state, `with no key and ${label}, the verdict was ${v.state}`).toBe('no-key');
        expect(v.verified, `with no key and ${label}, provenance was CLAIMED`).toBe(false);
      }
    } finally {
      setEnv('INTEL_PUBLIC_KEY', savedKey);
    }

    // POSITIVE CONTROL, in the same test: the very same bytes and the very same
    // "no signature" shape are a DIFFERENT state once a key exists, which is
    // what makes `no-key` a statement about the deployment rather than a
    // relabelling of the other five refusals.
    const withKey = verifyBundleSignature(bytes, undefined, pubB64);
    expect(withKey.state).toBe('missing-signature');
    expect(withKey.verified).toBe(false);
  });

  it('a bundle that is not even JSON is refused by the signature decision, not by a crash', () => {
    // A parser-shaped failure and a signature-shaped failure must not be the
    // same event. This only holds because the verdict is made before the bytes
    // are parsed, and it is asserted here so a future reordering is visible.
    const notJson = Buffer.from('this is not a bundle');
    const v = verifyBundleSignature(notJson, undefined);
    expect(v.state).toBe('no-key');
    expect(v.verified).toBe(false);
  });
});

describe('BE-058: the CALLER enforces the verdict — ingestBundle, not the verifier alone', () => {
  it('POSITIVE CONTROL, then the negative: the SAME bytes import when signed and are refused when the key is absent', async () => {
    const cve = `CVE-2099-${1000 + Math.floor(Math.random() * 8999)}`;
    const bytes = bundleBytes(cve);
    const sig = sign(bytes);
    const okBefore = countOf('ed25519-ok');
    const noKeyBefore = countOf('no-key');

    // ---- POSITIVE CONTROL. Without this, every refusal assertion below is
    // satisfied by a build that refuses everything, and this file proves
    // nothing at all.
    setEnv('VMR_ALLOW_UNSIGNED_BUNDLES', undefined);
    setEnv('INTEL_PUBLIC_KEY', pubB64);
    const accepted = await ingestBundle(bytes, 'bundle.json', sig, { tenantId });
    expect(accepted.verified, 'a correctly signed bundle did not verify — the control is broken').toBe(true);
    expect(accepted.verifiedReason).toBe('ed25519-ok');
    expect(accepted.upserted).toBe(1);
    expect(countOf('ed25519-ok') - okBefore, 'the verifier was not reached on the accepted path').toBe(1);
    expect(await prisma.vulnerability.count({ where: { cveId: cve } }), 'the signed bundle was not stored, so the refusals below prove nothing').toBe(1);

    // ---- THE NEGATIVE, on the SAME BYTES AND THE SAME SIGNATURE. The only
    // thing that changed is that there is no longer a key to check the
    // signature against. A caller that ignored the verifier would accept this
    // too, so the pair is what proves the wiring and not just the predicate.
    setEnv('INTEL_PUBLIC_KEY', undefined);
    await expect(ingestBundle(bytes, 'bundle.json', sig, { tenantId })).rejects.toMatchObject({ status: 400 });

    // THE VERIFIER WAS CALLED. A delta of 0 here means the import was refused
    // (or failed) before the signature decision was ever made, and every
    // refusal assertion in this file would then be passing on an absence.
    expect(countOf('no-key') - noKeyBefore, 'the no-key decision was never produced, so the refusal was not the one under test').toBe(1);
    // The accept path's state did not move: the refused import is not
    // being reported as the same fact as the verified one.
    expect(countOf('ed25519-ok') - okBefore).toBe(1);
  }, 60000);

  it('a refused import names its state, changes nothing, and does not report ok', async () => {
    const cve = `CVE-2099-${1000 + Math.floor(Math.random() * 8999)}`;
    const bytes = bundleBytes(cve);
    setEnv('VMR_ALLOW_UNSIGNED_BUNDLES', undefined);
    setEnv('INTEL_PUBLIC_KEY', undefined);
    const before = countOf('no-key');

    const err = await ingestBundle(bytes, 'bundle.json', sign(bytes), { tenantId }).then(
      () => null,
      (e: any) => e,
    );
    expect(err, 'an unsigned bundle was accepted with no key provisioned').not.toBeNull();
    expect(err!.status).toBe(400);
    // The message is all an operator has, so it has to carry the state.
    expect(String(err!.message)).toContain('no-key');
    expect(countOf('no-key') - before).toBe(1);
    // The mutation did not happen — not merely that it was not reported.
    expect(await prisma.vulnerability.count({ where: { cveId: cve } })).toBe(0);
  }, 60000);

  it('a wrong key refuses 401 as a DIFFERENT named state from a missing key 400', async () => {
    // The dividing line is decidable on its own: `no-key` is a statement about
    // this deployment's configuration and `bad-signature` is a statement about
    // the bundle. An operator who has the wrong key and an operator who has no
    // key are sent to different places, and neither is told the other thing.
    const cve = `CVE-2099-${1000 + Math.floor(Math.random() * 8999)}`;
    const bytes = bundleBytes(cve);
    setEnv('VMR_ALLOW_UNSIGNED_BUNDLES', undefined);

    const stranger = crypto.generateKeyPairSync('ed25519');
    const strangerPub = (stranger.publicKey.export({ format: 'jwk' }) as any).x as string;
    setEnv('INTEL_PUBLIC_KEY', strangerPub);
    const badBefore = countOf('bad-signature');
    const noKeyBefore = countOf('no-key');

    const err = await ingestBundle(bytes, 'bundle.json', sign(bytes), { tenantId }).then(() => null, (e: any) => e);
    expect(err, 'a bundle signed by a key we do not trust was accepted').not.toBeNull();
    expect(err!.status).toBe(401);
    expect(String(err!.message)).toContain('bad-signature');
    expect(countOf('bad-signature') - badBefore).toBe(1);
    // Not reported as a configuration problem: the configuration was FINE.
    expect(countOf('no-key') - noKeyBefore).toBe(0);
    expect(await prisma.vulnerability.count({ where: { cveId: cve } })).toBe(0);

    setEnv('INTEL_PUBLIC_KEY', pubB64);
  }, 60000);
});

describe('BE-058: the bypass is explicit, is not a verification, and is dead in production', () => {
  it('the opt-in PERMITS an import and CLAIMS nothing — `verified` stays false with its named state', async () => {
    // TIMEOUT NOTE for this file: every case below does real Prisma I/O (upsert,
    // count, and a tenant-scoped risk recompute), so each declares its own
    // budget rather than riding the 5s default, which the rules call a flake
    // waiting to happen. The measurements on this host are 83ms for the
    // positive control, 7ms for this case, and 1-2ms for the rest, so the
    // declared budgets are generous on purpose: the point of a declared budget
    // is to fail on this test's own terms rather than on machine load, not to
    // be tight.
    const cve = `CVE-2099-${1000 + Math.floor(Math.random() * 8999)}`;
    const bytes = bundleBytes(cve);
    setEnv('INTEL_PUBLIC_KEY', undefined);
    setEnv('VMR_ALLOW_UNSIGNED_BUNDLES', '1');
    const okBefore = countOf('ed25519-ok');
    const noKeyBefore = countOf('no-key');

    const r = await ingestBundle(bytes, 'bundle.json', sign(bytes), { tenantId });

    // The import happened...
    expect(r.upserted).toBe(1);
    expect(await prisma.vulnerability.count({ where: { cveId: cve } })).toBe(1);
    // ...and it is reported as exactly what it was. This is the property that
    // makes the bypass safe to exist at all: it is a DIFFERENT answer to a
    // different question, not a weaker `verified`. If this ever reads `true`,
    // the dev opt-in has become the defect the row was filed against.
    expect(r.verified, 'the opt-in reported provenance it never established').toBe(false);
    expect(r.verifiedReason).toBe('no-key');
    expect(countOf('no-key') - noKeyBefore).toBe(1);
    // And nothing anywhere recorded a verification for it.
    expect(countOf('ed25519-ok') - okBefore, 'the bypass incremented the verified state').toBe(0);
  }, 60000);

  it('the opt-in cannot be reached by omitting the variable, or by any near-miss spelling of it', () => {
    for (const v of [undefined, '', '0', 'false', 'no', 'off', 'true', 'yes', 'on', '2', ' 1', '1 ', '01', 'enabled']) {
      expect(unsignedImportPermitted({ VMR_ALLOW_UNSIGNED_BUNDLES: v } as any), `VMR_ALLOW_UNSIGNED_BUNDLES=${JSON.stringify(v)} opened the bypass`).toBe(false);
    }
    // And it is reachable ONLY by the exact, explicit value.
    expect(unsignedImportPermitted({ VMR_ALLOW_UNSIGNED_BUNDLES: '1' } as any)).toBe(true);
  });

  it('the opt-in is dead in production, whatever it is set to', () => {
    for (const v of [undefined, '1', 'true', 'yes']) {
      expect(
        unsignedImportPermitted({ NODE_ENV: 'production', VMR_ALLOW_UNSIGNED_BUNDLES: v } as any),
        `VMR_ALLOW_UNSIGNED_BUNDLES=${JSON.stringify(v)} opened the bypass in production`,
      ).toBe(false);
    }
  });

  it('and a REAL production import with the opt-in set is refused, not imported', async () => {
    // The same claim through the caller, because the pure predicate above
    // cannot observe whether `ingestBundle` actually consults it.
    const cve = `CVE-2099-${1000 + Math.floor(Math.random() * 8999)}`;
    const bytes = bundleBytes(cve);
    setEnv('INTEL_PUBLIC_KEY', undefined);
    setEnv('VMR_ALLOW_UNSIGNED_BUNDLES', '1');
    const noKeyBefore = countOf('no-key');

    // `ingestBundle` runs its signature guard synchronously, before its first
    // await, so NODE_ENV is restored before anything else in the process can
    // observe it. That is why this is a `try/finally` around the CALL and not
    // around the await.
    const savedNodeEnv = process.env.NODE_ENV;
    let pending: Promise<any>;
    try {
      process.env.NODE_ENV = 'production';
      pending = ingestBundle(bytes, 'bundle.json', sign(bytes), { tenantId });
    } finally {
      setEnv('NODE_ENV', savedNodeEnv);
    }
    const err = await pending.then(() => null, (e: any) => e);
    expect(err, 'production imported an unsigned bundle with the dev opt-in set').not.toBeNull();
    expect(err!.status).toBe(400);
    expect(String(err!.message)).toContain('no-key');
    expect(countOf('no-key') - noKeyBefore).toBe(1);
    expect(await prisma.vulnerability.count({ where: { cveId: cve } })).toBe(0);

    setEnv('VMR_ALLOW_UNSIGNED_BUNDLES', undefined);
  }, 60000);
});
