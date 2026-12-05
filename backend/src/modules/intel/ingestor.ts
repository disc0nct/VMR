import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { isDbAvailable, prisma } from '../../lib/prisma.js';
import { VmrError } from '../../lib/errors.js';
import { epssToExploitScore } from './epss.js';
// EPSS -> exploitMaturity (0-10 scale): null/unknown stays undefined so
// scoring falls back to the KEV/hasExploit defaults (no regression).
const epssMaturity = (v: any): number | undefined =>
  (v && typeof v.epss === 'number' ? epssToExploitScore(v.epss) : undefined);
import pino from 'pino';

const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

// In-memory mirror (used when DB unavailable) — shared with vuln/routes via import
export interface IngestResult {
  cveCount: number;
  kevCount: number;
  upserted: number;
  skipped: number;
  recomputed: number;
  /**
   * Whether THIS bundle's provenance was proven. It is DERIVED from
   * `verifiedReason` by `signatureStateClaimsVerification` and is not an
   * independent judgement, so the two cannot disagree.
   */
  verified: boolean;
  /**
   * Which member of `INTEL_SIGNATURE_STATES` this import was decided by. It is
   * on the result rather than only in a log line because a caller that knows
   * "the import succeeded" without knowing "and nothing was verified" is the
   * state this row exists to end. `ed25519-ok` is the only value that means
   * anything was checked.
   */
  verifiedReason: IntelSignatureState;
}

/**
 * BE-058. THE OUTCOME VOCABULARY, and it is the shipped comment that defends
 * the decision this file makes about an unset `INTEL_PUBLIC_KEY`.
 *
 * WHAT USED TO BE HERE, AND WHY IT WAS WRONG. `verifyBundleSignature` answered
 * `{ verified: true, reason: 'no_key_stub' }` when no public key was
 * provisioned, behind a warning that called itself a "dev/stub". Two things
 * were wrong with that and only one of them was the boolean.
 *
 * 1. The field was NAMED `verified` and its value was a SKIP. A caller reading
 *    `verified` — which is the natural thing to do with a field so named —
 *    accepted an UNSIGNED bundle and could not tell it apart from a verified
 *    one. `no_key_stub` was a confession sitting in a field nobody was obliged
 *    to read. This is the same absence-collapse `WK-025` was filed against in
 *    the release worker, where a checksum fetched from the SAME origin as the
 *    assets proves transfer integrity and not provenance: "I found nothing to
 *    check, so I am a pass". Here it was worse, because it shipped a `true`.
 * 2. It was not a test-mode branch. It was the DEFAULT branch of a production
 *    function, on the default configuration, for every deployment that had not
 *    set one environment variable. `dev/stub` was the name that let it
 *    survive review, exactly as `no_key_stub` was the name that let it live.
 *
 * THE DECISION — an unset key REFUSES, and the refusal is a NAMED STATE.
 *
 * Both answers in the row's brief were defensible, and this file takes the
 * stronger one *by refusing to put the policy in the verifier*. The brief's
 * shape (1) "refuse the import" and shape (2) "answer `verified: false` with a
 * named reason" are not alternatives here, because they are answers to
 * DIFFERENT QUESTIONS, and the codebase already splits them:
 *
 *   - The VERIFIER is a pure function of (bundle, signature, key). It reports
 *     what it established. It answers `no-key`: a named refusal, `verified:
 *     false`. It never claims provenance it did not check, and that is the
 *     non-negotiable: no reachable input, on any code path, for any
 *     configuration, produces `verified: true` without a real Ed25519 check
 *     over the real bundle bytes.
 *   - The CALLER (`ingestBundle`) owns the POLICY, and the policy is REFUSE.
 *     It refuses with 400 by default, on every configuration, including
 *     production. The only way past it is the explicit, named,
 *     non-production opt-in `VMR_ALLOW_UNSIGNED_BUNDLES=1`, which cannot be
 *     reached by omitting a variable and is dead in production — and on that
 *     path the import still reports `verified: false` with its named state, so
 *     the bypass PERMITS an import and CLAIMS nothing. That is the property
 *     `WK-025` calls out for its own `disabled` state, and it is why `disabled`
 *     is "a different answer to a different question, not a weaker `verified`".
 *
 * WHY REFUSAL rather than a permissive default. An unset key is not an
 * upstream problem and not a bundle problem; it is a statement that this
 * deployment has no configured way to check provenance. Accepting anyway is the
 * absence class this repository keeps finding: "verification unavailable,
 * therefore accept", in the one direction that silently restores the defect.
 * A refusal is loud, named, counted, and fixable by setting one variable; a
 * silent pass is indistinguishable from a checked bundle forever.
 *
 * WHY A NAMED STATE rather than a bare `false`. A boolean cannot be acted on.
 * `no-key` and `bad-signature` are the same boolean and opposite operator
 * instructions — one is fixed by configuring `INTEL_PUBLIC_KEY`, the other by
 * suspecting the bundle — and collapsing them is how one of them gets
 * swallowed. This is `WK-025`'s `no-root`/`bad-signature` split, and it is
 * why every failure mode below has its own value: NO TWO FAILURE MODES SHARE A
 * STATE, because a shared state is one of them being reported as the other.
 *
 * FROZEN and exported so the vocabulary is a value that can be enumerated,
 * set-compared and asserted closed, rather than a string literal that is
 * retyped at each `return`. `verified` is derived from the state by the one
 * predicate below, so the boolean and the vocabulary cannot drift apart.
 */
export const INTEL_SIGNATURE_STATES = Object.freeze([
  /**
   * The ONLY state that claims provenance: an ed25519 signature was checked
   * against the configured public key over these exact bundle bytes and it
   * matched. Reachable by exactly one kind of input.
   */
  'ed25519-ok',
  /**
   * No public key is provisioned — `INTEL_PUBLIC_KEY` is unset/empty and the
   * caller passed none. Nothing at all was checked, so nothing may be claimed.
   *
   * A DISTINCT state from every other refusal on purpose. It is the
   * operator's own configuration rather than a property of the bundle, and it
   * is the state this row was filed against: it used to arrive carrying
   * `verified: true`.
   */
  'no-key',
  /**
   * A public key IS provisioned and is not a usable ed25519 public key —
   * not 32 raw base64 bytes, unparseable, or a different algorithm entirely.
   *
   * A DISTINCT state from `verify-exception` because the dividing line is
   * decidable on its own: this is the key material, which the operator
   * provisioned and can fix; that is the check itself throwing, which nobody
   * configured. Reporting a typo in a key as an opaque exception string sends
   * the operator to debug crypto instead of to their own configuration, and it
   * is the reason the previous `verify_exception:<message>` reason — a
   * vocabulary member whose value was an exception string, and therefore a
   * different "state" on every call — is gone.
   */
  'unusable-public-key',
  /** A usable key is provisioned and the bundle carries no signature at all. */
  'missing-signature',
  /** A signature is present but is not 64 bytes, so it is not an ed25519 signature. */
  'bad-signature-length',
  /** A well-formed ed25519 signature that did not verify over these bytes. */
  'bad-signature',
  /**
   * The verification itself threw, with the message in `detail` and NOT in the
   * state. Kept as a member of the vocabulary rather than a missing field,
   * because "the check blew up" and "the check ran and said no" are different
   * facts and an operator debugging the first would be misled by the second.
   *
   * THIS IS THE ONE MEMBER WITH NO REACHABLE INPUT, and that is a measurement
   * on the runtime (node v24.20.0) rather than a preference: with a key already
   * proven ed25519 (what `unusable-public-key` guarantees) and a signature
   * already proven 64 bytes (what `bad-signature-length` guarantees), node's
   * `crypto.verify` answers a boolean and does not throw — measured with 64
   * bytes of garbage, a 32-byte signature and a truncated key alike. The catch
   * is kept anyway, because a throw from a foreign API must not become an
   * unlabelled 500 and a later node could change this. It is recorded as
   * DEFENSIVE rather than as covered behaviour, and the test that owns this
   * file says so instead of asserting a code path that does not exist.
   */
  'verify-exception',
] as const);

export type IntelSignatureState = (typeof INTEL_SIGNATURE_STATES)[number];

/**
 * The single producer of `verified`. Exactly one state claims provenance.
 *
 * Every consumer of the boolean must reach it through this function rather than
 * through `state === 'ed25519-ok'` retyped somewhere, and no code path may
 * construct a verdict by hand — that is the whole defect: a verdict assembled
 * outside the vocabulary is a verdict that can disagree with it.
 */
export function signatureStateClaimsVerification(state: IntelSignatureState): boolean {
  return state === 'ed25519-ok';
}

export interface IntelSignatureVerdict {
  /** The named outcome. Always a member of `INTEL_SIGNATURE_STATES`. */
  state: IntelSignatureState;
  /** DERIVED from `state` by `signatureStateClaimsVerification`. Never independent. */
  verified: boolean;
  /**
   * Operator-facing sentence. Never the record: the state is the record, and
   * this string is free text that changes with the failure.
   */
  detail: string;
}

/**
 * Seeded with EVERY state at zero, not empty. A counter that only grows when
 * something happens cannot distinguish "this state never occurred" from "this
 * state is not tracked", and the second is how a dead verifier reads as a
 * clean one. Seeded at zero is what lets a test assert a refusal was REACHED.
 */
const intelSignatureTally = new Map<IntelSignatureState, number>(
  INTEL_SIGNATURE_STATES.map((s) => [s, 0]),
);

/** Counts for every state in the vocabulary, including the ones still at zero. */
export function intelSignatureCounts(): { counts: Record<string, number> } {
  const counts: Record<string, number> = {};
  for (const state of INTEL_SIGNATURE_STATES) counts[state] = intelSignatureTally.get(state) ?? 0;
  return { counts };
}

/**
 * The ONE place a verdict is constructed, which is what keeps the boolean and
 * the vocabulary from drifting: every return path in the verifier goes through
 * here, so a state cannot be produced without being counted and logged.
 *
 * A refusal is observable in three independent places — this counter, a log
 * line naming the state, and the state itself on `IngestResult`/`IngestBundle`'s
 * error — because a refusal nobody can observe is not a safety property.
 */
function decideSignatureState(state: IntelSignatureState, detail: string): IntelSignatureVerdict {
  intelSignatureTally.set(state, (intelSignatureTally.get(state) ?? 0) + 1);
  if (!signatureStateClaimsVerification(state)) {
    logger.warn({ intelSignatureState: state, detail }, 'Intel bundle signature NOT verified — refusing to claim provenance');
  }
  return { state, verified: signatureStateClaimsVerification(state), detail };
}

/**
 * Load the configured public key, or say precisely why it is unusable.
 *
 * Split out of the verifier so the two ways of failing are not one `catch`:
 * operator key material, and the check itself. Only key material lands in
 * `unusable-public-key`.
 */
function loadIntelPublicKey(pubEnv: string): { ok: true; key: crypto.KeyObject } | { ok: false; detail: string } {
  const material = pubEnv.trim();
  try {
    let key: crypto.KeyObject;
    if (material.startsWith('-----BEGIN')) {
      key = crypto.createPublicKey(material);
    } else {
      // base64 raw 32 bytes -> JWK, which is the only shape node accepts for a
      // raw ed25519 public key.
      const raw = Buffer.from(material, 'base64');
      if (raw.length !== 32) {
        return { ok: false, detail: `INTEL_PUBLIC_KEY is not 32 raw bytes (decoded ${raw.length}) — provision a base64 ed25519 public key or a PEM` };
      }
      key = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: material } as any, format: 'jwk' });
    }
    if (key.asymmetricKeyType !== 'ed25519') {
      return { ok: false, detail: `INTEL_PUBLIC_KEY is a ${key.asymmetricKeyType} key; an ed25519 public key is required` };
    }
    return { ok: true, key };
  } catch (e) {
    return { ok: false, detail: `INTEL_PUBLIC_KEY could not be read as an ed25519 public key: ${String(e).slice(0, 120)}` };
  }
}

/**
 * Verify the Ed25519 signature over a bundle. Bundle is raw bytes; the
 * signature is a detached 64-byte ed25519 signature, base64 or hex.
 *
 * Public key: the `publicKeyB64` argument, else `INTEL_PUBLIC_KEY` (base64 32
 * raw bytes, or PEM).
 *
 * THE CONTRACT, and the non-negotiable half of `BE-058`:
 *
 *   - There is NO input, on NO code path, under NO configuration, that answers
 *     `verified: true` without an ed25519 signature having been checked over
 *     these exact bytes. In particular an unset key is `no-key`, never a pass.
 *   - `verified` is derived from the named state and is not an independent
 *     judgement, so a consumer reading the boolean and a consumer reading the
 *     vocabulary cannot get different answers.
 *   - The policy — whether a refusal blocks the import — is NOT decided here.
 *     It belongs to `ingestBundle`, which refuses by default.
 */
export function verifyBundleSignature(bundle: Buffer, signatureB64: string | undefined, publicKeyB64?: string): IntelSignatureVerdict {
  const pubEnv = (publicKeyB64 || process.env.INTEL_PUBLIC_KEY || '').trim();

  // Checked FIRST and unconditionally, so "this deployment has no configured
  // way to check provenance" is answered without looking at anything the
  // bundle can influence — and so an unset key can never be reported as a
  // property of the bundle (`missing-signature`) that sends the operator to
  // re-sign a file instead of to set a variable.
  if (!pubEnv) {
    return decideSignatureState(
      'no-key',
      'no Ed25519 public key is provisioned: set INTEL_PUBLIC_KEY (base64 32 raw bytes, or PEM). Nothing about this bundle was verified.',
    );
  }

  const key = loadIntelPublicKey(pubEnv);
  if (!key.ok) {
    return decideSignatureState('unusable-public-key', key.detail);
  }

  if (!signatureB64) {
    return decideSignatureState('missing-signature', 'the bundle carried no detached signature, so provenance was not established');
  }

  const sig = Buffer.from(signatureB64, 'base64');
  if (sig.length !== 64) {
    return decideSignatureState('bad-signature-length', `the detached signature is ${sig.length} bytes; an ed25519 signature is 64`);
  }

  try {
    const ok = crypto.verify(null, bundle, key.key, sig);
    return ok
      ? decideSignatureState('ed25519-ok', 'an ed25519 signature over these bundle bytes verified under the configured public key')
      : decideSignatureState('bad-signature', 'the ed25519 signature did not verify over these bundle bytes');
  } catch (e: any) {
    return decideSignatureState('verify-exception', `the ed25519 check threw: ${String(e).slice(0, 120)}`);
  }
}

/**
 * Whether an UNVERIFIED bundle may still be imported. This is the only place
 * the bypass exists, and it is deliberately narrow:
 *
 *   - It is dead in production, whatever the opt-in says. A control that
 *     changes behaviour on a spelling of an environment variable in production
 *     is a control nobody chose, and the failure it would permit is exactly the
 *     one this row was filed about.
 *   - Off by default, and reaching it requires an exact, explicit `1`. Omitting
 *     the variable, setting it to `true`/`yes`/`on`, or setting it to `0` all
 *     leave the gate shut, so no accidental or mis-transcribed value can open
 *     it.
 *   - It PERMITS and it CLAIMS NOTHING. On this path the import still reports
 *     `verified: false` and its named state, so "the operator turned the gate
 *     off" never renders as "the bundle was verified".
 */
export function unsignedImportPermitted(env: NodeJS.ProcessEnv = process.env): boolean {
  if (env.NODE_ENV === 'production') return false;
  return env.VMR_ALLOW_UNSIGNED_BUNDLES === '1';
}

export function parseBundle(bundle: Buffer, filename: string): any[] {
  const lower = filename.toLowerCase();
  let jsonStr: string;
  try {
    if (lower.endsWith('.gz') || lower.endsWith('.tgz') || lower.endsWith('.tar.gz')) {
      jsonStr = zlib.gunzipSync(bundle).toString('utf8');
    } else {
      jsonStr = bundle.toString('utf8');
    }
  } catch (e: any) {
    throw new Error('gunzip/parse failed: ' + String(e).slice(0, 200));
  }
  // Try JSON array, or object with vulnerabilities, or NVD format
  try {
    const parsed = JSON.parse(jsonStr);
    if (Array.isArray(parsed)) return parsed;
    if (parsed.vulnerabilities && Array.isArray(parsed.vulnerabilities)) return parsed.vulnerabilities;
    if (parsed.cveItems && Array.isArray(parsed.cveItems)) return parsed.cveItems; // old NVD
    // Single vuln object
    if (parsed.cveId || parsed.cve) return [parsed];
    throw new Error('unrecognized JSON shape');
  } catch (e: any) {
    throw new Error('JSON parse failed: ' + String(e).slice(0, 200));
  }
}

// Advisory URLs come from attacker-influenceable intel payloads and later render
// in the console — only https:// links up to 500 chars are stored; anything else
// (http:, javascript:, data:, non-string, oversized) is dropped (undefined).
export function safeAdvisoryUrl(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const s = raw.trim();
  if (!s || s.length > 500) return undefined;
  try {
    if (new URL(s).protocol !== 'https:') return undefined;
  } catch {
    return undefined;
  }
  return s;
}

function normalizeVuln(raw: any): { cveId: string; cvss?: number; kev?: boolean; description?: string; advisoryUrl?: string; fixedVersion?: string; publishedAt?: Date } | null {
  const cveId = raw.cveId || raw.cve || raw.id;
  if (!cveId || !/^CVE-\d{4}-\d{4,}$/.test(cveId)) return null;
  let cvss: number | undefined = raw.cvss ?? raw.cvssScore ?? raw.metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore;
  if (typeof cvss === 'string') cvss = parseFloat(cvss);
  const kev = !!raw.kev || !!raw.cisaKev || raw.kevDueDate != null;
  const description = raw.description || raw.descriptions?.[0]?.value || raw.summary || '';
  const advisoryUrl = safeAdvisoryUrl(raw.advisoryUrl || raw.url || raw.references?.[0]?.url);
  const fixedVersion = raw.fixedVersion || raw.fixed_version;
  let publishedAt: Date | undefined;
  if (raw.publishedAt || raw.published) {
    const d = new Date(raw.publishedAt || raw.published);
    if (!isNaN(d.getTime())) publishedAt = d;
  }
  return { cveId, cvss, kev, description: String(description).slice(0, 2000), advisoryUrl, fixedVersion, publishedAt };
}

/**
 * Tenant-scoped risk recompute (S2). Recomputes riskScore/slaDue for
 * automation-mutable, non-detector findings through the canonical
 * findingRiskFor() derivation.
 *
 * Scope contract:
 *   - tenantId = a tenant id  → ONLY that tenant's findings are touched.
 *   - tenantId = null         → caller tenant unresolved → fail closed,
 *                                recompute nothing.
 *   - tenantId = undefined    → explicit platform-wide recompute
 *                                (SuperAdmin import path and legacy callers).
 */
export async function recomputeFindingRisks(tenantId?: string | null): Promise<{ recomputed: number; scoped: string | null }> {
  if (tenantId === null) return { recomputed: 0, scoped: null };
  let recomputed = 0;
  try {
    const { findingRiskFor, nextSlaDue, isDetectorVuln, RISK_RECOMPUTABLE_STATUSES } = await import('../../lib/finding-risk.js');
    const where: any = { status: { in: [...RISK_RECOMPUTABLE_STATUSES] } };
    if (tenantId) where.tenantId = tenantId;
    const findings = await prisma.finding.findMany({ where, include: { vulnerability: true, device: true } });
    for (const f of findings) {
      if (isDetectorVuln(f.vulnerability)) continue;
      const { riskScore, slaDue: computedDue } = findingRiskFor(f.vulnerability, f.device);
      const slaDue = nextSlaDue(f.slaDue, computedDue);
      if (f.riskScore === riskScore && f.slaDue && f.slaDue.getTime() === slaDue.getTime()) continue;
      await prisma.finding.update({ where: { id: f.id }, data: { riskScore, slaDue } });
      recomputed++;
    }
  } catch (e) {
    logger.warn({ err: String(e).slice(0, 150) }, 'recompute failed');
  }
  return { recomputed, scoped: tenantId || null };
}

export async function ingestBundle(bundle: Buffer, filename: string, signatureB64?: string, opts?: { tenantId?: string | null }): Promise<IngestResult & { lastImport: string }> {
  const verdict = verifyBundleSignature(bundle, signatureB64);

  // BE-058. This guard was ALREADY WRITTEN and was DEAD: it branched on
  // `!verified.verified`, and the no-key verdict arrived carrying
  // `verified: true`, so neither refusal arm below could ever run and the
  // opt-in they consulted could never be consulted either. A guard that is
  // unreachable is not a guard, and it read as one — which is why the row is
  // filed against the verifier even though the refusal text was already here.
  // It is now reached, and it is the only place the policy lives.
  if (!verdict.verified) {
    if (!unsignedImportPermitted()) {
      // 400 for the two states that mean THIS DEPLOYMENT has no usable verifier
      // (fix: configure INTEL_PUBLIC_KEY); 401 for the four that are a
      // statement about the bundle's own signature (fix: suspect the bundle).
      // The state is in the message and the log because the message is all an
      // operator has, and a refusal nobody can observe is not a safety property.
      const config = verdict.state === 'no-key' || verdict.state === 'unusable-public-key';
      throw Object.assign(
        new Error(`Intel bundle refused (${verdict.state}): ${verdict.detail}`),
        { status: config ? 400 : 401 },
      );
    }
    // Permitted, and it CLAIMS NOTHING: the result below still carries
    // `verified: false` and this state. This is the bypass permitting an
    // import, not a weaker `verified`.
    logger.warn(
      { intelSignatureState: verdict.state, bypass: 'VMR_ALLOW_UNSIGNED_BUNDLES' },
      'Intel bundle imported WITHOUT a verified signature via the explicit non-production opt-in — this is NOT a verification',
    );
  }

  const raws = parseBundle(bundle, filename);
  let upserted = 0, skipped = 0, candidates = 0, storeRejected = 0;

  // Try DB path first
  const dbOk = await isDbAvailable();
  if (dbOk) {
    for (const raw of raws) {
      const v = normalizeVuln(raw);
      if (!v) { skipped++; continue; }
      candidates++;
      try {
        await prisma.vulnerability.upsert({
          where: { cveId: v.cveId },
          update: { cvss: v.cvss, kev: !!v.kev, description: v.description, advisoryUrl: v.advisoryUrl, fixedVersion: v.fixedVersion, publishedAt: v.publishedAt },
          create: { cveId: v.cveId, cvss: v.cvss, kev: !!v.kev, description: v.description, advisoryUrl: v.advisoryUrl, fixedVersion: v.fixedVersion, publishedAt: v.publishedAt },
        });
        upserted++;
      } catch (e) {
        logger.warn({ cve: v.cveId, err: String(e).slice(0, 150) }, 'upsert failed');
        storeRejected++;
        skipped++;
      }
    }
    // P1 Task 8: an import that stored NOTHING while every candidate row was
    // rejected by the store is a durability failure, not a successful import.
    // Per-row tolerance exists for one malformed CVE; it must not become the
    // reason a total store outage is reported as `{ok:true, upserted:0}` over a
    // 200, because the console then shows an up-to-date catalog that never
    // changed. (A bundle with no usable rows is not this case: candidates === 0.)
    if (candidates > 0 && upserted === 0 && storeRejected > 0) {
      throw new VmrError(
        'DB_UNAVAILABLE',
        'Intel import stored nothing - retry the request',
        `candidates=${candidates} storeRejected=${storeRejected}`,
      );
    }
    // Recompute risk for automation-mutable findings through the CANONICAL
    // derivation (round-5 C1: this writer used to pass exposure:0 and the raw
    // criticality, leaving ±1 drift vs the discovery path - SLA bucket flips).
    // Detector rows (pinned) and operator terminal decisions are excluded.
    // S2 scoping: SuperAdmin recomputes platform-wide; any other caller
    // recomputes ONLY their own tenant (opts.tenantId null = unresolved
    // caller tenant → fail closed, recompute nothing).
    const { recomputed } = await recomputeFindingRisks(opts?.tenantId);
    return { cveCount: await prisma.vulnerability.count(), kevCount: await prisma.vulnerability.count({ where: { kev: true } }), upserted, skipped, recomputed, verified: verdict.verified, verifiedReason: verdict.state, lastImport: new Date().toISOString() };
  } else {
    // In-memory fallback — imported via dynamic import to avoid cycle
    const vulnMod: any = await import('../vuln/routes.js');
    const vulns: any[] = vulnMod.vulns;
    for (const raw of raws) {
      const v = normalizeVuln(raw);
      if (!v) { skipped++; continue; }
      const existing = vulns.find((x: any) => x.cveId === v.cveId);
      if (existing) {
        existing.cvss = v.cvss ?? existing.cvss;
        existing.kev = !!v.kev;
        existing.description = v.description || existing.description;
      } else {
        vulns.push({ id: 'v_' + Math.random().toString(36).slice(2, 6), cveId: v.cveId, cvss: v.cvss ?? 5.0, kev: !!v.kev, description: v.description || '', advisoryUrl: v.advisoryUrl });
      }
      upserted++;
    }
    // recompute in-memory findings — through the CANONICAL derivation (P3:
    // raw computeRiskScore({criticality:3}) dropped EPSS/exposure defaults
    // and drifted vs finding-risk.ts). Same guards as the DB path (skip
    // pinned detectors + non-recomputable statuses); the stub device keeps
    // the old criticality-3 default via findingRiskFor's own fallback.
    let recomputed = 0;
    const findings: any[] = vulnMod.findings;
    const { findingRiskFor: riskFor, nextSlaDue, isDetectorVuln, RISK_RECOMPUTABLE_STATUSES } = await import('../../lib/finding-risk.js');
    for (const f of findings) {
      const vuln = vulns.find((x: any) => x.id === f.vulnerabilityId || x.cveId === f.vulnerability?.cveId) || f.vulnerability;
      if (!vuln || isDetectorVuln(vuln)) continue;
      if (!RISK_RECOMPUTABLE_STATUSES.includes(String(f.status))) continue;
      const { riskScore: risk, slaDue: computedDue } = riskFor(vuln, (f as any).device || { criticality: 3 });
      const slaDue = nextSlaDue(f.slaDue, computedDue);
      f.riskScore = risk;
      f.slaDue = slaDue.toISOString();
      f.vulnerability = vuln;
      recomputed++;
    }
    return { cveCount: vulns.length, kevCount: vulns.filter((x: any) => x.kev).length, upserted, skipped, recomputed, verified: verdict.verified, verifiedReason: verdict.state, lastImport: new Date().toISOString() };
  }
}
