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
  verified: boolean;
}

/**
 * Verify Ed25519 signature for bundle.
 * Bundle is raw bytes; signature is detached Ed25519 (64 bytes) base64 or hex.
 * Public key from env INTEL_PUBLIC_KEY (base64 32 bytes or PEM). If not set, verification is stub (warn).
 */
export function verifyBundleSignature(bundle: Buffer, signatureB64: string | undefined, publicKeyB64?: string): { verified: boolean; reason: string } {
  const pubEnv = publicKeyB64 || process.env.INTEL_PUBLIC_KEY;
  if (!pubEnv) {
    logger.warn('INTEL_PUBLIC_KEY not set — skipping Ed25519 verify (dev/stub). Set INTEL_PUBLIC_KEY to enforce.');
    return { verified: true, reason: 'no_key_stub' };
  }
  if (!signatureB64) return { verified: false, reason: 'missing_signature' };
  try {
    let pubKey: crypto.KeyObject;
    // Try base64 raw 32 bytes -> convert to DER
    if (pubEnv.startsWith('-----BEGIN')) {
      pubKey = crypto.createPublicKey(pubEnv);
    } else {
      // base64 raw
      const raw = Buffer.from(pubEnv, 'base64');
      if (raw.length !== 32) throw new Error('public key raw must be 32 bytes');
      // Node can create ed25519 public from raw via jwk or via der
      // Use jwk
      const jwk = { kty: 'OKP', crv: 'Ed25519', x: pubEnv } as any;
      pubKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
    }
    const sig = Buffer.from(signatureB64, 'base64');
    if (sig.length !== 64) return { verified: false, reason: 'bad_sig_length' };
    const ok = crypto.verify(null, bundle, pubKey, sig);
    return { verified: ok, reason: ok ? 'ed25519_ok' : 'ed25519_fail' };
  } catch (e: any) {
    logger.warn({ err: String(e).slice(0, 200) }, 'verify failed');
    return { verified: false, reason: 'verify_exception:' + String(e).slice(0, 100) };
  }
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
    const { findingRiskFor, isDetectorVuln, RISK_RECOMPUTABLE_STATUSES } = await import('../../lib/finding-risk.js');
    const where: any = { status: { in: [...RISK_RECOMPUTABLE_STATUSES] } };
    if (tenantId) where.tenantId = tenantId;
    const findings = await prisma.finding.findMany({ where, include: { vulnerability: true, device: true } });
    for (const f of findings) {
      if (isDetectorVuln(f.vulnerability)) continue;
      const { riskScore, slaDue } = findingRiskFor(f.vulnerability, f.device);
      if (f.riskScore === riskScore && f.slaDue && Math.abs(f.slaDue.getTime() - slaDue.getTime()) < 1000) continue;
      await prisma.finding.update({ where: { id: f.id }, data: { riskScore, slaDue } });
      recomputed++;
    }
  } catch (e) {
    logger.warn({ err: String(e).slice(0, 150) }, 'recompute failed');
  }
  return { recomputed, scoped: tenantId || null };
}

export async function ingestBundle(bundle: Buffer, filename: string, signatureB64?: string, opts?: { tenantId?: string | null }): Promise<IngestResult & { lastImport: string }> {
  const verified = verifyBundleSignature(bundle, signatureB64);
  if (!verified.verified) {
    // Production: NEVER accept unverified bundles. Dev: explicit env opt-in required.
    if (verified.reason === 'no_key_stub') {
      if (process.env.NODE_ENV === 'production' || process.env.VMR_ALLOW_UNSIGNED_BUNDLES !== '1') {
        throw Object.assign(new Error('INTEL_PUBLIC_KEY not set — refusing unsigned bundle. Set VMR_ALLOW_UNSIGNED_BUNDLES=1 for dev.'), { status: 400 });
      }
      logger.warn('Unsigned bundle accepted via VMR_ALLOW_UNSIGNED_BUNDLES=1 (dev only)');
    } else {
      if (process.env.NODE_ENV === 'production' || process.env.VMR_ALLOW_UNSIGNED_BUNDLES !== '1') {
        throw Object.assign(new Error('Bundle signature verification failed: ' + verified.reason), { status: 401 });
      }
      logger.warn({ reason: verified.reason }, 'Bad signature bundle accepted via VMR_ALLOW_UNSIGNED_BUNDLES=1 (dev only)');
    }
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
    return { cveCount: await prisma.vulnerability.count(), kevCount: await prisma.vulnerability.count({ where: { kev: true } }), upserted, skipped, recomputed, verified: verified.verified, lastImport: new Date().toISOString() };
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
    const { findingRiskFor: riskFor, isDetectorVuln, RISK_RECOMPUTABLE_STATUSES } = await import('../../lib/finding-risk.js');
    for (const f of findings) {
      const vuln = vulns.find((x: any) => x.id === f.vulnerabilityId || x.cveId === f.vulnerability?.cveId) || f.vulnerability;
      if (!vuln || isDetectorVuln(vuln)) continue;
      if (!RISK_RECOMPUTABLE_STATUSES.includes(String(f.status))) continue;
      const { riskScore: risk, slaDue } = riskFor(vuln, (f as any).device || { criticality: 3 });
      f.riskScore = risk;
      f.slaDue = slaDue instanceof Date ? slaDue.toISOString() : String(slaDue);
      f.vulnerability = vuln;
      recomputed++;
    }
    return { cveCount: vulns.length, kevCount: vulns.filter((x: any) => x.kev).length, upserted, skipped, recomputed, verified: verified.verified, lastImport: new Date().toISOString() };
  }
}
