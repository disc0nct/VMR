/**
 * Shared remediation verification core + auto-verify hook.
 *
 * verifyTaskForDevice(driver): the semantic check from POST /:id/verify,
 * callable from the ingest path so a success task can be verified the moment
 * fresh inventory arrives (toggle: platformSetting auto_verify_remediation).
 */
import { prisma, isDbAvailable } from './prisma.js';
import { isDeepStrictEqual } from 'node:util';
import { isSqliteUrl, withDurableWrite } from './db.js';
import { FINDING_OPERATOR_CLOSED, FINDING_SETTLED } from './statuses.js';
import { isVersionLess, compareVersions, dialectForVendor } from './version.js';
import type { VersionDialect } from './version.js';
import { isDetectorVuln, RISK_RECOMPUTABLE_STATUSES } from './finding-risk.js';
import { deriveFindingPackage, deriveSoftwareName } from './finding-package.js';
import { computePkgPreflightHash } from './result-proof.js';

function parseJsonField(v: any): any {
  if (v == null) return null;
  if (typeof v === 'object') return v;
  if (typeof v === 'string') { try { return JSON.parse(v); } catch { return null; } }
  return null;
}

/**
 * A candidate fact is host evidence only when a non-dry-run task carries the
 * exact preflight and signature persisted by a durable, non-simulated device
 * execution receipt. Receipt presence alone is insufficient: an operator result
 * and a later genuine receipt can share one task id. Shared by result ingest,
 * dispatch, manual verify and auto-verify so no path invents a weaker rule.
 */
export async function hasAuthenticatedCandidateFact(task: any, result: any): Promise<boolean> {
  if (!task?.id || !task?.deviceId || task?.dryRun === true) return false;
  if (!result?.pkgPreflight || typeof result.pkgPreflight !== 'object' || Array.isArray(result.pkgPreflight)) return false;
  if (result.attestation !== 'device' || typeof result.attestationSig !== 'string' || !result.attestationSig.startsWith('ed25519:')) return false;
  if (result.resultProof?.version !== 2 || result.pkgPreflightHash !== computePkgPreflightHash(result.pkgPreflight)) return false;
  if (result.resultProof?.signature !== result.attestationSig || result.resultProof?.pkgPreflightHash !== result.pkgPreflightHash) return false;
  const receipt: any = await prisma.commandResultReceipt.findFirst({
    where: { taskId: String(task.id), deviceId: String(task.deviceId), resultKind: 'execution', simulated: false, attestation: 'device' },
    select: { resultJson: true, signature: true, exitCode: true },
  });
  if (!receipt) return false;
  const receiptResult = parseJsonField(receipt.resultJson) || {};
  return isDeepStrictEqual(receiptResult.pkgPreflight, result.pkgPreflight)
    && String(receiptResult.pkgPreflightHash || '') === String(result.pkgPreflightHash || '')
    && String(receipt.signature || '') === String(result.attestationSig || '')
    && Number(receipt.exitCode) === Number(result.exitCode);
}

/** A candidate observation older than six hours is advisory history, not a
 * dispatch-time fact. The same bound is used by preview, dispatch and verify. */
export const CANDIDATE_FACT_TTL_MS = 6 * 60 * 60 * 1000;

export type CandidateVerdictReason =
  | 'no-fact'
  | 'reboot-exempt'
  | 'invalid-fact'
  | 'package-mismatch'
  | 'stale'
  | 'candidate-unreachable'
  | 'no-target'
  | 'no-candidate'
  | 'candidate-below-target'
  | 'candidate-meets-target'
  | 'installed-below-candidate'
  | 'installed-not-candidate'
  | 'installed-moved'
  | 'inventory-newer-than-fact';

export interface CandidateVerdict {
  blocks: boolean;
  reason: CandidateVerdictReason;
  candidate?: string;
  installed?: string;
  target?: string;
  observedAt?: string;
  detail?: string;
}

export interface CandidateVerdictInput {
  pkgPreflight?: unknown;
  targetVersion?: unknown;
  targetPkg?: unknown;
  /** Current device-inventory identity. When absent, the fact's own installed
   * identity is used (result ingest happens before the requested rescan). */
  installedVersion?: unknown;
  rebootRequired?: unknown;
  now?: Date | string | number;
  maxAgeMs?: number;
  versionDialect?: VersionDialect;
}

function candidateText(value: unknown): string {
  return typeof value === 'string' ? value.trim() : '';
}

/** Host-specific target precedence shared by auto-verify, result ingest,
 * dispatch and manual verify. Blank values are absent, not a target. */
export function candidateTargetVersionFor(params: any, evidence: any, vulnerability: any): string {
  const explicit = candidateText(params?.targetVersion);
  if (explicit) return explicit;
  const ev = evidence && typeof evidence === 'object' && !Array.isArray(evidence) ? evidence : {};
  return candidateText(ev.fixed) || candidateText(ev.fixedVersion) || candidateText(vulnerability?.fixedVersion);
}

/**
 * One structured candidate decision for result ingest, dispatch and manual
 * verify. A readable apt fact wins over stdout prose. Missing, stale,
 * mismatched or unreadable facts fail OPEN; only a candidate below the target
 * whose installed identity IS that candidate blocks a retry.
 */
export function candidateVerdict(input: CandidateVerdictInput): CandidateVerdict {
  if (input.rebootRequired === true) return { blocks: false, reason: 'reboot-exempt' };
  const raw = input.pkgPreflight;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { blocks: false, reason: 'no-fact' };
  const fact: any = raw;
  if (fact.source !== 'apt-cache-policy' || typeof fact.status !== 'string') {
    return { blocks: false, reason: 'invalid-fact' };
  }
  const targetPkg = candidateText(input.targetPkg);
  const factPkg = candidateText(fact.package);
  if (targetPkg && factPkg !== targetPkg) return { blocks: false, reason: 'package-mismatch' };

  const observedAt = candidateText(fact.observedAt);
  const observedMs = Date.parse(observedAt);
  const nowMs = input.now instanceof Date ? input.now.getTime() : typeof input.now === 'number' ? input.now : Date.parse(String(input.now ?? ''));
  const now = Number.isFinite(nowMs) ? nowMs : Date.now();
  const maxAge = Number.isFinite(input.maxAgeMs) && Number(input.maxAgeMs) >= 0 ? Number(input.maxAgeMs) : CANDIDATE_FACT_TTL_MS;
  if (!observedAt || !Number.isFinite(observedMs) || observedMs > now || now - observedMs > maxAge) {
    return { blocks: false, reason: 'stale', observedAt: observedAt || undefined };
  }
  if (fact.status !== 'ok') {
    return { blocks: false, reason: 'candidate-unreachable', observedAt, detail: candidateText(fact.detail) || undefined };
  }

  const target = candidateText(input.targetVersion);
  if (!target || target === 'latest') return { blocks: false, reason: 'no-target', observedAt };
  const candidate = candidateText(fact.candidate);
  if (!candidate) return { blocks: false, reason: 'no-candidate', observedAt };
  const factInstalled = candidateText(fact.installed);
  const currentInstalled = candidateText(input.installedVersion);
  const dialect: VersionDialect = input.versionDialect || 'debian';
  try {
    const candidateCompare = compareVersions(candidate, target, dialect);
    if (candidateCompare >= 0) {
      return { blocks: false, reason: 'candidate-meets-target', candidate, installed: factInstalled, target, observedAt };
    }
    if (currentInstalled && currentInstalled !== factInstalled) {
      return { blocks: false, reason: 'installed-moved', candidate, installed: currentInstalled, target, observedAt };
    }
    if (!factInstalled) {
      return { blocks: false, reason: 'installed-not-candidate', candidate, target, observedAt };
    }
    if (factInstalled !== candidate) {
      return {
        blocks: false,
        reason: compareVersions(factInstalled, candidate, dialect) < 0 ? 'installed-below-candidate' : 'installed-not-candidate',
        candidate, installed: factInstalled, target, observedAt,
      };
    }
    return { blocks: true, reason: 'candidate-below-target', candidate, installed: factInstalled, target, observedAt };
  } catch {
    return { blocks: false, reason: 'invalid-fact', candidate, installed: factInstalled, target, observedAt };
  }
}

export interface VerifyOutcome {
  verified: boolean;
  method: string;
  evidence: Record<string, any>;
  findingStatus?: string;
}

/**
 * Exact-name software lookup shared by manual Verify and auto-verify.
 * Case-insensitive equality first; same-family prefixes (pkg-, pkg:) next.
 * A package that merely *contains* the string (lxqt-sudo vs sudo, sudoku)
 * must never satisfy a fix for another package.
 */
export async function pickSoftwareRow(deviceId: string, pkgName: string): Promise<any | null> {
  const want = String(pkgName || '').trim();
  if (!want) return null;
  const lower = want.toLowerCase();
  const rows: any[] = await prisma.software.findMany({ where: { deviceId } });
  return rows.find((r: any) => String(r?.name || '').toLowerCase() === lower)
    || rows.find((r: any) => {
      const n = String(r?.name || '').toLowerCase();
      return n.startsWith(lower + '-') || n.startsWith(lower + ':');
    }) || null;
}

/**
 * Verify hardening (live E2E: false "Verified" states).
 *
 * Package-absence (no Software row matches the task pkg) used to verify a
 * fix by itself. Absence is not evidence of a fix — a renamed package, a
 * CVE id passed as `pkg`, or a missing collector all look identical to a
 * genuine removal. The rules below are shared by manual Verify
 * (POST /:id/verify) and auto-verify so both paths agree:
 *
 * - Absence alone NEVER verifies. A positive assertion is required: either
 *   the agent's result stdout parses to an installed version >= the fixed
 *   (target) version, or the kbPresent=true device-truth path applied
 *   (patch_install branch above, kept intact).
 * - Genuine removals still verify: a `software_remove` task whose target
 *   package is gone achieved exactly what it asked for.
 * - Lifecycle-detector findings (EOL-* CVE or evidenceJson.lifecycle) NEVER
 *   verify via absence — an OS end-of-life verdict cannot be fixed by a
 *   package disappearing. They additionally fail closed on tool-missing
 *   stdout (/commandnotfound|not recognized/i, whitespace-insensitive so the
 *   bash "command not found" and cmd "not recognized" forms both match) or a
 *   non-zero agent exit.
 * - A non-zero (non-3010) exit or tool-missing stdout blocks ANY absence
 *   verdict: a failed command proves nothing.
 */

// Version-like tokens in free-form agent stdout ("upgraded openssl 3.0.2 ->
// 3.0.14", "postcheck 1.25.3"). The highest token is compared, not the
// first, so "old -> new" upgrade lines assert the NEW version. PEP440-style
// attached prerelease suffixes (1.0rc1, 1.0a1, 1.2beta) are captured whole —
// without them the tokenizer reduced 1.0rc1 to "1.0" and every dialect
// compared the wrong token (L4: pip then "verified" a release candidate).
export function extractStdoutVersions(stdout: string): string[] {
  if (!stdout || typeof stdout !== 'string') return [];
  const m = stdout.match(/\d+\.\d+(?:\.\d+)*(?:[A-Za-z]+\d*|(?:[-+][A-Za-z0-9.]+)+)?/g);
  return m ? [...new Set(m)] : [];
}

// True when stdout names a version at or above the fixed (target) version.
// 'latest'/empty targets cannot be asserted — there is nothing to compare.
// L4: dialect-aware (was debian-default): PEP440 (pip) and npm prerelease
// ordering differ from dpkg verrevcmp, so pip/npm stdout versions were
// misverified. Callers pass the row/action dialect; default stays debian.
export function stdoutAssertsFixedVersion(stdout: string, fixedVersion: string | null | undefined, dialect: VersionDialect = 'debian'): boolean {
  if (!stdout || !fixedVersion || fixedVersion === 'latest') return false;
  try {
    return extractStdoutVersions(stdout).some((v) => compareVersions(v, String(fixedVersion), dialect) >= 0);
  } catch {
    return false;
  }
}

// Best-effort dialect for the stdout-assertion arm when no Software row
// exists to read a vendor from (absence path): evidence vendor first, then
// the task action (pip_update/npm_update are unambiguous), else debian.
export function dialectForAbsenceEvidence(taskAction?: string, evJson?: any): VersionDialect {
  try {
    const v = (evJson as any)?.software?.vendor || (evJson as any)?.vendor || (evJson as any)?.priorEvidence?.software?.vendor;
    if (v) return dialectForVendor(v);
  } catch {}
  if (taskAction === 'pip_update') return 'pip';
  if (taskAction === 'npm_update') return 'npm';
  return 'debian';
}

// Agent tool-missing signals: "winget: command not found" (bash),
// "'winget' is not recognized as an internal or external command" (cmd),
// "No such file or directory" for the manager binary (posix exec miss),
// and exit 127 (handled by the caller via exit code, documented here).
// Whitespace/punctuation-insensitive so both spellings match the documented
// /commandnotfound|not recognized/i contract.
const TOOL_MISSING_MANAGERS = ['winget','choco','dism','apt','dpkg','yum','dnf','rpm','zypper','pacman','pip','pip3','npm','python','python3','wusa'];
export function stdoutIndicatesMissingTool(stdout: string): boolean {
  if (!stdout || typeof stdout !== 'string') return false;
  const lower = stdout.toLowerCase();
  const norm = lower.replace(/[\s_\-]+/g, '');
  if (norm.includes('commandnotfound') || norm.includes('notrecognized')) return true;
  // "is not recognized as an internal or external command" is covered above
  // via notreconized, but keep an explicit case-insensitive substring check
  // for readability / future norm changes.
  if (lower.includes('is not recognized as an internal or external command')) return true;
  if (lower.includes('command not found')) return true;
  // POSIX exec miss: "No such file or directory" naming the manager binary.
  // Require a manager token to avoid flagging unrelated missing data files.
  if (lower.includes('no such file or directory')) {
    if (TOOL_MISSING_MANAGERS.some((m) => lower.includes(m))) return true;
  }
  return false;
}

export function isToolMissingExit(exitCode: unknown): boolean {
  return typeof exitCode === 'number' && Number.isFinite(exitCode) && exitCode === 127;
}

// R3 MSU applicability classification: wusa WU_E_NOT_SUPPORTED (0x80240017 =
// 2149842967) or a DISM Error 50 ("the request is not supported") in stdout
// proves the update is NOT APPLICABLE to this host (wrong build/edition,
// already superseded, servicing stack too old) — not a generic failure.
// DISM Error 5 (access denied) is deliberately EXCLUDED: privilege failure,
// retryable, must stay a generic failure.
export const WU_E_NOT_SUPPORTED = 2149842967;
export function isNotApplicableExit(exitCode: unknown): boolean {
  return typeof exitCode === 'number' && Number.isFinite(exitCode) && exitCode === WU_E_NOT_SUPPORTED;
}
export function stdoutIndicatesNotApplicable(stdout: unknown): boolean {
  if (!stdout || typeof stdout !== 'string') return false;
  const lower = stdout.toLowerCase();
  // DISM "Error: 50" requires the not-supported language next to it so a
  // stray "50" (exit codes, counts, KB numbers) never classifies.
  if (!/error\s*:\s*50\b/.test(lower)) return false;
  return lower.includes('not supported') || lower.includes('not applicable');
}

// Lifecycle-detector finding: the EOL- CVE prefix OR a lifecycle verdict in
// evidence (see lib/lifecycle-sync.ts detectEol evidence shape).
export function isLifecycleDetectorFinding(finding: any): boolean {
  if (!finding) return false;
  const cve = String(finding?.vulnerability?.cveId || '');
  if (cve.startsWith('EOL-')) return true;
  let ev: any = finding?.evidenceJson;
  if (typeof ev === 'string') {
    try { ev = JSON.parse(ev); } catch { return false; }
  }
  return !!(ev && typeof ev === 'object' && (ev as any).lifecycle);
}

export interface AbsenceEvalInput {
  taskAction?: string;
  lifecycleDetector: boolean;
  targetVersion?: string | null;
  stdout?: string;
  // Agent exit for the task result, when known. 0 and 3010 (reboot required)
  // are the success states; anything else blocks an absence verdict.
  exitCode?: number;
  // The evidence-named package still has a Software row: the vulnerable
  // package is demonstrably still present, so absence is disproven outright.
  evidenceStillPresent?: boolean;
  // L4: version dialect for the stdout-assertion arm (pip/npm stdout
  // versions misverify under dpkg semantics). Defaults to debian.
  versionDialect?: VersionDialect;
}

// Central absence verdict. Returns verified + a machine-readable reason for
// the evidence trail (evidence.absenceReason).
export function evaluateAbsenceVerification(input: AbsenceEvalInput): { verified: boolean; reason: string } {
  const stdout = typeof input.stdout === 'string' ? input.stdout : '';
  const dialect: VersionDialect = input.versionDialect || 'debian';
  const exit = input.exitCode;
  if (typeof exit === 'number' && Number.isFinite(exit) && exit !== 0 && exit !== 3010) {
    return { verified: false, reason: 'non-zero-exit' };
  }
  if (stdoutIndicatesMissingTool(stdout)) {
    return { verified: false, reason: 'tool-missing' };
  }
  if (input.evidenceStillPresent) {
    return { verified: false, reason: 'evidence-package-still-present' };
  }
  if (input.lifecycleDetector) {
    // EOL verdicts need positive evidence of remediation, never absence.
    if (stdoutAssertsFixedVersion(stdout, input.targetVersion, dialect)) {
      return { verified: true, reason: 'stdout-version-asserts-fix' };
    }
    return { verified: false, reason: 'lifecycle-requires-positive-evidence' };
  }
  // Removal tasks asked for exactly this outcome.
  if (input.taskAction === 'software_remove') {
    return { verified: true, reason: 'software-removed-by-intent' };
  }
  // Updates: absence alone proves nothing without a version assertion.
  if (stdoutAssertsFixedVersion(stdout, input.targetVersion, dialect)) {
    return { verified: true, reason: 'stdout-version-asserts-fix' };
  }
  return { verified: false, reason: 'absence-without-positive-evidence' };
}

/**
 * Semantic verification of a success task against CURRENT software inventory.
 * Exact-name-first matching: `contains` previously matched lxqt-sudo when
 * verifying sudo and produced false "not fixed" verdicts.
 */
export async function verifyTaskSemantics(task: any): Promise<VerifyOutcome> {
  const evidence: Record<string, any> = { checkedAt: new Date().toISOString(), taskId: task.id, method: 're-correlation' };
  let verified = false;
  let findingStatus: string | undefined = undefined;
  if (!(await isDbAvailable())) return { verified, method: evidence.method, evidence };

  const finding: any = task.findingId
    ? await prisma.finding.findUnique({ where: { id: task.findingId }, include: { vulnerability: true } })
    : null;
  if (!finding) { evidence.method = 'no-finding'; return { verified, method: evidence.method, evidence }; }
  evidence.cve = finding.vulnerability?.cveId;

  const parsedParams = parseJsonField(task.paramsJson) || {};
  const evJson = parseJsonField(finding.evidenceJson) || {};
  const targetVersion = candidateTargetVersionFor(parsedParams, evJson, finding.vulnerability);
  const pkgName: string = parsedParams.pkg || parsedParams.name || '';
  evidence.targetVersion = targetVersion || null;
  evidence.searchedPkg = pkgName || deriveSoftwareName(evJson) || null;
  // Canonical derivation incl. OS/EOL labels + priorEvidence (see lib/finding-package).
  // Narrow software name for the row lookup below (OS labels are not rows).
  const evName: string = deriveSoftwareName(evJson);

  // KB patch_install tasks MUST take the device-evidence path below — the
  // software-absence logic further down is what produced false "Verified"
  // states: the task pkg for an OS finding is the CVE id, no Software row
  // ever matches it, and "absence" then verified a patch that never landed.
  if ((task.action === 'patch_install' || task.action === 'wua_update') && parsedParams.kb) {
    const rj = parseJsonField(task.resultJson) || {};
    const exit = Number(rj.exitCode);
    const stdout = typeof rj.stdout === 'string' ? rj.stdout : '';
    const m = stdout.match(/kbPresent=(true|false)/i);
    const kbPresent = m ? m[1].toLowerCase() === 'true' : null;
    evidence.method = 'wusa-exit-code+kb-present';
    evidence.exitCode = exit;
    evidence.kb = String(parsedParams.kb);
    evidence.kbPresent = kbPresent;
    // Auto-verify is strict: no device probe evidence -> not verified. The
    // operator can still use POST /:id/verify (which has a documented
    // exit-code fallback for legacy agents).
    verified = kbPresent === true && (exit === 0 || exit === 3010);
    if (verified && exit === 3010) evidence.rebootRequired = true;
    // Finding flip coherence: only when the installed KB targets this CVE.
    // Without a match the finding keeps its current status (open here).
    if (verified) {
      try {
        const { lookupKbsCached } = await import('../modules/intel/kb-lookup.js');
        const kbl = await lookupKbsCached(finding.vulnerability.cveId);
        evidence.kbCveMatch = kbl.kbs.includes(String(parsedParams.kb));
      } catch { evidence.kbCveMatch = null; }
      if (evidence.kbCveMatch === true) findingStatus = 'verified_fixed';
      else findingStatus = finding.status;
    } else {
      findingStatus = finding.status;
    }
    return { verified, method: evidence.method, evidence, findingStatus };
  }

  // Exact name match first; only fall back to contains when exact misses.
  let sw: any = null;
  const wanted = pkgName || evName;
  if (wanted) {
    sw = await pickSoftwareRow(task.deviceId, wanted);
  }
  // Software-row lookups only want a REAL software name; OS/EOL labels are not
  // software rows — the narrow canonical helper covers the lookup chain.
  const evidenceSoftwareName: string | null = deriveSoftwareName(evJson) || null;

  if (!sw) {
    // Hardened: absence alone never verifies (see evaluateAbsenceVerification
    // above). The second lookup keeps the old evidence-name semantics: when
    // the task pkg differs from the evidence package name, a still-present
    // evidence package disproves absence outright.
    const rj = parseJsonField(task.resultJson) || {};
    const stdout = typeof rj.stdout === 'string' ? rj.stdout : '';
    const exit = rj.exitCode !== undefined && rj.exitCode !== null ? Number(rj.exitCode) : undefined;
    let evidenceStillPresent = false;
    if (evidenceSoftwareName && wanted && evidenceSoftwareName.toLowerCase() !== wanted.toLowerCase()) {
      const evSw = await pickSoftwareRow(task.deviceId, evidenceSoftwareName);
      evidenceStillPresent = !!evSw;
    }
    const absence = evaluateAbsenceVerification({
      taskAction: task.action,
      lifecycleDetector: isLifecycleDetectorFinding({ vulnerability: finding.vulnerability, evidenceJson: finding.evidenceJson }),
      targetVersion,
      stdout,
      exitCode: exit,
      evidenceStillPresent,
      versionDialect: dialectForAbsenceEvidence(task.action, evJson),
    });
    verified = absence.verified;
    evidence.method = 'software-removed';
    evidence.absenceReason = absence.reason;
    evidence.stdoutAssertsFix = stdoutAssertsFixedVersion(stdout, targetVersion, dialectForAbsenceEvidence(task.action, evJson));
    evidence.evidenceSoftwareName = evidenceSoftwareName;
    evidence.searchedPkg = wanted;
    evidence.softwareMissing = true;
  } else if (targetVersion && targetVersion !== 'latest') {
    verified = !isVersionLess(sw.version, targetVersion, dialectForVendor(sw.vendor));
    evidence.installedVersion = sw.version;
    evidence.targetVersion = targetVersion;
    evidence.compare = compareVersions(sw.version, targetVersion, dialectForVendor(sw.vendor));
    evidence.method = 'version-compare';
    evidence.semantic = true;
  } else {
    verified = task.resultJson?.preHash !== task.resultJson?.postHash;
    evidence.method = 'agent-attestation';
  }
  return { verified, method: evidence.method, evidence, findingStatus: findingStatus ?? (verified ? 'verified_fixed' : finding.status) };
}

/**
 * Single-pass batch verification for one package update.
 *
 * When a host package associated with MULTIPLE distinct CVEs is updated
 * (libssl1.1 fixing 26 CVEs at once), the old path verified each finding via
 * its own success task through the worker queue — N round-trips, N audits,
 * and any package change naively resolving rows it never validated (false
 * positives). This evaluates the newly installed version against the
 * specific required fix version of EVERY active finding mapped to that
 * software asset, in one pass:
 * - exact narrow package match only (OS/EOL labels never verify by version);
 * - non-version targets skipped (null/'latest'/KB/* — the KB, absence and
 *   attestation paths own those);
 * - dialect-aware compare (pip/npm prereleases order correctly);
 * - verified_fixed IFF installed >= required — higher-threshold CVEs stay
 *   active for further remediation, no worker tasks spawned for them;
 * - all satisfied findings flip in ONE atomic transaction (plus their linked
 *   success tasks, which would otherwise park as success-awaiting-verify
 *   while their finding reads verified_fixed);
 * - the per-finding and per-task audit rows commit in that SAME transaction;
 * Respects the auto_verify_remediation toggle (default ON), same as
 * autoVerifySuccessTasks. No worker, no queue — called inline from ingest.
 */
export interface PackageVerifyOutcome {
  evaluated: number;
  verifiedFindings: string[];
  verifiedTasks: string[];
  skipped: number;
}

export async function verifyPackageFindings(
  deviceId: string,
  pkgName: string,
  installedVersion: string,
  vendor?: string,
): Promise<PackageVerifyOutcome> {
  const out: PackageVerifyOutcome = { evaluated: 0, verifiedFindings: [], verifiedTasks: [], skipped: 0 };
  if (!(await isDbAvailable())) return out;
  const want = String(pkgName || '').trim().toLowerCase();
  const installed = String(installedVersion || '').trim();
  if (!deviceId || !want || !installed) return out;
  try {
    const s: any = await prisma.platformSetting.findUnique({ where: { key: 'auto_verify_remediation' } });
    if (s && s.value === 'false') return out;
  } catch { return out; }
  const dialect = dialectForVendor(vendor);
  let findings: any[] = [];
  try {
    findings = await prisma.finding.findMany({
      where: { deviceId, status: { in: [...RISK_RECOMPUTABLE_STATUSES] } },
      include: { vulnerability: true },
    });
  } catch { return out; }
  const hits: any[] = [];
  for (const f of findings) {
    const ev: any = parseJsonField(f.evidenceJson) || {};
    const evName = String(ev?.software?.name || ev?.pkg || ev?.package || '').toLowerCase();
    if (evName !== want) continue;
    out.evaluated++;
    const fixed = f.vulnerability?.fixedVersion;
    if (typeof fixed !== 'string' || !fixed.trim() || fixed.trim() === 'latest' || /^KB/i.test(fixed.trim())) { out.skipped++; continue; }
    if (isDetectorVuln(f.vulnerability)) { out.skipped++; continue; }
    let cmp = -1;
    try { cmp = compareVersions(installed, String(fixed), dialect); } catch { out.skipped++; continue; }
    if (cmp < 0) continue; // higher-threshold CVE stays active — no partial credit
    hits.push(f);
  }
  if (!hits.length) return out;
  const hitIds = hits.map((f: any) => String(f.id));
  let linked: any[] = [];
  try {
    linked = await prisma.remediationTask.findMany({
      where: { deviceId, findingId: { in: hitIds }, status: 'success' },
      select: { id: true, findingId: true, tenantId: true, resultJson: true },
    });
  } catch { linked = []; }
  const isSqlite = isSqliteUrl();
  const now = new Date();
  const evidenceFor = (f: any) => ({
    method: 'version-compare-batch',
    installedVersion: installed,
    targetVersion: f.vulnerability?.fixedVersion,
    cve: f.vulnerability?.cveId,
    pkg: want,
    checkedAt: now.toISOString(),
  });
  const auditMod: any = await import('../modules/audit/routes.js');
  await prisma.$transaction(async (tx: any) => {
    for (const f of hits) {
      await tx.finding.update({ where: { id: f.id }, data: { status: 'verified_fixed' } });
    }
    for (const t of linked) {
      const cur: any = parseJsonField((t as any).resultJson) || {};
      const merged = { ...cur, verification: evidenceFor(hits.find((f: any) => String(f.id) === String((t as any).findingId)) || {}), verified: true };
      await tx.remediationTask.update({
        where: { id: t.id },
        data: { status: 'verified', resultJson: (isSqlite ? JSON.stringify(merged) : merged) as any },
      });
    }
    const audits: any[] = [
      ...hits.map((f: any) => ({
        action: 'finding.verified', targetType: 'finding', targetId: f.id, actorId: null, tenantId: f.tenantId,
        afterJson: { cve: f.vulnerability?.cveId, method: 'version-compare-batch', installedVersion: installed, deviceId },
      })),
      ...linked.map((t: any) => ({
        action: 'remediation.auto_verified', targetType: 'remediation', targetId: t.id, actorId: null,
        tenantId: t.tenantId || hits.find((f: any) => String(f.id) === String(t.findingId))?.tenantId,
        afterJson: { method: 'version-compare-batch', deviceId },
      })),
    ];
    await auditMod.appendAuditBatchDurable(tx, audits);
  }, { timeout: 30000 });
  out.verifiedFindings = hitIds;
  out.verifiedTasks = linked.map((t: any) => String(t.id));
  return out;
}

/**
 * Auto-verify hook: called from inventory ingest AFTER the Software table is
 * updated. Verifies success tasks for this device against the fresh rows and,
 * on success, flips task -> verified and finding -> verified_fixed.
 *
 * Verify-loop guard (Tier 2): when a success task repeatedly fails to
 * verify across scans, metadata in resultJson tracks the attempts — after
 * MAX_AUTO_VERIFY_ATTEMPTS the task is parked as `verify_failed` (audited,
 * surfaced to operators) instead of being re-checked on every scan forever.
 */
export const MAX_AUTO_VERIFY_ATTEMPTS = 2;

export interface TerminalVerificationFailureInput {
  task: any;
  parsed: any;
  reason: 'no-op-update' | 'candidate-below-target';
  detail: string;
  attempts: number;
  evidence: Record<string, any>;
  stdout?: string;
  errorCode?: string;
  candidate?: CandidateVerdict;
}

function terminalFailureAuditEntries(
  task: any,
  result: any,
  reason: 'no-op-update' | 'candidate-below-target',
  evidence: Record<string, any>,
  findingFlipped: number,
  beforeStatus: string | null,
): any[] {
  const entries: any[] = [];
  if (findingFlipped && task.findingId) {
    entries.push({
      action: 'finding.auto_failed', targetType: 'finding', targetId: task.findingId, actorId: null,
      tenantId: (task as any).tenantId,
      beforeJson: { status: beforeStatus || '' },
      afterJson: {
        status: 'failed', reason: reason === 'candidate-below-target' ? 'verify_candidate_below_target' : 'verify_no_op_update',
        taskId: task.id, cve: result?.verification?.cve ?? evidence?.cve ?? null, deviceId: task.deviceId,
      },
    });
  }
  entries.push({
    action: 'remediation.verify_failed', targetType: 'remediation', targetId: task.id, actorId: null,
    tenantId: (task as any).tenantId,
    afterJson: {
      reason, attempts: result?.verificationAttempts ?? 0, findingFlipped,
      cve: result?.verification?.cve ?? evidence?.cve ?? null,
      installedVersion: evidence?.installedVersion ?? result?.verifyFailed?.installed ?? null,
      targetVersion: evidence?.targetVersion ?? result?.verifyFailed?.target ?? null,
      candidateVersion: result?.verifyFailed?.candidate ?? null,
      deviceId: task.deviceId,
    },
  });
  return entries;
}

/** Transaction-scoped half of a terminal park. The finding mutation and both
 * required audit events commit together; a failed append rolls the status back. */
export async function recordTerminalVerificationFailureInTx(
  tx: any,
  task: any,
  result: any,
  reason: 'no-op-update' | 'candidate-below-target',
  evidence: Record<string, any>,
): Promise<number> {
  let findingFlipped = 0;
  let beforeStatus: string | null = null;
  if (task.findingId && task.deviceId) {
    const before: any = await tx.finding.findUnique({ where: { id: task.findingId }, select: { status: true } });
    beforeStatus = before ? String(before.status) : null;
    const update = await tx.finding.updateMany({
      where: {
        id: task.findingId, deviceId: task.deviceId,
        ...(task.tenantId ? { tenantId: task.tenantId } : {}),
        status: { notIn: [...FINDING_SETTLED, 'mitigated'] },
      },
      data: { status: 'failed' } as any,
    });
    findingFlipped = Number(update?.count || 0);
  }
  const auditMod: any = await import('../modules/audit/routes.js');
  for (const entry of terminalFailureAuditEntries(task, result, reason, evidence, findingFlipped, beforeStatus)) {
    await auditMod.appendAuditDurable(tx, entry);
  }
  return findingFlipped;
}

/**
 * Record the finding + audit half of a terminal verification park. The task
 * transition itself belongs to the caller: auto-verify owns its conditional
 * update, while result ingest includes its live-status compare-and-set in the
 * same durable transaction.
 */
export async function recordTerminalVerificationFailure(
  task: any,
  result: any,
  reason: 'no-op-update' | 'candidate-below-target',
  evidence: Record<string, any>,
): Promise<number> {
  return withDurableWrite(
    (tx) => recordTerminalVerificationFailureInTx(tx, task, result, reason, evidence),
    () => null,
    async () => {
      // Explicit demo mode has an in-memory audit chain and no durable finding
      // mutation. Record the remediation verdict without claiming a DB flip.
      const auditMod: any = await import('../modules/audit/routes.js');
      for (const entry of terminalFailureAuditEntries(task, result, reason, evidence, 0, null)) {
        await auditMod.appendAudit(entry);
      }
      return 0;
    },
    { op: 'remediation terminal verification failure' },
  );
}

/** Auto-verify's terminal park: claim the still-success row, persist the proof,
 * and apply the finding/audit half in ONE transaction. A concurrent verifier
 * that already moved the task wins; this path performs no failure side effects. */
export async function parkTerminalVerificationFailure(input: TerminalVerificationFailureInput): Promise<number> {
  const verifyFailed: Record<string, any> = { reason: input.reason, detail: input.detail };
  if (input.stdout) verifyFailed.stdout = input.stdout.slice(0, 400);
  if (input.candidate) {
    verifyFailed.candidate = input.candidate.candidate;
    verifyFailed.target = input.candidate.target;
    verifyFailed.installed = input.candidate.installed;
    verifyFailed.observedAt = input.candidate.observedAt;
  }
  const merged = {
    ...input.parsed,
    verificationAttempts: input.attempts + 1,
    lastVerifyCheck: input.evidence,
    verifyInconclusive: false,
    verifyFailed,
    parkedAt: new Date().toISOString(),
    ...(input.errorCode ? { errorCode: input.errorCode } : {}),
  };
  return withDurableWrite(
    async (tx: any) => {
      const claimed = await tx.remediationTask.updateMany({
        where: { id: input.task.id, status: 'success' },
        data: { status: 'verify_failed', resultJson: (isSqliteUrl() ? JSON.stringify(merged) : merged) as any },
      });
      if (Number(claimed?.count || 0) !== 1) return 0;
      return recordTerminalVerificationFailureInTx(tx, input.task, merged, input.reason, input.evidence);
    },
    () => null,
    () => 0,
    { op: 'remediation auto-verify park' },
  );
}

export async function autoVerifySuccessTasks(deviceId: string): Promise<number> {
  if (!(await isDbAvailable())) return 0;
  let enabled = false;
  try {
    const s = await prisma.platformSetting.findUnique({ where: { key: 'auto_verify_remediation' } });
    enabled = s ? s.value !== 'false' : true; // default ON
  } catch { return 0; }
  if (!enabled) return 0;

  const tasks = await prisma.remediationTask.findMany({
    where: { deviceId, status: 'success', findingId: { not: null } },
    take: 25,
    orderBy: { updatedAt: 'desc' },
  });
  let count = 0;
  for (const t of tasks) {
    try {
      const parsed = parseJsonField(t.resultJson) || {};
      // Loop guard: past the attempt cap, park the task for manual review.
      const attempts = Number(parsed.verificationAttempts || 0);
      if (attempts >= MAX_AUTO_VERIFY_ATTEMPTS) {
        const merged = { ...parsed, verifyInconclusive: true, parkedAt: new Date().toISOString() };
        // Park as verify_failed (a distinct terminal-but-not-failed state):
        // the COMMAND succeeded (exit 0); only VERIFICATION was inconclusive
        // after the attempt cap. Marking the whole task `failed` conflated the
        // two and (production readiness 2026-09-15) lost the honest success.
        await withDurableWrite(
          async (tx: any) => {
            const claimed = await tx.remediationTask.updateMany({
              where: { id: t.id, status: 'success' },
              data: { status: 'verify_failed', resultJson: (isSqliteUrl() ? JSON.stringify(merged) : merged) as any },
            });
            if (Number(claimed?.count || 0) !== 1) return false;
            const auditMod: any = await import('../modules/audit/routes.js');
            let auditTenantId = String((t as any).tenantId || '');
            if (t.findingId && (t as any).deviceId) {
              const before: any = await tx.finding.findUnique({
                where: { id: t.findingId },
                select: { status: true, tenantId: true },
              });
              auditTenantId = String(before?.tenantId || (t as any).tenantId || '');
              const flipped = await tx.finding.updateMany({
                where: {
                  id: t.findingId, deviceId: (t as any).deviceId,
                  ...((t as any).tenantId ? { tenantId: (t as any).tenantId } : {}),
                  status: { notIn: [...FINDING_SETTLED, 'mitigated'] },
                },
                data: { status: 'failed' } as any,
              });
              if (Number(flipped?.count || 0) === 1) {
                await auditMod.appendAuditDurable(tx, {
                  action: 'finding.auto_failed', targetType: 'finding', targetId: t.findingId, actorId: null,
                  tenantId: auditTenantId,
                  beforeJson: { status: String(before?.status || '') },
                  afterJson: { status: 'failed', reason: 'verify_inconclusive', attempts, taskId: t.id, cve: parsed?.verification?.cve ?? null, deviceId: (t as any).deviceId },
                });
              }
            }
            await auditMod.appendAuditDurable(tx, {
              action: 'remediation.needs_attention', targetType: 'remediation', targetId: t.id, actorId: null,
              tenantId: auditTenantId,
              afterJson: { reason: 'verify_inconclusive', attempts, cve: parsed?.verification?.cve, taskId: t.id, deviceId: (t as any).deviceId },
            });
            return true;
          },
          () => null,
          () => false,
          { op: 'remediation auto-verify attempt cap' },
        );
        continue;
      }
      const outcome = await verifyTaskSemantics(t);
      const rj = parseJsonField(t.resultJson) || {};
      const stdout = typeof rj.stdout === 'string' ? rj.stdout : '';
      const parsedParams = parseJsonField((t as any).paramsJson) || {};
      const candidateFactProven = await hasAuthenticatedCandidateFact(t, rj).catch(() => false);
      const candidate = candidateVerdict({
        pkgPreflight: candidateFactProven ? rj.pkgPreflight : undefined,
        targetVersion: outcome.evidence.targetVersion,
        targetPkg: parsedParams.pkg || parsedParams.name || outcome.evidence.searchedPkg,
        installedVersion: outcome.evidence.installedVersion,
        rebootRequired: Number(rj.exitCode) === 3010 || rj.rebootRequired === true,
      });

      // Structured candidate evidence has precedence over manager prose and
      // over a stdout-token false positive. A below-target candidate that is
      // already installed is terminal now; a readable candidate at/above target
      // (or newer than installed) must not be parked because an unrelated stdout
      // line said "already newest".
      if (candidate.blocks) {
        await parkTerminalVerificationFailure({
          task: t, parsed, reason: 'candidate-below-target', attempts,
          detail: `the host's configured apt candidate ${candidate.candidate} is below the required ${candidate.target}, and that candidate is already installed`,
          evidence: outcome.evidence, stdout, errorCode: 'CANDIDATE_BELOW_TARGET', candidate,
        });
        continue;
      }
      if (!outcome.verified) {
        const structuredCandidate = ['candidate-meets-target', 'installed-below-candidate', 'installed-not-candidate'].includes(candidate.reason);

        // Legacy agents carry no structured fact. Keep the proven no-op park
        // for them (and for unreadable/stale facts), but never let it override
        // a readable candidate that says an upgrade is available.
        const positiveUpgrade = /Setting up |Unpacking |Upgrading |Installing |Successfully installed|Successfully updated|Preparing to unpack/i.test(stdout);
        const noOpUpdate = !positiveUpgrade && /already the newest version|is already the newest|already installed with the same version|is up to date -- reinstalling|is up[- ]to[- ]date|nothing to do|no packages? (?:were )?upgraded|already up[- ]?to[- ]?date|Requirement already satisfied/i.test(stdout);
        if (!structuredCandidate && noOpUpdate) {
          await parkTerminalVerificationFailure({
            task: t, parsed, reason: 'no-op-update', attempts,
            detail: 'the package manager reported nothing to install, so the required fix is not available from this host\'s configured sources',
            evidence: outcome.evidence, stdout,
          });
          continue;
        }
        // Inconclusive: count the failed verification attempt on the task
        // metadata (the park-at-cap branch above owns the terminal state).
        const bumped = { ...parsed, verificationAttempts: attempts + 1, lastVerifyCheck: outcome.evidence };
        const bumpClaim = await prisma.remediationTask.updateMany({
          where: { id: t.id, status: 'success' },
          data: { resultJson: (isSqliteUrl() ? JSON.stringify(bumped) : bumped) as any },
        });
        if (Number(bumpClaim?.count || 0) !== 1) continue;
        continue;
      }
      const merged = { ...parsed, verification: outcome.evidence, verified: true };
      const nextStatus = String(outcome.findingStatus || 'verified_fixed');
      const verifiedCommitted = await withDurableWrite(
        async (tx: any) => {
          const claimed = await tx.remediationTask.updateMany({
            where: { id: t.id, status: 'success' },
            data: { status: 'verified', resultJson: (isSqliteUrl() ? JSON.stringify(merged) : merged) as any },
          });
          if (Number(claimed?.count || 0) !== 1) return false;
          const auditMod: any = await import('../modules/audit/routes.js');
          if (t.findingId && (t as any).deviceId) {
            const before: any = await tx.finding.findUnique({ where: { id: t.findingId }, select: { status: true } });
            const flipped = await tx.finding.updateMany({
              where: {
                id: t.findingId, deviceId: (t as any).deviceId,
                ...((t as any).tenantId ? { tenantId: (t as any).tenantId } : {}),
                status: { notIn: [...FINDING_OPERATOR_CLOSED] },
              },
              data: { status: nextStatus } as any,
            });
            if (Number(flipped?.count || 0) > 0 && String(before?.status || '') !== nextStatus) {
              await auditMod.appendAuditDurable(tx, {
                action: 'finding.auto_resolved', targetType: 'finding', targetId: t.findingId, actorId: null,
                tenantId: (t as any).tenantId,
                beforeJson: { status: String(before?.status || '') },
                afterJson: { status: nextStatus, reason: 'auto-verify', method: outcome.evidence.method, taskId: t.id, cve: outcome.evidence.cve ?? null, installedVersion: outcome.evidence.installedVersion ?? null, targetVersion: outcome.evidence.targetVersion ?? null, deviceId: (t as any).deviceId },
              });
            }
          }
          await auditMod.appendAuditDurable(tx, {
            action: 'remediation.auto_verified', targetType: 'remediation', targetId: t.id, actorId: null,
            tenantId: (t as any).tenantId,
            afterJson: { cve: outcome.evidence.cve, method: outcome.evidence.method, deviceId: (t as any).deviceId },
          });
          return true;
        },
        () => null,
        () => false,
        { op: 'remediation auto-verify success' },
      );
      if (!verifiedCommitted) continue;
      count++;
    } catch (e) {
      // Never fail ingest over verification, but never hide a rolled-back
      // transition either: the task/finding state is unchanged and the warning
      // is the evidence that the required audit could not be written.
      console.warn('[auto-verify] task verification failed', String(e).slice(0, 200));
    }
  }
  return count;
}
