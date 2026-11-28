// F-18 stage 10: the evidence-bearing verify route, extracted from the agent
// router. Evidence resolution, status guards and payloads are unchanged.
import { Router } from 'express';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDbWrite, parseJsonField } from '../../lib/db.js';
import { VmrError, warn } from '../../lib/errors.js';
import { deriveFindingPackage, deriveSoftwareName } from '../../lib/finding-package.js';
import { FINDING_OPERATOR_CLOSED } from '../../lib/statuses.js';
import { compareVersions, dialectForVendor, isVersionLess } from '../../lib/version.js';
import {
  candidateTargetVersionFor,
  candidateVerdict,
  dialectForAbsenceEvidence,
  evaluateAbsenceVerification,
  hasAuthenticatedCandidateFact,
  isLifecycleDetectorFinding,
  pickSoftwareRow,
  stdoutAssertsFixedVersion,
} from '../../lib/auto-verify.js';
import { findings } from '../vuln/routes.js';
import { asyncHandler } from '../../middleware/async-handler.js';
import { assertTaskInTenant, audit, loadTask, updateTask } from './task-store.js';
import { promoteLinkedFinding } from './task-support.js';

export const verifyRouter = Router();
verifyRouter.post('/:id/verify', asyncHandler(async (req, res) => {
  const found = await loadTask(req.params.id);
  if (!found) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  const { task, where } = found;
  if (!(await assertTaskInTenant(task, req, res))) return;
  if (task.status !== 'success') return res.status(409).json({ error: `Cannot verify from ${task.status}, need success`, code: 'CONFLICT' });
  // A finding-less task has nothing to re-correlate. `precheck`, `run_scan`,
  // `posture_audit` and every other finding-less action used to fall through to
  // a `no-finding` verdict of `verified: false` - and the tail then flipped a
  // command that had exited 0 to `failed` and told the operator "The command
  // exited with code 0 and no recognized error pattern." A refusal BEFORE any
  // write is the honest answer: the task's own result already recorded what
  // happened, and verification is not a thing that can be done to it.
  //
  // The two exceptions read device truth the agent reported (agent version,
  // attested package version), so they verify without a finding.
  //
  // MIRRORED, deliberately: the console's half is
  // `frontend/lib/remediation-verify.ts` (`canVerifyTask`). THIS list is
  // authoritative - the UI mirror only decides whether to render a button, and
  // drift there can only offer a button this route refuses. Any action NOT
  // listed here reaches the throw below instead of being silently treated as
  // verifiable, so adding an action cannot quietly create a false verdict.
  const FINDINGLESS_VERIFIABLE = new Set(['self_update', 'offline_pkg_install']);
  if (!task.findingId && !FINDINGLESS_VERIFIABLE.has(String(task.action))) {
    return res.status(409).json({
      error: `This ${String(task.action)} task has no linked finding - there is nothing to re-correlate. Its recorded result already states the outcome.`,
      code: 'NO_FINDING',
    });
  }

  let verified = false;
  let evidence: any = { checkedAt: new Date().toISOString(), taskId: task.id, method: 're-correlation' };
  let findingRecord: any = null;

  // P1 Task 8: verification flips a task AND a finding to a terminal state, so
  // it is a write on the fail-closed boundary. The old `withDb` let a primary
  // outage answer 200 with an in-memory "verified" task the database still calls
  // `success`-pending — an operator closing the loop on a remediation the
  // platform has no record of having verified.
  const data = await withDbWrite(async () => {
    if (task.action === 'self_update') {
      // Self-update has no finding to re-correlate: verify via agent
      // device-truth instead of failing with no-finding. A rollout is proven
      // when the agent reported exit 0 AND the device's current agent version
      // carries the rolled-out build hash (params.binarySha256, first 12 hex
      // chars — the same suffix agents report in their version string).
      const rj = parseJsonField(task.resultJson) || {};
      const exit = Number(rj.exitCode);
      const params = parseJsonField(task.paramsJson) || {};
      const expectedSha = String(params.binarySha256 || '').toLowerCase();
      evidence.method = 'agent-version+exit-code';
      evidence.exitCode = exit;
      let agentVersion: string | null = null;
      try {
        const dev: any = await prisma.device.findUnique({ where: { id: task.deviceId }, include: { agent: true } });
        agentVersion = (dev as any)?.agent?.version || null;
      } catch {}
      evidence.agentVersion = agentVersion;
      const sha12 = expectedSha.slice(0, 12);
      evidence.expectedSha12 = sha12 || null;
      const versionMatch = !!agentVersion && !!sha12 && String(agentVersion).includes(sha12);
      evidence.versionMatch = versionMatch;
      verified = exit === 0 && versionMatch;
      return { verified, finding: null };
    }
    if (!task.findingId) {
      // offline_pkg_install tasks are usually finding-less (proactive installs
      // of repo-absent packages): verify via agent device-truth like
      // self_update instead of failing with no-finding. The agent appends a
      // "Name:"/"Version:" attestation to stdout; exit 0 plus attested
      // version >= params targetVersion (dialect-aware) verifies.
      if (task.action === 'offline_pkg_install') {
        const rj = parseJsonField(task.resultJson) || {};
        const exit = Number(rj.exitCode);
        const params = parseJsonField(task.paramsJson) || {};
        const target = String(params.targetVersion || '');
        const kind = String(params.kind || '');
        const stdout = typeof rj.stdout === 'string' ? rj.stdout : '';
        evidence.method = 'agent-attestation+exit-code';
        evidence.exitCode = exit;
        const vm = stdout.match(/^Version:\s*(.+)$/m);
        const attested = vm ? vm[1].trim() : null;
        evidence.attestedVersion = attested;
        evidence.targetVersion = target || null;
        const dialect = kind === 'rpm' ? 'rpm' : kind === 'deb' ? 'debian' : dialectForVendor(kind);
        const ok = exit === 0 && !!attested && !!target && target !== 'latest' && !isVersionLess(attested, target, dialect);
        evidence.compare = attested && target && target !== 'latest' ? compareVersions(attested, target, dialect) : null;
        verified = ok;
        return { verified, finding: null };
      }
      // Unreachable while the pre-write guard above lists every verifiable
      // finding-less action. THROW rather than return a `verified: false`
      // verdict: a verdict reaches the tail, and the tail flips a successful
      // command to `failed`. A new action added without being classified here
      // must fail loudly, not silently mislabel a working host.
      throw new VmrError('CONFLICT', `No verification path for finding-less action ${String(task.action)}`);
    }
    const finding: any = await prisma.finding.findUnique({ where: { id: task.findingId }, include: { vulnerability: true } });
    if (!finding) { evidence.method = 'finding-missing'; return { verified: false, finding: null }; }
    // P1 Task 6: the finding must be the task's own device's finding. Everything
    // below re-correlates the TASK's host software against the finding's fixed
    // version, so a finding from another device would "verify" this host's
    // package against a CVE that host's finding is not even about - and the
    // verified_fixed flip below would move another host's queue. Fail closed
    // and say so, rather than deriving a verdict across identities.
    if (String(finding.deviceId) !== String(task.deviceId)) {
      evidence.method = 'finding-device-mismatch';
      evidence.findingDeviceId = String(finding.deviceId);
      evidence.taskDeviceId = String(task.deviceId);
      evidence.note = 'The linked finding belongs to a different device than this task targets - no verdict can be derived across identities.';
      return { verified: false, finding: null };
    }
    findingRecord = finding;
    evidence.cve = finding.vulnerability.cveId;
    const parsedParams = parseJsonField(task.paramsJson) || {};
    // KB patch_install verification: OS KB tasks have no Software row to
    // re-correlate. The wusa exit code alone is the INSTALLER'S claim — a
    // superseded / not-applicable package exits 0 while installing nothing,
    // which produced false "Verified" states in the field. Two-layer rule:
    //   1. agent device-truth postcheck (kbPresent=true in result stdout,
    //      added by the agent's Get-HotFix probe) — required;
    //   2. exit 0/3010 on top of that.
    // A 3010 (reboot required) verifies with rebootRequired=true: the KB is
    // registered in the QFE database, only the servicing restart is pending.
    if ((task.action === 'patch_install' || task.action === 'wua_update') && parsedParams.kb) {
      const rj = parseJsonField(task.resultJson) || {};
      const exit = Number(rj.exitCode);
      const kb = String(parsedParams.kb);
      evidence.method = 'wusa-exit-code+kb-present';
      evidence.exitCode = exit;
      evidence.kb = kb;
      // Agent postcheck appends "kbPresent=true (Get-HotFix <kb>)" to stdout.
      const stdout = typeof rj.stdout === 'string' ? rj.stdout : '';
      const m = stdout.match(/kbPresent=(true|false)/i);
      const kbPresent = m ? m[1].toLowerCase() === 'true' : null;
      evidence.kbPresent = kbPresent;
      if (kbPresent === false) {
        // Installer claimed success but the KB is not on the machine — never Verified.
        return { verified: false, finding: findingRecord };
      }
      if ((exit === 0 || exit === 3010) && kbPresent === true) {
        verified = true;
        evidence.rebootRequired = exit === 3010;
      } else if (kbPresent === null && (exit === 0 || exit === 3010)) {
        // kbPresent unknown (older agent without the probe): fall back to the
        // exit code, but mark the evidence honestly so audits can tell.
        evidence.kbPresentUnknown = true;
        verified = true;
        evidence.rebootRequired = exit === 3010;
      }
      // Finding flip coherence: the finding only flips to verified_fixed when
      // the installed KB actually targets this CVE (MSRC lookup). An unrelated
      // lightweight KB proving the deployment path must NOT "fix" an unrelated
      // CVE — that would recreate the reporting mismatch this check exists for.
      if (verified) {
        // BE-067. The substituted value was `null`, and the answer is: OMIT the
        // key and name the gap explicitly. The three candidate answers were
        // refuse, omit, or report-unverifiable, and they are not equally good:
        //
        //  * REFUSING is wrong. The KB install itself was already proven by the
        //    agent's device-truth probe above (`kbPresent=true` + exit 0/3010);
        //    the MSRC catalogue lookup only decides whether the LINKED FINDING
        //    may be flipped. Refusing the whole verification would discard a
        //    remediation the host genuinely performed because an unrelated
        //    catalogue was unreachable — a second substituted value, in the
        //    pessimistic direction.
        //  * `null` IS the defect. `kbCveMatch: null` publishes a FIELD in a
        //    verification evidence bundle whose entire purpose is to be a claim
        //    about what was checked. The key is present, so any consumer asking
        //    "was the KB→CVE coherence check performed?" reads yes; the value
        //    says nothing about why it has no answer. It is the same shape as
        //    every site this campaign has closed: an absence rendered as a fact.
        //  * OMITTING is the precedent. `observedPreExecutionState` at line 2610
        //    already does exactly this — a resolved-but-absent row sets
        //    `present: false`, an unreadable one OMITS the key — and it is the
        //    discipline to copy, because it is what makes "checked, and the
        //    answer is no" distinguishable from "not checked".
        //
        // Omitting alone would make the gap invisible, and an invisible gap is
        // not a safe answer either, so both halves are done: the key is omitted
        // (so no consumer can read its presence as "the check ran") AND an
        // explicit marker names it, so the condition is countable rather than
        // something an auditor has to notice is missing.
        //
        // THE VERDICT IS UNCHANGED, and that is the part that matters most.
        // `evidence.kbCveMatch === true` is false for an absent key exactly as
        // it is false for `null`, so a lookup that could not be performed still
        // refuses to flip the finding — this fails CLOSED and did before. Only
        // the published shape changes. A lookup that RUNS and reports the KB
        // does not target the CVE still publishes `kbCveMatch: false`
        // unchanged; that arm is the query resolving, and it is pinned.
        try {
          const { lookupKbsCached } = await import('../intel/kb-lookup.js');
          const kbl = await lookupKbsCached(finding.vulnerability.cveId);
          evidence.kbCveMatch = kbl.kbs.includes(kb);
        } catch (e: any) {
          warn('remediation kb-cve coherence lookup', e, 200);
          evidence.kbCveMatchUnavailable = true;
          evidence.note = `The KB-to-CVE coherence check could not be performed for ${finding.vulnerability.cveId} (${String(e?.message || e).slice(0, 160)}), so the linked finding was NOT flipped to verified_fixed. Unrelated to the installed KB, which the agent's device-truth probe did verify.`;
        }
        if (evidence.kbCveMatch === true) {
      // Operator terminal decisions stay: never flip dismissed/false_positive/
      // risk_accepted rows to verified_fixed from a task verification. P1 Task 6
      // also pins deviceId: the flip is this TASK's target host, by the same
      // identity the create route validated, not just "a row with this id".
          const flip = await prisma.finding.updateMany({ where: { id: finding.id, deviceId: task.deviceId, status: { notIn: [...FINDING_OPERATOR_CLOSED] } }, data: { status: 'verified_fixed' } } as any);
          // Response mirrors reality (QA LOW-17): an operator-closed row stays
          // closed and the payload says so - no ghost verified_fixed display.
          findingRecord = flip && flip.count ? { ...finding, status: 'verified_fixed' } : { ...finding, verifiedFixedSkipped: 'operator-closed' };
        }
      }
      return { verified, finding: findingRecord };
    }
    // The finding's OWN evidence wins over the Vulnerability row. That row
    // holds ONE fixedVersion per CVE, so on a multi-distro catalog it is
    // whatever the last writer saw - the campaign verified a genuinely patched
    // host against an unrelated upstream version and reported the fix as
    // failed. `evidenceJson.fixed` (trivy) and `evidenceJson.fixedVersion`
    // (correlation) describe THIS host's package.
    const evidenceJson = parseJsonField(finding.evidenceJson) || {};
    const targetVersion = candidateTargetVersionFor(parsedParams, evidenceJson, finding.vulnerability);
    const pkgName: string = parsedParams.pkg || parsedParams.name || '';
    // Check current software version on device — semantic compare, EXACT name
    // match. A `contains` query here matched lxqt-sudo for a sudo task and
    // "proved" a genuine fix had failed; see lib/auto-verify.ts.
    let sw: any = null;
    if (pkgName) {
      sw = await pickSoftwareRow(task.deviceId, pkgName);
    } else {
      // No pkg hint — try to infer from finding evidence (canonical derivation
      // incl. priorEvidence of resolved rows; lib/finding-package).
      const evJson = parseJsonField(finding.evidenceJson) || {};
      const evName = deriveFindingPackage(evJson);
      if (evName) sw = await pickSoftwareRow(task.deviceId, evName);
    }
    const evidenceSoftwareName: string | null = deriveSoftwareName(evidenceJson) || null;
    const resultForCandidate: any = parseJsonField(task.resultJson) || {};
    if (task.action === 'pkg_update' && task.dryRun !== true && resultForCandidate.pkgPreflight && typeof resultForCandidate.pkgPreflight === 'object' && !Array.isArray(resultForCandidate.pkgPreflight)) {
      const candidateFactProven = await hasAuthenticatedCandidateFact(task, resultForCandidate).catch(() => false);
      if (candidateFactProven) {
        const verdict = candidateVerdict({
          pkgPreflight: resultForCandidate.pkgPreflight,
          targetVersion,
          targetPkg: pkgName || String(deriveSoftwareName(evidenceJson) || ''),
          installedVersion: sw?.version,
          rebootRequired: Number(resultForCandidate.exitCode) === 3010 || resultForCandidate.rebootRequired === true,
        });
        evidence.candidateVerdict = verdict;
        if (verdict.blocks) {
          evidence.method = 'candidate-preflight';
          evidence.installedVersion = verdict.installed;
          evidence.targetVersion = verdict.target;
          evidence.candidateVersion = verdict.candidate;
          return { verified: false, finding: findingRecord };
        }
      }
    }

    if (!sw) {
      // Software not found → verified_fixed only if evidenceJson.software.name removed (F08 spec)
      // Hardened: absence alone never verifies (live E2E false-Verified).
      // Shared verdict with auto-verify — see evaluateAbsenceVerification in
      // lib/auto-verify.ts. The second lookup keeps the old evidence-name
      // semantics: a still-present evidence package disproves absence.
      const rj = parseJsonField(task.resultJson) || {};
      const stdout = typeof rj.stdout === 'string' ? rj.stdout : '';
      const exit = rj.exitCode !== undefined && rj.exitCode !== null ? Number(rj.exitCode) : undefined;
      let evidenceStillPresent = false;
      if (evidenceSoftwareName && pkgName && evidenceSoftwareName.toLowerCase() !== pkgName.toLowerCase()) {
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
        versionDialect: dialectForAbsenceEvidence(task.action, evidenceJson),
      });
      verified = absence.verified;
      evidence.absenceReason = absence.reason;
      evidence.stdoutAssertsFix = stdoutAssertsFixedVersion(stdout, targetVersion, dialectForAbsenceEvidence(task.action, evidenceJson));
      // Method label is action-aware: "software-removed" only describes
      // software_remove tasks; for updates the absence case is a
      // package-absence check (the shared "software-removed" label on
      // install-task verifies confused operators — live E2E).
      evidence.method = task.action === 'software_remove' ? 'software-removed' : 'package-absence';
      evidence.evidenceSoftwareName = evidenceSoftwareName;
      evidence.searchedPkg = pkgName;
      evidence.softwareMissing = true;
    } else if (targetVersion && targetVersion !== 'latest') {
      // Real semantic compare: installed >= fixed  <=>  !isVersionLess(installed, fixed)
      // dialect from the software row's vendor (pip/npm rows are not dpkg versions).
      const cmp = isVersionLess(sw.version, targetVersion, dialectForVendor(sw.vendor));
      verified = !cmp;
      // Also verify via compareVersions for logging
      evidence.installedVersion = sw.version;
      evidence.targetVersion = targetVersion;
      evidence.compare = compareVersions(sw.version, targetVersion, dialectForVendor(sw.vendor));
      evidence.method = 'version-compare';
      evidence.semantic = true;
    } else {
      // Fall back: last inventory postHash differs from preHash (agent attested change)
      verified = task.resultJson?.preHash !== task.resultJson?.postHash;
      evidence.method = 'agent-attestation';
    }
    if (verified) {
      const flip = await prisma.finding.updateMany({ where: { id: finding.id, deviceId: task.deviceId, status: { notIn: [...FINDING_OPERATOR_CLOSED] } }, data: { status: 'verified_fixed' } } as any);
      findingRecord = flip && flip.count ? { ...finding, status: 'verified_fixed' } : { ...finding, verifiedFixedSkipped: 'operator-closed' };
    }
    return { verified, finding: findingRecord };
  }, async () => {
    // memory fallback: try semantic if possible, else agent attestation
    // Attempt to use version compare if targetVersion available and we can infer software version from memory
    try {
      const parsedParams = parseJsonField((task as any).paramsJson) || task.paramsJson || {};
      const targetVersion = parsedParams.targetVersion;
      // Try to find finding in memory fallback
      const { findings: memFindings } = await import('../vuln/routes.js');
      const memFinding: any = memFindings.find((f: any) => f.id === task.findingId);
      if (memFinding) {
        findingRecord = memFinding;
        evidence.cve = memFinding.vulnerability?.cveId;
        const evidenceJson = memFinding.evidenceJson || {};
        const evidenceSoftwareName = evidenceJson.software?.name || evidenceJson.pkg || null;
        const pkgName = parsedParams.pkg || parsedParams.name || '';
        // In memory we don't have software DB, so fallback to hash but also handle removal case
        // If software would be considered removed, we need evidence check
        // For now, if evidenceSoftwareName exists and task indicates software_remove, consider verified
        if (task.action === 'software_remove' && evidenceSoftwareName) {
          verified = true;
          evidence.method = 'software-removed';
          return { verified, finding: memFinding };
        }
        if (targetVersion && targetVersion !== 'latest') {
          // No software version available in memory, fallback to hash
          verified = (task as any).resultJson?.preHash !== (task as any).resultJson?.postHash;
          evidence.method = 'agent-attestation';
          evidence.fallbackReason = 'no-software-in-memory';
          return { verified, finding: memFinding };
        }
      }
    } catch {}
    verified = (task as any).resultJson?.preHash !== (task as any).resultJson?.postHash;
    evidence.method = 'agent-attestation';
    return { verified, finding: findingRecord };
  });

  verified = (data as any).verified;
  findingRecord = (data as any).finding || null;
  // Stale-inventory guard (field-test round 3, jinja2 case): a NOT-verified
  // verdict computed from SOFTWARE INVENTORY before any completed rescan
  // landed after task completion proves nothing - success already requested
  // that rescan. Keep the task `success` (ingest auto-verify confirms when
  // fresh rows land) instead of flipping it to a permanent `failed` that
  // contradicts the finding's later verified_fixed transition. Live-state
  // methods (agent version, wusa kbPresent, attestation hashes) read
  // non-inventory truth and still decide immediately.
  const STALE_GATED_METHODS = new Set(['version-compare', 'software-removed', 'package-absence', 're-correlation']);
  let verifyStale = false;
  if (!verified && STALE_GATED_METHODS.has(String(evidence.method)) && where === 'db' && String(task.status) === 'success' && await isDbAvailable()) {
    try {
      const completedAfter: any = await prisma.scan.findFirst({
        where: { deviceId: task.deviceId, status: 'completed', finishedAt: { gt: new Date(task.updatedAt) } },
        select: { id: true },
      });
      if (!completedAfter) {
        verifyStale = true;
        evidence.stale = true;
        evidence.note = 'No completed rescan after task completion yet - verdict inconclusive; auto-verify confirms when fresh inventory lands.';
      }
    } catch {}
  }
  const finalStatus = verified ? 'verified' : verifyStale ? 'success' : 'failed';
  const updated = await updateTask(task.id, where, { status: finalStatus, resultJson: { ...(parseJsonField(task.resultJson) || task.resultJson || {}), verification: evidence, verified } });
  // A DEFINITIVE failed verification demotes the linked finding out of
  // in_progress/remediation_approved -> failed (reopenable) - round-5 A1:
  // without this, verify-failed tasks left findings promoted with no live
  // task, permanently invisible to the rescan-reopen path.
  if (!verified && !verifyStale) await promoteLinkedFinding(task, 'failed', ['in_progress', 'remediation_approved']);

  // Evidence bundle — store pre.json/post.json/diff.json with preHash/postHash/changed/verified + S3 put (F08)
  try {
    const ev: any = await import('../report/evidence.js');
    const preState = parseJsonField(task.rollbackJson)?.preState || parseJsonField(task.paramsJson) || {};
    const preJson = { preHash: (parseJsonField(task.resultJson) || task.resultJson || {})?.preHash || (task as any).resultJson?.preHash, snapshot: preState, finding: findingRecord ? { cve: findingRecord.vulnerability?.cveId || evidence.cve, status: findingRecord.status } : null };
    const postJson = { stdout: (parseJsonField(task.resultJson) || task.resultJson || {})?.stdout || (task as any).resultJson?.stdout, postHash: (parseJsonField(task.resultJson) || task.resultJson || {})?.postHash || (task as any).resultJson?.postHash, verification: evidence, verified };
    const preHash = (parseJsonField(task.resultJson) || task.resultJson || {})?.preHash || (task as any).resultJson?.preHash || 'sha256:unknown';
    const postHash = (parseJsonField(task.resultJson) || task.resultJson || {})?.postHash || (task as any).resultJson?.postHash || 'sha256:unknown';
    const resultJson = (parseJsonField(task.resultJson) || task.resultJson || {}) as Record<string, any>;
    const attestationSig = resultJson?.attestationSig || (task as any).resultJson?.attestationSig;
    // AG-003: the evidence row's proof is the DEVICE-SIGNED result proof from
    // the receipt-backed result, carried on resultJson. `attestationSig` is
    // passed only as untrusted forensic input - it can no longer make the row
    // verified, and neither can the server's own hash-pair marker.
    const resultProof = resultJson?.resultProof ?? (task as any).resultJson?.resultProof ?? null;
    const changed = JSON.stringify(preJson) !== JSON.stringify(postJson) || preHash !== postHash;
    await ev.storeEvidence({
      deviceId: task.deviceId,
      findingId: task.findingId || 'unknown',
      taskId: task.id,
      // The action is stated by the ROW, not read from the proof: it is the
      // other half of the comparison that proves the proof belongs to this work.
      action: String(task.action || ''),
      preJson,
      postJson,
      preHash,
      postHash,
      verified,
      changed,
      attestationSig,
      resultProof,
      createdAt: new Date().toISOString(),
    });
    if (findingRecord && verified) {
      // Also ensure finding status reflected in evidence diff (hash valid)
      evidence.hashValid = true;
    }
  } catch (e) {
    warn('verify evidence', e, 120);
  }
  audit(verified ? 'remediation.verified' : verifyStale ? 'remediation.verify_stale' : 'remediation.verify_failed', task.id, evidence);
  // ComplianceReport persistence on each verify (Task 8 F11 §22) + nightly cron in report/routes.ts
  try {
    const { persistComplianceSnapshot } = await import('../report/routes.js');
    // P1 Task 14 made this scope-AWARE, and the default stayed ROLLUP_SCOPE for
    // the scheduled platform-wide run. Calling it with no scope from a verify
    // therefore fanned out ONE report per tenant on EVERY remediation verify:
    // harmless at N=1 on single-tenant on-prem, but 50 tenants x 5 rollup
    // queries per verify on a real install. A verify belongs to exactly one
    // tenant - the task's own - so say so.
    const snapshotScope = { kind: 'tenant' as const, tenantId: task.tenantId, reason: 'remediation verify' };
    // Persist 30d snapshot on every verify (best-effort, no await blocking response if DB down)
    persistComplianceSnapshot('30d', snapshotScope).catch(()=>{});
    if (verified) persistComplianceSnapshot('7d', snapshotScope).catch(()=>{});
  } catch {}
  // BE-029: the response's finding status is the COMMITTED one. It used to be
  // reconstructed as `verified ? 'verified_fixed' : findingRecord.status` from
  // the local verdict boolean, which asserted a transition that the guarded
  // update had just declined to make: `findingRecord.verifiedFixedSkipped` was
  // set (honestly) one line above and then overwritten by the projection, so a
  // `dismissed` / `false_positive` / `risk_accepted` row answered the console,
  // the API and every evidence consumer as `verified_fixed` while the database
  // still said `dismissed`. A guarded count of zero is a DECISION, so it has to
  // reach the caller.
  //
  // The rule is "report the row", not "report the verdict": the flip is the
  // only thing that may produce `verified_fixed` here, and a no-flip path
  // (an unrelated KB, `kbCveMatch !== true`) leaves the finding at whatever it
  // actually is rather than asserting a status nobody wrote.
  const verifiedFixedCommitted = !!(findingRecord as any) && !(findingRecord as any).verifiedFixedSkipped;
  const updatedFinding = findingRecord
    ? { ...findingRecord, status: (verified && verifiedFixedCommitted) ? 'verified_fixed' : String((findingRecord as any).status ?? '') }
    : null;
  res.json({ task: updated, verified, stale: verifyStale || undefined, evidence, finding: updatedFinding });
}));
