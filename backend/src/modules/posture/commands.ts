// Posture command delivery and result handling, shared with the remediation
// result door and the inventory command collector.
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { hasConfiguredDatabase } from '../../lib/db.js';
import { warn } from '../../lib/errors.js';
import { acceptCommandResult } from '../../lib/command-store.js';
import { issuePostureCommand, appendAuditSafe } from './shared.js';

// --- 3. Command delivery + result handling (called from other modules) ---

// collectCommands (inventory module): deliver approved posture remediations
// as their configured agent action (signed), mark dispatched.
export async function collectPostureRemediationCommands(deviceId: string): Promise<{ commands: any[]; marked: boolean }> {
  const commands: any[] = [];
  let marked = false;
  if (!(await isDbAvailable())) return { commands, marked };
  try {
    // Dispatch gate: mirror the remediation module's schedule gate
    // (union maintenance_window + freeze for the TARGET device tenant and
    // group). Posture dispatch has no windowId/force ceremony, so a covered
    // group outside its window (or under freeze) simply keeps its approved
    // rows for the next tick. NOTE: the policy type system has no
    // posture-specific type, so this reuses the generic
    // maintenance_window/freeze types best-effort.
    try {
      const dev: any = await prisma.device.findUnique({ where: { id: deviceId }, select: { tenantId: true, group: true } });
      const tenantId = dev?.tenantId ?? null;
      const group = dev?.group ?? 'default';
      const parseCfg = (p: any): any => {
        try { return typeof p.configJson === 'string' ? JSON.parse(p.configJson) : (p.configJson || {}); } catch { return {}; }
      };
      const { policiesScoped } = await import('../../lib/policy.js');
      let enforceWindows = true;
      try {
        const s: any = await prisma.platformSetting.findUnique({ where: { key: 'maintenance_windows' } });
        if (s && String(s.value).toLowerCase() === 'false') enforceWindows = false;
      } catch {}
      if (enforceWindows) {
        const winPols: any[] = await policiesScoped('maintenance_window', tenantId, 'union');
        const { findWindowForDevice } = await import('../policy/window.js');
        const win = findWindowForDevice(group, winPols.map((p: any) => ({ id: p.id, type: p.type, enabled: p.enabled, configJson: parseCfg(p) })));
        if (!win.allowed) return { commands, marked };
      }
      const freezePols: any[] = await policiesScoped('freeze', tenantId, 'union');
      const { isFrozen } = await import('../policy/freeze.js');
      const fr = isFrozen(new Date(), freezePols.map((p: any) => ({ id: p.id, type: p.type, enabled: p.enabled, configJson: parseCfg(p) })), group);
      if (fr.frozen) return { commands, marked };
    } catch {
      // Gate unreadable: fail closed (rows stay approved for next tick).
      return { commands, marked };
    }
    const rems = await prisma.postureRemediation.findMany({
      where: { deviceId, status: 'approved' },
      take: 3,
    });
    for (const rem of rems) {
      let params: any = {};
      try { params = typeof rem.paramsJson === 'string' ? JSON.parse(rem.paramsJson) : rem.paramsJson; } catch {}
      // AG-001: the remediation is signed as a canonical envelope; `rem.action`
      // is server-owned config, not caller input.
      const envelope = await issuePostureCommand({
        taskId: rem.id,
        deviceId,
        action: String(rem.action),
        params,
      });
      commands.push(envelope);
      await prisma.postureRemediation.update({ where: { id: rem.id }, data: { status: 'dispatched' } });
      await appendAuditSafe({ action: 'posture.remediation_dispatched', targetType: 'device', targetId: rem.deviceId, afterJson: { remediationId: rem.id, checkId: rem.checkId, action: rem.action } });
      marked = true;
    }
  } catch {}
  return { commands, marked };
}

// Fallback result handler: /remediations/:id/result calls this when the id is
// NOT a RemediationTask. The agent posts command results generically, so
// posture commands (audit requests + remediations) land here.
//
// AG-003: posture commands are delivered through the same command store, so
// their results carry the same one-time, device-signed receipt as remediation
// tasks. A posture result that CLAIMS SUCCESS (exit 0, or 3010 = applied with
// reboot required) may only be recorded when the device signed it against a
// delivery this store issued; a refusal changes nothing and is reported as a
// diagnostic, never as a completed/failed posture row.
export interface PostureCommandResultOutcome {
  refused?: { status: number; code: string; error: string };
}

export async function handlePostureCommandResult(id: string, body: any, opts: { deviceIdentity?: boolean } = {}): Promise<boolean | PostureCommandResultOutcome> {
  // BE-067. FIRST ESTABLISH WHAT THE BOOLEAN MEANS, because at this site the
  // substituted value is NOT obviously the dangerous one and assuming either way
  // would have produced the wrong fix.
  //
  // The sole caller is `modules/remediation/routes.ts` in the `POST
  // /remediations/:id/result` fallback arm, and it reads the return as:
  //
  //     refused object -> answer that status/code
  //     `true`        -> 200 { ok: true, kind: 'posture' }
  //     anything else -> fall through to 404 NOT_FOUND
  //
  // So `false` means ONE thing and it is a confident claim: "this id names no
  // posture command". That is a statement about EXISTENCE, not about health —
  // which is why it is the dangerous answer when the store could not be asked
  // and the honest one when the store answered. It is NOT the safe direction
  // here (a false negative would only strand a command); it is the CONFIDENT
  // direction, and a 404 is cacheable.
  //
  // There were THREE arms that produced that confident `false` from an
  // unevaluated question, and only the fourth was legitimate:
  //
  //  1. `if (!(await isDbAvailable())) return false;` — the same conflation
  //     BE-063 removed from `withDb`: false for BOTH "no DATABASE_URL" (demo
  //     mode, where there is no posture store at all and `false` is correct)
  //     and "`SELECT 1` failed" (a CONFIGURED store that could not be asked).
  //  2. `prisma.postureAuditRequest.findUnique` throwing -> the catch below.
  //  3. `prisma.postureRemediation.findUnique` throwing -> the catch below.
  //  4. Both reads RESOLVING with no row. This is the genuine absence and it
  //     must still answer `false` -> 404. That arm is asserted.
  //
  // WHY IT MATTERS TO A DEVICE AND NOT ONLY TO AN OPERATOR. This is the agent's
  // result callback. A device that ran a posture audit or applied a posture
  // remediation posts here and is told 404 "Not found"; the audit request stays
  // `running` forever, the operator sees the dead "Run audit now" the live-E2E
  // note above already had to fix once for a different reason, and the device's
  // next retry is refused the same way. The command was real and its result was
  // dropped — by a store that was never successfully asked whether it existed.
  //
  // THE FIX is `hasConfiguredDatabase()` — a PURE ENV CHECK — for arm 1, and
  // letting the reads' own errors reach the boundary for arms 2 and 3. Note what
  // that costs, measured: `isDbAvailable()` ran an UNCACHED `SELECT 1` on every
  // posture result, so replacing it with the env check REMOVES one database
  // round-trip per result rather than adding one. That is the opposite of the
  // usual cost of this fix and it is why the env check is the right instrument
  // here and `withDb` would have been overkill: this function already owns a
  // `try` whose failure is now honest.
  if (!hasConfiguredDatabase()) return false; // demo mode ONLY: no posture store exists
  const exit = body?.exitCode !== undefined && body?.exitCode !== null ? Number(body.exitCode) : undefined;
  const stdout = typeof body?.stdout === 'string' ? body.stdout : '';
  const proofBody: any = (body?.resultProof && typeof body.resultProof === 'object' && !Array.isArray(body.resultProof)) ? body.resultProof : null;
  const deviceIdentity = opts.deviceIdentity === true;
  const claimsSuccess = exit === 0 || exit === 3010;
  /**
   * The proof gate. Returns a refusal when the result must not be recorded, or
   * `undefined` when it may proceed. A failure claim needs no proof (it fixes
   * nothing); a success claim from a device does, and a proof that is PRESENT is
   * always verified - a forged failure is a forgery too.
   */
  const gate = async (row: { id: string; deviceId: string; action: string }): Promise<PostureCommandResultOutcome | undefined> => {
    if (!deviceIdentity && !proofBody) return undefined;
    if (!proofBody) {
      if (!claimsSuccess) return undefined;
      await appendAuditSafe({ action: 'posture.result_proof_rejected', targetType: 'device', targetId: row.deviceId, afterJson: { commandId: id, code: 'RESULT_PROOF_REQUIRED', exitCode: exit } });
      return { refused: { status: 401, code: 'RESULT_PROOF_REQUIRED', error: 'Posture result claims success without a device-signed proof' } };
    }
    if (typeof proofBody.nonce !== 'string' || !proofBody.nonce) {
      await appendAuditSafe({ action: 'posture.result_proof_rejected', targetType: 'device', targetId: row.deviceId, afterJson: { commandId: id, code: 'RESULT_NONCE_REQUIRED', exitCode: exit } });
      return { refused: { status: 400, code: 'RESULT_NONCE_REQUIRED', error: 'resultProof must name the command nonce it answers' } };
    }
    try {
      const accepted = await acceptCommandResult({
        taskId: id,
        deviceId: row.deviceId,
        action: row.action,
        nonce: proofBody.nonce,
        resultKind: String(proofBody.resultKind || 'execution'),
        simulated: proofBody.simulated === true,
        kernelState: proofBody.kernelState ?? null,
        exitCode: Number(proofBody.exitCode),
        rawExitCode: proofBody.rawExitCode ?? null,
        rebootRequired: proofBody.rebootRequired === true,
        proof: proofBody,
        attestation: 'device',
        resultJson: { exitCode: exit, stdout: stdout.slice(0, 2000) },
      }, {});
      if (accepted.replay) {
        await appendAuditSafe({ action: 'posture.result_replay', targetType: 'device', targetId: row.deviceId, afterJson: { commandId: id, receiptId: accepted.receipt?.id || null, exitCode: exit } });
        return { refused: { status: 409, code: 'RESULT_REPLAY', error: 'This command delivery already carries a result receipt' } };
      }
      return undefined;
    } catch (e: any) {
      const code = String(e?.code || 'COMMAND_RESULT_PROOF_INVALID');
      await appendAuditSafe({ action: 'posture.result_proof_rejected', targetType: 'device', targetId: row.deviceId, afterJson: { commandId: id, code, exitCode: exit, reason: String(e?.message || e).slice(0, 200) } });
      return { refused: { status: Number(e?.status || 401), code, error: String(e?.message || 'result proof rejected') } };
    }
  };
  try {
    const { markAlive } = await import('../../lib/liveness.js');
    const req: any = await prisma.postureAuditRequest.findUnique({ where: { id } });
    if (req) {
      const refused = await gate({ id, deviceId: String(req.deviceId), action: 'posture_audit' });
      if (refused) return refused;
      markAlive(req.deviceId); // command result = liveness proof for the device
      // Real audits push /agents/:id/posture BEFORE this result lands, so
      // req.auditId is already set. exit 0 with NO auditId is the honest-skip
      // path (e.g. Apotrope floor: Win < 21H2) - keep the agent's explanation
      // in `reason` instead of dropping it (live E2E 2026-09-14: skip message
      // discarded -> device page showed a dead "Run audit now" forever).
      const skipMsg = exit === 0 && !req.auditId ? stdout.slice(0, 500) : null;
      await prisma.postureAuditRequest.update({
        where: { id },
        data: { status: exit === 0 ? 'completed' : 'failed', reason: exit === 0 ? skipMsg : stdout.slice(0, 500) },
      });
      return true;
    }
    const rem: any = await prisma.postureRemediation.findUnique({ where: { id } });
    if (rem) {
      const refused = await gate({ id, deviceId: String(rem.deviceId), action: String(rem.action) });
      if (refused) return refused;
      markAlive(rem.deviceId);
      // Operator reject of a dispatched remediation is best-effort
      // pre-collection: once the agent collects the command the result below
      // wins the race, so a reject landing after apply-but-before-result must
      // not orphan the work. Conditional write: only a still-'dispatched'
      // row transitions; anything else is a late duplicate.
      const ok = exit === 0 || exit === 3010;
      const applied = await prisma.postureRemediation.updateMany({
        where: { id, status: 'dispatched' },
        data: { status: ok ? 'verify_pending' : 'failed', resultJson: JSON.stringify({ exitCode: exit, stdout: stdout.slice(0, 1000) }) },
      });
      if (applied.count === 0) {
        await appendAuditSafe({ action: 'posture.result_late_duplicate', targetType: 'device', targetId: rem.deviceId, afterJson: { remediationId: rem.id, checkId: rem.checkId, exitCode: exit, status: rem.status } });
        return true;
      }
      await appendAuditSafe({ action: ok ? 'posture.remediation_applied' : 'posture.remediation_failed', targetType: 'device', targetId: rem.deviceId, afterJson: { remediationId: rem.id, checkId: rem.checkId, exitCode: exit } });
      return true;
    }
    // Arm 4: BOTH reads resolved and neither row exists. The genuine absence,
    // and the only `false` this function is entitled to answer on a configured
    // deployment. Unchanged by this fix.
    return false;
  } catch (e: any) {
    // BE-067. Arms 2 and 3. This catch turned "the store could not be asked
    // whether this command exists" into "this command does not exist", and the
    // caller turns `false` into a 404. Deleting the clause is the whole fix: the
    // throw now reaches the route's error funnel, which classifies a
    // database-unavailable Prisma error as a retryable 503 `DB_UNAVAILABLE` and
    // a deliberate `VmrError` with its own status — neither of which is a
    // confident statement about existence.
    //
    // It is logged on a countable tag rather than dropped, because the whole
    // class is invisible by construction: a 404 for a command that exists looks
    // exactly like a 404 for a command that never did.
    warn('posture command result', e, 200);
    throw e;
  }
}
