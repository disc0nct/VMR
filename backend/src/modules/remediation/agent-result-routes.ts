// F-18 stage 10: the agent result, rollback and retry routes, extracted
// from the agent router. URLs, gates and payloads are unchanged.
import { Router } from 'express';
import crypto from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDb, withDurableWrite, isSqliteUrl, parseJsonField } from '../../lib/db.js';
import { VmrError, toErrorBody, warn } from '../../lib/errors.js';
import { capArray } from '../../lib/cap.js';
import { taskIndexFields } from '../../lib/finding-index.js';
import { hashPayloadShort } from '../../lib/hash.js';
import { markAlive } from '../../lib/liveness.js';
import { signCommand } from '../../lib/pki.js';
import { OPEN_TASK_STATUSES, attestationFor, isOpenTaskStatus } from '../../lib/remediation-contract.js';
import { duplicateTaskRefusal } from '../../lib/remediation-dedupe.js';
import { computePkgPreflightHash, verifyResultProof } from '../../lib/result-proof.js';
import { FINDING_VERIFIED } from '../../lib/statuses.js';
import {
  type CandidateVerdict,
  candidateTargetVersionFor,
  candidateVerdict,
  recordTerminalVerificationFailure,
  recordTerminalVerificationFailureInTx,
} from '../../lib/auto-verify.js';
import { acceptCommandResult, findDeviceResultKey } from '../../lib/command-store.js';
import { asyncHandler } from '../../middleware/async-handler.js';
import { hashPayload, issueTaskCommand, redactPersistedStream, stampTaskSignature } from './command.js';
import { dispatchTaskCore } from './dispatch.js';
import { mergeManagerFacts, sanitizeManagerFacts } from './package-gates.js';
import { nextVersionStamp } from './task-helpers.js';
import { taskMemory } from './task-memory.js';
import { assertTaskInTenant, audit, dispatch, loadTask, updateTask } from './task-store.js';
import { promoteLinkedFinding, serializeTask, validateBody } from './task-support.js';
import { buildRollbackParams } from './validation.js';

export const resultRouter = Router();

/**
 * AG-023: the rollout state AT THE MOMENT a self_update result is posted.
 *
 * A self_update result is a STAGING receipt and can never be a rollout receipt.
 * `agent/supervisor/main.go` calls `reportCommandResult` BEFORE
 * `performStagedSwap` and the result body carries no binary digest at all, so
 * this route holds no evidence about which bytes the host is running. The only
 * evidence that exists anywhere on the platform is the per-heartbeat
 * `agentSha256`, and the ONE place that compares it is
 * `maybeSelfUpdateCommand` (modules/inventory/device-management.ts).
 *
 * The state below is therefore derived by the SAME exported `selfUpdateState`
 * the heartbeat and the device read use - one derivation, three surfaces, never
 * a second answer - with two inputs taken from facts this route actually has:
 *
 *   pushedAtMs       the command id is `selfupdate-<deviceId>-<ms>`, and that ms
 *                    is the instant the heartbeat ISSUED the push. It is a fact
 *                    read off the request, not a guess.
 *   lastHeartbeatMs  `nowMs`. The device is TALKING to us right now - this very
 *                    POST is the liveness proof - and `maybeSelfUpdateCommand`
 *                    gives the same reason for not trusting the stored
 *                    `Agent.lastHeartbeat` (which the beat that issued the push
 *                    wrote a fraction of a millisecond earlier, so every push
 *                    would be born looking like a restart).
 *
 * `reportedSha256` is null and is NOT a gap in the wiring: the platform does
 * not persist the agent's reported binary hash, so no surface other than the
 * heartbeat can speak about the running binary. With no hash and no silence the
 * honest answer is `unknown` - and that IS the answer that matters, because a
 * host which has just reported "success" is precisely the host whose rollout is
 * still unproven.
 *
 * Never throws and never claims: a result post must be acknowledged even when
 * the derivation cannot run, and a failed derivation must not degrade into a
 * terminal answer.
 */
async function selfUpdateRolloutAt(deviceId: string, pushedAtMs: number): Promise<{ state: string; observed: boolean; expectedSha256: string | null; binaryFile: string | null; note: string }> {
  const unclaimed = {
    state: 'unknown',
    observed: false,
    expectedSha256: null as string | null,
    binaryFile: null as string | null,
    note: 'the rollout state could not be derived on the result path, so nothing is claimed in either direction',
  };
  try {
    if (!(await isDbAvailable())) return unclaimed;
    // Dynamic import, not a static one: the self-update derivation is owned by
    // the inventory device-management module. This path runs only on a result
    // post, so it does not make the agent result router depend on that module
    // at evaluation time.
    const inv: any = await import('../inventory/routes.js');
    if (typeof inv?.selfUpdateState !== 'function' || typeof inv?.selfUpdateExpectedSha !== 'function') return unclaimed;
    const device: any = await prisma.device.findUnique({ where: { id: deviceId } });
    if (!device) return unclaimed;
    const nowMs = Date.now();
    return inv.selfUpdateState({
      reportedSha256: null,
      expectedSha256: inv.selfUpdateExpectedSha(device),
      binaryFile: typeof inv.agentBinaryFile === 'function' ? inv.agentBinaryFile(device) : null,
      pushedAtMs: Number.isFinite(pushedAtMs) && pushedAtMs > 0 ? pushedAtMs : 0,
      lastHeartbeatMs: nowMs,
      nowMs,
    });
  } catch {
    return unclaimed;
  }
}

resultRouter.post('/:id/result', asyncHandler(async (req, res) => {
  const bodyErr = validateBody(req.body, { strings: ['stdout', 'preHash', 'postHash', 'attestationSig', 'nonce', 'kernelState', 'resultKind'], numbers: ['rawExitCode'], booleans: ['simulated', 'rebootRequired'], objects: ['managers', 'resultProof', 'pkgPreflight'] });
  if (bodyErr) return res.status(400).json({ error: bodyErr, code: 'VALIDATION' });
  if (typeof req.body?.exitCode !== 'number' || !Number.isFinite(req.body.exitCode)) return res.status(400).json({ error: 'exitCode must be a finite number', code: 'VALIDATION' });
  // AG-003: provenance is now a DEVICE-SIGNED PROOF over the canonical result
  // bytes, bound to one command nonce. `attestationSig` survives only as a
  // legacy shape check: a well-formed string is not evidence, and this route no
  // longer records one as an attestation of anything.
  const rawSig: unknown = req.body?.attestationSig;
  const sentSig = typeof rawSig === 'string' ? rawSig : '';
  if (sentSig !== '' && !/^ed25519:[A-Za-z0-9_-]+$/.test(sentSig)) {
    return res.status(400).json({ error: 'attestationSig must be empty or match /^ed25519:[A-Za-z0-9_-]+$/', code: 'VALIDATION' });
  }
  // Agent self-update results: not remediation tasks (the gate already
  // identity-checked the device embedded in the id) — record the outcome in
  // the audit chain and acknowledge, without touching remediation tables.
  const selfUpdate = /^selfupdate-(.+)-(\d+)$/.exec(req.params.id);
  if (selfUpdate) {
    const deviceId = selfUpdate[1];
    markAlive(deviceId); // command result = liveness proof for the device
    // AG-023: an exit code is a STAGING receipt, not a rollout receipt, and
    // this route must not turn one into the other.
    //
    // The agent reports the self_update result BEFORE `performStagedSwap` and
    // the payload carries no binary digest, so `exitCode === 0` says the
    // artifact was downloaded, hash-checked and staged - nothing about whether
    // the swapped process is running. The event it used to write
    // (`agent.self_update_succeeded`) was therefore a green an operator could
    // read for a host that never swapped, and the row's rule is explicit:
    // `verified` is the ONLY terminal state and the ONLY one that emits a
    // success event, and that receipt belongs to the heartbeat that OBSERVES
    // the expected `agentSha256`. This route now writes the staging receipt it
    // can actually attest, and the response names the receipt that is still
    // outstanding, so the absence of a green is a stated fact rather than a
    // silence.
    const staged = req.body.exitCode === 0;
    const rollout = await selfUpdateRolloutAt(deviceId, Number(selfUpdate[2]));
    audit(
      staged ? 'agent.self_update_staged' : 'agent.self_update_failed',
      req.params.id,
      {
        deviceId,
        exitCode: req.body.exitCode,
        // What the exit code actually attests, stated as data so a reader of
        // the chain does not have to know the agent's report ordering.
        staged,
        // ...and what it does not attest, in the same record.
        rolloutComplete: false,
        rolloutState: rollout.state,
        rolloutObserved: rollout.observed,
        awaited: 'a heartbeat carrying agentSha256 equal to the expected digest, which is recorded as agent.self_update_verified',
        expectedSha256: rollout.expectedSha256,
        stdout: String(req.body.stdout || '').slice(0, 200),
      },
    );
    // `ok: true` is the PROTOCOL acknowledgement - the result was accepted -
    // and is deliberately kept: the agent treats a non-2xx as "post failed" and
    // retries. The rollout verdict travels beside it, not inside it.
    return res.json({
      ok: true,
      kind: 'self_update',
      staged,
      rolloutComplete: false,
      rolloutState: rollout.state,
      rolloutObserved: rollout.observed,
      expectedSha256: rollout.expectedSha256,
      awaited: 'agent.self_update_verified',
      note: rollout.note,
    });
  }
  const found = await loadTask(req.params.id);
  if (!found) {
    // Posture commands (audit requests + posture remediations) are NOT
    // RemediationTasks - the agent posts their results generically, so
    // resolve them here (posture module owns the lifecycle update).
    try {
      const pm = await import('../posture/routes.js');
      const handled = await pm.handlePostureCommandResult(req.params.id, req.body, {
        deviceIdentity: String((req.headers['x-vmr-cert-fingerprint'] || '')).trim() !== '',
      });
      if (handled && typeof handled === 'object' && (handled as any).refused) {
        const refusal = (handled as any).refused;
        return res.status(refusal.status).json({ error: refusal.error, code: refusal.code });
      }
      if (handled) {
        const rj: any = req.body || {};
        return res.json({ ok: true, kind: 'posture', exitCode: rj.exitCode });
      }
      // BE-067. This `catch {}` was the SAME defect one layer up, and fixing
      // only `handlePostureCommandResult` would have left the 404 standing: the
      // throw would have been swallowed here and the very next line would still
      // have answered `404 NOT_FOUND` for a command that exists. A boundary can
      // be correct while the read underneath it is still silent — this is the
      // caller half of that sentence.
      //
      // A `VmrError` from the posture module is a DELIBERATE answer (a proof
      // rejection, or the 503 `DB_UNAVAILABLE` its now-honest read raises), so
      // it is re-thrown to the flat funnel rather than converted into an
      // existence claim. Anything else is a bug in this module and is logged
      // before it, because a bare `catch {}` here made an entire class of
      // failures indistinguishable from an unknown command id.
    } catch (e: any) {
      if (e instanceof VmrError) throw e;
      warn('posture result dispatch', e, 200);
      throw e;
    }
    // A delivery-only scan envelope uses the Scan row id as its `taskId`
    // (modules/scan/routes.ts). The agent posts a result for every executed
    // action, so every operator-triggered scan used to end with
    // `reported <scanId> -> 404` even though the inventory push had already
    // completed it. Acknowledge the result for the scan's OWN device, and only
    // for a device-authenticated request. The scan's lifecycle stays owned by
    // the inventory push (and the watchdog), so this writes no status: a
    // result that arrives before the inventory is not proof the scan landed.
    const authDeviceId = String((req as any).authDeviceId || '').trim();
    if (authDeviceId) {
      const scan = await withDb(
        () => prisma.scan.findUnique({ where: { id: req.params.id }, select: { id: true, deviceId: true } }),
        async () => null,
      );
      if (scan && String(scan.deviceId) === authDeviceId) {
        markAlive(authDeviceId);
        try {
          const a: any = await import('../audit/routes.js');
          await a.appendAudit({
            action: 'scan.result_acknowledged',
            targetType: 'scan',
            targetId: scan.id,
            afterJson: {
              deviceId: authDeviceId,
              exitCode: req.body.exitCode,
              note: 'delivery-only scan envelope; completion is recorded by the inventory push',
            },
          });
        } catch { /* audit is fail-closed elsewhere; an ack must not 503 on it */ }
        return res.json({ ok: true, kind: 'scan', exitCode: req.body.exitCode });
      }
    }
    return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  }
  const { task, where } = found;
  if (!(await assertTaskInTenant(task, req, res))) return;
  let { exitCode, stdout, preHash, postHash } = req.body;
  // Correct preHash = sha256(JSON(preState)) — not action string (F05 fix)
  const parsedRollback: any = parseJsonField(task.rollbackJson);
  const parsedParams: any = parseJsonField(task.paramsJson);
  const preState = parsedRollback?.preState || parsedParams || {};
  const correctPreHash = 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(preState)).digest('hex');
  const finalPreHash = correctPreHash;
  const finalPostHash = postHash || ('sha256:' + crypto.createHash('sha256').update(stdout ? String(stdout) : JSON.stringify({ exitCode })).digest('hex').slice(0, 32));
  // wusa exit 3010 = installed + reboot required — a SUCCESS for OS patching
  // (auto-rebooting fleet hosts is not the platform's call; operators reboot).
  const rebootRequired = exitCode === 3010;
  const claimsSuccess = exitCode === 0 || rebootRequired;

  // --- AG-003: the device-signed result gate -------------------------------
  //
  // This runs BEFORE every guard, every write and every status transition - and
  // that ordering is the whole point: a refused result must leave task, finding,
  // evidence, breaker and device state exactly as they were, including the
  // `lateResult` forensics a cancelled/terminal task would otherwise absorb
  // straight from an unverified caller.
  //
  //   device identity (cert fingerprint)  -> a fresh, command-bound,
  //                                         device-signed proof is REQUIRED for
  //                                         a success; a failure may be
  //                                         reported unsigned (it fixes nothing)
  //   write-role operator JWT             -> recorded as operator-claimed, never
  //                                         as device evidence (the platform
  //                                         cannot verify what a human typed)
  //
  // Anything that fails here is preserved as a diagnostic audit event and never
  // relabelled as verified evidence.
  const deviceIdentity = String((req.headers['x-vmr-cert-fingerprint'] || '')).trim() !== '';
  const proofBody: any = (req.body?.resultProof && typeof req.body.resultProof === 'object' && !Array.isArray(req.body.resultProof)) ? req.body.resultProof : null;
  const refuse = async (status: number, code: string, message: string, detail: any = {}) => {
    try { await audit('remediation.result_proof_rejected', task.id, { code, deviceId: task.deviceId, action: task.action, exitCode, ...detail }); } catch {}
    return res.status(status).json({ error: message, code, status: task.status, task: serializeTask(task) });
  };
  const purgeParams = (parsedParams as any)?.purge === true || (parsedParams as any)?.kernelPinned === true;
  // AG-030: the kernel-purge rule, checked BEFORE the nonce is consumed. "I
  // purged the kernel family" is only a fact when the device SIGNED that the
  // purged family is not the kernel it is running. It has to precede the store
  // call so a refused purge does not burn the device's one shot at that
  // delivery.
  //
  // Two properties this block now guarantees:
  //
  //  1. The state it reads is the SIGNED one and nothing else. An unsigned
  //     top-level `kernelState` in the body is never consulted - it is a caller
  //     field an attacker can type, and reading it is what let a forged
  //     "not-running" upgrade a claim the device never proved. The store then
  //     verifies the signature over exactly the bytes this check read, so a
  //     proof forged to slip past is refused one line later with no transition.
  //  2. `not-running` is the ONLY state that can back a purge success. `unknown`
  //     is unproven and gets its own stable 422; `running` (the purged family IS
  //     the running one) and a missing or unrecognized state are unverified
  //     claims. Accepting `running` is what let a purge success be recorded as a
  //     fix while contradicting itself.
  const signedKernelState = proofBody && typeof proofBody.kernelState === 'string' ? proofBody.kernelState : '';
  let receipt: any = null;
  let deviceProven = false;
  let resultPkgPreflight = req.body?.pkgPreflight;
  let resultManagers = req.body?.managers;
  if (purgeParams && claimsSuccess) {
    if (signedKernelState === 'unknown') {
      try { await audit('remediation.result_proof_rejected', task.id, { code: 'KERNEL_STATE_UNKNOWN', deviceId: task.deviceId, action: task.action, exitCode, kernelState: 'unknown' }); } catch {}
      return res.status(422).json({ error: 'kernel state is unknown; purge refused', code: 'KERNEL_STATE_UNKNOWN' });
    }
    if (signedKernelState !== 'not-running') {
      return refuse(409, 'KERNEL_STATE_UNVERIFIED', `Refusing a kernel-purge success: the device must sign kernelState:"not-running" to prove the running kernel is not the purged family (got ${signedKernelState || 'nothing signed'})`, { kernelState: signedKernelState || null });
    }
  }
  if (deviceIdentity || proofBody) {
    if (!proofBody) {
      if (claimsSuccess) {
        return refuse(401, 'RESULT_PROOF_REQUIRED', 'Device result claims success without a device-signed proof - the server never signs a result on a caller\'s behalf', { claimsSuccess: true });
      }
    } else {
      const claimedNonce = typeof proofBody.nonce === 'string' ? proofBody.nonce : '';
      const bodyNonce = typeof req.body?.nonce === 'string' ? req.body.nonce : '';
      if (!claimedNonce) {
        return refuse(400, 'RESULT_NONCE_REQUIRED', 'resultProof must name the command nonce it answers');
      }
      if (bodyNonce && bodyNonce !== claimedNonce) {
        return refuse(400, 'RESULT_NONCE_MISMATCH', 'body nonce does not match the signed resultProof nonce');
      }
      const acceptedResultKind = String(proofBody.resultKind || (req.body?.resultKind === 'dry_run' ? 'dry_run' : 'execution'));
      const signedFieldsMismatch =
        (req.body?.resultKind !== undefined && req.body.resultKind !== acceptedResultKind)
        || (req.body?.simulated !== undefined && req.body.simulated !== (proofBody.simulated === true))
        || (req.body?.kernelState !== undefined && String(req.body.kernelState ?? '') !== String(proofBody.kernelState ?? ''))
        || (req.body?.rawExitCode !== undefined && req.body.rawExitCode !== (proofBody.rawExitCode ?? null))
        || (req.body?.rebootRequired !== undefined && req.body.rebootRequired !== (proofBody.rebootRequired === true));
      if (signedFieldsMismatch) {
        return refuse(409, 'COMMAND_RESULT_CONFLICT', 'signed result fields do not match the submitted result');
      }
      const hasPkgPreflight = !!req.body?.pkgPreflight && typeof req.body.pkgPreflight === 'object' && !Array.isArray(req.body.pkgPreflight);
      if (hasPkgPreflight && proofBody.version !== 2) {
        return refuse(400, 'PKG_PREFLIGHT_UNSIGNED', 'Structured pkgPreflight requires a version 2 device-signed result proof');
      }
      const pkgPreflightHash = hasPkgPreflight ? computePkgPreflightHash(req.body.pkgPreflight) : '';
      const receiptResult: any = {
        exitCode, stdout: redactPersistedStream(stdout, 'result.evidence', task.id), preHash: finalPreHash, postHash: finalPostHash,
        ...(hasPkgPreflight ? { pkgPreflight: req.body.pkgPreflight, pkgPreflightHash } : {}),
      };
      if (req.body?.managers && typeof req.body.managers === 'object' && !Array.isArray(req.body.managers)) receiptResult.managers = req.body.managers;
      try {
        const accepted = await acceptCommandResult({
          taskId: String(task.id),
          deviceId: String(task.deviceId),
          tenantId: task.tenantId ?? null,
          action: String(task.action),
          nonce: claimedNonce,
          resultKind: req.body?.resultKind ?? acceptedResultKind,
          simulated: req.body?.simulated ?? (proofBody.simulated === true),
          kernelState: String(req.body?.kernelState ?? proofBody.kernelState ?? '') || null,
          exitCode: Number(exitCode),
          rawExitCode: req.body?.rawExitCode ?? proofBody.rawExitCode ?? null,
          rebootRequired: req.body?.rebootRequired ?? (proofBody.rebootRequired === true),
          pkgPreflightHash,
          preHash: finalPreHash,
          postHash: finalPostHash,
          proof: proofBody,
          attestation: 'device',
          resultJson: receiptResult,
        }, {});
        receipt = accepted.receipt;
        deviceProven = true;
        if (accepted.replay) {
          const storedResult = parseJsonField(receipt?.resultJson);
          const replayTask = accepted.task || task;
          const receiptIdentity = String(receipt?.taskId || '') === String(task.id)
            && String(receipt?.deviceId || '') === String(task.deviceId)
            && String(receipt?.tenantId ?? '') === String(task.tenantId ?? '');
          const currentKey = receiptIdentity ? await findDeviceResultKey({ deviceId: String(task.deviceId) }) : null;
          // F-07/replay: the receipt remembers the public key that authenticated
          // it. A device may rotate before an unapplied receipt is replayed;
          // verifying with only the CURRENT key would strand the real result.
          const replayPublicKey = String(receipt?.resultPublicKeyB64 || '') || String(currentKey?.publicKeyB64 || '');
          const proofAuthenticated = !!replayPublicKey && verifyResultProof(proofBody, {
            taskId: String(task.id), deviceId: String(task.deviceId), tenantId: task.tenantId ?? null,
            action: String(task.action), nonce: claimedNonce,
          }, replayPublicKey);
          const receiptCompletedAt = receipt?.completedAt instanceof Date
            ? receipt.completedAt.toISOString()
            : String(receipt?.completedAt || '');
          const sameResult = receiptIdentity
            && proofAuthenticated
            && !!storedResult
            && isDeepStrictEqual(storedResult, receiptResult)
            && Number(receipt?.exitCode) === Number(exitCode)
            && String(receipt?.signature || '') === String(proofBody.signature || '')
            && Date.parse(receiptCompletedAt) === Date.parse(String(proofBody.completedAt || ''))
            && Number(receipt?.rawExitCode ?? exitCode) === Number(proofBody.rawExitCode ?? exitCode)
            && String(receipt?.action || '') === String(task.action)
            && String(receipt?.resultKind || '') === acceptedResultKind
            && Boolean(receipt?.simulated) === (proofBody.simulated === true)
            && Boolean(receipt?.rebootRequired) === (proofBody.rebootRequired === true)
            && String(receipt?.kernelState || '') === String(proofBody.kernelState || '')
            && String(receipt?.preHash || '') === finalPreHash
            && String(receipt?.postHash || '') === finalPostHash;
          if (sameResult && (OPEN_TASK_STATUSES as readonly string[]).includes(String(replayTask?.status || ''))) {
            // The receipt committed but the preceding state transition did not
            // (for example its durable audit failed). Resume only from the
            // already-authenticated stored payload, never the replay request.
            stdout = String(storedResult.stdout || '');
            resultPkgPreflight = storedResult.pkgPreflight;
            resultManagers = storedResult.managers;
            markAlive(task.deviceId);
            try { await audit('remediation.result_replay', task.id, { deviceId: task.deviceId, receiptId: receipt?.id || null, exitCode, recovered: true }); } catch {}
          } else {
            markAlive(task.deviceId);
            try { await audit('remediation.result_replay', task.id, { deviceId: task.deviceId, receiptId: receipt?.id || null, exitCode, recovered: false }); } catch {}
            return res.status(409).json({ error: 'This command delivery already carries a result receipt', code: 'RESULT_REPLAY', receiptId: receipt?.id || null, status: replayTask?.status || task.status, task: serializeTask(replayTask || task) });
          }
        }
      } catch (e: any) {
        const code = String(e?.code || 'COMMAND_RESULT_PROOF_INVALID');
        const status = Number(e?.status || 401);
        return refuse(status, code, String(e?.message || 'result proof rejected'));
      }
    }
  }
  markAlive(task.deviceId); // a result that got this far is a real device check-in
  // Cancelled tasks never accept late results: work already on the host ran
  // out (no remote abort), but its outcome must not flip operator intent.
  // Keep the agent stdout for forensics, audit the attempt, answer 409.
  if (String((task as any)?.status) === 'cancelled') {
    // Forensics from an UNPROVEN device result are still unproven: only an
    // operator post or a verified receipt may write into the task row.
    if (!deviceIdentity || deviceProven) {
      try {
        const cur: any = parseJsonField((task as any)?.resultJson) || {};
        const late = { exitCode: req.body?.exitCode, stdout: redactPersistedStream(req.body?.stdout, 'result.late_after_cancel', task.id), receivedAt: new Date().toISOString(), attested: deviceProven };
        await updateTask(task.id, where, { resultJson: { ...cur, lateResult: late } });
      } catch {}
    }
    try { await audit('remediation.result_after_cancel', task.id, { exitCode: req.body?.exitCode, attested: deviceProven }); } catch {}
    return res.status(409).json({ error: 'Task was cancelled — late result kept for forensics only, task stays cancelled', code: 'CANCELLED' });
  }
  // M1: every other terminal status is also final. A late/duplicate result
  // (notably failed→success after a timeout sweeper, or success→failed on a
  // re-post) must not resurrect or flip operator-visible state — same
  // forensics-only contract as cancelled. Live statuses (scheduled/
  // dispatched/executing/pending_approval) still accept the agent's result.
  const RESULT_TERMINAL = ['success', 'failed', 'verified', 'verified_fixed', 'rolled_back', 'rejected', 'verify_failed'];
  if (RESULT_TERMINAL.includes(String((task as any)?.status))) {
    if (!deviceIdentity || deviceProven) {
      try {
        const cur: any = parseJsonField((task as any)?.resultJson) || {};
        const late = { exitCode: req.body?.exitCode, stdout: redactPersistedStream(req.body?.stdout, 'result.late_after_terminal', task.id), receivedAt: new Date().toISOString(), attested: deviceProven };
        await updateTask(task.id, where, { resultJson: { ...cur, lateResult: late } });
      } catch {}
    }
    try { await audit('remediation.result_after_terminal', task.id, { exitCode: req.body?.exitCode, status: task.status, attested: deviceProven }); } catch {}
    return res.status(409).json({ error: `Task already ${task.status} — late result kept for forensics only, status stays ${task.status}`, code: 'CONFLICT', status: task.status });
  }
  // Provenance is now honest by construction: a receipt means a verified DEVICE
  // signature exists; an operator post says so; anything else certifies nothing.
  // The old server-signed fallback (signEvidencePair over the hash pair) is gone:
  // the server signing a caller's success is the exact hole AG-003 closes.
  const attestation = attestationFor({ deviceProven, deviceIdentity });
  const finalSig = deviceProven ? String(proofBody?.signature || '') : '';
  const resultJson: any = {
    exitCode, stdout: redactPersistedStream(stdout, 'result.evidence', task.id), preHash: finalPreHash, postHash: finalPostHash, attestationSig: finalSig, attestation,
    receivedAt: new Date().toISOString(),
  };
  if (resultPkgPreflight && typeof resultPkgPreflight === 'object' && !Array.isArray(resultPkgPreflight)) {
    resultJson.pkgPreflight = resultPkgPreflight;
    resultJson.pkgPreflightHash = computePkgPreflightHash(resultPkgPreflight);
  }
  if (receipt) {
    resultJson.resultReceiptId = receipt.id || null;
    resultJson.proofVerifiedAt = receipt.verifiedAt ? new Date(receipt.verifiedAt).toISOString() : null;
    // The VERIFIED device proof travels with the row so downstream consumers -
    // notably the evidence bundle, which has no access to the original request -
    // can prove the result rather than re-assert it. It is present only when a
    // receipt exists, i.e. only when the signature was actually checked.
    resultJson.resultProof = proofBody ?? null;
  }

  // Server-side tool-missing guard (belt-and-braces with the agent wrapper):
  // an exit-0 result whose stdout proves the package manager never ran
  // ("winget not recognized", "command not found", "No such file or
  // directory" for the manager binary, exit 127) is NOT a success — the
  // live E2E caught exactly this recorded as success/exitCode 0. Coerce a
  // reported success to failed with a machine-readable errorCode so queues
  // stop overstating. An already-failed result carrying the same signals
  // (notably exit 127) keeps failed but is still tagged TOOL_MISSING for
  // forensics. Persisted in resultJson and surfaced on the task row.
  let status = (exitCode === 0 || rebootRequired) ? 'success' : 'failed';
  let errorCode: string | null = null;
  {
    const { stdoutIndicatesMissingTool, isToolMissingExit } = await import('../../lib/auto-verify.js');
    const stdoutStr = String(resultJson.stdout || '');
    const toolMissing = stdoutIndicatesMissingTool(stdoutStr) || isToolMissingExit(exitCode);
    if (toolMissing) {
      if (status === 'success') status = 'failed';
      errorCode = 'TOOL_MISSING';
      resultJson.errorCode = errorCode;
      resultJson.errorDetail = 'Result stdout/exit shows the package manager command was not found — nothing was installed. Install winget/choco (Windows) or check PATH, then retry.';
    }
  }
  // F-02: a successful apt update whose post-attempt policy says the installed
  // identity is also the candidate, and that candidate is below the task's
  // target, cannot fix the finding. Park it immediately rather than waiting for
  // a rescan. A 3010 is exempt: the installed change is real and only activation
  // is pending. Missing/old-agent facts fail open.
  let candidateFailure: CandidateVerdict | null = null;
  if (!errorCode && status === 'success' && task.action === 'pkg_update' && !rebootRequired && resultJson.pkgPreflight && deviceProven && receipt && task.dryRun !== true && proofBody?.simulated !== true) {
    const targetPkg = String((parsedParams as any)?.pkg || (parsedParams as any)?.name || '').trim();
    let targetVersion = candidateTargetVersionFor(parsedParams, null, null);
    if (!targetVersion && task.findingId && where === 'db' && await isDbAvailable()) {
      try {
        const findingForTarget: any = await prisma.finding.findUnique({ where: { id: task.findingId }, include: { vulnerability: true } });
        targetVersion = candidateTargetVersionFor(parsedParams, parseJsonField(findingForTarget?.evidenceJson), findingForTarget?.vulnerability);
      } catch { /* no target means the candidate fact cannot block */ }
    }
    const verdict = candidateVerdict({ pkgPreflight: resultJson.pkgPreflight, targetVersion, targetPkg });
    if (verdict.blocks) {
      candidateFailure = verdict;
      status = 'verify_failed';
      errorCode = 'CANDIDATE_BELOW_TARGET';
      const detail = `the host's configured apt candidate ${verdict.candidate} is below the required ${verdict.target}, and that candidate is already installed`;
      resultJson.errorCode = errorCode;
      resultJson.errorDetail = detail;
      resultJson.verification = {
        checkedAt: new Date().toISOString(), taskId: task.id, method: 'candidate-preflight', verified: false,
        installedVersion: verdict.installed, targetVersion: verdict.target, candidateVersion: verdict.candidate,
        candidateVerdict: verdict,
      };
      resultJson.verifyFailed = {
        reason: 'candidate-below-target', detail,
        candidate: verdict.candidate, target: verdict.target, installed: verdict.installed, observedAt: verdict.observedAt,
      };
    }
  }
  // R3 MSU applicability classification: a patch_install whose host proves
  // the update is NOT APPLICABLE (wusa 0x80240017 / DISM Error 50) is
  // classified, not generically failed — the operator stops burning approval
  // cycles on a doomed KB. The linked finding (open/triaged only — allowlist,
  // so in_progress/failed/verified/dismissed rows are never touched) is
  // auto-suppressed with an audit note; reversible by manual triage.
  // Fail-soft throughout: classification and suppression must never break
  // result ingest (the result post is the agent's only ack path).
  if (!errorCode && task.action === 'patch_install') {
    try {
      const { stdoutIndicatesNotApplicable, isNotApplicableExit } = await import('../../lib/auto-verify.js');
      const notApplicable = isNotApplicableExit(exitCode) || stdoutIndicatesNotApplicable(String(stdout || ''));
      if (notApplicable) {
        errorCode = 'NOT_APPLICABLE';
        resultJson.errorCode = errorCode;
        const kb = String((parsedParams as any)?.kb || 'this KB');
        resultJson.errorDetail = `${kb} is not applicable to this host (wusa 0x80240017 / DISM Error 50) — wrong build/edition, already superseded, or servicing stack too old. No change was made; pick a build-accurate KB.`;
        try {
          const fid = (task as any).findingId;
          if (fid && where === 'db' && await isDbAvailable()) {
            const frow: any = await prisma.finding.findUnique({ where: { id: fid } });
            // P1 Task 6: the auto-suppression is a finding STATE change, so it
            // carries the task's target identity like every other promotion. A
            // result from this host proving "KB not applicable" says nothing
            // about a finding on a different host - suppressing that one would
            // hide a live CVE in a fleet the operator never touched.
            if (frow && String(frow.deviceId) === String(task.deviceId) && ['open', 'triaged'].includes(String(frow.status))) {
              const { triageFindingById } = await import('../vuln/routes.js');
              await triageFindingById(fid, {
                role: 'SuperAdmin', actorId: null, status: 'dismissed',
                dismissedReason: `[auto-suppress] ${kb} not applicable to this host build (wusa 0x80240017 / DISM 50) — the CVE↔KB mapping assumed a different build; re-map the CVE or reopen manually.`,
              });
            }
          }
        } catch { /* suppression must never break result ingest */ }
      }
    } catch { /* classification must never break result ingest */ }
  }
  if (rebootRequired) resultJson.rebootRequired = true;
  // registry_set prior-value capture (field-test round 3): the agent echoes
  // the pre-change value (`oldValue=...` / `oldMissing=1`) it read before
  // writing. Fold it into rollbackJson.preState so a later rollback restores
  // what was actually there instead of replaying the intended write.
  if (task.action === 'registry_set' && where === 'db' && await isDbAvailable()) {
    try {
      const sout = String(stdout || '');
      const oldLine = sout.split(/\r?\n/).find((l: string) => l.startsWith('oldValue='));
      const oldMissing = /(^|\n)oldMissing=1(\s|$)/.test(sout);
      if (oldLine || oldMissing) {
        const cur: any = parseJsonField(task.rollbackJson) || {};
        const merged = { ...cur, preState: { ...(cur.preState || {}), ...(oldLine ? { oldValue: oldLine.slice('oldValue='.length) } : {}), ...(oldMissing ? { oldMissing: true } : {}) } };
        resultJson.rollbackCapture = merged.preState;
        await prisma.remediationTask.update({ where: { id: task.id }, data: { rollbackJson: (isSqliteUrl() ? JSON.stringify(merged) : merged) as any } }).catch(() => {});
      }
    } catch { /* capture is additive; a miss only degrades rollback to best-effort */ }
  }
  // Dependency-conflict surfacing (field-test round 3): `pip install X==new`
  // exits 0 while printing "ERROR: flask 2.0.1 requires ..." lines - the
  // upgrade landed but broke consumers. Flag for review without changing the
  // honest exit-code verdict (verification still judges the real version).
  if (status === 'success' && ['pip_update', 'npm_update'].includes(task.action) && /\bERROR:/.test(String(stdout || ''))) {
    resultJson.needsAttention = 'dependency-conflicts';
  }
  // NIT: offline bundles install via native managers (dpkg/rpm/apk/pacman) —
  // an exit-0 install can still break consumers (dpkg "dependency problems",
  // rpm "Failed dependencies"). Flag for review without changing the honest
  // exit-code verdict, same contract as the pip/npm branch above.
  if (status === 'success' && task.action === 'offline_pkg_install' && /dependency problems|failed dependencies|depends on .*not (going to be|installed)|breaks existing|\bERROR:/i.test(String(stdout || ''))) {
    resultJson.needsAttention = 'dependency-conflicts';
  }
  if (status === 'success' && resultJson.needsAttention) {
    try { await audit('remediation.needs_attention', task.id, { reason: resultJson.needsAttention, deviceId: task.deviceId }); } catch {}
  }
  // P0 race fix: claim the row only while it is still live. The guard reads
  // above (cancelled/terminal branches) race a concurrent cancel (or the
  // timeout sweeper): without CAS the late result below would stomp operator
  // intent back to success/failed. A lost claim re-reads for an honest 409
  // with the late result kept for forensics; the winner's side effects
  // (finding promotion, breaker feed) already ran, so this path returns.
  const RESULT_LIVE: string[] = [...OPEN_TASK_STATUSES];
  let updated: any = null;
  let candidateFailureCommitted = false;
  if (where === 'db' && candidateFailure) {
    const isSqlite = isSqliteUrl();
    const committed = await withDurableWrite(
      async (tx: any) => {
        const claimed = await tx.remediationTask.updateMany({
          where: { id: task.id, status: { in: RESULT_LIVE } },
          data: { resultJson: (isSqlite ? JSON.stringify(resultJson) : resultJson) as any, status, updatedAt: new Date() },
        });
        if (Number(claimed?.count || 0) !== 1) return false;
        await recordTerminalVerificationFailureInTx(tx, task, resultJson, 'candidate-below-target', resultJson.verification || {});
        return true;
      },
      () => null,
      () => false,
      { op: 'remediation candidate result ingest' },
    );
    if (committed) {
      candidateFailureCommitted = true;
      updated = await prisma.remediationTask.findUnique({ where: { id: task.id } }).then(t => t && serializeTask(t));
    }
  } else if (where === 'db' && await isDbAvailable()) {
    try {
      const isSqlite = isSqliteUrl();
      const r = await prisma.remediationTask.updateMany({
        where: { id: task.id, status: { in: RESULT_LIVE } },
        data: { resultJson: (isSqlite ? JSON.stringify(resultJson) : resultJson) as any, status, updatedAt: new Date() },
      });
      if (r.count === 1) updated = await prisma.remediationTask.findUnique({ where: { id: task.id } }).then(t => t && serializeTask(t));
    } catch { /* fall through to conflict re-read */ }
  } else if (where === 'memory') {
    const mem: any[] = taskMemory.tasks;
    const m = mem.find((x: any) => x.id === task.id);
    if (m && isOpenTaskStatus(m.status)) {
      Object.assign(m, { resultJson, status, updatedAt: new Date().toISOString() });
      updated = m;
    }
  }
  if (!updated) {
    const now = await loadTask(task.id);
    const st = now ? String((now.task as any)?.status) : 'missing';
    try {
      if (now) {
        const cur: any = parseJsonField((now.task as any)?.resultJson) || {};
        const late = { exitCode: req.body?.exitCode, stdout: redactPersistedStream(req.body?.stdout, 'result.late_after_lost_race', now.task?.id), receivedAt: new Date().toISOString() };
        await updateTask(task.id, now.where, { resultJson: { ...cur, lateResult: late } });
      }
    } catch {}
    try { await audit(st === 'cancelled' ? 'remediation.result_after_cancel' : 'remediation.result_after_terminal', task.id, { exitCode: req.body?.exitCode, status: st }); } catch {}
    if (st === 'cancelled') return res.status(409).json({ error: 'Task was cancelled — late result kept for forensics only, task stays cancelled', code: 'CANCELLED' });
    return res.status(409).json({ error: `Task already ${st} — late result kept for forensics only, status stays ${st}`, code: 'CONFLICT', status: st });
  }
  // Failed execution surfaces on the finding too (no zombie in_progress):
  // 'failed' is a reopenable state, so the next scan that still sees the vuln
  // brings the finding back to open automatically (production readiness 2026-09-15).
  // NOT_APPLICABLE is excluded by contract: a build-mismatched update was never
  // an attempt on THIS finding - the finding keeps its state so another KB can
  // be picked (see not-applicable.test.ts).
  if (status === 'verify_failed' && errorCode === 'CANDIDATE_BELOW_TARGET') {
    if (!candidateFailureCommitted) await recordTerminalVerificationFailure(task, resultJson, 'candidate-below-target', resultJson.verification || {});
  } else if (status === 'failed' && resultJson.errorCode !== 'NOT_APPLICABLE') {
    await promoteLinkedFinding(task, 'failed', ['in_progress', 'remediation_approved']);
  }
  // R1 manager-capability feedback loop: the agent may carry fresh manager
  // facts in the result (it just mirror-provisioned a manager mid-task).
  // Reconcile them into Agent.managersJson so the NEXT schedule-gate read
  // sees reality — no agent restart needed. Best-effort telemetry: never
  // fails the result post.
  try {
    const freshManagers = sanitizeManagerFacts(resultManagers);
    if (freshManagers && where === 'db' && await isDbAvailable()) {
      const devRow: any = await prisma.device.findUnique({ where: { id: task.deviceId }, include: { agent: true } });
      const agentRow: any = (devRow as any)?.agent;
      if (agentRow) {
        const merged = mergeManagerFacts((agentRow as any).managersJson, freshManagers);
        await prisma.agent.update({ where: { id: agentRow.id }, data: { managersJson: (isSqliteUrl() ? JSON.stringify(merged) : merged) as any } });
      }
    }
  } catch { /* telemetry reconcile must never break result ingest */ }
  if (status !== 'verify_failed') {
    audit(status === 'success' ? 'remediation.succeeded' : 'remediation.failed', task.id, { exitCode, preHash: finalPreHash, ...(errorCode ? { errorCode } : {}) });
    dispatch(status === 'success' ? 'remediation.succeeded' : 'remediation.failed', { task: updated });
  }
  // Circuit breaker feed: every terminal outcome feeds the auto-rem breaker
  // (successes roll the per-device consecutive counter back; failures/timeouts
  // advance it and count toward the fleet failure-rate window). uninstall_agent
  // is excluded — it is operator-initiated device removal, not auto-remediation.
  if (task.action !== 'uninstall_agent') {
    try {
      const { getRemediationBreaker } = await import('./breaker-instance.js');
      getRemediationBreaker().record(task.deviceId, task.action, status === 'success' ? 'success' : 'failed');
    } catch (bkErr) {
        warn('remediation breaker', bkErr, 150);
    }
  }
  // Auto-verify chain (production readiness 2026-09-15, GAP5): a fresh scan
  // is requested on EVERY success, independent of the auto_verify_remediation
  // toggle - the toggle gates only the automatic verified_fixed flip. Before,
  // turning auto-verify off silently stopped rescans too, so findings/KBs
  // stayed unverifiable without any operator noticing.
  if (status === 'success' && task.action !== 'uninstall_agent') {
    try {
      const scan: any = await prisma.scan.create({ data: { deviceId: task.deviceId, status: 'requested' } as any });
      await audit('remediation.auto_scan_requested', task.id, { deviceId: task.deviceId, ...(scan?.id ? { scanId: scan.id } : {}) });
    } catch {}
  }

  // uninstall_agent confirmed: the agent self-uninstalled — remove the device row now
  // (Prisma cascade drops agent/software/findings/scans/tasks). A failed uninstall
  // leaves the device in place so the operator can retry or force-delete.
  //
  // AG-003: the deletion is gated on a VERIFIED DEVICE PROOF. An unsigned result
  // (or an operator-claimed one) must never be able to remove a device row from
  // the platform: uninstall is irreversible, and a forged "I uninstalled myself"
  // is exactly the claim a receipt exists to rule out. Unverified → audited, kept.
  if (task.action === 'uninstall_agent' && status === 'success' && !deviceProven) {
    try {
      await audit('remediation.uninstall_not_verified', task.id, {
        deviceId: task.deviceId,
        exitCode,
        attestation,
        reason: 'uninstall result carries no verified device proof - the device row was kept',
      });
    } catch {}
    return res.json({ task: updated, uninstallVerified: false });
  }
  if (task.action === 'uninstall_agent' && status === 'success' && deviceProven) {
    try {
      const auditMod: any = await import('../audit/routes.js');
      const auditDevice = (afterJson: any) => auditMod.appendAudit({ action: 'device.deleted', targetType: 'device', targetId: task.deviceId, afterJson }).catch(() => {});
      if (where === 'db' && await isDbAvailable()) {
        const d: any = await prisma.device.findUnique({ where: { id: task.deviceId } });
        const findingsRemoved = d ? await prisma.finding.count({ where: { deviceId: d.id } }) : 0;
        if (d) await prisma.device.delete({ where: { id: d.id } });
        await auditDevice({ hostname: d?.hostname, afterUninstall: true, uninstallTask: task.id, findingsRemoved });
      } else {
        const inv: any = await import('../inventory/routes.js');
        await inv.deleteFallbackDevice(task.deviceId);
        await auditDevice({ afterUninstall: true, uninstallTask: task.id });
      }
    } catch (e) {
      warn('remediation uninstall', e, 200);
    }
  }
  res.json({ task: updated });
}));

resultRouter.post('/:id/rollback', asyncHandler(async (req, res) => {
  const bodyErr = validateBody(req.body, { strings: ['reason'] });
  if (bodyErr) return res.status(400).json({ error: bodyErr, code: 'VALIDATION' });
  const found = await loadTask(req.params.id);
  if (!found) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  const { task, where } = found;
  if (!(await assertTaskInTenant(task, req, res))) return;
  // verified tasks are also rollbackable: the remediation succeeded and was proven,
  // but a rollback (revert to preState) remains a valid compensating action post-verification
  if (!['success','failed','dispatched','executing','verified','verify_failed'].includes(task.status)) {
    return res.status(409).json({ error: `Cannot rollback from ${task.status}`, code: 'CONFLICT' });
  }
  const parsedRollback: any = parseJsonField(task.rollbackJson);
  const parsedParams: any = parseJsonField(task.paramsJson);
  if (!parsedRollback?.preState) {
    return res.status(422).json({ error: 'No preState snapshot for rollback — cannot invert without baseline', code: 'PRECHECK_FAILED' });
  }
  // Some actions have no meaningful inverse: a reboot already happened, and a
  // snapshot IS the safety net (restoring it is a manual DR decision, not an
  // automated inverse task).
  if (task.action === 'system_reboot' || task.action === 'snapshot_create') {
    return res.status(422).json({ error: `Action ${task.action} has no automated inverse — reboot completed / snapshot retained for manual restore`, code: 'PRECHECK_FAILED' });
  }
  // AG-018: derive the inverse BEFORE anything moves. The old order marked the
  // original `rolled_back`, reopened the finding, audited the compensation and
  // only then asked `buildRollbackParams` what to send - so a task whose
  // baseline turned out to be nothing was left claiming a rollback that was
  // never dispatched. The refusal now happens while the task is still intact,
  // and it is AUDITED (`remediation.rollback_refused`) so a decline is visible
  // rather than a 422 in a terminal nobody reads.
  const inverse = buildRollbackParams({ action: task.action, paramsJson: parsedParams, rollbackJson: parsedRollback });
  if (!inverse.derivable) {
    // AG-017: "no baseline" and "this family has no compensating operation at
    // all" are DIFFERENT answers and the operator is told which one they got.
    // Both used to answer `ROLLBACK_NO_BASELINE`, which sent a `registry_set`
    // operator off to collect an inventory reading that would never help: the
    // inverse does not exist because no inverse is defined for the family.
    const noTypedInverse = inverse.compensation.reason === 'no-typed-inverse';
    await audit('remediation.rollback_refused', task.id, {
      action: task.action,
      reason: noTypedInverse ? 'no-typed-inverse' : 'no-inverse-baseline',
      compensation: inverse.compensation,
      baseline: inverse.baseline,
      detail: inverse.description,
    });
    return res.status(422).json({
      error: inverse.description,
      code: noTypedInverse ? 'ROLLBACK_UNSUPPORTED_ACTION' : 'ROLLBACK_NO_BASELINE',
      action: task.action,
      // The typed compensation, so a client can tell the families apart without
      // parsing prose. `kind:'none'` is the whole point of AG-017: it is a
      // value, not a missing field.
      compensation: inverse.compensation,
      // The provenance of the (missing) baseline is part of the answer: an
      // operator reading "no observed pre-execution version" can go and collect
      // one, while `preState-equals-target` tells them the snapshot they are
      // holding is just the request restated.
      baseline: inverse.baseline,
      // A family with no inverse never becomes one, so say what the operator CAN
      // do instead rather than leaving them to re-read the same refusal.
      ...(noTypedInverse ? { remedy: 'Restore from the retained pre-execution snapshot by hand, or re-apply the change as a new task after review. This platform will not derive an inverse for this action family.' } : {}),
    });
  }
  const pre = parsedRollback.preState;
  const rollbackJson = {
    ...parsedRollback,
    reason: req.body.reason || 'operator rollback',
    at: new Date().toISOString(),
    revertedTo: pre,
    compensatingAction: task.action === 'pkg_update' ? `downgrade ${pre.pkg || parsedParams.pkg} to previous version` : task.action === 'registry_set' ? 'registry_restore' : 'restore_snapshot',
  };
  // Mark original as rolled_back — P0 race fix: conditional claim on the same
  // allow-list the guard checked above. Cancel covers dispatched/executing too,
  // so a concurrent cancel winning between the guard read and this write must
  // NOT be resurrected to rolled_back with a fresh inverse task dispatched.
  // P2: verify_failed is rollbackable (retry allows it — a success-but-
  // unverifiable task had a retry door but no rollback door).
  const ROLLBACK_FROM = ['success','failed','dispatched','executing','verified','verify_failed'];
  let updated: any = null;
  if (where === 'db' && await isDbAvailable()) {
    try {
      const isSqlite = isSqliteUrl();
      const r = await prisma.remediationTask.updateMany({
        where: { id: task.id, status: { in: ROLLBACK_FROM } },
        data: { status: 'rolled_back', rollbackJson: (isSqlite ? JSON.stringify(rollbackJson) : rollbackJson) as any, updatedAt: new Date() },
      });
      if (r.count === 1) updated = await prisma.remediationTask.findUnique({ where: { id: task.id } }).then(t => t && serializeTask(t));
    } catch { /* fall through to conflict re-read */ }
  } else if (where === 'memory') {
    const mem: any[] = taskMemory.tasks;
    const m = mem.find((x: any) => x.id === task.id);
    if (m && ROLLBACK_FROM.includes(String(m.status))) {
      Object.assign(m, { status: 'rolled_back', rollbackJson, updatedAt: new Date().toISOString() });
      updated = m;
    }
  }
  if (!updated) {
    const now = await loadTask(task.id);
    const st = now ? String((now.task as any)?.status) : 'missing';
    audit('remediation.rollback_conflict', task.id, { from: st });
    return res.status(409).json({ error: `Cannot rollback from ${st} — task left the rollbackable set (cancelled or terminal); refresh and retry`, code: 'CONFLICT', status: st });
  }
  // A rollback returns the finding to open (verified/working states) - the fix
  // was reverted, so the vulnerability is live again (production readiness
  // 2026-09-15: before this, rollback left verified_fixed findings looking fixed).
  await promoteLinkedFinding(task, 'open', [...FINDING_VERIFIED, 'in_progress', 'remediation_approved', 'failed']);
  audit('remediation.rolled_back', task.id, { reason: rollbackJson.reason });
  // --- Create the inverse compensating task (real wusa/yum/snap) ---
  // (`inverse` was derived and proven derivable ABOVE, before anything moved.)
  const newParams = inverse.params;
  const payloadHash = hashPayload(newParams);
  const signature = signCommand(payloadHash);
  let rollbackTask: any;
  // AG-001: the inverse is issued through the SAME producer seam and carries
  // its OWN fresh nonce - the original task's signature is never copied onto
  // the compensating task. The envelope is now issued by `dispatchTaskCore`
  // below, which is the ONE producer for a dispatched task (AG-001); signing it
  // here as well would mint a second nonce attempt for one task.
  // AG-002: the inverse INHERITS the source task's signed dry-run value. A
  // rollback of a simulated task must simulate too; hardcoding false here was a
  // way to turn "show me what undoing this would do" into "undo it".
  const inverseDryRun = !!task.dryRun;
  // AG-017: the inverse is created SCHEDULED, not `dispatched`.
  //
  // The row used to be inserted with `status:'dispatched'` and its command
  // published by hand, which is what let a compensating action run while
  // skipping every gate that exists precisely because a duplicate or mistimed
  // package operation bricks a host: the per-host package mutex (apt/dpkg/wusa
  // serialize), the KB and package-manager capability gates, the disk precheck,
  // the maintenance window, the change freeze, the window blast-radius cap and
  // the orchestrator policy. The original task is ALREADY terminal by this
  // point, so nothing downstream would ever have caught the bypass.
  //
  // Creating it `scheduled` and then driving it through `dispatchTaskCore` is
  // the same path the manual Schedule button and the auto-dispatch worker take,
  // so an inverse is refused exactly when a normal remediation would be - and
  // the refusal is reported instead of being logged as a dispatched undo.
  const INVERSE_CREATED_STATUS = 'scheduled';
  if (where === 'db') {
    try {
      const isSqlite = isSqliteUrl();
      const tenantId = (task as any).tenantId || 't_default';
      const created: any = await prisma.remediationTask.create({
        data: {
          tenantId,
          deviceId: task.deviceId,
          // Same normalization as the retry clone: a blank id is "no finding".
          findingId: String(task.findingId ?? '').trim() || null,
          action: inverse.action as any,
          paramsJson: (isSqlite ? JSON.stringify(newParams) : newParams) as any,
          ...taskIndexFields(newParams),
          payloadHash,
          signature,
          status: INVERSE_CREATED_STATUS,
          dryRun: inverseDryRun,
          rollbackJson: (isSqlite ? JSON.stringify({ preState: pre, inverseFrom: task.id, command: inverse.command, baseline: inverse.baseline }) : { preState: pre, inverseFrom: task.id, command: inverse.command, baseline: inverse.baseline }) as any,
        } as any,
      });
      rollbackTask = serializeTask(created);
    } catch (e) {
      // fallback to memory if DB create fails
      rollbackTask = {
        id: 't_' + Math.random().toString(36).slice(2, 8),
        tenantId: (task as any).tenantId || 't_default',
        deviceId: task.deviceId,
        findingId: task.findingId,
        action: inverse.action,
        paramsJson: newParams,
        payloadHash,
        signature,
        status: INVERSE_CREATED_STATUS,
        dryRun: inverseDryRun,
        rollbackJson: { preState: pre, inverseFrom: task.id, command: inverse.command, baseline: inverse.baseline },
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      };
      taskMemory.tasks.push(rollbackTask);
      // Cap the fallback store (oldest dropped) — bounded memory during DB outage
      capArray(taskMemory.tasks);
    }
  } else {
    rollbackTask = {
      id: 't_' + Math.random().toString(36).slice(2, 8),
      tenantId: (task as any).tenantId || 't_default',
      deviceId: task.deviceId,
      findingId: task.findingId,
      action: inverse.action,
      paramsJson: newParams,
      payloadHash,
      signature,
      status: INVERSE_CREATED_STATUS,
      dryRun: inverseDryRun,
      rollbackJson: { preState: pre, inverseFrom: task.id, command: inverse.command, baseline: inverse.baseline },
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    taskMemory.tasks.push(rollbackTask);
    // Cap the fallback store (oldest dropped) — bounded memory during DB outage
    capArray(taskMemory.tasks);
  }
  // AG-017: the inverse is DURABLY created above; only now is it dispatched,
  // through the shared gate stack. `bulkDispatchOne` drives the same synthetic
  // req/res shim for the same reason, and the operator's own `force` /
  // `windowId` ride through, so an undo outside a window stays an explicit
  // decision by a human rather than a silent one by the server.
  //
  // AG-020: `ignoreMutex` rides through too, and this used to be the hole the
  // row names - the flag reached a CLONED task with no authorization of its own,
  // because the only check was `req.body?.ignoreMutex !== true` in the core. It
  // is now authorized in `dispatchTaskCore` against the ROLES on `user`, which
  // is the same `user` the operator's own request carried, so an Operator
  // cannot buy a mutex override by rolling back a task and an admin's override
  // is still their own decision - audited on the CLONE, naming the clone.
  const inverseReq: any = {
    params: { id: rollbackTask.id },
    body: {
      ...(typeof req.body?.force === 'boolean' ? { force: req.body.force } : {}),
      ...(typeof req.body?.windowId === 'string' ? { windowId: req.body.windowId } : {}),
      ...(req.body?.ignoreMutex === true ? { ignoreMutex: true } : {}),
    },
    headers: req.headers || {},
    user: (req as any).user,
    authDeviceId: (req as any).authDeviceId ?? null,
    get: () => undefined,
    protocol: 'http',
  };
  const inverseRes: any = {
    statusCode: 200,
    body: null as any,
    status(n: number) { this.statusCode = n; return this; },
    json(b: any) { this.body = b; return this; },
    send(b: any) { this.body = b; return this; },
  };
  let inverseThrew: unknown = null;
  // BE-066: the core sits on the read boundary, so a configured database that
  // could not be asked reaches this catch as a DELIBERATE 503 refusal. The
  // pre-existing `inverseDispatched || inverseThrew ? null : ...` below reads a
  // throw as "not a refusal", so a database outage would have been recorded in
  // the hash chain as `remediation.rollback_dispatched` — an undo published to
  // the wire that never left the server. A boundary refusal is therefore lifted
  // out of the crash path and reported as the refusal it is.
  let inverseBoundaryRefusal: { status: number; code: string; error: string } | null = null;
  try {
    await dispatchTaskCore(inverseReq, inverseRes);
  } catch (e) {
    inverseThrew = e;
    warn('remediation rollback dispatch', e, 200);
    const eb = toErrorBody(e);
    if (eb.status >= 500 || eb.status === 429) {
      inverseBoundaryRefusal = { status: eb.status, code: eb.body.code, error: String(eb.body.error).slice(0, 300) };
    }
  }
  const inverseDispatched = String((inverseRes.body as any)?.task?.status || '') === 'dispatched';
  // A refused gate is REPORTED, not swallowed. The row stays `scheduled` (the
  // auto-dispatch worker and the next window pick it up) and the operator is
  // told which gate said no, instead of reading a `rollback_dispatched` audit
  // for an undo that never left the server.
  const inverseRefusal = inverseBoundaryRefusal
    || (inverseDispatched || inverseThrew ? null : {
      status: Number(inverseRes.statusCode) || 409,
      code: String((inverseRes.body as any)?.code || 'ROLLBACK_DISPATCH_REFUSED'),
      error: String(
        (inverseRes.body as any)?.error
        || (inverseThrew ? String((inverseThrew as any)?.message || inverseThrew) : 'inverse was queued but not dispatched')
      ).slice(0, 300),
    });
  if (inverseRefusal) {
    audit('remediation.rollback_deferred', rollbackTask.id, {
      from: task.id,
      command: inverse.command,
      code: inverseRefusal.code,
      status: String((inverseRes.body as any)?.task?.status || INVERSE_CREATED_STATUS),
    });
  } else {
    audit('remediation.rollback_dispatched', rollbackTask.id, { from: task.id, command: inverse.command, delivery: (inverseRes.body as any)?.commandDelivery?.outcome || 'queued' });
  }
  dispatch(inverseDispatched ? 'remediation.rollback_dispatched' : 'remediation.rollback_deferred', { task: (inverseRes.body as any)?.task || rollbackTask, from: task.id });
  // The inverse is live work on the same finding only once it is really on the
  // wire. A deferred or simulated inverse is not, and promoting the finding to
  // `in_progress` for it would put the queue in a state nothing is working on.
  if (inverseDispatched && !inverseDryRun) {
    await promoteLinkedFinding(task, 'in_progress', ['open', 'remediation_approved']);
  }
  res.json({
    task: updated,
    rollbackTask: (inverseRes.body as any)?.task || rollbackTask,
    inverse,
    // AG-017: WHICH compensating operation was published. `inverse` already
    // carries it, but a top-level `compensation` is what a client can branch on
    // without reaching into a derivation blob - and it is the field the frontend
    // would need to say "this undo is a downgrade, not a restore".
    compensation: inverse.compensation,
    dispatched: inverseDispatched,
    ...(inverseDispatched ? {} : { deferred: inverseRefusal }),
  });
}));

// F3 task-level retry: a terminal `failed` task with a retryable outcome
// (TOOL_MISSING, generic failures, precheck failures) is cloned into a fresh
// pending_approval task — terminal rows stay terminal (the schedule guard
// forbids reuse). NOT_APPLICABLE is excluded: re-dispatching a
// build-mismatched KB is doomed; pick a build-accurate KB instead.
resultRouter.post('/:id/retry', asyncHandler(async (req, res) => {
  const found = await loadTask(req.params.id);
  if (!found) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  const { task, where } = found;
  if (!(await assertTaskInTenant(task, req, res))) return;
  if (!['failed', 'verify_failed'].includes(String(task.status))) {
    return res.status(409).json({ error: `Only failed or verification-inconclusive tasks can be retried (status is ${task.status}) — create a fresh task instead`, code: 'CONFLICT', status: task.status });
  }
  if ((task as any).retryClaimedAt) {
    return res.status(409).json({
      error: 'This failure was already used for a retry. Work the clone in the queue, or create a fresh task.',
      code: 'CONFLICT',
      status: task.status,
      retryOf: task.id,
    });
  }
  const prevResult: any = parseJsonField((task as any).resultJson) || {};
  if (String(prevResult.errorCode || '') === 'NOT_APPLICABLE') {
    return res.status(409).json({ error: 'This task failed as NOT_APPLICABLE (update not applicable to the host build) — retrying the same KB is doomed; pick a build-accurate KB instead', code: 'NOT_APPLICABLE' });
  }
  const params: any = parseJsonField((task as any).paramsJson) || {};
  const payloadHash = hashPayloadShort(params);
  const signature = signCommand(payloadHash);
  // AG-002: a retry INHERITS the failed attempt's signed dry-run value. A
  // simulation that silently became real on retry is the exact failure mode
  // this closes.
  const retryDryRun = !!task.dryRun;
  if (where === 'db' && await isDbAvailable()) {
    const isSqlite = isSqliteUrl();
    // BE-015: the retry CLAIM, then the clone. `retryClaimedAt` is the durable
    // marker: bumping `updatedAt` alone was not enough, because a request that
    // read the row AFTER the claim still saw status `failed` and claimed the
    // new version. A nullable marker that the CAS requires to be null makes a
    // late reader refuse instead of creating a second clone.
    const claim = await prisma.remediationTask.updateMany({
      where: { id: task.id, status: String(task.status), retryClaimedAt: null } as any,
      data: { retryClaimedAt: new Date(), updatedAt: nextVersionStamp((task as any).updatedAt) },
    });
    if (claim.count !== 1) {
      // Refuse HONESTLY and say which refusal it is: the failure was already
      // claimed (a concurrent retry won), or it stopped being retryable. The
      // old path answered 201 for both, because it never asked.
      const now = await loadTask(task.id);
      const st = now ? String((now.task as any)?.status) : 'missing';
      return res.status(409).json({
        error: `Cannot retry from ${st} - this failure was already claimed by another retry, or it is no longer retryable. The queue below is authoritative; do not retry blindly.`,
        code: 'CONFLICT',
        status: st,
        retryOf: task.id,
      });
    }
    // The claim and the insert are two statements. If the insert is refused or
    // throws, release the marker so a corrected retry is not blocked forever.
    const releaseRetryClaim = async () => {
      await prisma.remediationTask.updateMany({
        where: { id: task.id, retryClaimedAt: { not: null } } as any,
        data: { retryClaimedAt: null },
      }).catch(() => {});
    };
    // The open-task rule, now on the module client: a clone must not become a
    // second patch attempt for a finding that is already queued. The create
    // path's rule is `lib/remediation-dedupe`, and retry used to bypass it
    // entirely. A refusal is answered in the create path's own shape, and it is
    // a deliberate VmrError-equivalent rather than a swallowed fallback.
    const retryRefusal = await duplicateTaskRefusal(prisma, String((task as any).findingId ?? '').trim() || null);
    if (retryRefusal) {
      await releaseRetryClaim();
      try { await audit('remediation.retry_refused', task.id, { findingId: (task as any).findingId || null, code: retryRefusal.body.code }); } catch {}
      return res.status(retryRefusal.status).json({ ...retryRefusal.body, retryOf: task.id });
    }
    let clone: any;
    try {
      clone = await prisma.remediationTask.create({
        data: {
          tenantId: (task as any).tenantId,
          deviceId: (task as any).deviceId,
          // P1 Task 6: normalize a legacy blank id to NULL. The column is a real
          // foreign key now, so copying a '' through would be a constraint
          // violation on a clone of an already-terminal row.
          findingId: String((task as any).findingId ?? '').trim() || null,
          action: (task as any).action,
          paramsJson: (isSqlite ? JSON.stringify(params) : params) as any,
          ...taskIndexFields(params),
          payloadHash,
          signature,
          status: 'pending_approval',
          dryRun: retryDryRun,
        } as any,
      });
    } catch (e) {
      await releaseRetryClaim();
      throw e;
    }
    const mapped = serializeTask(clone);
    // AG-001: a retry is a NEW task with its own canonical envelope (and its own
    // nonce at dispatch). The failed attempt's signature is never carried over.
    try {
      // Bookkeeping stamp on a still-pending clone: it is not delivered, so it
      // records no attempt (AG-003) - the clone's dispatch mints the real one.
      const retryEnvelope = await issueTaskCommand({ task: clone, params, persistence: 'delivery', recordAttempt: false, dryRun: retryDryRun });
      await stampTaskSignature(clone.id, retryEnvelope);
      mapped.payloadHash = retryEnvelope.payloadHash;
      mapped.signature = retryEnvelope.signature;
    } catch (e) {
      warn('remediation retry envelope', e, 200);
    }
    dispatch('remediation.created', { task: mapped });
    audit('remediation.retry', mapped.id, { retryOf: task.id, action: mapped.action, deviceId: mapped.deviceId });
    return res.status(201).json({ task: mapped, retryOf: task.id });
  }
  const mem = {
    id: 't_' + Math.random().toString(36).slice(2, 8),
    tenantId: (task as any).tenantId || 't_default',
    deviceId: (task as any).deviceId,
    findingId: (task as any).findingId,
    action: (task as any).action,
    paramsJson: params,
    payloadHash,
    signature,
    status: 'pending_approval',
    dryRun: retryDryRun,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
  taskMemory.tasks.push(mem);
  capArray(taskMemory.tasks);
  audit('remediation.retry', mem.id, { retryOf: task.id, action: mem.action, deviceId: mem.deviceId });
  return res.status(201).json({ task: mem, retryOf: task.id });
}));

// Verification: re-correlate the device's software against the fixed CVE — real check, not stub (F08)
// Uses semantic version compare via version.ts isVersionLess, handles fixedVersion, and software-removed case
