// F-18 stage 7: the device lifecycle and agent-command surface, extracted
// from inventory/routes.ts. URLs, route order, gates and payloads are
// unchanged; the parent router mounts this one at the same path.
import { Router } from 'express';
import { z } from 'zod';
import crypto, { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { prisma } from '../../lib/prisma.js';
import { withDbWrite, withDurableWrite, isSqliteUrl } from '../../lib/db.js';
import { deriveHostId } from '../../lib/host-id.js';
import { capArray } from '../../lib/cap.js';
import { warn } from '../../lib/errors.js';
import { agentServerOrigins, configuredPublicUrl, resolveServerUrl } from '../../lib/net.js';
import { signCommandEnvelope, deriveCommandArtifacts, type CommandEnvelopeV1 } from '../../lib/command-envelope.js';
import { issueCommandEnvelope } from '../../lib/command-store.js';
import { serverPublicKeyB64, serverKeyId, revokeDeviceCert } from '../../lib/pki.js';
import { markAlive, markOfflineNow } from '../../lib/liveness.js';
import { waitForCommands, pushCommands } from '../../lib/realtime.js';
import { evaluateProvisionStreak, parseProvisionBlock } from '../../lib/provision-health.js';
import { taskIndexFields } from '../../lib/finding-index.js';
import { deviceRiskContextPayload } from '../../lib/device-context.js';
import { isRiskModelV2Enabled } from '../../lib/risk.js';
import { recomputeDeviceRisks } from '../../lib/risk-recompute.js';
import { agentBinaryFile as canonicalAgentBinaryFile } from '../../lib/agent-binary.js';
import { agentBinaryDir } from '../../lib/agent-mirror.js';
import { openAttemptLeases, describeLease, type UnresolvedAttemptReport } from '../agent/attempt-lease.js';
import { asyncHandler } from '../../middleware/async-handler.js';
import { isAgentOnline } from './auto-remediate.js';
import { devices, softwareDb, ensureFallbackSeeded } from './fallback-store.js';
import { appendAuditSafe, auditDevice } from './ingest.js';

export const deviceManagementRouter = Router();
// Advertised server addresses for agent failover (the same pinned seam as
// /agent/server-urls - AG-007). The agent MERGES this list into its rotation
// pool, so it is an origin decision the server makes on the agent's behalf:
// it must be the operator-configured origin, never a mix of that origin with
// plaintext LAN addresses discovered on this host.
function lanServerUrls(): string[] {
  try {
    return agentServerOrigins();
  } catch {
    return [];
  }
}

// Remove a device from the in-memory fallback store (used when the DB is down
// and by the remediation result hook after a confirmed agent uninstall).
export async function deleteFallbackDevice(deviceId: string): Promise<{ deleted: boolean; softwareRemoved: number }> {
  const idx = devices.findIndex(d => d.id === deviceId);
  if (idx < 0) return { deleted: false, softwareRemoved: 0 };
  devices.splice(idx, 1);
  const swBefore = softwareDb.length;
  for (let i = softwareDb.length - 1; i >= 0; i--) {
    if (softwareDb[i].deviceId === deviceId) softwareDb.splice(i, 1);
  }
  try {
    const remMod: any = await import('../remediation/routes.js');
    const tasks: any[] = (remMod.remediationRouter as any)?.memoryTasks || [];
    for (let i = tasks.length - 1; i >= 0; i--) {
      if (tasks[i].deviceId === deviceId) tasks.splice(i, 1);
    }
  } catch {}
  return { deleted: true, softwareRemoved: swBefore - softwareDb.length };
}

// Build agent commands: dispatched remediations + requested scans
// + agent self-update when the reporting binary hash differs from the dist
// artifact the server would serve. The self_update command carries an
// absolute download URL + the dist artifact sha256 (the agent fail-closes
// without a hash). Cooldown per device prevents an update-restart loop from
// hammering a device that fails to update (4h).
const SELF_UPDATE_COOLDOWN_MS = 4 * 3600 * 1000;
const lastSelfUpdateAt = new Map<string, number>();
/**
 * AG-023: which (device, expected digest) pairs have already been recorded as
 * `verified`, so the post-restart liveness evidence is written ONCE rather than
 * on every heartbeat for the rest of the process's life. Process-local like
 * `lastSelfUpdateAt` above, and for the same reason - a duplicate audit row per
 * beat is noise, and a MISSING one is the defect.
 */
const selfUpdateVerifiedFor = new Set<string>();

/**
 * The digest this platform WOULD serve a host, or null when it has no artifact
 * for it. `distBinarySha` is cached for 60s and `agentBinaryFile` is a pure
 * derivation, so this is safe to call from the device read.
 */
export function selfUpdateExpectedSha(device: any): string | null {
  const file = agentBinaryFile(device);
  if (!file) return null;
  return distBinarySha(file);
}

/**
 * AG-023: the rollout state for a device READ, from liveness alone.
 *
 * `reportedSha256` is null because the platform does not persist the agent's
 * reported binary hash, so this read can only speak about whether a push is
 * outstanding and whether the device has been heard from since. That is not a
 * smaller claim than it looks: it is the one claim a device read CAN make, and
 * it is the claim that makes `restart_pending` visible at all.
 */
export function selfUpdateStatusFor(device: any, nowMs: number = Date.now()): SelfUpdateStatus {
  return selfUpdateState({
    reportedSha256: null,
    expectedSha256: selfUpdateExpectedSha(device),
    binaryFile: agentBinaryFile(device),
    pushedAtMs: lastSelfUpdateAt.get(String(device?.id || '')) || 0,
    lastHeartbeatMs: device?.agent?.lastHeartbeat ? new Date(device.agent.lastHeartbeat).getTime() : null,
    nowMs,
  });
}
const distShaCache = new Map<string, { sha: string | null; at: number }>();
function distBinarySha(binaryFile: string): string | null {
  const hit = distShaCache.get(binaryFile);
  if (hit && Date.now() - hit.at < 60_000) return hit.sha;
  let sha: string | null = null;
  try {
    // AG-025: the SAME directory `/agent/download/:file` streams
    // (`agentBinaryDir()`, see modules/agent/routes.ts). This used to re-derive
    // the path as `../../../../agent/dist` from this file, which is a SECOND
    // answer to "where are the bootstrap binaries": identical in production by
    // luck, divergent under the `VMR_P0_PROBE_ROOT` seam - and a divergent
    // answer here is worse than a wrong flavor, because the digest this
    // function returns is PINNED INTO the signed self_update command. The agent
    // fail-closes on a hash that does not match the bytes it downloads, so the
    // two answers could only ever disagree into a bricked self-update.
    const p = path.join(agentBinaryDir(), binaryFile);
    if (fs.existsSync(p)) sha = crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
  } catch {}
  distShaCache.set(binaryFile, { sha, at: Date.now() });
  return sha;
}

/** Byte length of the dist artifact, pinned into the signed artifact record. 0 = not pinned. */
function distBinarySize(binaryFile: string): number {
  try {
    // AG-025: same resolver as distBinarySha and `/agent/download/:file` - one
    // answer to "where are the bootstrap binaries", never a restated path.
    const st = fs.statSync(path.join(agentBinaryDir(), binaryFile));
    return Number.isSafeInteger(st.size) && st.size >= 0 ? st.size : 0;
  } catch {
    return 0;
  }
}

/**
 * Origin the self-update download URL is built from. The agent pins this
 * origin's manifest/key at install time, so a request-controlled Host must
 * never become the download origin (Task 1 already made bootstrap
 * configured-origin-only; this applies the same rule to the command).
 */
function selfUpdateArtifactOrigin(): string {
  const configured = configuredPublicUrl();
  if (configured) return configured;
  if (process.env.NODE_ENV === 'production') {
    throw Object.assign(new Error('self_update artifact origin is not configured'), { status: 503, code: 'BOOTSTRAP_ORIGIN_UNCONFIGURED' });
  }
  return resolveServerUrl({ protocol: 'http', get: () => undefined, query: {} } as any);
}
/**
 * Which dist binary a host may be given, for SELF-UPDATE only.
 *
 * AG-025: the DECISION lives in exactly one place - `lib/agent-binary.ts` -
 * because the two copies that used to exist disagreed about the hosts that
 * matter most. This module's copy matched builds with a 4-5 digit regex and
 * explicitly EXCLUDED `server 2012` from its legacy name fallback, so a
 * Server 2012 or Windows 8.1 host that reported no numeric osBuild was pushed
 * the MODERN (Go 1.25) binary, which does not run there - the same class of
 * brick as the round-5 `osBuild === '7601'` incident, with the fix documented
 * in one file and not applied in the other. `lib/mtls.ts` already read the
 * canonical function, so the same host could also be exempt from a TLS policy
 * here and not there.
 *
 * What stays here is a REFUSAL, not a second opinion: a device whose os is
 * neither Windows nor Linux gets `null` (no self-update is issued for a
 * platform with no artifact), which is the canonical function's own
 * fail-closed direction and not a competing derivation.
 */
export function agentBinaryFile(device: any): string | null {
  const os = String(device?.os || '').toLowerCase();
  if (!os.includes('windows') && !os.includes('linux')) return null;
  return canonicalAgentBinaryFile(device);
}
/**
 * AG-001: the self-update command builder.
 *
 * Self-update is the one producer that hands an agent a URL to download and
 * execute, so the URL, its size, and its digest are all inside the signed
 * artifact array. A bare `params.binaryUrl` would be precisely the unsigned
 * download path this task closes: a producer able to rewrite the URL after
 * signing would still hand the agent a command the signature "verifies".
 */
export function buildSelfUpdateCommand(input: {
  deviceId: string;
  binaryFile: string;
  url: string;
  sizeBytes: number;
  sha256: string;
  keyId: string;
  /**
   * AG-002: the OUTER SIGNED dry-run field, not a params key. Self-update is
   * always issued as a real command by the only caller (`maybeSelfUpdateCommand`
   * below, after the device reported a genuinely different binary hash), so this
   * defaults to false - but it is an explicit signed field rather than a
   * hardcoded literal buried in the body, so a future simulate path cannot
   * smuggle the decision through a param.
   */
  dryRun?: boolean;
  now?: Date;
  expiresAt?: Date;
}): CommandEnvelopeV1 {
  const deviceId = String(input?.deviceId || '').trim();
  const url = String(input?.url || '').trim();
  const sha256 = String(input?.sha256 || '').trim().toLowerCase();
  const keyId = String(input?.keyId || '').trim();
  const sizeBytes = Number(input?.sizeBytes);
  if (!deviceId) throw new Error('self_update: deviceId is required');
  if (!/^https?:\/\//i.test(url)) throw new Error('self_update: url must be an absolute http(s) artifact URL');
  if (!/^[0-9a-f]{64}$/.test(sha256)) throw new Error('self_update: sha256 must be a lowercase SHA-256 hex digest');
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(keyId)) throw new Error('self_update: keyId is required');
  if (!Number.isSafeInteger(sizeBytes) || sizeBytes < 0) throw new Error('self_update: sizeBytes must be a non-negative integer');
  const now = input.now instanceof Date ? input.now : new Date();
  const expiresAt = input.expiresAt instanceof Date ? input.expiresAt : new Date(now.getTime() + 15 * 60 * 1000);
  return signCommandEnvelope({
    version: 1,
    taskId: `selfupdate-${deviceId}-${now.getTime()}`,
    deviceId,
    tenantId: null,
    action: 'self_update',
    params: { binaryUrl: url, binarySha256: sha256, binaryFile: String(input?.binaryFile || '') },
    // AG-002: the signed field, and NOTHING in params may override it.
    dryRun: input.dryRun === true,
    nonce: randomBytes(32).toString('base64url'),
    issuedAt: now.toISOString(),
    expiresAt: expiresAt.toISOString(),
    artifacts: [{ kind: 'agent-binary', url, sizeBytes, sha256, keyId }],
  });
}

/**
 * AG-023: the SELF-UPDATE ROLLOUT STATE, derived from the one fact the agent
 * already reports every heartbeat.
 *
 * The row's root cause is that "staging, installation, restart, and post-restart
 * liveness are separate operations, but the protocol uses the staging result as
 * the terminal rollout receipt". On this side that was literally true: the only
 * two things the platform ever recorded were `agent.self_update_pushed` (bytes
 * went out) and, on the result route, a success derived from an exit code. The
 * agent's per-heartbeat `agentSha256` - the ONLY evidence that the swapped
 * process is actually running the expected bytes - was compared and then
 * DISCARDED. A device that downloaded, failed the swap, and kept running the
 * old binary was indistinguishable, on this platform, from one that had
 * finished.
 *
 * So the states below are the receipt the row asks for, and each one is derived
 * from a fact rather than from a step that did not happen:
 *
 *   unknown          the agent reported no binary hash (a pre-AG-001 build).
 *                    Nothing is claimed in either direction.
 *   staged           the device reports a hash that is not the artifact this
 *                    platform would serve, and no push is outstanding. This is
 *                    the state a self_update command is issued from.
 *   installing       a push is outstanding and the device is still in contact
 *                    on the OLD hash. The bytes are out; the swap has not been
 *                    observed.
 *   restart_pending  a push is outstanding and the device has NOT been heard
 *                    from since it was handed the command. `performStagedSwap`
 *                    exits the process and the service restarts, so the silence
 *                    after a push is the swap/restart in progress - the one
 *                    state that is only ever visible between heartbeats, which
 *                    is why `selfUpdateState` is also carried on the device
 *                    read below and not only on the heartbeat.
 *   verified         the device's next heartbeat reports EXACTLY the expected
 *                    digest. This is the ONLY terminal state, and the only one
 *                    that emits a success event.
 *
 * What is NOT here, and why it matters: nothing in this module may mark a
 * rollout complete. The states are a receipt, and the receipt is refused until
 * the hash is observed.
 */
export type SelfUpdateState = 'unknown' | 'staged' | 'installing' | 'restart_pending' | 'verified';

/**
 * How long a device may be silent after being handed a self_update before the
 * silence reads as a restart rather than as a beat it has not sent yet.
 *
 * Both clauses are load-bearing. "Silent since the push" alone is wrong by
 * construction: the heartbeat that ISSUES the push writes `Agent.lastHeartbeat`
 * a fraction of a millisecond before the push is recorded, so every push would
 * be born looking like a restart. Three heartbeat cadences (the agent long-polls
 * with a 25s ceiling) is the smallest bound that is not a coincidence.
 */
export const SELF_UPDATE_RESTART_SILENCE_MS = 90 * 1000;

function restartSilenceIs(input: {
  pushedAtMs: number;
  lastHeartbeatMs: number | null;
  nowMs: number;
}): boolean {
  if (!input.pushedAtMs) return false;
  if (input.lastHeartbeatMs === null) return true; // never heard from: the device is gone, not swapping
  if (input.lastHeartbeatMs > input.pushedAtMs) return false; // heard from AFTER the push
  return (input.nowMs - input.lastHeartbeatMs) > SELF_UPDATE_RESTART_SILENCE_MS;
}

export interface SelfUpdateStatus {
  state: SelfUpdateState;
  expectedSha256: string | null;
  reportedSha256: string | null;
  binaryFile: string | null;
  /** When the outstanding push went out, if one is outstanding. */
  pushedAt: string | null;
  /** How much of the re-push bound is left. 0 when nothing is being withheld. */
  cooldownRemainingMs: number;
  /** True only for `verified`: the expected hash was OBSERVED on a heartbeat. */
  observed: boolean;
  note: string;
}

/**
 * The rollout state for a device, at any instant, from facts already in hand.
 *
 * Split out from the push decision so the device READ can report the same
 * derivation the heartbeat uses. Two answers to "is this rollout finished?"
 * would be exactly the defect: an operator watching the device list and an
 * operator watching the heartbeat would see different states for one host.
 */
export function selfUpdateState(input: {
  reportedSha256: string | null;
  expectedSha256: string | null;
  binaryFile: string | null;
  pushedAtMs: number;
  lastHeartbeatMs: number | null;
  nowMs: number;
}): SelfUpdateStatus {
  const base = {
    expectedSha256: input.expectedSha256,
    reportedSha256: input.reportedSha256,
    binaryFile: input.binaryFile,
    pushedAt: input.pushedAtMs ? new Date(input.pushedAtMs).toISOString() : null,
    observed: false as boolean,
  };
  if (!input.reportedSha256) {
    // restart_pending is the ONE state that does not need a reported hash: an
    // outstanding push plus no contact since it was issued is a fact on its own,
    // and it is the only moment a staged swap is observable at all (the agent
    // leaves the process, so the silence IS the signal).
    if (input.pushedAtMs && restartSilenceIs(input)) {
      return { ...base, state: 'restart_pending', cooldownRemainingMs: Math.max(0, SELF_UPDATE_COOLDOWN_MS - (input.nowMs - input.pushedAtMs)), observed: false, note: 'a self_update is outstanding and the device has not been heard from since it was handed the command: the swap/restart is in progress and the rollout is NOT complete' };
    }
    return { ...base, state: 'unknown', cooldownRemainingMs: 0, note: 'agent reported no agentSha256; this build predates the hash contract, so nothing is claimed in either direction' };
  }
  if (input.expectedSha256 && input.reportedSha256.toLowerCase() === input.expectedSha256.toLowerCase()) {
    return { ...base, state: 'verified', cooldownRemainingMs: 0, observed: true, note: 'the running binary hash equals the artifact this platform would serve - the post-restart liveness step was OBSERVED' };
  }
  if (!input.expectedSha256) {
    return { ...base, state: 'staged', cooldownRemainingMs: 0, note: 'the artifact for this host is not built, so no rollout is in progress and none is claimed' };
  }
  if (!input.pushedAtMs) {
    return { ...base, state: 'staged', cooldownRemainingMs: 0, note: 'the running binary hash differs from the artifact and no self_update is outstanding' };
  }
  const remaining = Math.max(0, SELF_UPDATE_COOLDOWN_MS - (input.nowMs - input.pushedAtMs));
  return { ...base, state: 'installing', cooldownRemainingMs: remaining, observed: false, note: 'a self_update is outstanding and the device is still reporting the previous binary hash: the swap has not been observed' };
}

async function maybeSelfUpdateCommand(device: any, reportedSha: string | null): Promise<{ command: any | null; status: SelfUpdateStatus }> {
  const deviceId = String(device?.id || '');
  const nowMs = Date.now();
  // The device is TALKING to us right now, so liveness is `nowMs` and never the
  // stale `Agent.lastHeartbeat` this request read at the top - using that would
  // make the very beat that issues the push look like the silence that follows
  // it. `restart_pending` is therefore not derivable from inside a heartbeat,
  // which is why the same function is also called on the device read below,
  // where the stored heartbeat IS the liveness fact.
  const lastBeat = nowMs;
  const derive = (expected: string | null, file: string | null) => selfUpdateState({
    reportedSha256: reportedSha,
    expectedSha256: expected,
    binaryFile: file,
    pushedAtMs: lastSelfUpdateAt.get(deviceId) || 0,
    lastHeartbeatMs: lastBeat,
    nowMs,
  });
  if (!reportedSha) return { command: null, status: derive(null, null) }; // old agent: no hash reported -> nothing to do
  const binaryFile = agentBinaryFile(device);
  if (!binaryFile) return { command: null, status: derive(null, null) };
  const distSha = distBinarySha(binaryFile);
  if (!distSha) return { command: null, status: derive(null, binaryFile) }; // artifact not built -> never push updates
  const before = derive(distSha, binaryFile);
  if (before.state === 'verified') {
    // AG-023: the post-restart liveness step, recorded ONCE per (device,
    // expected digest) per process. Before this, the fact that a host finished
    // its rollout was written down NOWHERE: the push was recorded, the exit
    // code was recorded, and the hash that actually proves the new process is
    // running was compared and thrown away.
    if (!selfUpdateVerifiedFor.has(`${deviceId}:${distSha}`)) {
      selfUpdateVerifiedFor.add(`${deviceId}:${distSha}`);
      await appendAuditSafe({
        action: 'agent.self_update_verified',
        targetType: 'device',
        targetId: deviceId,
        afterJson: { binaryFile, wantSha: distSha.slice(0, 12), reportedSha: String(reportedSha).slice(0, 12), observedAt: new Date(nowMs).toISOString() },
      });
    }
    return { command: null, status: before };
  }
  const last = lastSelfUpdateAt.get(deviceId) || 0;
  // The bound is REPORTED, not absorbed: `cooldownRemainingMs` above says how
  // long the platform is deliberately not re-pushing, so a device that has been
  // stuck on the old binary is visible as a withheld retry rather than as a
  // device nobody is updating.
  if (nowMs - last < SELF_UPDATE_COOLDOWN_MS) return { command: null, status: before };
  lastSelfUpdateAt.set(deviceId, nowMs);
  const cmd: CommandEnvelopeV1 = buildSelfUpdateCommand({
    deviceId: String(device.id),
    binaryFile,
    url: `${selfUpdateArtifactOrigin()}/api/v1/agent/download/${binaryFile}`,
    sizeBytes: distBinarySize(binaryFile),
    sha256: distSha,
    keyId: serverKeyId(),
  });
  await appendAuditSafe({
    action: 'agent.self_update_pushed',
    targetType: 'device',
    targetId: device.id,
    afterJson: { binaryFile, wantSha: distSha.slice(0, 12), reportedSha: String(reportedSha).slice(0, 12) },
  });
  // Re-derived AFTER the push, so the returned state is the state the push
  // created rather than the state it was decided from: `staged` became
  // `installing` by the act of issuing the command, and an operator reading the
  // heartbeat must see that rather than a stale `staged`.
  return { command: cmd, status: derive(distSha, binaryFile) };
}


/**
 * How many ISSUABLE commands one heartbeat may deliver. A cap on what a device can hold, not on
 * how many rows the server is willing to look at - see `collectCommands`.
 */
const COMMAND_DELIVERY_WINDOW = 5;

/**
 * How many `dispatched` rows the server examines while trying to fill that window.
 *
 * It must exceed COMMAND_DELIVERY_WINDOW, because a row that cannot be signed must not consume a
 * delivery slot. It is also a bound, and a bound that is silently hit is the same defect as an
 * unbounded scan wearing a cap: rows past it would be unexamined and unreported, which is exactly
 * the "later work waits" shape AG-015 describes. So the cap being reached is itself reported
 * (`unissuableTruncated`), and every unissuable row found is reported even when the cap is not hit,
 * so "no commands were issued" is never indistinguishable from "there was no work".
 */
const COMMAND_SCAN_CAP = 25;

async function collectCommands(deviceId: string): Promise<{
  commands: any[];
  scanMarked: boolean;
  /** Rows that could not be signed, bounded, so a caller sees WHAT is stuck and not only how much. */
  unissuable: Array<{ taskId: string; action: string; reason: string }>;
  /** True when the scan cap was reached, so rows beyond it are known-unexamined, not presumed-fine. */
  unissuableTruncated: boolean;
  /**
   * AG-022. Rows that were NOT re-delivered because a durable attempt for them
   * is still open (see `modules/agent/attempt-lease.ts`), bounded like
   * `unissuable`.
   *
   * WHY IT IS ON THE WIRE. A heartbeat that delivered nothing because the queue
   * was empty and a heartbeat that delivered nothing because the platform is
   * deliberately NOT re-issuing four in-flight commands are the same 200 with
   * the same empty `commands` array. That is the most expensive pair of states
   * to tell apart from the outside, and it is precisely the one AG-022 is
   * about: an operator looking at a device that has been "busy" for twenty
   * minutes must be able to see that the platform is holding four leases
   * rather than that the device is being ignored.
   */
  suppressed: UnresolvedAttemptReport[];
}> {
  // FIFO, and the orderBy is not decoration. The delivery window bounds ISSUABLE commands rather
  // than rows examined, because `take: 5` over raw rows is a starvation bug: a row that cannot be
  // signed - unparseable params, a non-finite number, a signing-key failure, a write that lost a
  // race - consumed one of the five slots on every beat and never left `dispatched`. Five such rows
  // meant the device received NOTHING while a healthy sixth task waited forever. That is AG-015's
  // "an invalid/unsupported task remains at the front of a command batch while later work waits" in
  // its sharpest form, and ordering does NOT fix it: oldest-first only makes the starvation
  // deterministic and oldest.
  //
  // So the window is filled with what CAN be issued, and every row that cannot be is named,
  // counted, logged, audited and returned. Refusing to hand out an unsigned command was always
  // right and is unchanged.
  //
  // `createdAt: 'asc'` is the oldest-work-first rule. `id` is the tie-break so that rows created
  // in the same millisecond have a total order - without it, "oldest first" is still ambiguous
  // within a tick and two rows can swap places between beats.
  const candidates = await prisma.remediationTask.findMany({
    where: { deviceId, status: 'dispatched' },
    orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
    take: COMMAND_SCAN_CAP,
  });
  // AG-001: the persisted projection is deliberately non-dispatchable (F0), so
  // a heartbeat re-delivery RE-SIGNS the command with a fresh single-use nonce
  // rather than replaying the stored signature. Same body, same task id, new
  // nonce: the agent's in-flight dedup still collapses the duplicate.
  const commands: any[] = [];
  const unissuable: Array<{ taskId: string; action: string; reason: string }> = [];
  // AG-022: the durable leases for exactly the rows this beat is about to hand
  // out. ONE batched query before the loop, never a query per row - and never a
  // probe that could fail closed into "no lease", because an unreadable lease
  // table must not become a green light to re-issue work.
  const suppressedByTask = new Map<string, UnresolvedAttemptReport>();
  const suppressed: UnresolvedAttemptReport[] = [];
  let leaseTableReadable = true;
  try {
    const leases = await openAttemptLeases(candidates.map((t: any) => String(t.id)));
    for (const [taskId, lease] of leases) {
      const report = describeLease({ ...lease, deviceId });
      suppressedByTask.set(taskId, report);
      suppressed.push(report);
    }
  } catch (e) {
    // Fail TOWARD safety and say so: if the attempt journal cannot be read we
    // cannot claim an outcome is resolved, so no row is re-issued this beat.
    // The alternative - treating an unreadable journal as "no open attempt" -
    // is the defect one level down, and it fails open on the exact input that
    // matters.
    leaseTableReadable = false;
    console.warn(`[inventory] command attempt journal unreadable for ${deviceId}: no dispatched task will be re-issued this beat (${String((e as any)?.message || e).slice(0, 160)})`);
  }
  let deviceTenantId: string | null = null;
  try {
    const dev: any = await prisma.device.findUnique({ where: { id: deviceId }, select: { tenantId: true } });
    deviceTenantId = dev?.tenantId ? String(dev.tenantId) : null;
  } catch { /* device unreadable: the envelope still binds the device id */ }
  for (const t of candidates) {
    // The window is a cap on DELIVERED commands, so stop signing once it is full and leave the
    // remainder for the next beat. Breaking here rather than after the loop is what makes the
    // cap a cap: without it the over-fetch would be a 25-command delivery.
    if (commands.length >= COMMAND_DELIVERY_WINDOW) break;
    // AG-022: do not re-issue a task whose previous attempt is still open. This
    // is the server half of the row; before it, EVERY `dispatched` row was
    // re-signed on EVERY beat, and the only thing that stopped a rebooted agent
    // from re-running a reboot/uninstall/package removal was the agent's own
    // in-memory `seenSet`, which dies with the process.
    //
    // A suppressed row does NOT consume a delivery slot - the whole point of
    // this change is that a held lease must not starve the work behind it, which
    // is the same defect COMMAND_DELIVERY_WINDOW exists to prevent.
    const held = leaseTableReadable ? suppressedByTask.get(String(t.id)) : undefined;
    if (held) {
      console.warn(
        `[inventory] task ${String(t.id)} (${String(t.action)}) not re-delivered: attempt ${held.attempt} is still open until ${held.expiresAt}`,
      );
      await appendAuditSafe({
        action: 'remediation.attempt_lease_held',
        targetType: 'remediation_task',
        targetId: String(t.id),
        deviceId,
        afterJson: { action: String(t.action), attempt: held.attempt, attemptState: held.state, leaseExpiresAt: held.expiresAt, issuedAt: held.issuedAt },
      });
      continue;
    }
    if (!leaseTableReadable) {
      // Bounded, and REPORTED: a beat that withheld work because it could not
      // read the journal must say so, for the same reason `unissuable` exists.
      if (suppressed.length < COMMAND_DELIVERY_WINDOW) {
        suppressed.push({ taskId: String(t.id), deviceId, action: String(t.action), attempt: 0, state: 'unknown', issuedAt: new Date().toISOString(), expiresAt: new Date().toISOString(), reason: 'attempt_journal_unreadable' });
      }
      console.warn(
        `[inventory] task ${String(t.id)} (${String(t.action)}) not re-delivered: the durable attempt journal could not be read, so no outcome can be shown to be resolved`,
      );
      continue;
    }
    const params = (() => { try { return typeof t.paramsJson === 'string' ? JSON.parse(t.paramsJson) : (t.paramsJson || {}); } catch { return t.paramsJson || {}; } })();
    try {
      const issued = await issueCommandEnvelope({
        persistence: 'delivery',
        taskId: String(t.id),
        deviceId,
        tenantId: t.tenantId ? String(t.tenantId) : deviceTenantId,
        action: String(t.action),
        // AG-002: a heartbeat re-delivery re-signs the SAME task, so the signed
        // dry-run field is carried from the row rather than defaulted. A
        // re-delivery must never upgrade a simulation into real work.
        dryRun: !!t.dryRun,
        params,
        artifacts: deriveCommandArtifacts(params, { keyId: serverKeyId() }),
      });
      commands.push(issued.envelope);
    } catch (e) {
      // Never hand out an unsigned command: an unissuable row is skipped, never
      // downgraded to the legacy short-hash shape. That part was always right.
      //
      // What was missing is that the refusal was INVISIBLE - a bare `catch {}` with a comment, no
      // log, no audit, no count. A task that can never be signed then sat in the queue in silence
      // forever, and a failure that hit EVERY row (a signing-key problem, a locked database) turned
      // the whole heartbeat into a 200 carrying an empty command list: byte-identical to a device
      // with no work, which is the most expensive kind of absence to debug. So the decline is now
      // stated four ways - counted, named, logged, audited - because a refusal nobody can observe is
      // not a safety property, it is a hope.
      const reason = String((e as any)?.message || e).slice(0, 200);
      if (unissuable.length < COMMAND_DELIVERY_WINDOW) {
        unissuable.push({ taskId: String(t.id), action: String(t.action), reason });
      }
      console.warn(
        `[inventory] task ${String(t.id)} (${String(t.action)}) could not be signed and was not delivered: ${reason}`,
      );
      // appendAuditSafe, NOT appendAudit: this is bookkeeping about a row that already failed, and
      // letting the audit write fail the heartbeat would convert a stuck task into an outage and
      // hide the original problem behind a 503.
      await appendAuditSafe({
        action: 'remediation.dispatch_unissuable',
        targetType: 'remediation_task',
        targetId: String(t.id),
        deviceId,
        afterJson: { action: String(t.action), reason, window: COMMAND_DELIVERY_WINDOW },
      });
    }
  }
  let scanMarked = false;
  // Only 'requested' scans are delivered; 'running' means the agent is already
  // scanning (a full trivy pass takes minutes — re-delivering every 30s was a
  // duplicate-command storm). 'running' older than 30min = agent died mid-scan,
  // re-arm it once.
  const staleBefore = new Date(Date.now() - 30 * 60 * 1000);
  const scanReqs = await prisma.scan.findMany({
    where: { deviceId, OR: [{ status: 'requested' }, { status: 'running', startedAt: { lt: staleBefore } }] },
    // Same window argument as the task query above, with the same tie-break. The FIFO key is
    // `startedAt`, NOT `createdAt`: the Scan model has no createdAt column, and asking Prisma
    // to order by one is a RUNTIME error - `Unknown argument 'createdAt'` - which withDbWrite
    // converts into a 503 DB_UNAVAILABLE. So a device with queued scans had a failing heartbeat
    // whose real cause appeared nowhere in the response. `startedAt` is the correct key anyway
    // (it defaults to now(), and the route deliberately does not rewrite it on delivery), and
    // (deviceId, startedAt) is already an index on this model.
    orderBy: [{ startedAt: 'asc' }, { id: 'asc' }],
    take: 3,
  });
    for (const sc of scanReqs) {
      // AG-001: run_scan is signed like every other action - no unsigned scan
      // exception. The old hardcoded 'ed25519:scan' placeholder and the
      // sha256:<16hex> short hash are both gone.
      const params = { full: true };
      try {
        const issued = await issueCommandEnvelope({
          persistence: 'delivery',
          taskId: String(sc.id),
          deviceId,
          tenantId: deviceTenantId,
          action: 'run_scan',
          // AG-002: explicit signed field. A scan is always issued as real work;
          // the value is stated rather than inherited so the dry-run invariant is
          // visible at every producer.
          dryRun: false,
          params,
        });
        commands.push(issued.envelope);
      } catch { /* unissuable scan row stays queued for the next beat */ }
      // Do NOT rewrite startedAt here (field-test round 3): overwriting it at
      // delivery destroyed the request timestamp and made started/finished
      // identical. The row keeps its request time; delivery is audited instead.
      const reArm = sc.status === 'running';
      if (!reArm) await prisma.scan.update({ where: { id: sc.id }, data: { status: 'running' } });
      await appendAuditSafe({ action: 'scan.delivered', targetType: 'scan', targetId: sc.id, afterJson: { deviceId, requestedAt: sc.startedAt, reArm } });
      scanMarked = true;
    }
    // Posture workflow commands (Scan pattern): on-demand audit requests +
    // approved posture remediations. Deliberately NOT RemediationTasks -
    // posture is its own lifecycle (posture module owns it).
    try {
      const pm = await import('../posture/routes.js');
      const auditReqs = await pm.collectPostureCommands(deviceId);
      commands.push(...auditReqs.commands);
      const remCmds = await pm.collectPostureRemediationCommands(deviceId);
      commands.push(...remCmds.commands);
    } catch {}
    return {
      commands,
      scanMarked,
      unissuable,
      // AG-022: bounded to the delivery window, and returned even when a lease
      // is held for a row that was never examined (the cap case) so that "no
      // commands because nothing to do" and "no commands because four
      // executions are unresolved" are different answers.
      suppressed,
      // Reaching the cap with the window still unfilled means rows beyond it exist and were NOT
      // looked at. That is a fact about the queue, so it is returned rather than left to be
      // inferred: a caller that sees `unissuableTruncated` knows an empty command list is bounded
      // by the scan and not by the work available.
      unissuableTruncated: candidates.length >= COMMAND_SCAN_CAP && commands.length < COMMAND_DELIVERY_WINDOW,
    };
}

deviceManagementRouter.post('/:id/heartbeat', asyncHandler(async (req, res) => {
  // Socket-drop hook: the long-poll heartbeat keeps a TCP connection open up
  // to 25s. If it closes BEFORE the server responds, the agent crashed or
  // lost connectivity — flip to offline instantly (sub-second), no waiting
  // for the 90s silence window. `closed` is only set on abnormal termination.
  let closed = false;
  const onClose = () => { closed = true; markOfflineNow(req.params.id); };
  req.on('close', onClose);
    try {
      // P1 Task 8: a heartbeat is a write (lastSeen, posture facts, disk, agent
      // version) so it uses the fail-closed boundary. The memory arm answered
      // 200 with a `commands: []` collected from the in-memory store, so a
      // database outage read as "this host has nothing to do" rather than "this
      // platform cannot tell you what to do".
      const result = await withDbWrite(async () => {
      const dev: any = await prisma.device.findUnique({ where: { id: req.params.id }, include: { agent: true } });
      if (!dev) return null;
      // P2: liveness only for KNOWN devices (registry is capped + swept, and
      // unknown ids must not populate it) — the old top-of-handler markAlive
      // ran before this existence check.
      markAlive(req.params.id);
    // Posture tool facts (heartbeat): the agent reports which auditor build
    // it last ran (postureTool/postureToolVersion) plus when
    // (postureLastAuditAt). Tool/version persist on every report; postureAt
    // only advances on a valid recent timestamp NEWER than the stored value
    // - heartbeat must never regress the ingest-stamped postureAt.
    let posturePatch: Record<string, unknown> = {};
    try {
      const pTool = String((req.body as any)?.postureTool || '').trim().slice(0, 64);
      const pToolVer = String((req.body as any)?.postureToolVersion || '').trim().slice(0, 64);
      const patch: Record<string, unknown> = {};
      if (pTool) patch.postureTool = pTool;
      if (pToolVer) patch.postureToolVersion = pToolVer;
      const rawAuditAt = (req.body as any)?.postureLastAuditAt;
      if (typeof rawAuditAt === 'string' && rawAuditAt.trim()) {
        const t = Date.parse(rawAuditAt.trim());
        const nowMs = Date.now();
        if (Number.isFinite(t) && t <= nowMs + 5 * 60 * 1000 && nowMs - t <= 48 * 3600 * 1000) {
          const stored = dev.postureAt ? new Date(dev.postureAt).getTime() : NaN;
          if (!Number.isFinite(stored) || t > stored) patch.postureAt = new Date(t);
        }
      }
      posturePatch = patch;
    } catch {}
    await prisma.device.update({ where: { id: req.params.id }, data: { lastSeen: new Date(), ...posturePatch } });
    // Agent version tracking: the agent stamps its build version (ldflags or
    // sha-derived) into the heartbeat; the DB keeps it current so the fleet
    // list reflects self-updates instead of the enroll-time default forever.
    const reportedVersion = String(req.body?.agentVersion || req.headers['x-vmr-agent-version'] || '').trim().slice(0, 32);
    // Disk telemetry (field-test round 3): agent reports free MB of its
    // system volume; server stamps the arrival time (trust boundary) and the
    // schedule precheck prefers this over the optimistic default. Written with
    // the same stringified-JSON convention as managersJson.
    let diskJsonPatch: Record<string, unknown> = {};
    const diskMb = Number((req.body as any)?.disk?.freeMb ?? (req.body as any)?.diskFreeMb);
    if (Number.isFinite(diskMb) && diskMb >= 0) {
      diskJsonPatch = { diskJson: (isSqliteUrl() ? JSON.stringify({ freeMb: Math.round(diskMb), at: new Date().toISOString() }) : { freeMb: Math.round(diskMb), at: new Date().toISOString() }) as any };
    }
    if (dev.agent) {
      await prisma.agent.update({
        where: { id: dev.agent.id },
        // Sweep racing the response can have flipped status to offline while
        // the request ran; always restore active — the beat IS liveness proof.
        data: { lastHeartbeat: new Date(), status: 'active', ...diskJsonPatch, ...(reportedVersion && reportedVersion !== dev.agent.version ? { version: reportedVersion } : {}) },
      });
    } else {
      // Heartbeat from a device with no Agent row (e.g. created via dashboard) — upsert one
      // so online/offline (computed from Agent.lastHeartbeat) reflects reality.
      await prisma.agent.create({ data: { deviceId: dev.id, version: reportedVersion || '0.1.0', status: 'active', ipAddress: req.ip || null } });
    }
    // Provision-failure alerting (v1): the agent reports each manager-provision
    // outcome in `provision: {kind, ok, error?}`. Keep a per-device+kind
    // consecutive-failure streak on Agent; fire manager.provision_failed once
    // at the threshold, manager.provision_recovered on the next success.
    // Malformed blocks are ignored (heartbeat stays 200). DB path only.
    try {
      const prov = parseProvisionBlock((req.body as any)?.provision);
      if (prov) {
        // dev.agent is current for streak fields (the beat update above only
        // touches lastHeartbeat/status/version); re-fetch only for dashboard-
        // created devices whose Agent row was just upserted.
        const fresh: any = dev.agent ?? await prisma.agent.findUnique({ where: { deviceId: req.params.id } });
        if (fresh) {
          const prev = { count: fresh.provisionFailCount || 0, kind: fresh.lastProvisionFailKind || null };
          const next = evaluateProvisionStreak(prev, prov);
          if (next.count !== prev.count || (next.kind || null) !== (prev.kind || null)) {
            await prisma.agent.update({ where: { id: fresh.id }, data: {
              provisionFailCount: next.count,
              lastProvisionFailKind: next.count > 0 ? next.kind : null,
              lastProvisionFailureAt: next.count > 0 ? new Date() : null,
            } });
          }
          const base = { deviceId: dev.id, hostname: dev.hostname, kind: next.kind || prov.kind, consecutiveFailures: next.count, at: new Date().toISOString() };
          if (next.fireFailed) {
            const payload = { ...base, lastError: prov.error };
            try { const m: any = await import('../audit/routes.js'); if (m.appendAudit) await m.appendAudit({ action: 'manager.provision_failed', targetType: 'device', targetId: dev.id, afterJson: payload }); } catch {}
            try { const d: any = await import('../integration/dispatcher.js'); if (d.dispatch) await d.dispatch('manager.provision_failed', payload); } catch {}
          } else if (next.fireRecovered) {
            try { const m: any = await import('../audit/routes.js'); if (m.appendAudit) await m.appendAudit({ action: 'manager.provision_recovered', targetType: 'device', targetId: dev.id, afterJson: base }); } catch {}
            try { const d: any = await import('../integration/dispatcher.js'); if (d.dispatch) await d.dispatch('manager.provision_recovered', base); } catch {}
          }
        }
      }
    } catch (e) { console.warn('[inventory] provision streak update failed', String((e as any)?.message || e).slice(0, 150)); }
    let { commands, unissuable, unissuableTruncated, suppressed } = await collectCommands(req.params.id);
    // Agent self-update: if the agent reports a binary sha256 that differs
    // from the dist artifact for its OS/arch, push a signed self_update
    // command (cooldown-guarded). Runs inside the DB path only.
    const reportedSha = String(req.body?.agentSha256 || '').trim() || null;
    const su = await maybeSelfUpdateCommand(dev, reportedSha);
    const suCmd = su.command;
    if (suCmd) {
      commands = [...commands, suCmd];
    }
    // Long-poll: agent passes ?wait=<ms> - hold until a command is pushed (sub-second dispatch) or timeout
    const waitMs = parseInt(req.query.wait as string, 10) || 0;
    if (waitMs > 0 && commands.length === 0) {
      const pushed = await waitForCommands(req.params.id, Math.min(waitMs, 25000));
      if (pushed) commands = pushed;
      // Re-check once after the timeout. The skips are re-collected rather than kept from the first
      // call, because this is a SECOND look at the queue and the second look is the one the
      // response describes - carrying the first call's skips would report a queue state that has
      // already been re-examined.
      else ({ commands, unissuable, unissuableTruncated, suppressed } = await collectCommands(req.params.id));
    }
    // The skips travel WITH the response, not just into the server log. A heartbeat that delivers
    // nothing because nothing could be signed and one that delivers nothing because there was no
    // work are the same 200 with the same empty `commands` array; this field is what tells them
    // apart, from the wire rather than from whoever happens to be reading the log. The agent
    // ignores unknown response fields, so adding it costs the fleet nothing.
    //
    // AG-022: `suppressed` is the third member of that family - the rows the
    // platform is deliberately NOT re-issuing because a durable attempt for them
    // is still open. It is the same 200 and the same empty `commands` array, and
    // it is the state an operator most needs to be able to see.
    return { status: 'ok', commands, serverTime: new Date().toISOString(), source: 'db', longPoll: waitMs > 0, serverUrls: lanServerUrls(), serverPublicKey: serverPublicKeyB64(), unissuable, unissuableTruncated, suppressed, selfUpdate: su.status };
  }, async () => {
    // Demo mode ONLY (no DATABASE_URL).
    await ensureFallbackSeeded();
    const dev = devices.find(d => d.id === req.params.id);
    if (!dev) return null;
    markAlive(req.params.id); // fallback known-device contact = liveness proof
    dev.lastSeen = new Date().toISOString();
    try {
      const pTool = String((req.body as any)?.postureTool || '').trim().slice(0, 64);
      const pToolVer = String((req.body as any)?.postureToolVersion || '').trim().slice(0, 64);
      if (pTool) (dev as any).postureTool = pTool;
      if (pToolVer) (dev as any).postureToolVersion = pToolVer;
      const rawAuditAt = (req.body as any)?.postureLastAuditAt;
      if (typeof rawAuditAt === 'string' && rawAuditAt.trim()) {
        const t = Date.parse(rawAuditAt.trim());
        const nowMs = Date.now();
        if (Number.isFinite(t) && t <= nowMs + 5 * 60 * 1000 && nowMs - t <= 48 * 3600 * 1000) {
          const stored = (dev as any).postureAt ? new Date((dev as any).postureAt).getTime() : NaN;
          if (!Number.isFinite(stored) || t > stored) (dev as any).postureAt = new Date(t).toISOString();
        }
      }
    } catch {}
    const commands: any[] = [];
    // DB-unavailable fallback: AG-001 removed the legacy
    // `{id, action, params, payloadHash, signature}` command shape entirely -
    // the agent's decoder now rejects anything that is not a canonical signed
    // CommandEnvelopeV1. Emitting that shape here would hand the agent a command
    // it is built to refuse, so the fallback ships NO commands at all: a
    // degraded database must not become a way to deliver unsigned work. The
    // task simply stays `dispatched` and is re-signed on the next healthy
    // heartbeat, which is the only path that can produce a real envelope.
    try {
      const remMod: any = await import('../remediation/routes.js');
      const tasks: any[] = (remMod as any).remediationRouter?.memoryTasks || [];
      const pending = tasks.filter((t: any) => t.deviceId === req.params.id && t.status === 'dispatched').slice(0, 5);
      if (pending.length > 0) {
        warn('agent heartbeat DB-unavailable command withholding', new Error(`${pending.length} dispatched task(s) withheld until a signed envelope can be issued`), 200);
      }
    } catch {}
    return { status: 'ok', commands, serverTime: new Date().toISOString(), source: 'fallback', serverUrls: lanServerUrls(), serverPublicKey: serverPublicKeyB64() };
  });
  req.removeListener('close', onClose);
  if (!result) return res.status(404).json({ error: 'Device not found' });
  // Normal completion: if the socket dropped mid-handler the offline hook
  // already fired; do not let the final write resurrect a dead connection.
  if (closed) return;
  res.json(result);
  } catch (e: any) {
    req.removeListener('close', onClose);
    throw e;
  }
}));

const createDeviceSchema = z.object({
  hostname: z.string().optional(),
  os: z.string().optional(),
  osVersion: z.string().optional(),
  arch: z.string().optional(),
  criticality: z.number().min(1).max(4).optional(),
  group: z.string().optional(),
  ipAddress: z.string().optional(),
  // P1 Task 6: an explicit target tenant is an AUTHORIZED SUPERADMIN decision
  // only. It is read from the body (not a query/header) so the create request
  // states the identity it is creating the device in, and a non-platform caller
  // naming another tenant is refused rather than silently overridden.
  tenantId: z.string().min(1).max(128).optional(),
});

/**
 * The one target-tenant decision for POST /devices (P1 Task 6).
 *
 * Returns either the tenant id the new device must carry, or a refusal to
 * answer. The rule is deliberately narrow:
 *
 *  - An unresolvable caller scope is UNRESOLVED, and unresolved never means
 *    "put it in the default tenant". Before this, the route hardcoded
 *    `findFirst({name:'default'})` with a `'t_default'` fallback, so a tenant-B
 *    operator creating a host produced a device row invisible to B and visible
 *    to default-tenant operators.
 *  - Naming a target tenant requires an explicit PLATFORM scope (SuperAdmin via
 *    allowPlatform), never merely "not unresolved" - a TenantAdmin must not be
 *    able to place a host in another tenant by putting an id in the body.
 *  - The named tenant must resolve. An unknown id is 404, not a silent default.
 */
type CreateDeviceTenantDecision =
  | { kind: 'ok'; tenantId: string }
  | { kind: 'refused'; status: number; body: any; scope?: any };

async function resolveCreateDeviceTenant(
  req: any,
  requested: string | undefined,
): Promise<CreateDeviceTenantDecision> {
  const named = String(requested || '').trim();
  // Demo mode: with no DATABASE_URL there is no tenant table at all (see
  // withDbWrite), so there is no identity to resolve and none to name. The
  // fallback store keeps its historical literal stamp; a named target is
  // refused rather than silently ignored, because ignoring it would let a
  // caller believe a host landed somewhere it did not.
  if (!process.env.DATABASE_URL) {
    if (named) return { kind: 'refused', status: 400, body: { error: 'tenantId cannot be honoured with no configured database (demo mode)', code: 'VALIDATION' } };
    return { kind: 'ok', tenantId: 't_default' };
  }
  const { resolveTenantScope } = await import('../../lib/tenant.js');
  const scope = await resolveTenantScope(req, { allowPlatform: true });
  if (scope.kind === 'unresolved') {
    return { kind: 'refused', status: 503, body: null, scope };
  }
  if (!named) {
    if (scope.kind !== 'tenant') {
      // A platform-scoped SuperAdmin with no target named has no honest answer:
      // the default tenant is not "the" tenant. 400 says exactly that.
      return {
        kind: 'refused',
        status: 400,
        body: { error: 'tenantId is required when the request has no resolvable tenant of its own', code: 'VALIDATION' },
      };
    }
    return { kind: 'ok', tenantId: scope.tenantId };
  }
  if (scope.kind !== 'platform') {
    return {
      kind: 'refused',
      status: 403,
      body: { error: 'Only a SuperAdmin platform request may create a device in a named tenant', code: 'FORBIDDEN' },
    };
  }
  const target: any = await prisma.tenant.findFirst({ where: { OR: [{ id: named }, { name: named }] }, select: { id: true } });
  if (!target) return { kind: 'refused', status: 404, body: { error: 'Target tenant not found', code: 'NOT_FOUND' } };
  return { kind: 'ok', tenantId: String(target.id) };
}

deviceManagementRouter.post('/', asyncHandler(async (req, res) => {
  const parsed = createDeviceSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues.map((i: any) => `${i.path.join('.')}: ${i.message}`).join('; ') });
  // P1 Task 6: the caller's scope is resolved BEFORE any write, and a
  // non-platform caller with an unresolved scope is refused instead of having
  // its host filed under the platform default tenant.
  const target = await resolveCreateDeviceTenant(req, parsed.data.tenantId);
  if (target.kind === 'refused') {
    if (target.body) return res.status(target.status).json(target.body);
    const { unresolvedScopeResponse } = await import('../../lib/tenant.js');
    return unresolvedScopeResponse((target as any).scope, res);
  }
  const tenantId = target.tenantId;
  const deviceData = {
    tenantId,
    hostname: parsed.data.hostname || `host-${Math.random().toString(36).slice(2,6)}`,
    os: parsed.data.os || 'Windows',
    osVersion: parsed.data.osVersion || '10.0',
    arch: parsed.data.arch || 'x64',
    criticality: parsed.data.criticality || 2,
    group: parsed.data.group || 'default',
    // certFingerprint stays null until real X.509 enrollment (POST /auth/enroll).
    // A fabricated fingerprint would make the mTLS middleware permanently reject
    // agent heartbeats for this device (fail-closed check requires a matching header).
  };
  const data = await withDbWrite(async () => {
    // P1 Task 6: the device, its optional Agent row, and the `device.created`
    // audit are ONE transaction. Before, a failed audit left a host that existed
    // with no record of who put it in the fleet, and a partially-written device
    // (row committed, agent lost) looked enrolled-but-absent forever. An audit
    // failure now rolls the whole identity back instead of half-committing it.
    return prisma.$transaction(async (tx: any) => {
      const dev = await tx.device.create({ data: deviceData });
      const hostId = deriveHostId(dev.hostname, dev.id);
      await tx.device.update({ where: { id: dev.id }, data: { hostId } });
      dev.hostId = hostId;
      if (parsed.data.ipAddress) {
        await tx.agent.create({ data: { deviceId: dev.id, version: '0.1.0', status: 'active', ipAddress: parsed.data.ipAddress } });
      }
      const { appendAuditDurable } = await import('../audit/routes.js');
      await appendAuditDurable(tx, {
        action: 'device.created',
        targetType: 'device',
        targetId: dev.id,
        // Convention shared with device.enrolled: no tenantId, so the chain row
        // is stamped like every other writer; the REAL device tenant is carried
        // as forensics in afterJson and on the device row itself.
        afterJson: {
          hostname: dev.hostname, hostId, os: dev.os, osVersion: dev.osVersion, arch: dev.arch,
          criticality: dev.criticality, group: dev.group, deviceTenant: tenantId,
          ...(parsed.data.ipAddress ? { ipAddress: parsed.data.ipAddress } : {}),
          via: 'api', credential: 'jwt',
        },
      });
      return { device: dev, source: 'db' };
    }, { timeout: 15000 });
  }, async () => {
    const id = 'dev_' + Math.random().toString(36).slice(2, 8);
    // Fallback store picks only known fields - never ...req.body
    const dev: any = {
      id,
      // The DB-unavailable fallback must attribute the host to the SAME tenant
      // the database path would have. Hardcoding 't_default' here is the same
      // mis-attribution the primary path just fixed, in the degraded branch.
      tenantId,
      lastSeen: new Date().toISOString(),
      hostname: parsed.data.hostname || `host-${id.slice(4, 8)}`,
      hostId: deriveHostId(parsed.data.hostname || `host-${id.slice(4, 8)}`, id),
      os: parsed.data.os || 'Windows',
      osVersion: parsed.data.osVersion || '10.0',
      arch: parsed.data.arch || 'x64',
      criticality: parsed.data.criticality || 2,
      group: parsed.data.group || 'default',
    };
    if (parsed.data.ipAddress) dev.ipAddress = parsed.data.ipAddress;
    devices.push(dev);
    // Cap the fallback store (oldest dropped) - bounded memory during DB outage
    capArray(devices);
    await auditDevice('device.created', dev.id, { ...dev, deviceTenant: tenantId });
    return { device: dev, source: 'fallback' };
  });
  res.status(201).json(data);
}));

// PUT /devices/:id — rename/group/criticality update (zod-validated, audited via device.updated).
const updateDeviceSchema = z.object({
  hostname: z.string().min(1).max(256).optional(),
  os: z.string().min(1).max(128).optional(),
  osVersion: z.string().min(1).max(128).optional(),
  arch: z.string().min(1).max(32).optional(),
  group: z.string().min(1).max(128).optional(),
  criticality: z.number().int().min(1).max(4).optional(),
  owner: z.string().trim().min(1).max(120).nullable().optional(),
  environment: z.string().trim().toLowerCase().regex(/^[a-z0-9][a-z0-9._-]{0,31}$/).nullable().optional(),
  internetFacing: z.boolean().nullable().optional(),
}).strict();

deviceManagementRouter.put('/:id', asyncHandler(async (req, res) => {
  const parsed = updateDeviceSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues.map((i: any) => `${i.path.join('.')}: ${i.message}`).join('; ') });
  if (Object.keys(parsed.data).length === 0) return res.status(400).json({ error: 'no updatable fields provided (hostname, os, osVersion, arch, group, criticality, owner, environment, internetFacing)' });
  const result = await withDurableWrite<any>(async (tx: any) => {
    const dev: any = await tx.device.findUnique({ where: { id: req.params.id } });
    if (!dev) return null;
    {
      const { currentTenantId } = await import('../../lib/tenant.js');
      const tid = await currentTenantId(req);
      if (tid && String(dev.tenantId) !== String(tid)) return null; // tenant guard (TN2)
    }
    const before = { hostname: dev.hostname, os: dev.os, osVersion: dev.osVersion, arch: dev.arch, group: dev.group, criticality: dev.criticality, owner: dev.owner ?? null, environment: dev.environment ?? null, internetFacing: dev.internetFacing ?? null };
    const updated = await tx.device.update({ where: { id: req.params.id }, data: { ...parsed.data, lastSeen: new Date() } });
    return { device: { ...updated, ...deviceRiskContextPayload(updated) }, source: 'db', before, after: parsed.data };
  }, (_tx: any, value: any) => {
    // P1 Task 8: the rename/regroup and its `device.updated` event are one
    // transaction. A device that exists under a new identity with no record of
    // who renamed it is the same unbacked claim the POST /devices path was fixed
    // for in Task 6.
    if (!value?.device) return null;
    return { action: 'device.updated', targetType: 'device', targetId: value.device.id, beforeJson: value.before, afterJson: value.after };
  }, async () => {
    // Demo mode ONLY (no DATABASE_URL).
    await ensureFallbackSeeded();
    const dev = devices.find((d: any) => d.id === req.params.id);
    if (!dev) return null;
    const before = { hostname: dev.hostname, os: dev.os, osVersion: dev.osVersion, arch: dev.arch, group: dev.group, criticality: dev.criticality, owner: dev.owner ?? null, environment: dev.environment ?? null, internetFacing: dev.internetFacing ?? null };
    Object.assign(dev, parsed.data, { lastSeen: new Date().toISOString() });
    await auditDevice('device.updated', dev.id, { before, after: parsed.data });
    return { device: { ...dev, ...deviceRiskContextPayload(dev) }, source: 'memory', before, after: parsed.data };
  }, { op: 'inventory:update-device' });
  if (!result) return res.status(404).json({ error: 'Device not found' });
  const riskContextChanged = result.before?.criticality !== result.device?.criticality
    || result.before?.internetFacing !== result.device?.internetFacing;
  if (result.source === 'db' && riskContextChanged && isRiskModelV2Enabled()) {
    try {
      result.riskRecompute = await recomputeDeviceRisks(String(result.device.id), { device: result.device });
    } catch (e) {
      result.riskRecompute = { status: 'failed', error: String((e as Error)?.message || e).slice(0, 200) };
    }
  }
  res.json(result);
}));



// DELETE /devices/:id — remove a device.
// - Agent ONLINE (heartbeat < 5 min): dispatches a signed `uninstall_agent` command
//   (instant via long-poll push + persisted as a dispatched task). The device row is
//   removed when the agent reports uninstall success (see POST /remediations/:id/result).
//   Returns 202 { status: 'uninstall_pending' }.
// - Agent OFFLINE or never enrolled: deletes the device immediately — Prisma cascade
//   removes agent/software/findings/scans/tasks. Returns 200 { status: 'deleted' }.
// - ?force=true: delete immediately even when the agent looks online (dead agent that
//   never confirms; a returning agent re-enrolls as a new device).
// Auth: main.ts write-chain (JWT + SuperAdmin/Analyst/Operator).
deviceManagementRouter.delete('/:id', asyncHandler(async (req, res) => {
  const deviceId = req.params.id;
  const force = req.query.force === 'true';
  const actor = (req as any).user?.email || (req as any).user?.sub || 'operator';
  // withDbWrite throws (never falls back). This local catch maps that throw to a
  // typed response; the async boundary registered below is the backstop for
  // anything a future edit leaves uncaught here.
  let data: { http: number; body: any } | null;
  try {
    data = await withDbWrite(async (): Promise<{ http: number; body: any } | null> => {
    const dev: any = await prisma.device.findUnique({ where: { id: deviceId }, include: { agent: true } });
    if (!dev) return null;
    {
      const { currentTenantId } = await import('../../lib/tenant.js');
      const tid = await currentTenantId(req);
      if (tid && String(dev.tenantId) !== String(tid)) return { http: 404, body: { error: 'Device not found', code: 'NOT_FOUND' } }; // tenant guard (TN2)
    }
    const findingsRemoved = await prisma.finding.count({ where: { deviceId } });
    const online = isAgentOnline(dev.agent?.lastHeartbeat);
    if (!force && online) {
      // AG-001: the uninstall command goes out through the ONE canonical
      // producer (issueCommandEnvelope -> command-store), exactly like every
      // other command. The removed legacy shape `{id, action, params,
      // payloadHash, signature}` with a 16-hex short hash is REFUSED by the Go
      // agent's decoder ("unsupported field \"id\""), so emitting it made the
      // whole feature dead: the route answered 202 uninstall_pending, the
      // agent silently dropped the command, and no device was ever removed.
      //
      // `persistence: 'task-attempt'` is what makes the removal REACHABLE: it
      // reserves a single-use nonce, records a ready attempt row, and CASes
      // the task to `dispatched`. Without that recorded nonce the device's
      // result is refused by acceptCommandResult (COMMAND_RESULT_UNKNOWN_NONCE)
      // and the deviceProven-gated cascade in the result route can never run.
      const params = { reason: `device ${dev.hostname} deleted by ${actor}` };
      const task: any = await prisma.remediationTask.create({
        data: {
          tenantId: dev.tenantId,
          deviceId,
          action: 'uninstall_agent',
          paramsJson: (isSqliteUrl() ? JSON.stringify(params) : params) as any,
          // Every writer stamps the index columns (AGENTS.md round-6). This one
          // did not, which the file-level tripwire could not see because
          // `taskIndexFields` appears elsewhere in this file. For today's params
          // — a `reason` string, no cve and no pkg — the derived values are both
          // null, so this spread changes no row; it makes the invariant hold, so
          // a future edit that puts a CVE in these params cannot skip the stamp.
          ...taskIndexFields(params),
          // Provisionally populated; the canonical envelope's own hash/signature
          // overwrite both below. They are required NOT NULL by the row.
          payloadHash: 'pending',
          signature: 'pending',
          status: 'pending_approval',
        } as any,
      });
      let issued: Awaited<ReturnType<typeof issueCommandEnvelope>>;
      try {
        issued = await issueCommandEnvelope({
          persistence: 'task-attempt',
          taskId: String(task.id),
          deviceId,
          tenantId: dev.tenantId ? String(dev.tenantId) : null,
          action: 'uninstall_agent',
          dryRun: false,
          params,
          artifacts: [],
        });
      } catch (e: any) {
        // No envelope, no promise: never leave a task claiming to be dispatched
        // that no agent can ever be handed. Roll the row back and say so.
        try { await prisma.remediationTask.delete({ where: { id: task.id } }); } catch {}
        await auditDevice('device.uninstall_dispatch_failed', deviceId, { hostname: dev.hostname, taskId: task.id, actor, error: String((e as any)?.message || e).slice(0, 200) });
        return { http: 503, body: { error: 'Could not issue a signed uninstall command; the device was NOT removed - retry the request', code: 'UNINSTALL_DISPATCH_FAILED', deviceId } };
      }
      // Stamp the real canonical hash/signature onto the row the audit trail,
      // the console, and the result route read.
      await prisma.remediationTask.update({
        where: { id: task.id },
        data: { payloadHash: issued.envelope.payloadHash, signature: issued.envelope.signature } as any,
      });
      pushCommands(deviceId, [issued.envelope]);
      await auditDevice('device.uninstall_dispatched', deviceId, { hostname: dev.hostname, taskId: task.id, actor, findingsPending: findingsRemoved });
      return { http: 202, body: { status: 'uninstall_pending', deviceId, hostname: dev.hostname, taskId: task.id, findingsPending: findingsRemoved, source: 'db' } };
    }
    await prisma.device.delete({ where: { id: deviceId } }); // cascades agent/software/findings/scans/tasks
    // Revoke the device certificate so a returning agent with the old identity
    // cannot re-authenticate (fingerprint + serial land on the CRL).
    // A revocation that cannot be durably written is a revocation that did not
    // happen: the row is already gone, so a returning agent holding the old
    // certificate would keep authenticating for the CRL_TTL window. Report it
    // instead of swallowing it - the delete itself still stands, and the
    // operator is told the certificate is still live.
    const revocationErrors: string[] = [];
    for (const serial of [dev.certFingerprint, dev.agent?.certSerial].filter((s): s is string => !!s)) {
      try { revokeDeviceCert(serial); } catch (e: any) { revocationErrors.push(String((e as any)?.message || e).slice(0, 120)); }
    }
    await auditDevice('device.deleted', deviceId, { hostname: dev.hostname, actor, forced: force, wasOnline: online, findingsRemoved, revocationErrors });
    if (revocationErrors.length > 0) {
      return {
        http: 200,
        body: {
          status: 'deleted', deviceId, hostname: dev.hostname, forced: force, findingsRemoved, source: 'db',
          // The row is gone, but the certificate was NOT durably revoked: an
          // agent presenting it must be treated as compromised.
          certificateRevoked: false,
          revocationError: 'the device certificate revocation could not be written durably; treat that certificate as still valid until the CRL is repaired',
        },
      };
    }
    return { http: 200, body: { status: 'deleted', deviceId, hostname: dev.hostname, forced: force, findingsRemoved, source: 'db', certificateRevoked: true } };
  }, async (): Promise<{ http: number; body: any } | null> => {
    await ensureFallbackSeeded();
    const dev = devices.find(d => d.id === deviceId);
    if (!dev) return null;
    const online = isAgentOnline(dev.lastHeartbeat);
    if (!force && online) {
      try {
        const remMod: any = await import('../remediation/routes.js');
        (remMod.remediationRouter as any).memoryTasks = (remMod.remediationRouter as any).memoryTasks || [];
        const params = { reason: `device ${dev.hostname} deleted by ${actor}` };
        // AG-001: the fallback cannot record a command-store attempt (the store
        // is the database), but it CAN still mint a genuinely signed canonical
        // envelope - the legacy `{id, ...}` short-hash shape it used to push is
        // refused outright by the agent's decoder, so a degraded database used
        // to turn an operator's delete into a silently dropped command. A real
        // envelope at least reaches the agent.
        //
        // What the fallback CANNOT do is prove the device's answer: without the
        // recorded nonce row `acceptCommandResult` refuses the result
        // (COMMAND_RESULT_UNKNOWN_NONCE) and the deviceProven-gated cascade is
        // unreachable, so the row is removed on the next healthy pass or an
        // explicit force delete, never on an unproven claim. The response says
        // exactly that instead of implying a verified removal is in flight.
        const envelope = signCommandEnvelope({
          version: 1 as const,
          taskId: 't_' + Math.random().toString(36).slice(2, 10),
          deviceId,
          tenantId: 't_default',
          action: 'uninstall_agent',
          params,
          dryRun: false,
          nonce: crypto.randomBytes(32).toString('base64url'),
          issuedAt: new Date().toISOString(),
          expiresAt: new Date(Date.now() + 300_000).toISOString(),
          artifacts: [],
        });
        const task = { id: envelope.taskId, tenantId: 't_default', deviceId, action: 'uninstall_agent', paramsJson: params, payloadHash: envelope.payloadHash, signature: envelope.signature, status: 'dispatched', createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() };
        (remMod.remediationRouter as any).memoryTasks.push(task);
        // Cap the shared fallback store (oldest dropped) — bounded memory during DB outage
        capArray((remMod.remediationRouter as any).memoryTasks);
        pushCommands(deviceId, [envelope]);
        await auditDevice('device.uninstall_dispatched', deviceId, { hostname: dev.hostname, taskId: task.id, actor, verifiedRemoval: false, reason: 'database-unavailable' });
        return { http: 202, body: { status: 'uninstall_pending', deviceId, hostname: dev.hostname, taskId: task.id, source: 'fallback', removalProof: 'unavailable-while-database-is-down' } };
      } catch {}
    }
    const r = await deleteFallbackDevice(deviceId);
    if (!r.deleted) return null;
    await auditDevice('device.deleted', deviceId, { hostname: dev.hostname, actor, forced: force });
    return { http: 200, body: { status: 'deleted', deviceId, hostname: dev.hostname, forced: force, source: 'fallback' } };
    });
  } catch (e: any) {
    // withDbWrite's only throw is DB_UNAVAILABLE (transient outage): 503 so
    // callers retry. Anything unexpected is 500. Nothing escapes as an
    // unhandled rejection and nothing falls back to a memory-store 404.
    if (e?.code === 'DB_UNAVAILABLE') return res.status(503).json({ error: String(e?.message || 'Database temporarily unavailable - retry the request'), code: 'DB_UNAVAILABLE' });
    return res.status(500).json({ error: 'Internal error', code: 'INTERNAL' });
  }
  if (!data) return res.status(404).json({ error: 'Device not found' });
  res.status(data.http).json(data.body);
}));
