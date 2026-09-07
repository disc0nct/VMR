// Canary rollout rings for auto-remediation (Tier 3).
//
// Policy config: `rolloutGroups: ["canary", "servers", "workstations"]` —
// an ordered allowlist of device groups. Auto-tasks for the FIRST group are
// always allowed (the canary); auto-tasks for the NEXT group require proof
// that the previous group already produced a success/verified task for the
// same CVE. Devices whose group is not listed sit after the last ring.
//
// Pure module: the DB "did the previous ring succeed?" question is injected
// as `prevStageSatisfied(group)` so tests run without a database.

export type RolloutGate = { allowed: boolean; stage: number; reason: string };

export async function rolloutGate(
  deviceGroup: string,
  rolloutGroups: string[],
  prevStageSatisfied: (prevGroup: string) => Promise<boolean>,
): Promise<RolloutGate> {
  const groups = (rolloutGroups || []).map(g => String(g).trim()).filter(Boolean);
  if (groups.length === 0) return { allowed: true, stage: 0, reason: 'no_rings_configured' };
  const idx = groups.indexOf(deviceGroup);
  const stage = idx === -1 ? groups.length : idx; // unlisted groups are "rest of fleet" (after last ring)
  if (stage === 0) return { allowed: true, stage, reason: 'canary_group' };
  const prev = groups[stage - 1];
  const satisfied = await prevStageSatisfied(prev);
  if (!satisfied) return { allowed: false, stage, reason: `waiting_for_group:${prev}` };
  return { allowed: true, stage, reason: `previous_stage_ok:${prev}` };
}
