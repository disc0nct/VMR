// Provision-failure alerting (v1): pure streak rule shared by the heartbeat
// ingest path and its tests. The agent reports each manager-provision
// outcome in its heartbeat `provision` block; the server keeps a
// per-device+kind consecutive-failure streak on Agent and fires
// manager.provision_failed once when the streak reaches
// PROVISION_FAIL_ALERT_AFTER. A later success fires
// manager.provision_recovered and resets. Same-kind only: a different kind
// restarts the streak (each manager fails for its own reasons).
export const PROVISION_FAIL_ALERT_AFTER = 3;

export interface ProvisionStreak {
  count: number;
  kind: string | null;
}

export interface ProvisionReport {
  kind: string;
  ok: boolean;
}

export interface StreakResult extends ProvisionStreak {
  fireFailed: boolean;
  fireRecovered: boolean;
}
export function evaluateProvisionStreak(prev: ProvisionStreak, report: ProvisionReport): StreakResult {
  const count = Math.max(0, Math.floor(prev.count) || 0);
  const kind = typeof report.kind === 'string' && report.kind ? report.kind.slice(0, 64) : '';
  if (!kind) return { count, kind: prev.kind, fireFailed: false, fireRecovered: false };
  if (report.ok) {
    // Any-kind success recovers: the agent reports ok for the kind it just
    // verified, and a healed host must not keep a stale chip. If the old
    // kind is still failing, its next failure rebuilds the streak and
    // re-fires — self-correcting, never stuck.
    if (count > 0) return { count: 0, kind: prev.kind, fireFailed: false, fireRecovered: true };
    return { count: 0, kind: prev.kind, fireFailed: false, fireRecovered: false };
  }
  if (prev.kind && prev.kind !== kind) {
    return { count: 1, kind, fireFailed: false, fireRecovered: false };
  }
  const next = count + 1;
  return { count: next, kind, fireFailed: next === PROVISION_FAIL_ALERT_AFTER, fireRecovered: false };
}

export interface ParsedProvision {
  kind: string;
  ok: boolean;
  error: string | null;
}

// Validates the heartbeat `provision` block. Anything malformed returns
// null (heartbeat stays 200, counters untouched) — a lying or buggy agent
// must never break ingestion or poison streaks.
export function parseProvisionBlock(raw: any): ParsedProvision | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const kind = typeof raw.kind === 'string' ? raw.kind.trim().slice(0, 64) : '';
  if (!kind || typeof raw.ok !== 'boolean') return null;
  const error = typeof raw.error === 'string' && raw.error ? raw.error.slice(0, 500) : null;
  return { kind, ok: raw.ok, error };
}

// Device-list/detail payload shape. Null when healthy (no streak), so the
// UI renders nothing — a present value means "failing right now".
export function provisionHealthOf(agent: any): { kind: string; consecutiveFailures: number } | null {
  const count = Math.max(0, Math.floor(Number(agent?.provisionFailCount) || 0));
  const kind = typeof agent?.lastProvisionFailKind === 'string' ? agent.lastProvisionFailKind : null;
  if (!count || !kind) return null;
  return { kind, consecutiveFailures: count };
}
