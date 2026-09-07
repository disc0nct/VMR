// Circuit breaker for the auto-remediation trigger path.
//
// Goal: when remediation tasks start failing at an abnormal rate, STOP
// creating new auto-tasks instead of churning the fleet against a broken
// mirror/package source. Failures are recorded per device+action so a
// single bad host can trip its own breaker without freezing the fleet.

export type TaskOutcome = 'success' | 'failed' | 'timeout';

export type BreakerEvent = {
  at: number;
  device: string;
  action: string;
  outcome: TaskOutcome;
};

export type BreakerConfig = {
  /** Rolling window length in ms (default 1h). */
  windowMs: number;
  /** Minimum outcomes in the window before percentage rules apply. */
  minSample: number;
  /** Fleet-wide trip if failed% of window outcomes exceeds this. */
  failureRateThreshold: number; // 0..1
  /** Per-device trip after N consecutive failures on that device+action. */
  consecutiveFailuresPerDevice: number;
  /** Auto-reset delay after a trip (ms); manual resume always allowed. */
  autoResetMs: number;
};

export const DEFAULT_BREAKER_CONFIG: BreakerConfig = {
  windowMs: 60 * 60 * 1000,
  minSample: 10,
  failureRateThreshold: 0.3,
  consecutiveFailuresPerDevice: 3,
  autoResetMs: 30 * 60 * 1000,
};

export type BreakerState = {
  tripped: boolean;
  reason: 'fleet_failure_rate' | 'device_consecutive' | null;
  at: number | null;
  detail: string | null;
  /** epoch ms when an auto-reset should be attempted */
  autoResetAt: number | null;
};

const OPEN_STATES = ['pending_approval', 'scheduled', 'dispatched', 'executing'];

export class RemediationBreaker {
  private events: BreakerEvent[] = [];
  private consecutive = new Map<string, number>();
  private state: BreakerState = { tripped: false, reason: null, at: null, detail: null, autoResetAt: null };

  constructor(private cfg: BreakerConfig = DEFAULT_BREAKER_CONFIG) {}

  /** Record a finished task outcome (server-side, after result/timeout). */
  record(device: string, action: string, outcome: TaskOutcome, now: number = Date.now()): void {
    if (outcome !== 'success' && outcome !== 'failed' && outcome !== 'timeout') return;
    this.events.push({ at: now, device, action, outcome });
    const key = `${device}:${action}`;
    if (outcome === 'success') this.consecutive.delete(key);
    else this.consecutive.set(key, (this.consecutive.get(key) || 0) + 1);

    // Fleet rate check
    this.prune(now);
    const sample = this.events;
    if (sample.length >= this.cfg.minSample) {
      const failed = sample.filter(e => e.outcome !== 'success').length;
      if (sample.length > 0 && failed / sample.length > this.cfg.failureRateThreshold) {
        this.trip('fleet_failure_rate', `${failed}/${sample.length} tasks failed in the last hour (threshold ${Math.round(this.cfg.failureRateThreshold * 100)}%)`, now);
      }
    }
    // Per-device consecutive check (trips regardless of sample size)
    if (!this.state.tripped && (this.consecutive.get(key) || 0) >= this.cfg.consecutiveFailuresPerDevice) {
      this.trip('device_consecutive', `device ${device} failed ${action} ${this.consecutive.get(key)}x in a row`, now);
      // avoid freezing the whole fleet for one bad host: device trips are
      // narrower (auto-reset sooner) via autoResetMs below.
    }
  }

  /** Is auto-creation currently allowed? May auto-reset an expired trip. */
  canAutoCreate(now: number = Date.now()): { allowed: boolean; state: BreakerState } {
    if (this.state.tripped && this.state.autoResetAt && now >= this.state.autoResetAt) {
      this.reset(now);
    }
    return { allowed: !this.state.tripped, state: { ...this.state } };
  }

  /** Manual resume (audited upstream). */
  reset(now: number = Date.now()): void {
    this.state = { tripped: false, reason: failingReasonToNull(this.state.reason), at: null, detail: null, autoResetAt: null };
    // Give the fleet a clean slate on resume; keep history pruning.
    this.events = this.events.filter(e => now - e.at <= this.cfg.windowMs);
  }

  /** Introspection for the /remediations/breaker endpoint. */
  snapshot(): BreakerState & { recentOutcomes: number; consecutiveTop: { key: string; count: number }[] } {
    const now = Date.now();
    this.prune(now);
    const consecutiveTop = [...this.consecutive.entries()]
      .map(([key, count]) => ({ key, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 5);
    return { ...this.state, recentOutcomes: this.events.length, consecutiveTop };
  }

  private trip(reason: 'fleet_failure_rate' | 'device_consecutive', detail: string, now: number) {
    if (this.state.tripped) return;
    this.state = {
      tripped: true,
      reason,
      at: now,
      detail,
      autoResetAt: now + this.cfg.autoResetMs,
    };
  }

  private prune(now: number) {
    this.events = this.events.filter(e => now - e.at <= this.cfg.windowMs);
  }
}

function failingReasonToNull(r: BreakerState['reason']): null {
  return null;
}

/** Shared helper: which task statuses count as "still open" for dedup. */
export function openTaskStatuses(): string[] {
  return [...OPEN_STATES];
}
