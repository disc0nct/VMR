// Timeout taxonomy + retry classification for remediation tasks (Tier 2).
//
// Pure module — no DB, no timers — so both the timeout sweeper (worker) and
// tests can use it directly.

export type TaskErrorClass = 'transient' | 'permanent' | 'timeout';

/** Per-action execution budgets. A dispatched/executing task that exceeds its
 *  budget without reporting a result is failed by the timeout sweeper. */
export const ACTION_TIMEOUTS_MS: Record<string, number> = {
  pkg_update: 15 * 60 * 1000,
  patch_install: 45 * 60 * 1000, // Windows KB installs + wusa are slow
  wua_update: 45 * 60 * 1000,
  software_remove: 10 * 60 * 1000,
  service_disable: 10 * 60 * 1000,
  registry_set: 10 * 60 * 1000,
  firewall_rule: 10 * 60 * 1000,
  config_hardening: 15 * 60 * 1000,
  script_run_sandboxed: 10 * 60 * 1000,
  pip_update: 15 * 60 * 1000, // PyPI downloads + builds (e.g. Django) are slow
  npm_update: 15 * 60 * 1000,
  // Must exceed the agent's worst-case step sum (download 10 + rpm -U 30 +
  // dnf/yum/zypper fix 30 = 70 min), else the sweeper fails a still-working
  // install, auto-creates a concurrent retry (apt/dnf lock contention), and
  // the late result then resurrects the original — round-7 live finding.
  offline_pkg_install: 75 * 60 * 1000,
  system_reboot: 10 * 60 * 1000, // dispatch + grace period, not the reboot itself
  snapshot_create: 10 * 60 * 1000, // LVM/btrfs snapshots + dpkg-state export
  rollback: 20 * 60 * 1000,
  precheck: 2 * 60 * 1000,
  postcheck: 2 * 60 * 1000,
};
const DEFAULT_TIMEOUT_MS = 15 * 60 * 1000;

export function actionTimeoutMs(action: string, env: Record<string, string | undefined> = process.env): number {
  const key = `REMEDIATION_TIMEOUT_${String(action).toUpperCase()}`;
  const v = env[key];
  const n = v ? Number(v) : NaN;
  if (Number.isFinite(n) && n > 0) return n;
  return ACTION_TIMEOUTS_MS[action] ?? DEFAULT_TIMEOUT_MS;
}

export type FailureClassification = {
  errorClass: TaskErrorClass;
  retryable: boolean;
  detail: string;
};

/** Classify an agent-reported failure from its exit code + output.
 *  Transient (retryable): package-manager locks, mirror/network hiccups,
 *  temp failures. Permanent (park for operator): package not found,
 *  dependency conflicts, invalid selections. */
export function classifyTaskFailure(exitCode: number, output: string): FailureClassification {
  const s = String(output || '').toLowerCase();
  const detail = String(output || '').slice(0, 200);
  if (/\b(no installation candidate|unable to locate package|package .* not found|not found)\b/.test(s)) {
    return { errorClass: 'permanent', retryable: false, detail };
  }
  if (/\b(dependency|depends on .*,|unmet dependencies|held broken packages)\b/.test(s)) {
    return { errorClass: 'permanent', retryable: false, detail };
  }
  if (/\b(could not get lock|another process|dpkg was interrupted|resource temporarily unavailable)\b/.test(s)
    || /\b(temporary failure|could not resolve|connection (refused|reset|timed out)|network is unreachable|mirror|timed out)\b/.test(s)) {
    return { errorClass: 'transient', retryable: true, detail };
  }
  // Exit-code heuristics: apt returns 100 on many transient repo failures;
  // 3010 (wusa reboot-required) is handled upstream as success, not here.
  if (exitCode === 100) return { errorClass: 'transient', retryable: true, detail };
  return { errorClass: 'permanent', retryable: false, detail };
}

/** Auto-retry policy: at most 2 retries for a transient/timeout failure. */
export const MAX_AUTO_RETRIES = 2;

/** Exponential backoff with deterministic jitter space: base * 2^(attempt-1),
 *  clamped, plus up to ±jitter% spread so fleets of retries don't stampede. */
export function retryDelayMs(attempt: number, baseMs = 30_000, jitterPct = 0.25, now: number = Date.now()): number {
  const a = Math.max(1, Math.min(6, Math.floor(attempt)));
  const base = Math.min(baseMs * Math.pow(2, a - 1), 10 * 60_000);
  const spread = base * jitterPct;
  // Deterministic-ish jitter from `now` keeps tests stable while spreading
  // real-world retries across the window.
  const jitter = ((now % 1000) / 1000 - 0.5) * 2 * spread;
  return Math.max(0, Math.round(base + jitter));
}

/** How long a terminal task suppresses further AUTO creation for the same
 *  device+CVE+action. Operators can always create tasks manually. */
export const AUTO_RECREATE_SUPPRESS_MS = 24 * 60 * 60 * 1000;
