/** Backoff state for one sync family (`db` or `engine`). */
export interface TrivyBackoff {
  /** Epoch ms before which no attempt is made. 0 = unknown, try now. */
  negativeUntil: number;
  /** Consecutive failures, so the window can grow instead of being re-armed. */
  failures: number;
  /** Last failure text, surfaced to the operator instead of a bare "skipped". */
  lastError?: string;
}

export const BACKOFF_BASE_MS = 30 * 60 * 1000;
export const BACKOFF_MAX_MS = 6 * 60 * 60 * 1000;

/** True when an attempt should be made at `now`. */
export function trivyShouldAttempt(state: TrivyBackoff, now: number): boolean {
  return !(now < state.negativeUntil);
}

/** Record a failure and push the next attempt out, doubling up to the cap. */
export function trivyNoteFailure(state: TrivyBackoff, now: number, error?: string, baseMs: number = BACKOFF_BASE_MS, maxMs: number = BACKOFF_MAX_MS): number {
  state.failures += 1;
  const window = Math.min(maxMs, baseMs * 2 ** (state.failures - 1));
  state.negativeUntil = now + window;
  if (error) state.lastError = error;
  return window;
}

/** Clear the verdict after a success, so a recovered dependency is used at once. */
export function trivyNoteSuccess(state: TrivyBackoff): void {
  state.negativeUntil = 0;
  state.failures = 0;
  state.lastError = undefined;
}
