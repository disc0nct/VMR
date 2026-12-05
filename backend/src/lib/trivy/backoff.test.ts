import { describe, it, expect } from 'vitest';
import {
  BACKOFF_MAX_MS,
  trivyNoteFailure,
  trivyNoteSuccess,
  trivyShouldAttempt,
  type TrivyBackoff,
} from './backoff.js';

describe('C. retry cost: pure backoff rules', () => {
  it('clears the verdict after a success so the next tick runs normally', () => {
    const s: TrivyBackoff = { negativeUntil: 0, failures: 0 };
    trivyNoteFailure(s, 1000, 'boom');
    expect(trivyShouldAttempt(s, 1000)).toBe(false);
    trivyNoteSuccess(s);
    expect(trivyShouldAttempt(s, 1000)).toBe(true);
    expect(s.failures).toBe(0);
  });

  it('doubles the window on repeated failures instead of re-arming the same one', () => {
    const s: TrivyBackoff = { negativeUntil: 0, failures: 0 };
    const w1 = trivyNoteFailure(s, 0);
    const w2 = trivyNoteFailure(s, 0);
    const w3 = trivyNoteFailure(s, 0);
    expect(w2).toBe(w1 * 2);
    expect(w3).toBe(w1 * 4);
    for (let i = 0; i < 20; i++) trivyNoteFailure(s, 0);
    expect(s.negativeUntil).toBe(BACKOFF_MAX_MS);
  });
});
