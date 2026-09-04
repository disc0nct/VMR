import { describe, expect, it } from 'vitest';
import { exceptionActiveState } from './eol-exception.js';

const base = { state: 'compensated', expiresAt: '2099-01-01T00:00:00.000Z' };

describe('exceptionActiveState (shared predicate)', () => {
  it('activates compensated/scheduled-replacement without quorum requirement', () => {
    expect(exceptionActiveState({ ...base, approvalsJson: '[]' }).active).toBe(true);
    expect(exceptionActiveState({ ...base, state: 'scheduled-replacement', approvalsJson: '[{"sub":"a"}]' }).active).toBe(true);
  });
  it('accepted-risk stays inactive until 2 distinct subs (quorum unmet)', () => {
    expect(exceptionActiveState({ state: 'accepted-risk', expiresAt: base.expiresAt, approvalsJson: '[{"sub":"a"}]' }).active).toBe(false);
    expect(exceptionActiveState({ state: 'accepted-risk', expiresAt: base.expiresAt, approvalsJson: '[{"sub":"a"},{"sub":"a"}]' }).active).toBe(false);
    expect(exceptionActiveState({ state: 'accepted-risk', expiresAt: base.expiresAt, approvalsJson: '[{"sub":"a"},{"sub":"b"}]' }).active).toBe(true);
  });
  it('expired exceptions are never active', () => {
    expect(exceptionActiveState({ ...base, expiresAt: '2000-01-01T00:00:00.000Z' }).active).toBe(false);
    expect(exceptionActiveState({ ...base, expiresAt: '2000-01-01T00:00:00.000Z' }).expired).toBe(true);
  });
  it('malformed approvalsJson fails closed (quorum unmet, no throw)', () => {
    const r = exceptionActiveState({ state: 'accepted-risk', expiresAt: base.expiresAt, approvalsJson: '{not json' });
    expect(r.active).toBe(false);
    expect(r.quorumMet).toBe(false);
    // non-accepted-risk states do not depend on approvals and stay active
    expect(exceptionActiveState({ ...base, approvalsJson: '{not json' }).active).toBe(true);
    expect(exceptionActiveState({ ...base, approvalsJson: '{"sub":"a"}' }).quorumMet).toBe(true);
  });
});
