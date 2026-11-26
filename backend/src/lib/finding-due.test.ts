import { describe, it, expect } from 'vitest';
import {
  dueLabel,
  effectiveDue,
  effectiveDueMs,
  findingOverdue,
  kevDueMs,
  overdueSource,
} from './finding-due.js';

const NOW = Date.parse('2026-11-25T12:00:00.000Z');
const past = '2026-11-10T00:00:00.000Z';
const future = '2026-12-10T00:00:00.000Z';

const row = (over: Record<string, any> = {}) => ({
  status: 'open',
  slaDue: future,
  vulnerability: { kev: true, kevDueDate: past },
  ...over,
});

describe('finding-due: the earlier clock wins', () => {
  it('a past KEV due date makes an open finding overdue even when the SLA is future', () => {
    // Positive control: the SLA clock really is in the future.
    expect(new Date(row().slaDue).getTime()).toBeGreaterThan(NOW);
    expect(overdueSource(row(), NOW)).toBe('kev');
    expect(findingOverdue(row(), NOW)).toBe(true);
  });

  it('a past SLA makes it overdue when the KEV clock is future', () => {
    expect(overdueSource(row({ slaDue: past, vulnerability: { kev: true, kevDueDate: future } }), NOW)).toBe('sla');
  });

  it('reports both when both clocks have passed, and picks the earlier one as effective due', () => {
    const f = row({ slaDue: '2026-11-20T00:00:00.000Z', vulnerability: { kev: true, kevDueDate: past } });
    expect(overdueSource(f, NOW)).toBe('both');
    expect(effectiveDue(f)?.getTime()).toBe(Date.parse(past));
  });

  it('is not overdue when neither clock exists', () => {
    const f = row({ slaDue: null, vulnerability: { kev: false, kevDueDate: past } });
    expect(effectiveDueMs(f)).toBeNull();
    expect(findingOverdue(f, NOW)).toBe(false);
  });

  it('a withdrawn KEV flag ignores a stale kevDueDate (CISA removed the entry)', () => {
    const f = row({ slaDue: future, vulnerability: { kev: false, kevDueDate: past } });
    expect(kevDueMs(f)).toBeNull();
    expect(findingOverdue(f, NOW)).toBe(false);
  });

  it('settled findings are never overdue, even with both clocks in the past', () => {
    for (const status of ['verified_fixed', 'dismissed', 'false_positive', 'risk_accepted', 'verified']) {
      const f = row({ status, slaDue: past, vulnerability: { kev: true, kevDueDate: past } });
      expect(findingOverdue(f, NOW), status).toBe(false);
      expect(overdueSource(f, NOW), status).toBeNull();
    }
    // Positive control: the same row is overdue while it is still open.
    expect(findingOverdue(row({ status: 'open', slaDue: past }), NOW)).toBe(true);
  });

  it('labels the clock that is due first', () => {
    expect(dueLabel(row())).toContain('CISA KEV deadline');
    expect(dueLabel(row({ vulnerability: { kev: true, kevDueDate: future }, slaDue: past }))).toContain('SLA due');
    expect(dueLabel(row({ slaDue: null, vulnerability: { kev: false } }))).toBeNull();
  });
});
