import { describe, expect, it } from 'vitest';
import { nextReportRun, parseRecipients, renderScheduledReport, reportScheduleDue, REPORT_SCHEDULE_DEFAULTS } from './schedule.js';
import { periodWindow } from './period-contract.js';

describe('F-16 report schedule timing', () => {
  it('daily: the next UTC hour boundary, strictly after the anchor', () => {
    const before = nextReportRun({ cadence: 'daily', hourUtc: 7, weekday: 1, from: new Date('2024-11-29T06:30:00.000Z') });
    expect(before.toISOString()).toBe('2024-11-29T07:00:00.000Z');
    const after = nextReportRun({ cadence: 'daily', hourUtc: 7, weekday: 1, from: new Date('2024-11-29T07:00:00.000Z') });
    expect(after.toISOString()).toBe('2024-11-30T07:00:00.000Z');
  });

  it('weekly: the named UTC weekday, and the same day when the hour is still ahead', () => {
    // 2024-11-29 is a Friday (5); Monday is 1.
    const monday = nextReportRun({ cadence: 'weekly', hourUtc: 7, weekday: 1, from: new Date('2024-11-29T12:00:00.000Z') });
    expect(monday.toISOString()).toBe('2024-12-02T07:00:00.000Z');
    // 2024-12-02 is that Monday; 06:00 is before the 07:00 occurrence.
    const sameDay = nextReportRun({ cadence: 'weekly', hourUtc: 7, weekday: 1, from: new Date('2024-12-02T06:00:00.000Z') });
    expect(sameDay.toISOString()).toBe('2024-12-02T07:00:00.000Z');
    const nextWeek = nextReportRun({ cadence: 'weekly', hourUtc: 7, weekday: 1, from: new Date('2024-12-02T07:30:00.000Z') });
    expect(nextWeek.toISOString()).toBe('2024-12-09T07:00:00.000Z');
  });

  it('is due only once the anchored occurrence has passed', () => {
    const timing = {
      cadence: 'daily',
      hourUtc: 7,
      weekday: 1,
      lastRunAt: new Date('2024-11-28T07:00:00.000Z'),
      createdAt: new Date('2024-11-22T00:00:00.000Z'),
    };
    expect(reportScheduleDue(timing, new Date('2024-11-29T06:59:00.000Z'))).toBe(false);
    expect(reportScheduleDue(timing, new Date('2024-11-29T07:00:00.000Z'))).toBe(true);
    expect(reportScheduleDue({ ...timing, lastRunAt: new Date('2024-11-29T07:00:00.000Z') }, new Date('2024-11-29T08:00:00.000Z'))).toBe(false);
  });

  it('parses recipients with de-duplication and a 20-address cap', () => {
    expect(parseRecipients('a@example.test, b@example.test; a@example.test')).toEqual(['a@example.test', 'b@example.test']);
    const many = Array.from({ length: 25 }, (_, index) => `soc${index}@example.test`).join(',');
    expect(parseRecipients(many)).toHaveLength(20);
    expect(REPORT_SCHEDULE_DEFAULTS).toMatchObject({ enabled: false, cadence: 'weekly', period: '30d' });
  });

  it('renders the period label, the window and the metric values', () => {
    const window = periodWindow('7d');
    const rendered = renderScheduledReport({
      tenantName: 'Acme',
      window,
      generatedAt: '2024-11-29T08:00:00.000Z',
      metrics: {
        findings: { total: 12, critical: 2, kev: 1, overdue: 0, fixedInWindow: 3 },
        devices: { total: 5, online: 4 },
        compliance: { cisScore: 88, slaCompliance: 97 },
      },
    });
    expect(rendered.subject).toContain('Acme');
    expect(rendered.subject).toContain(window.label);
    expect(rendered.text).toContain('Findings total: 12');
    expect(rendered.text).toContain('Fixed in window: 3');
    expect(rendered.html).toContain('<td>Critical</td><td>2</td>');

    const unknown = renderScheduledReport({
      tenantName: 'Acme', window, generatedAt: '2024-11-29T08:00:00.000Z', metrics: { findings: {}, devices: {} },
    });
    expect(unknown.text).toContain('Findings total: unknown');
  });
});
