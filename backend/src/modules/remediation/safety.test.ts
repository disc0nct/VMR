import { describe, it, expect } from 'vitest';
import { isInWindow, findWindowForDevice, parseCronWindow } from '../policy/window.js';

describe('remediation safety', () => {
  it('parse cron window', () => {
    const p = parseCronWindow('0 2 * * 6', 4);
    expect(p).toEqual({ minute: 0, hour: 2, dow: 6, durationHours: 4 });
  });
  it('isInWindow saturday 02:30 true', () => {
    // 2026-08-29 is Saturday
    const sat0230 = new Date('2026-08-29T02:30:00Z');
    expect(isInWindow(sat0230, { group: 'servers', cron: '0 2 * * 6', timezone: 'UTC', durationHours: 4 })).toBe(true);
  });
  it('isInWindow saturday 07:00 false', () => {
    const sat0700 = new Date('2026-08-29T07:00:00Z');
    expect(isInWindow(sat0700, { group: 'servers', cron: '0 2 * * 6', timezone: 'UTC', durationHours: 4 })).toBe(false);
  });
  it('findWindowForDevice no policy allows immediate', () => {
    const res = findWindowForDevice('workstations', []);
    expect(res.allowed).toBe(true);
  });
  it('findWindowForDevice with policy outside window blocked', () => {
    const policies = [{ id: 'p1', type: 'maintenance_window', enabled: true, configJson: { group: 'servers', cron: '0 2 * * 6', timezone: 'UTC', durationHours: 4 } }];
    const monday = new Date('2026-08-31T02:30:00Z'); // Monday
    const res = findWindowForDevice('servers', policies, monday);
    expect(res.allowed).toBe(false);
    expect(res.nextWindow).toBeDefined();
  });
});
