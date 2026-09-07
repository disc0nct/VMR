import { describe, it, expect } from 'vitest';
import { rolloutGate } from './rings.js';
import { isFrozen, blastRadiusExceeded, type FreezePolicy } from './freeze.js';

describe('canary rollout rings', () => {
  const noop = async () => true;
  const no = async () => false;

  it('no rings configured -> always allowed', async () => {
    const g = await rolloutGate('servers', [], noop);
    expect(g.allowed).toBe(true);
    expect(g.reason).toBe('no_rings_configured');
  });

  it('canary (first ring) is always allowed', async () => {
    const g = await rolloutGate('canary', ['canary', 'servers'], no);
    expect(g.allowed).toBe(true);
    expect(g.stage).toBe(0);
    expect(g.reason).toBe('canary_group');
  });

  it('second ring blocked until canary succeeded for the CVE', async () => {
    const blocked = await rolloutGate('servers', ['canary', 'servers'], no);
    expect(blocked.allowed).toBe(false);
    expect(blocked.reason).toBe('waiting_for_group:canary');
    const allowed = await rolloutGate('servers', ['canary', 'servers'], async () => true);
    expect(allowed.allowed).toBe(true);
    expect(allowed.reason).toBe('previous_stage_ok:canary');
  });

  it('unlisted groups are rest-of-fleet (after last ring)', async () => {
    const g = await rolloutGate('kiosks', ['canary', 'servers'], no);
    expect(g.stage).toBe(2);
    expect(g.allowed).toBe(false); // still gated on 'servers' succeeding
  });

  it('unknown device group with single canary ring gates on it', async () => {
    const g = await rolloutGate('default', ['canary'], no);
    expect(g.allowed).toBe(false);
    expect(g.reason).toBe('waiting_for_group:canary');
  });
});

describe('change-freeze calendar', () => {
  const mk = (over: Partial<FreezePolicy> = {}): FreezePolicy => ({
    id: 'fz1', type: 'freeze', enabled: true,
    configJson: { from: '2026-09-01', to: '2026-09-15', reason: 'quarterly close' },
    ...over,
  } as FreezePolicy);

  it('blocks dispatch inside the freeze window', () => {
    const r = isFrozen(new Date('2026-09-07T10:00:00Z'), [mk()], 'servers');
    expect(r.frozen).toBe(true);
    expect(r.reason).toContain('quarterly close');
  });

  it('allows before and after the freeze window', () => {
    expect(isFrozen(new Date('2026-08-31T10:00:00Z'), [mk()], 'servers').frozen).toBe(false);
    expect(isFrozen(new Date('2026-09-16T10:00:00Z'), [mk()], 'servers').frozen).toBe(false);
  });

  it('boundary days are inclusive', () => {
    expect(isFrozen(new Date('2026-09-01T00:00:00Z'), [mk()], 'servers').frozen).toBe(true);
    expect(isFrozen(new Date('2026-09-15T23:59:59Z'), [mk()], 'servers').frozen).toBe(true);
  });

  it('group-scoped freeze only affects that group', () => {
    const scoped: FreezePolicy = { id: 'fz2', type: 'freeze', enabled: true, configJson: { from: '2026-09-01', to: '2026-09-15', group: 'servers' } };
    expect(isFrozen(new Date('2026-09-07T10:00:00Z'), [scoped], 'servers').frozen).toBe(true);
    expect(isFrozen(new Date('2026-09-07T10:00:00Z'), [scoped], 'workstations').frozen).toBe(false);
  });

  it('wildcard group freeze affects every group', () => {
    const all: FreezePolicy = { id: 'fz3', type: 'freeze', enabled: true, configJson: { from: '2026-09-01', to: '2026-09-15', group: '*' } };
    expect(isFrozen(new Date('2026-09-07T10:00:00Z'), [all], 'anything').frozen).toBe(true);
  });

  it('disabled or malformed freeze policies are ignored', () => {
    expect(isFrozen(new Date('2026-09-07T10:00:00Z'), [mk({ enabled: false })], 'servers').frozen).toBe(false);
    expect(isFrozen(new Date('2026-09-07T10:00:00Z'), [{ type: 'freeze', enabled: true, configJson: {} as any }], 'servers').frozen).toBe(false);
  });
});

describe('window blast-radius cap', () => {
  it('no cap configured -> never exceeded', () => {
    expect(blastRadiusExceeded(500, undefined)).toBe(false);
    expect(blastRadiusExceeded(500, 0)).toBe(false);
  });

  it('cap enforced at >= count', () => {
    expect(blastRadiusExceeded(9, 10)).toBe(false);
    expect(blastRadiusExceeded(10, 10)).toBe(true);
    expect(blastRadiusExceeded(11, 10)).toBe(true);
  });
});
