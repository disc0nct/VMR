/**
 * AG-018 - the pre-execution state a rollback inverts to must be OBSERVED, not
 * REQUESTED.
 *
 * The dispatch-time snapshot used to be `{ ...task.paramsJson }`: a shallow copy
 * of the task's own inputs. For a `pkg_update` that bag carries `targetVersion`
 * = B, the version the task UPGRADED TO, and `buildRollbackParams` walked
 * `preState.version || preState.targetVersion || ...`, so with nothing else
 * available it selected B and called it the "previous version". The inverse of
 * "install B over A" was therefore "install B" - and the platform reported that
 * as `remediation.rollback_dispatched`.
 *
 * These tests are behavioural and pure-function first: `buildRollbackParams` is
 * the single place the inverse is derived, so driving it directly pins the
 * defect without needing a device, and the route tests below pin what the
 * operator is actually told.
 *
 * NEGATIVE CLAIMS CARRY A POSITIVE CONTROL. "No inverse is derived" passes just
 * as well when the derivation is broken for every input, so every refusal test
 * sits next to a case where the same function DOES derive a correct inverse from
 * an observed baseline.
 */
import { describe, it, expect } from 'vitest';
import { buildRollbackParams, resolveRollbackBaseline } from './validation.js';

const OBSERVED_A = {
  source: 'device-inventory' as const,
  observedAt: '2026-09-28T00:00:00.000Z',
  pkg: 'openssl',
  version: '3.0.2',
  present: true,
};

describe('AG-018: the rollback target is an OBSERVED version, never the requested one', () => {
  it('POSITIVE CONTROL: an observed pre-execution version becomes the inverse target', () => {
    const r = buildRollbackParams({
      action: 'pkg_update',
      paramsJson: { pkg: 'openssl', targetVersion: '3.0.14' },
      rollbackJson: { preState: { pkg: 'openssl', targetVersion: '3.0.14', observed: OBSERVED_A } },
    });
    expect(r.derivable).toBe(true);
    expect(r.params.targetVersion).toBe('3.0.2');
    expect(r.baseline).toEqual({ version: '3.0.2', source: 'device-inventory' });
    expect(r.command).toMatch(/apt install openssl=3\.0\.2/);
  });

  it('REFUSES when the only candidate is the requested target restated as preState', () => {
    // This is the shipped pre-AG-018 snapshot shape: preState IS paramsJson.
    const r = buildRollbackParams({
      action: 'pkg_update',
      paramsJson: { pkg: 'openssl', targetVersion: '3.0.14' },
      rollbackJson: { preState: { pkg: 'openssl', targetVersion: '3.0.14', snapshotAt: '2026-09-28T00:00:00.000Z' } },
    });
    expect(r.derivable).toBe(false);
    // The whole point: the version the task just installed must NOT appear as
    // the thing to roll back TO.
    expect(r.params.targetVersion).toBeUndefined();
    expect(r.params.oldVersion).toBeUndefined();
    expect(String(r.command || '')).not.toMatch(/3\.0\.14/);
    expect(r.baseline.source).toBe('preState-equals-target');
  });

  it('REFUSES when a pre-AG-018 snapshot puts the target under `version` instead', () => {
    // Same request restated under a different key. The old chain read
    // `preState.version` first, so this row produced a downgrade to B.
    const r = buildRollbackParams({
      action: 'pkg_update',
      paramsJson: { pkg: 'openssl', targetVersion: '3.0.14' },
      rollbackJson: { preState: { pkg: 'openssl', version: '3.0.14' } },
    });
    expect(r.derivable).toBe(false);
    expect(r.params.targetVersion).toBeUndefined();
    expect(r.baseline.source).toBe('preState-equals-target');
  });

  it('REFUSES when the server observed nothing at all (source: none)', () => {
    const r = buildRollbackParams({
      action: 'pkg_update',
      paramsJson: { pkg: 'openssl', targetVersion: '3.0.14' },
      rollbackJson: { preState: { pkg: 'openssl', targetVersion: '3.0.14', observed: { source: 'none', observedAt: '2026-09-28T00:00:00.000Z', pkg: 'openssl', present: false } } },
    });
    expect(r.derivable).toBe(false);
    expect(r.baseline.source).toBe('no-baseline');
    expect(r.params.targetVersion).toBeUndefined();
  });

  it('refuses when the observed version IS the target - the observation proves nothing changed', () => {
    const r = buildRollbackParams({
      action: 'pkg_update',
      paramsJson: { pkg: 'openssl', targetVersion: '3.0.14' },
      rollbackJson: { preState: { pkg: 'openssl', observed: { ...OBSERVED_A, version: '3.0.14' } } },
    });
    expect(r.derivable).toBe(false);
    expect(r.baseline.source).toBe('observed-equals-target');
  });

  it('never trusts a request-shaped preState field, even one that disagrees with params', () => {
    // A snapshot that contradicts the request it was copied from has no
    // provenance at all, so it is refused rather than accepted on a technicality.
    const r = buildRollbackParams({
      action: 'pkg_update',
      paramsJson: { pkg: 'openssl', targetVersion: '3.0.14' },
      rollbackJson: { preState: { pkg: 'openssl', targetVersion: '1.2.3' } },
    });
    expect(r.derivable).toBe(false);
    expect(r.params.targetVersion).toBeUndefined();
    expect(r.baseline.source).toBe('no-baseline');
  });

  it('the same rule holds for pip_update and npm_update', () => {
    for (const action of ['pip_update', 'npm_update'] as const) {
      const good = buildRollbackParams({
        action,
        paramsJson: { pkg: 'requests', targetVersion: '2.31.0' },
        rollbackJson: { preState: { pkg: 'requests', observed: { ...OBSERVED_A, pkg: 'requests', version: '2.28.0' } } },
      });
      expect(good.derivable, action).toBe(true);
      expect(good.params.targetVersion, action).toBe('2.28.0');

      const bad = buildRollbackParams({
        action,
        paramsJson: { pkg: 'requests', targetVersion: '2.31.0' },
        rollbackJson: { preState: { pkg: 'requests', targetVersion: '2.31.0' } },
      });
      expect(bad.derivable, action).toBe(false);
      expect(bad.params.targetVersion, action).toBeUndefined();
    }
  });

  it('a pre-AG-018 row whose preState.version genuinely DIFFERS is still honoured', () => {
    // Rows written before this contract have no `observed` block. Where their
    // `version` provably is not the request, it is still a real reading and the
    // operator should not lose the ability to undo.
    const r = buildRollbackParams({
      action: 'pkg_update',
      paramsJson: { pkg: 'openssl', targetVersion: '3.0.14' },
      rollbackJson: { preState: { pkg: 'openssl', version: '3.0.2' } },
    });
    expect(r.derivable).toBe(true);
    expect(r.params.targetVersion).toBe('3.0.2');
    expect(r.baseline.source).toBe('legacy-preState');
  });

  it('removal inverses need no version and are never refused', () => {
    // software_remove / offline_pkg_install invert by REMOVING, so "no observed
    // version" is not a blocker for them - and refusing them would be a
    // regression in the other direction.
    const rm = buildRollbackParams({ action: 'software_remove', paramsJson: { pkg: 'myapp' }, rollbackJson: { preState: { pkg: 'myapp' } } });
    expect(rm.derivable).toBe(true);
    const off = buildRollbackParams({ action: 'offline_pkg_install', paramsJson: { pkg: 'openssl', kind: 'deb' }, rollbackJson: { preState: { pkg: 'openssl' } } });
    expect(off.derivable).toBe(true);
    expect(off.action).toBe('software_remove');
  });

  it('resolveRollbackBaseline names WHICH kind of absence it found', () => {
    // The refusal has to be diagnosable by the operator it is handed to.
    expect(resolveRollbackBaseline({}, { targetVersion: '2.0' }).source).toBe('no-baseline');
    expect(resolveRollbackBaseline({ version: '2.0' }, { targetVersion: '2.0' }).source).toBe('preState-equals-target');
    expect(resolveRollbackBaseline({ observed: { source: 'none' } }, { targetVersion: '2.0' }).source).toBe('no-baseline');
    expect(resolveRollbackBaseline({ observed: { source: 'device-inventory', version: '2.0' } }, { targetVersion: '2.0' }).source).toBe('observed-equals-target');
    expect(resolveRollbackBaseline({ observed: { source: 'device-inventory', version: '1.0' } }, { targetVersion: '2.0' })).toEqual({ version: '1.0', source: 'device-inventory' });
  });
});
