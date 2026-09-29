/**
 * AG-027: the manager-capability vocabulary is GENERATED from one table, and
 * the operator guidance is generated from the same table as the verdict.
 *
 * WHAT THE ROW NAMES, AND WHAT WAS ACTUALLY STILL TRUE IN THIS FILE. Wave 3
 * closed the FUNCTIONAL defect on the agent side (`managers["pip"]` is now
 * `pipCapability().usable`, derived by walking the executor's own
 * `pipCandidates()`), and wave 3's own cell recorded the remainder: the server's
 * required list "is no longer mirroring a Go list; it is a list of its own, and
 * nothing states which of the two is authoritative when they disagree."
 *
 * That remainder was not theoretical. The required set was a literal ternary
 * chain and the operator guidance was a SECOND hand-written list of the same
 * names in prose, and the two had already drifted in two ways that were live
 * the moment this file was written:
 *
 *   1. The Linux system set is `apt, dpkg, yum, dnf, rpm, zypper, pacman, apk`
 *      and the guidance named seven of the eight. A host whose only manager is
 *      `rpm` was refused and then told to install something else - by text the
 *      gate itself never consulted.
 *   2. The guidance branched on the OS ALONE, so a `pip_update` refused for
 *      having no pip told the operator to ensure a SYSTEM package manager
 *      (apt/dpkg, ...), and a `npm_update` on Windows told them to install
 *      winget. Following the advice changes nothing and the refusal repeats.
 *
 * THE UNIT UNDER TEST IS THE CALLER. `managerGateVerdict` is a predicate, and
 * this campaign has been bitten by a test of a predicate passing with the caller
 * reverted to something else. Every assertion below about guidance is made
 * against the 409 the real dispatch route returns, so the gate being wired in is
 * part of what is being measured. The pure function is exercised too, because
 * the positive controls need to distinguish "the table is wrong" from "the route
 * never called it".
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { testBearer, defaultTenantId } from '../../../tests/jwt-test-helper.js';
import { requireDb } from '../../../tests/require-db.js';
import {
  MANAGER_CAPABILITY_VOCABULARY,
  managerGateVerdict,
  managerGateExclusion,
  managerGateKeys,
} from './routes.js';

const uid = () => Math.random().toString(36).slice(2, 10);
const deviceIds: string[] = [];
const taskIds: string[] = [];
let tenantId = '';

const opAuth = () => testBearer('Operator');

beforeAll(async () => {
  await requireDb('AG-027 manager capability vocabulary');
  // `test-operator` is in the per-file identity catalogue (tests/setup-test-identities.ts),
  // which is what `testBearer('Operator')` mints, so no bespoke principal is
  // minted here - one less way for the gate below to be refused for the wrong reason.
  tenantId = await defaultTenantId();
  if (!tenantId) throw new Error('no default tenant - the seed did not run');
});

afterAll(async () => {
  for (const id of taskIds) {
    try { await prisma.remediationTask.deleteMany({ where: { id } }); } catch { /* unique fixture */ }
  }
  for (const id of deviceIds) {
    try { await prisma.remediationTask.deleteMany({ where: { deviceId: id } }); } catch { /* unique fixture */ }
    try { await prisma.commandNonce.deleteMany({ where: { deviceId: id } }); } catch { /* unique fixture */ }
    try { await prisma.agent.deleteMany({ where: { deviceId: id } }); } catch { /* unique fixture */ }
    try { await prisma.device.deleteMany({ where: { id } }); } catch { /* unique fixture */ }
  }
});

/** A host that reports EXACTLY the given manager facts, and nothing else. */
async function hostWith(tag: string, os: string, managers: Record<string, boolean>) {
  const deviceId = 'dev_ag027_' + tag + '_' + uid();
  await prisma.device.create({
    data: { id: deviceId, tenantId, hostname: 'ag027-' + tag, os, osVersion: '22.04', arch: 'x86_64', criticality: 2, group: 'default' } as any,
  });
  await prisma.agent.create({
    data: { deviceId, version: '0.1.0', status: 'active', lastHeartbeat: new Date(), managersJson: JSON.stringify(managers) } as any,
  });
  deviceIds.push(deviceId);
  return deviceId;
}

/** Create + approve + schedule, which is the path the manager gate guards. */
async function dispatch(deviceId: string, action: string, params: Record<string, unknown>) {
  const created = await request(app).post('/api/v1/remediations').set('Authorization', opAuth()).send({ deviceId, action, params });
  expect(created.status, `create failed: ${JSON.stringify(created.body).slice(0, 300)}`).toBe(201);
  const id = String(created.body.task.id);
  taskIds.push(id);
  const approved = await request(app).post(`/api/v1/remediations/${id}/approve`).set('Authorization', opAuth()).send({});
  expect(approved.status, `approve failed: ${JSON.stringify(approved.body).slice(0, 300)}`).toBe(200);
  // ONLY the schedule is under test, and it must be reached: a gate that runs
  // before approval would answer 409 for a different reason, so assert the
  // task really is dispatchable and the refusal is the MANAGER gate's.
  expect(String(approved.body.task?.status || ''), 'the task did not reach a dispatchable state').not.toBe('pending_approval');
  return request(app).post(`/api/v1/remediations/${id}/schedule`).set('Authorization', opAuth()).send({ windowId: 'immediate', force: true });
}

describe('AG-027: the required set and the operator guidance come from ONE table', () => {
  it('POSITIVE CONTROL: the table still admits a host whose only manager is rpm', () => {
    // If `rpm` had dropped out of the vocabulary the assertions below about the
    // guidance naming it would pass for the wrong reason, so establish first
    // that the verdict genuinely ACCEPTS an rpm-only host.
    const need = managerGateVerdict('Linux', 'pkg_update', { rpm: true }, true);
    expect(need.ok, 'an rpm-only host must satisfy the Linux system gate').toBe(true);
    expect(need.needed, 'the gate really does accept rpm').toContain('rpm');
  });

  it('the 409 names EVERY manager the gate accepts, including rpm', async () => {
    const linuxAbsent = {
      apt: false, dpkg: false, yum: false, dnf: false, rpm: false,
      zypper: false, pacman: false, apk: false, pip: true, npm: true, python: true, node: true,
    };
    const deviceId = await hostWith('nogate', 'Linux', linuxAbsent);
    const r = await dispatch(deviceId, 'pkg_update', { pkg: `ag027a${uid()}`, targetVersion: '1.1' });

    // POSITIVE CONTROL: the gate really refused, and through the real route.
    expect(r.status, `expected the manager gate to refuse: ${JSON.stringify(r.body).slice(0, 300)}`).toBe(409);
    expect(r.body.code).toBe('MANAGER_MISSING');
    expect(Array.isArray(r.body.needed)).toBe(true);
    expect(r.body.needed.length, 'the refusal must state what it wanted').toBeGreaterThan(0);

    // THE ASSERTION THAT FAILS WITHOUT THE FIX: the guidance is generated from
    // the same rows as `needed`, so every key the verdict accepts is named. The
    // pre-fix prose listed seven of the eight Linux managers and omitted rpm.
    const named = String(r.body.fixPath || '');
    for (const key of r.body.needed as string[]) {
      expect(named, `the guidance does not name ${key}, which the gate itself accepts`).toContain(key);
    }
    expect(named, 'rpm is in `needed`, so the guidance must name it').toContain('rpm');
  }, 30000);

  it('a pip_update refusal tells the operator to install pip, not a system manager', async () => {
    // A host that HAS apt and reports no pip. Following the pre-fix guidance
    // ("ensure a system package manager (apt/dpkg, ...)") changes nothing and
    // the refusal repeats forever - the guidance named a key the gate does not
    // even want, and never named the one it does.
    const deviceId = await hostWith('pipmiss', 'Linux', { apt: true, pip: false, python: true, npm: true, node: true });
    const r = await dispatch(deviceId, 'pip_update', { pkg: `ag027b${uid()}`, targetVersion: '1.1' });

    expect(r.status, `expected the manager gate to refuse: ${JSON.stringify(r.body).slice(0, 300)}`).toBe(409);
    expect(r.body.code).toBe('MANAGER_MISSING');
    expect(r.body.needed, 'pip_update needs exactly the pip fact').toEqual(['pip']);
    const named = String(r.body.fixPath || '');
    expect(named, 'the guidance must name the capability the gate actually wants').toContain('pip');
    // ...and must NOT send the operator after a manager this action never uses.
    for (const key of ['apt', 'dpkg', 'yum', 'dnf', 'rpm', 'zypper', 'pacman', 'apk']) {
      expect(named, `the guidance names ${key}, which pip_update does not use`).not.toContain(key);
    }
  }, 30000);

  it('a refused key the agent DID report is named with the reason it was refused', async () => {
    // The Win10-1507 class: the host reports dism and nothing else, and the old
    // message said only "reported present: dism" with no explanation - a
    // refusal an operator cannot act on. The reason is now DATA on the row the
    // verdict is built from, so it cannot drift away from the list again.
    const deviceId = await hostWith('dismonly', 'Windows 10', { winget: false, choco: false, dism: true, powershell: true, python: true, pip: true, npm: true, node: true });
    const r = await dispatch(deviceId, 'pkg_update', { pkg: `ag027c${uid()}`, targetVersion: '1.1' });

    expect(r.status, `expected the manager gate to refuse: ${JSON.stringify(r.body).slice(0, 300)}`).toBe(409);
    expect(r.body.needed, 'dism is deliberately not sufficient for a package action').not.toContain('dism');
    expect(String(r.body.error), 'the refusal must explain the reported-but-refused key').toContain('dism');
    expect(String(r.body.error), '...and carry the reason, not just the name').toContain(managerGateExclusion('dism').slice(0, 40));
  }, 30000);

  it('the guidance survives the 160-character slice the console applies to fixPath', () => {
    // frontend/app/remediations/page.tsx renders a MANAGER_MISSING refusal as
    // `j.fixPath.slice(0, 160)`, so guidance longer than that is cut off in the
    // one place an operator reads it - and the cut lands mid-list on exactly the
    // Linux host, which has eight accepted managers and therefore the longest
    // guidance. Asserted against the REAL 160, not a round number.
    const CONSOLE_FIXPATH_SLICE = 160;
    for (const os of ['Linux', 'Windows']) {
      for (const action of ['pkg_update', 'pip_update', 'npm_update']) {
        // A host reporting nothing, so the gate takes the refusal branch.
        const r = managerGateVerdict(os, action, { winget: false, choco: false, apt: false, dpkg: false, rpm: false, pip: false, npm: false }, true);
        expect(r.ok, `${os} ${action} should be refused for this fixture`).toBe(false);
        const fix = String(r.fixPath || '');
        expect(
          fix.length,
          `${os} ${action}: the console truncates fixPath at ${CONSOLE_FIXPATH_SLICE} chars, and this guidance is ${fix.length} - the operator would not see the list`,
        ).toBeLessThanOrEqual(CONSOLE_FIXPATH_SLICE);
        // ...and the part that survives is the part that matters. The assertion
        // is against each capability's LABEL, not its raw key: `choco`'s label
        // is "Chocolatey" on purpose (manager-gate.test.ts pins that spelling,
        // and it is the name an operator can actually install), so demanding the
        // key would be asserting the guidance is worse than it is. The gate and
        // the guidance are still generated from the SAME rows - which is what
        // the previous case measures on the Linux host, where every label
        // happens to equal its key.
        for (const key of r.needed) {
          const label = managerGateKeys(os, action).find((c) => c.key === key)?.label || '';
          expect(label, `${os} ${action}: ${key} has no label to render`).not.toBe('');
          expect(fix, `${os} ${action}: the visible guidance omits ${key} ("${label}")`).toContain(label);
        }
      }
    }
  });

  it('every declared exclusion carries a reason, and every accepted key is on a real platform', () => {
    // The table is the declaration now, so its own invariants are testable
    // rather than asserted in a comment that can drift.
    for (const c of MANAGER_CAPABILITY_VOCABULARY) {
      expect(c.label && c.label.length, `${c.key} has no operator-facing label`).toBeTruthy();
      expect(['windows', 'posix']).toContain(c.platforms[0]);
      if (c.gateExcluded !== undefined) {
        expect(c.gateExcluded.length, `${c.key} is excluded with no stated reason`).toBeGreaterThan(20);
      }
    }
    // The exclusions are exactly the keys that are excluded - a key cannot be
    // both gate-accepted and explained-away.
    const accepted = new Set(MANAGER_CAPABILITY_VOCABULARY.filter((c) => !c.gateExcluded).map((c) => c.key));
    for (const c of MANAGER_CAPABILITY_VOCABULARY.filter((x) => x.gateExcluded)) {
      expect(accepted.has(c.key), `${c.key} is both accepted and excluded`).toBe(false);
      expect(managerGateExclusion(c.key).length, `${c.key} lost its exclusion reason`).toBeGreaterThan(0);
    }
    // POSITIVE CONTROL: the table is not empty and the derived set is not empty,
    // so nothing above is passing on an empty extraction.
    expect(MANAGER_CAPABILITY_VOCABULARY.length).toBeGreaterThanOrEqual(10);
    expect(managerGateKeys('Linux', 'pkg_update').length).toBeGreaterThan(3);
    expect(managerGateKeys('Windows', 'pkg_update').map((c) => c.key)).toEqual(['winget', 'choco']);
  });
});
