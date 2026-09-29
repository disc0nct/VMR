import { describe, it, expect } from "vitest";
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { sanitizeManagerFacts, mergeManagerFacts } from "./routes.js";
import { requireDb } from '../../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const op = () => `Bearer ${jwt.sign({ sub: 'test-operator', email: 'op@test.local', role: 'Operator', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);

/**
 * R1 manager-capability feedback loop: the agent reports fresh manager facts
 * in the task-result payload (e.g. after mirror-provisioning choco mid-task),
 * and result ingest reconciles them into Agent.managersJson so the next
 * schedule-gate read sees reality — no agent restart needed.
 * Pure helpers, exported for tests.
 */
describe("sanitizeManagerFacts", () => {
  it("accepts a plain boolean map", () => {
    expect(sanitizeManagerFacts({ winget: false, choco: true })).toEqual({ winget: false, choco: true });
  });
  it("rejects non-objects", () => {
    expect(sanitizeManagerFacts(null)).toBeNull();
    expect(sanitizeManagerFacts("x")).toBeNull();
    expect(sanitizeManagerFacts([1])).toBeNull();
    expect(sanitizeManagerFacts(42)).toBeNull();
  });
  it("drops non-boolean values and bad keys, keeps the rest", () => {
    expect(sanitizeManagerFacts({ choco: true, winget: "yes", "../x": true, "": false })).toEqual({ choco: true });
  });
  it("returns null when nothing valid remains", () => {
    expect(sanitizeManagerFacts({ winget: "yes" })).toBeNull();
    expect(sanitizeManagerFacts({})).toBeNull();
  });
  it("caps entry count (DoS guard on agent-supplied keys)", () => {
    const big: any = {};
    for (let i = 0; i < 100; i++) big[`m${i}`] = true;
    const out = sanitizeManagerFacts(big)!;
    expect(out).not.toBeNull();
    expect(Object.keys(out).length).toBeLessThanOrEqual(32);
  });
});

describe("mergeManagerFacts", () => {
  it("fresh agent-reported facts win per key, old keys preserved", () => {
    expect(mergeManagerFacts({ winget: false, dism: true }, { winget: true })).toEqual({ winget: true, dism: true });
  });
  it("handles missing/invalid existing values", () => {
    expect(mergeManagerFacts(null, { choco: true })).toEqual({ choco: true });
    expect(mergeManagerFacts("junk", { choco: true })).toEqual({ choco: true });
    expect(mergeManagerFacts(undefined, { choco: true })).toEqual({ choco: true });
  });
  it("null fresh facts leave existing untouched", () => {
    expect(mergeManagerFacts({ choco: true }, null)).toEqual({ choco: true });
  });
});

describe("R1 feedback loop (result ingest reconciles Agent.managersJson)", () => {
  it("MANAGER_MISSING block -> result with fresh facts -> re-schedule passes, no restart", async () => {
        await requireDb('manager-facts-reconcile');
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    const tag = uid();
    const dev: any = await prisma.device.create({
      data: { id: 'dev_mgrfb_' + tag, tenantId: tenant.id, hostname: 'mgrfb-' + tag, os: 'Windows', osVersion: '10.0.19045', arch: 'x64', criticality: 2, group: 'workstations' } as any,
    });
    try {
      // Agent reports no usable manager: schedule must refuse.
      await prisma.agent.create({ data: { deviceId: dev.id, version: '0.1.0', status: 'active' } as any });
      await prisma.agent.update({ where: { deviceId: dev.id }, data: { managersJson: JSON.stringify({ winget: false, choco: false, dism: true }) } as any });
      const c1 = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({
        deviceId: dev.id, action: 'pkg_update', params: { pkg: 'mgrfb-pkg', targetVersion: '1.0' },
      });
      expect(c1.status).toBe(201);
      const s1 = await request(app).post(`/api/v1/remediations/${c1.body.task.id}/approve`).set('Authorization', op()).send({});
      expect([200, 201].includes(s1.status)).toBe(true);
      const blocked = await request(app).post(`/api/v1/remediations/${c1.body.task.id}/schedule`).set('Authorization', op()).send({ windowId: 'immediate', force: true });
      expect(blocked.status).toBe(409);
      expect(blocked.body.code).toBe('MANAGER_MISSING');

      // Dispatch a second task with facts unknown (simulate pre-report agent),
      // then post a result carrying fresh facts (mirror-provisioned choco).
      await prisma.agent.update({ where: { deviceId: dev.id }, data: { managersJson: null } as any }).catch(() => {});
      const none: any = await prisma.agent.findUnique({ where: { deviceId: dev.id } });
      void none;
      const c2 = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({
        deviceId: dev.id, action: 'pkg_update', params: { pkg: 'mgrfb-pkg2', targetVersion: '1.0' },
      });
      expect(c2.status).toBe(201);
      await request(app).post(`/api/v1/remediations/${c2.body.task.id}/approve`).set('Authorization', op()).send({});
      const sch = await request(app).post(`/api/v1/remediations/${c2.body.task.id}/schedule`).set('Authorization', op()).send({ windowId: 'immediate', force: true });
      expect(sch.status).toBe(200);
      const res = await request(app).post(`/api/v1/remediations/${c2.body.task.id}/result`).set('Authorization', op()).send({
        exitCode: 1, stdout: 'simulated provisioning then failure', managers: { winget: false, choco: true },
      });
      expect(res.status).toBe(200);
      const agent: any = await prisma.agent.findUnique({ where: { deviceId: dev.id } });
      const stored: any = typeof agent.managersJson === 'string' ? JSON.parse(agent.managersJson) : agent.managersJson;
      expect(stored.choco).toBe(true);

      // The gate now sees reality: a fresh task schedules cleanly.
      const c3 = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({
        deviceId: dev.id, action: 'pkg_update', params: { pkg: 'mgrfb-pkg3', targetVersion: '1.0' },
      });
      expect(c3.status).toBe(201);
      await request(app).post(`/api/v1/remediations/${c3.body.task.id}/approve`).set('Authorization', op()).send({});
      const sch3 = await request(app).post(`/api/v1/remediations/${c3.body.task.id}/schedule`).set('Authorization', op()).send({ windowId: 'immediate', force: true });
      expect(sch3.status).toBe(200);
    } finally {
      try { await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.agent.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.scan.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.device.delete({ where: { id: dev.id } }); } catch {}
    }
  });
});
