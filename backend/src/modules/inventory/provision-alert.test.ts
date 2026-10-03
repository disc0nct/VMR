import { describe, it, expect } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app } from "../../main.js";
import { prisma, isDbAvailable } from "../../lib/prisma.js";
import { getDispatchLogs } from "../integration/dispatcher.js";
import { webhooks } from "../integration/routes.js";
import { PROVISION_FAIL_ALERT_AFTER } from "../../lib/provision-health.js";
import { requireDb } from '../../../tests/require-db.js';

// Wiring: heartbeat `provision` blocks drive per-device+kind streaks persisted
// on Agent; manager.provision_failed fires once at the threshold,
// manager.provision_recovered fires on the next success.
const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const op = () => `Bearer ${jwt.sign({ sub: 'test-operator', email: 'operator@test.local', role: 'Operator', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);
const FAIL_EVT = 'manager.provision_failed';
const OK_EVT = 'manager.provision_recovered';

async function createDevice(hostname: string) {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({
    data: { id: 'dev_prov_' + uid(), tenantId: tenant.id, hostname, os: 'Windows', osVersion: '10.0.10240', arch: 'x64', criticality: 2, group: 'lab' } as any,
  });
  await prisma.agent.create({ data: { deviceId: dev.id, version: '0.1.0', status: 'active', lastHeartbeat: new Date() } as any });
  return dev;
}

async function cleanupDevice(deviceId: string) {
  try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch {}
  // BE-055: the device's audit events STAY. This file asserts on the in-memory
  // dispatch log, never on audit rows, so the delete it used to do here only
  // removed rows from the middle of the hash chain — which is the tamper
  // `GET /audit/verify` reports, to every suite that ran afterwards.
  try { await prisma.device.delete({ where: { id: deviceId } }); } catch {}
}

function eventCount(event: string, since: string, url?: string) {
  return getDispatchLogs(200).filter((e: any) => e.event === event && String(e.timestamp) >= since && (!url || e.url === url)).length;
}

function failBeat(devId: string, kind = 'choco-legacy', error = 'boom') {
  return request(app).post(`/api/v1/agents/${devId}/heartbeat`).set("Authorization", op())
    .send({ status: 'online', provision: { kind, ok: false, error, at: new Date().toISOString() } });
}
function okBeat(devId: string, kind = 'choco-legacy') {
  return request(app).post(`/api/v1/agents/${devId}/heartbeat`).set("Authorization", op())
    .send({ status: 'online', provision: { kind, ok: true, at: new Date().toISOString() } });
}
async function agentRow(deviceId: string) {
  return prisma.agent.findFirst({ where: { deviceId } }) as any;
}

describe("heartbeat provision-failure alerting", () => {
  it("counts failures without firing below threshold", async () => {
        await requireDb('provision-alert');
    const dev = await createDevice('prov-count-' + uid());
    const stub: any = { id: 'wh_provc_' + uid(), url: 'https://siem.local/prov', event: FAIL_EVT, enabled: true, global: true };
    webhooks.push(stub);
    const since = new Date().toISOString();
    try {
      for (let i = 0; i < PROVISION_FAIL_ALERT_AFTER - 1; i++) {
        const r = await failBeat(dev.id);
        expect(r.status).toBe(200);
      }
      const a = await agentRow(dev.id);
      expect(a.provisionFailCount).toBe(PROVISION_FAIL_ALERT_AFTER - 1);
      expect(a.lastProvisionFailKind).toBe('choco-legacy');
      expect(eventCount(FAIL_EVT, since, stub.url)).toBe(0);
    } finally {
      const ix = webhooks.findIndex((w: any) => w.id === stub.id);
      if (ix >= 0) webhooks.splice(ix, 1);
      await cleanupDevice(dev.id);
    }
  });

  it("fires exactly once at threshold, then stays quiet on further failures", async () => {
        await requireDb('provision-alert');
    const dev = await createDevice('prov-fire-' + uid());
    const stub: any = { id: 'wh_prov_' + uid(), url: 'https://siem.local/prov', event: FAIL_EVT, enabled: true, global: true };
    webhooks.push(stub);
    const since = new Date().toISOString();
    try {
      const before = eventCount(FAIL_EVT, since, stub.url);
      for (let i = 0; i < PROVISION_FAIL_ALERT_AFTER + 1; i++) {
        const r = await failBeat(dev.id);
        expect(r.status).toBe(200);
      }
      expect(eventCount(FAIL_EVT, since, stub.url) - before).toBe(1);
    } finally {
      const ix = webhooks.findIndex((w: any) => w.id === stub.id);
      if (ix >= 0) webhooks.splice(ix, 1);
      await cleanupDevice(dev.id);
    }
  });

  it("success after a streak recovers, resets, and stays silent when clean", async () => {
        await requireDb('provision-alert');
    const dev = await createDevice('prov-ok-' + uid());
    const stubF: any = { id: 'wh_pwf_' + uid(), url: 'https://siem.local/prov', event: FAIL_EVT, enabled: true, global: true };
    const stubR: any = { id: 'wh_pwr_' + uid(), url: 'https://siem.local/prov', event: OK_EVT, enabled: true, global: true };
    webhooks.push(stubF, stubR);
    const since = new Date().toISOString();
    try {
      const beforeF = eventCount(FAIL_EVT, since, stubF.url);
      const beforeR = eventCount(OK_EVT, since, stubR.url);
      for (let i = 0; i < PROVISION_FAIL_ALERT_AFTER; i++) await failBeat(dev.id);
      expect(eventCount(FAIL_EVT, since, stubF.url) - beforeF).toBe(1);
      const r = await okBeat(dev.id);
      expect(r.status).toBe(200);
      expect(eventCount(OK_EVT, since, stubR.url) - beforeR).toBe(1);
      const a = await agentRow(dev.id);
      expect(a.provisionFailCount).toBe(0);
      const r2 = await okBeat(dev.id);
      expect(r2.status).toBe(200);
      expect(eventCount(OK_EVT, since, stubR.url) - beforeR).toBe(1);
    } finally {
      for (const s of [stubF, stubR]) { const ix = webhooks.findIndex((w: any) => w.id === s.id); if (ix >= 0) webhooks.splice(ix, 1); }
      await cleanupDevice(dev.id);
    }
  });

  it("garbage or missing provision blocks are ignored (200, counters untouched)", async () => {
        await requireDb('provision-alert');
    const dev = await createDevice('prov-garbage-' + uid());
    try {
      for (const body of [{ status: 'online' }, { status: 'online', provision: null }, { status: 'online', provision: { kind: 42, ok: 'maybe' } }, { status: 'online', provision: { ok: false } }]) {
        const r = await request(app).post(`/api/v1/agents/${dev.id}/heartbeat`).set("Authorization", op()).send(body);
        expect(r.status).toBe(200);
      }
      const a = await agentRow(dev.id);
      expect(a.provisionFailCount || 0).toBe(0);
    } finally { await cleanupDevice(dev.id); }
  });
});
