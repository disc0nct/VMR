import { describe, it, expect } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import forge from "node-forge";
import { app } from "../../main.js";
import { prisma, isDbAvailable } from "../../lib/prisma.js";

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const ENROLL_SECRET = process.env.ENROLL_TOKEN_SECRET || 'dev_enroll_secret_change_me';
const op = () => `Bearer ${jwt.sign({ sub: 'test-operator', email: 'operator@test.local', role: 'Operator', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);

// Real self-signed CSR via node-forge (same shape the Go agent posts).
function makeCsr(cn: string): string {
  const keys = forge.pki.rsa.generateKeyPair(1024);
  const csr = forge.pki.createCertificationRequest();
  csr.publicKey = keys.publicKey;
  csr.setSubject([{ name: "commonName", value: cn }]);
  csr.sign(keys.privateKey, forge.md.sha256.create());
  return forge.pki.certificationRequestToPem(csr);
}

function enrollJwt() {
  return jwt.sign({ scope: 'enroll', tenantId: 't_default' }, ENROLL_SECRET, { expiresIn: '15m' });
}

async function cleanupDevice(deviceId: string) {
  try { await prisma.software.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.finding.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.device.delete({ where: { id: deviceId } }); } catch {}
}

describe("enroll marks host instantly online", () => {
  it("POST /api/v1/auth/enroll -> device lists as online with active agent heartbeat", async () => {
    if (!(await isDbAvailable())) return;
    const host = 'enroll-online-' + uid();
    const r = await request(app).post("/api/v1/auth/enroll").send({
      enrollToken: enrollJwt(), csr: makeCsr(host),
      hostname: host, os: 'Linux', osVersion: '22.04', arch: 'x64',
    });
    expect(r.status).toBe(200);
    expect(typeof r.body.deviceId).toBe('string');
    try {
      // Agent row carries an instant heartbeat (enrollment counts as check-in).
      const agent: any = await prisma.agent.findUnique({ where: { deviceId: r.body.deviceId } });
      expect(agent).not.toBeNull();
      expect(agent.status).toBe('active');
      expect(agent.lastHeartbeat).not.toBeNull();
      expect(Date.now() - new Date(agent.lastHeartbeat).getTime()).toBeLessThan(120_000);
      // Platform list computes online from that heartbeat (< 5 min window).
      const list = await request(app).get("/api/v1/devices").set("Authorization", op());
      expect(list.status).toBe(200);
      const row = (list.body.devices || []).find((d: any) => d.hostname === host);
      expect(row).toBeDefined();
      expect(row.online).toBe(true);
    } finally {
      await cleanupDevice(r.body.deviceId);
    }
  });

  it("POST /api/v1/enroll (one-liner mount) -> same instant-online", async () => {
    if (!(await isDbAvailable())) return;
    const host = 'enroll-online2-' + uid();
    const r = await request(app).post("/api/v1/enroll").send({
      enrollToken: enrollJwt(), csr: makeCsr(host),
      hostname: host, os: 'Windows', osVersion: '11', arch: 'x64',
    });
    expect(r.status).toBe(200);
    try {
      const agent: any = await prisma.agent.findUnique({ where: { deviceId: r.body.deviceId } });
      expect(agent?.status).toBe('active');
      expect(agent?.lastHeartbeat).not.toBeNull();
      const list = await request(app).get("/api/v1/devices").set("Authorization", op());
      const row = (list.body.devices || []).find((d: any) => d.hostname === host);
      expect(row?.online).toBe(true);
    } finally {
      await cleanupDevice(r.body.deviceId);
    }
  });
});

describe("P3: enroll-token validation is body-POST only + login hardening", () => {
  it("GET /api/v1/auth/enroll?token= is gone (no bearer token in query/logs)", async () => {
    // Anonymous: the global gate 401s (the old route would have 200'd on a
    // valid token with no auth at all). Authed: no route matches (404).
    const anon = await request(app).get("/api/v1/auth/enroll?token=" + encodeURIComponent(enrollJwt()));
    expect(anon.status).toBe(401);
    const authed = await request(app).get("/api/v1/auth/enroll?token=" + encodeURIComponent(enrollJwt())).set("Authorization", op());
    expect(authed.status).toBe(404);
  });
  it("POST /api/v1/auth/enroll/validate accepts body tokens, rejects junk", async () => {
    const good = await request(app).post("/api/v1/auth/enroll/validate").send({ token: enrollJwt() });
    expect(good.status).toBe(200);
    expect(good.body.valid).toBe(true);
    expect(good.headers['cache-control']).toMatch(/no-store/);
    const bad = await request(app).post("/api/v1/auth/enroll/validate").send({ token: 'bogus' });
    expect(bad.status).toBe(401);
    const missing = await request(app).post("/api/v1/auth/enroll/validate").send({});
    expect(missing.status).toBe(400);
  });
  it("unknown email on a seeded DB stays 401 (no demo fallback for deleted accounts)", async () => {
    if (!(await isDbAvailable())) return;
    const r = await request(app).post("/api/v1/auth/login").send({ email: `nosuch-${uid()}@test.local`, password: 'anything' });
    expect(r.status).toBe(401);
  });
});
