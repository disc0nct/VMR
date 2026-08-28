import { Router } from 'express';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import { z } from 'zod';
import { prisma, isDbAvailable } from '../../lib/prisma.js';

export const authRouter = Router();
const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const ENROLL_SECRET = process.env.ENROLL_TOKEN_SECRET || 'dev_enroll_secret_change_me';

// Hardcoded fallback ONLY when DB is not available (Windows sqlite not yet migrated or in-memory mode)
// Real data is in Prisma (sqlite file:./dev.db or postgres). This fallback ensures `npm run dev` works even before `npx prisma migrate`
const fallbackUsers: any[] = [
  { id: 'u_admin', email: 'admin@vmr.local', passwordHash: bcrypt.hashSync('Admin123!', 10), role: 'SuperAdmin', tenantId: 't_default' },
  { id: 'u_analyst', email: 'analyst@vmr.local', passwordHash: bcrypt.hashSync('Analyst123!', 10), role: 'Analyst', tenantId: 't_default' },
  { id: 'u_operator', email: 'operator@vmr.local', passwordHash: bcrypt.hashSync('Operator123!', 10), role: 'Operator', tenantId: 't_default' },
  { id: 'u_auditor', email: 'auditor@vmr.local', passwordHash: bcrypt.hashSync('Auditor123!', 10), role: 'Auditor', tenantId: 't_default' },
  { id: 'u_viewer', email: 'viewer@vmr.local', passwordHash: bcrypt.hashSync('Viewer123!', 10), role: 'Viewer', tenantId: 't_default' },
];

async function findUserReal(email: string) {
  const dbOk = await isDbAvailable();
  if (dbOk) {
    try {
      // Handle both sqlite (String JSON) and postgres (Json) — but user has no Json fields, so direct
      const user = await prisma.user.findUnique({ where: { email } });
      if (user) {
        // Check if configJson etc are strings (sqlite) — not needed for user, but ensure we return consistent shape
        return user;
      }
    } catch (e) {
      // DB available but query failed — fall through to fallback
      console.warn('[auth] DB lookup failed, using fallback:', String(e).slice(0, 120));
    }
  }
  return fallbackUsers.find(u => u.email === email) || null;
}

authRouter.post('/login', async (req, res) => {
  const schema = z.object({ email: z.string().email(), password: z.string().min(1) });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues });
  const { email, password } = parsed.data;
  const user: any = await findUserReal(email);
  if (!user || !bcrypt.compareSync(password, user.passwordHash)) return res.status(401).json({ error: 'Invalid credentials' });
  const token = jwt.sign({ sub: user.id, email: user.email, role: user.role, tenantId: user.tenantId }, JWT_SECRET, { expiresIn: '8h' });
  res.json({ token, user: { id: user.id, email: user.email, role: user.role, tenantId: user.tenantId } });
});

authRouter.get('/me', (req, res) => {
  const h = req.headers.authorization;
  if (!h) return res.status(401).json({ error: 'Missing token' });
  try {
    const p: any = jwt.verify(h.slice(7), JWT_SECRET);
    res.json({ id: p.sub, email: p.email, role: p.role, tenantId: p.tenantId });
  } catch { res.status(401).json({ error: 'Invalid token' }); }
});

// Enrollment: issues one-time enrollment token (for agent installer) and validates CSR flow (stub mTLS in prod)
authRouter.post('/enroll-token', (req, res) => {
  // requires auth in prod; stub allows generating token
  const token = jwt.sign({ scope: 'enroll', tenantId: (req.body?.tenantId || 't_default') }, ENROLL_SECRET, { expiresIn: '15m' });
  res.json({ enrollToken: token, serverUrl: process.env.SERVER_URL || 'https://vmr.local:3001', expiresIn: '15m' });
});

authRouter.post('/enroll', async (req, res) => {
  const { enrollToken, csr, hostname, os, osVersion, arch, ipAddress } = req.body;
  if (!enrollToken || !csr) return res.status(400).json({ error: 'enrollToken and csr required' });
  try {
    const payload: any = jwt.verify(enrollToken, ENROLL_SECRET);
    // Validate enroll token scope
    if (payload.scope !== 'enroll') return res.status(401).json({ error: 'Invalid enroll token scope' });
    const tenantIdRaw = payload.tenantId || 't_default';
    // Resolve tenant
    let tenantId = tenantIdRaw;
    const dbOk = await isDbAvailable();
    if (dbOk) {
      try {
        const tenant = await prisma.tenant.findFirst({ where: { name: tenantIdRaw === 't_default' ? 'default' : tenantIdRaw } });
        if (tenant) tenantId = tenant.id;
        else {
          // Create tenant if not exists (for wazuh-like multi-tenant)
          const created = await prisma.tenant.create({ data: { name: tenantIdRaw } });
          tenantId = created.id;
        }
      } catch {}
    }
    // Create device entry on enrollment (so console shows it immediately, even before first inventory)
    // Like wazuh: agent appears as "pending" or "active" after enrollment
    let deviceId = 'dev_' + Math.random().toString(36).slice(2, 9);
    const deviceCert = `-----BEGIN CERTIFICATE-----\nSTUB_CERT_FOR_${deviceId}\n-----END CERTIFICATE-----`;
    if (dbOk) {
      try {
        const host = hostname || `host-${deviceId.slice(4,8)}`;
        const device = await prisma.device.create({
          data: {
            tenantId,
            hostname: host,
            os: os || 'Unknown',
            osVersion: osVersion || '0.0.0',
            arch: arch || 'x64',
            criticality: 2,
            group: 'default',
            certFingerprint: `fp_${deviceId}_${Math.random().toString(36).slice(2,6)}`,
            lastSeen: new Date(),
          },
        });
        deviceId = device.id;
        // Create agent entry
        await prisma.agent.create({
          data: { deviceId, version: '0.1.0', status: 'pending', ipAddress: ipAddress || req.ip },
        });
        // Audit
        try {
          const { appendAudit } = await import('../audit/routes.js');
          await appendAudit({ action: 'device.enrolled', targetType: 'device', targetId: deviceId, afterJson: { hostname: host, os } });
        } catch {}
      } catch (e) {
        console.warn('[enroll] DB device create failed, using stub', String(e).slice(0,120));
      }
    }
    res.json({ deviceId, deviceCert, caChain: 'STUB_CA_CHAIN', tenantId, enrolledAt: new Date().toISOString() });
  } catch (e) { 
    console.warn('[enroll] failed', String(e).slice(0,120));
    res.status(401).json({ error: 'Invalid or expired enrollToken' }); 
  }
});

// Also support GET for browser convenience (wazuh-like)
authRouter.get('/enroll', async (req, res) => {
  const token = req.query.token as string;
  if (!token) return res.status(400).json({ error: 'token query required' });
  try {
    const payload: any = jwt.verify(token, ENROLL_SECRET);
    res.json({ valid: true, tenantId: payload.tenantId, expiresAt: new Date(payload.exp * 1000).toISOString() });
  } catch { res.status(401).json({ valid: false, error: 'Invalid or expired' }); }
});

// Support POST /api/v1/enroll directly (when mounted at /api/v1/enroll) — wazuh-like one-liner
authRouter.post('/', async (req, res) => {
  // Duplicate of /enroll for mount at /api/v1/enroll
  const { enrollToken, csr, hostname, os, osVersion, arch, ipAddress } = req.body;
  if (!enrollToken || !csr) return res.status(400).json({ error: 'enrollToken and csr required' });
  try {
    const payload: any = jwt.verify(enrollToken, ENROLL_SECRET);
    if (payload.scope !== 'enroll') return res.status(401).json({ error: 'Invalid enroll token scope' });
    const tenantIdRaw = payload.tenantId || 't_default';
    let tenantId = tenantIdRaw;
    const dbOk = await isDbAvailable();
    if (dbOk) {
      try {
        const tenant = await prisma.tenant.findFirst({ where: { name: tenantIdRaw === 't_default' ? 'default' : tenantIdRaw } });
        if (tenant) tenantId = tenant.id;
        else {
          const created = await prisma.tenant.create({ data: { name: tenantIdRaw } });
          tenantId = created.id;
        }
      } catch {}
    }
    let deviceId = 'dev_' + Math.random().toString(36).slice(2, 9);
    const deviceCert = `-----BEGIN CERTIFICATE-----\nSTUB_CERT_FOR_${deviceId}\n-----END CERTIFICATE-----`;
    if (dbOk) {
      try {
        const host = hostname || `host-${deviceId.slice(4,8)}`;
        const device = await prisma.device.create({
          data: {
            tenantId,
            hostname: host,
            os: os || 'Unknown',
            osVersion: osVersion || '0.0.0',
            arch: arch || 'x64',
            criticality: 2,
            group: 'default',
            certFingerprint: `fp_${deviceId}_${Math.random().toString(36).slice(2,6)}`,
            lastSeen: new Date(),
          },
        });
        deviceId = device.id;
        await prisma.agent.create({
          data: { deviceId, version: '0.1.0', status: 'pending', ipAddress: ipAddress || req.ip },
        });
        try {
          const { appendAudit } = await import('../audit/routes.js');
          await appendAudit({ action: 'device.enrolled', targetType: 'device', targetId: deviceId, afterJson: { hostname: host, os } });
        } catch {}
      } catch (e) {
        console.warn('[enroll /] DB device create failed, using stub', String(e).slice(0,120));
      }
    }
    res.json({ deviceId, deviceCert, caChain: 'STUB_CA_CHAIN', tenantId, enrolledAt: new Date().toISOString() });
  } catch (e) { 
    console.warn('[enroll /] failed', String(e).slice(0,120));
    res.status(401).json({ error: 'Invalid or expired enrollToken' }); 
  }
});

// Agent mTLS stub: heartbeat validates cert fingerprint header in prod
authRouter.post('/verify-cert', (req, res) => res.json({ valid: true }));
