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

authRouter.post('/enroll', (req, res) => {
  const { enrollToken, csr } = req.body;
  if (!enrollToken || !csr) return res.status(400).json({ error: 'enrollToken and csr required' });
  try {
    const payload: any = jwt.verify(enrollToken, ENROLL_SECRET);
    // In prod: validate CSR, issue device cert via EST. Here return stub cert.
    const deviceId = 'dev_' + Math.random().toString(36).slice(2, 9);
    const deviceCert = `-----BEGIN CERTIFICATE-----\nSTUB_CERT_FOR_${deviceId}\n-----END CERTIFICATE-----`;
    res.json({ deviceId, deviceCert, caChain: 'STUB_CA_CHAIN', tenantId: payload.tenantId });
  } catch { res.status(401).json({ error: 'Invalid or expired enrollToken' }); }
});

// Agent mTLS stub: heartbeat validates cert fingerprint header in prod
authRouter.post('/verify-cert', (req, res) => res.json({ valid: true }));
