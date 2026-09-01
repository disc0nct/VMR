import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import morgan from 'morgan';
import pino from 'pino';
import * as pinoHttpMod from 'pino-http';
const pinoHttp: any = (pinoHttpMod as any).default ?? pinoHttpMod;
import { authRouter } from './modules/auth/routes.js';
import { inventoryRouter } from './modules/inventory/routes.js';
import { vulnRouter } from './modules/vuln/routes.js';
import { remediationRouter } from './modules/remediation/routes.js';
import { policyRouter } from './modules/policy/routes.js';
import { scanRouter } from './modules/scan/routes.js';
import { reportRouter } from './modules/report/routes.js';
import { auditRouter } from './modules/audit/routes.js';
import { integrationRouter } from './modules/integration/routes.js';
import { intelRouter } from './modules/intel/routes.js';
import { agentRouter } from './modules/agent/routes.js';
import { usersRouter } from './modules/users/routes.js';
import { settingsRouter } from './modules/settings/routes.js';
import { rateLimitMiddleware } from './middleware/rateLimit.js';
import { errorHandler } from './middleware/errorHandler.js';
import { authRequired, requireRole } from './middleware/auth.js';
import { isTokenRevoked } from './modules/auth/routes.js';
import https from 'node:https';
import fs from 'node:fs';

const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

export const app = express();
app.use(helmet({ crossOriginEmbedderPolicy: false }));
// CORS: allow any origin in dev (reflects request origin when credentials true), or split CORS_ORIGIN list in prod
const corsOrigin = process.env.CORS_ORIGIN
  ? process.env.CORS_ORIGIN.split(',').map(s => s.trim()).filter(Boolean)
  : true; // true = reflect request origin (works with credentials)
app.use(cors({ origin: corsOrigin as any, credentials: true }));
app.use(express.json({ limit: '50mb' }));
// Handle preflight quickly
app.options('*', cors({ origin: corsOrigin as any, credentials: true }));
app.use(pinoHttp({ logger }));
app.use(morgan('combined'));
app.use(rateLimitMiddleware);

app.get('/health', async (_req, res) => {
  const { cacheKind } = await import('./lib/cache.js');
  res.json({ status: 'ok', version: '0.1.0', mode: 'on-prem', cache: cacheKind() });
});
app.get('/api/v1/health', (_req, res) => res.json({ status: 'ok' }));

// --- AUTH GUARD: all writes require JWT + RBAC; agent endpoints use device identity; GETs public unless VMR_PUBLIC_READ=false ---
// Agent-facing paths (device identity via enroll token / device id, no user JWT):
const agentPath = /^\/api\/v1\/(agents\/[^/]+\/(heartbeat|inventory)|enroll($|\/)|agent\/)/;
// Auth routes (login, enroll-token) are pre-auth by design:
const authPath = /^\/api\/v1\/auth\/(login|enroll-token|enroll($|\/))/;
const PUBLIC_READ = process.env.VMR_PUBLIC_READ !== 'false'; // dev default: reads open, writes locked
const WRITE_ROLES = ['SuperAdmin', 'Analyst', 'Operator']; // Auditor/Viewer = read-only (least privilege)

app.use('/api/v1', async (req: any, res, next) => {
  if (req.path === '/health') return next();
  const url = req.originalUrl || req.url;
  if (agentPath.test(url)) return next();           // agent identity model
  if (authPath.test(url)) return next();            // pre-auth routes
  if (PUBLIC_READ && req.method === 'GET') return next();
  // Chain: verify JWT first (populates req.user), then blacklist check, then RBAC role check
  return authRequired(req as any, res, async () => {
    const token = (req.headers.authorization || '').slice(7);
    if (await isTokenRevoked(token)) return res.status(401).json({ error: 'Token revoked (logged out)' });
    requireRole(...WRITE_ROLES)(req, res, next);
  });
});

app.use('/api/v1/auth', authRouter);
app.use('/api/v1/devices', inventoryRouter);
app.use('/api/v1/findings', vulnRouter);
app.use('/api/v1/remediations', remediationRouter);
app.use('/api/v1/policies', policyRouter);
app.use('/api/v1/scans', scanRouter);
app.use('/api/v1/reports', reportRouter);
app.use('/api/v1/audit', auditRouter);
app.use('/api/v1/integrations', integrationRouter);
app.use('/api/v1/intel', intelRouter);
app.use('/api/v1/agent', agentRouter);
// Users management — SuperAdmin only
app.use('/api/v1/users', authRequired, requireRole('SuperAdmin'), usersRouter);
// Platform settings — all authenticated users can read, SuperAdmin only for writes
app.use('/api/v1/settings', settingsRouter);

// agent compatibility (legacy)
app.use('/api/v1/agents', inventoryRouter);
app.use('/api/v1/enroll', authRouter);

app.use(errorHandler);

const PORT = parseInt(process.env.PORT || '3001', 10);
const TLS_KEY = process.env.TLS_KEY_PATH;
const TLS_CERT = process.env.TLS_CERT_PATH;
if (process.env.NODE_ENV !== 'test') {
  if (TLS_KEY && TLS_CERT && fs.existsSync(TLS_KEY) && fs.existsSync(TLS_CERT)) {
    https.createServer(
      { key: fs.readFileSync(TLS_KEY), cert: fs.readFileSync(TLS_CERT) },
      app as any
    ).listen(PORT, () => logger.info(`VMR backend on https://:${PORT} (on-prem, TLS)`));
  } else {
    app.listen(PORT, () => logger.info(`VMR backend on :${PORT} (on-prem, HTTP dev — set TLS_KEY_PATH/TLS_CERT_PATH for https)`));
  }
}
