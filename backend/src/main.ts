import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import pino from 'pino';
import * as pinoHttpMod from 'pino-http';
const pinoHttp: any = (pinoHttpMod as any).default ?? pinoHttpMod;
import { authRouter } from './modules/auth/routes.js';
import { inventoryRouter } from './modules/inventory/routes.js';
import { vulnRouter } from './modules/vuln/routes.js';
import { lifecycleRouter } from './modules/lifecycle/routes.js';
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
import jwt from 'jsonwebtoken';
import { getCspConfig } from './lib/csp.js';
import { isRevoked } from './lib/pki.js';
// Worker side-effect imports: modules that self-schedule on load.
// (Pattern used by lifecycle/routes.ts for worker/lifecycle-feed.js.)
import './worker/slaChecker.js';

// Express 4 + async handlers with no asyncHandler wrapper means any missed
// try/catch rejects a promise the router never sees — Node's default is to
// crash the process. Log but don't crash; pino-http middleware logs the
// request context for correlation.
process.on('unhandledRejection', (reason) => {
  console.error('[FATAL] unhandled rejection:', reason);
});

const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

export const app = express();
// F09 Security Hardening: HSTS 63072000 includeSubDomains preload + CSP default-src 'self'
app.use(helmet({
  crossOriginEmbedderPolicy: false,
  hsts: { maxAge: 63072000, includeSubDomains: true, preload: true },
  contentSecurityPolicy: getCspConfig(),
}));
 // CORS strict origin list (air-gapped on-prem)
const rawCors = process.env.CORS_ORIGIN?.split(',').map(s => s.trim()).filter(Boolean);
const corsOriginList = rawCors && rawCors.length ? rawCors : ['http://localhost:3000', 'http://127.0.0.1:3000'];
const corsOptions: any = {
  origin: (origin: string | undefined, cb: (err: Error | null, allow?: boolean) => void) => {
    if (!origin) return cb(null, true);
    if (corsOriginList.includes(origin)) return cb(null, true);
    return cb(new Error('Not allowed by CORS'));
  },
  credentials: true,
};
app.use(cors(corsOptions));
app.use(express.json({ limit: '50mb' }));
// Handle preflight quickly
app.options('*', cors(corsOptions));
app.use(pinoHttp({ logger }));
app.use(rateLimitMiddleware);

app.get('/health', async (_req, res) => {
  const { cacheKind } = await import('./lib/cache.js');
  res.json({ status: 'ok', version: '0.1.0', mode: 'on-prem', cache: cacheKind() });
});
app.get('/api/v1/health', (_req, res) => res.json({ status: 'ok' }));

// --- AUTH GUARD: all writes require JWT + RBAC; agent endpoints use device identity; GETs public unless VMR_PUBLIC_READ=false ---
// Agent-facing paths (device identity via enroll token / device id, no user JWT):
// agents/<id>/(heartbeat|inventory|result) — result is the agent's command-report endpoint
// and remediations/<id>/result is its alias (agent posts there per shared protocol)
const agentPath = /^\/api\/v1\/(agents\/[^/]+\/(heartbeat|inventory|result)|remediations\/[^/]+\/result($|\?)|enroll($|\/)|agent\/)/;
// Auth routes (login, enroll-token) are pre-auth by design:
const authPath = /^\/api\/v1\/auth\/(login|enroll-token|enroll($|\/))/;
const PUBLIC_READ = process.env.VMR_PUBLIC_READ !== 'false'; // dev default: reads open, writes locked
const WRITE_ROLES = ['SuperAdmin', 'TenantAdmin', 'Analyst', 'Operator']; // Auditor/Viewer = read-only (least privilege)
const JWT_SECRET_MAIN = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';

app.use('/api/v1', async (req: any, res, next) => {
  if (req.path === '/health') return next();
  const url = req.originalUrl || req.url;
  if (agentPath.test(url)) {
    // F09 mTLS: agent endpoints accept EITHER a valid X-VMR-Cert-Fingerprint
    // (device identity, fail-closed against the enrolled fingerprint) OR a valid
    // user JWT (operators/dashboard acting for a device). Anonymous callers are
    // rejected for existing devices; unknown IDs fall through to the route 404.
    const fpHeader = (req.headers['x-vmr-cert-fingerprint'] as string) || '';
    const devMatch = url.match(/\/agents\/([^\/\?]+)\/(heartbeat|inventory|result)/) || url.match(/\/devices\/([^\/\?]+)\/inventory/) || url.match(/\/remediations\/([^\/\?]+)\/result/);
    if (devMatch) {
      const deviceId = devMatch[1];
      if (deviceId && deviceId !== 'enroll' && deviceId !== 'agent' && deviceId !== 'enroll-token') {
        try {
          const { isDbAvailable } = await import('./lib/prisma.js');
          // Skip the mTLS/CRL check entirely when DB is unavailable (fallback
          // in-memory stores have no cert state; routes handle auth themselves).
          if (await isDbAvailable()) {
            const { prisma } = await import('./lib/prisma.js');
            const dev: any = await prisma.device.findUnique({ where: { id: deviceId }, select: { certFingerprint: true, agent: { select: { certExpiry: true } } } });
            // Unknown IDs fall through to the route 404 (do not 401 here).
            if (dev) {
              // CRL + expiry: revoked or expired device certs are rejected even
              // with an otherwise valid identity. Dashboard-created devices with
              // null fingerprint keep working via the JWT fallback below; only
              // enforce revocation/expiry when stored cert state exists.
              const expiry = dev.agent?.certExpiry ? new Date(dev.agent.certExpiry) : null;
              if (expiry && Number.isFinite(expiry.getTime()) && expiry.getTime() < Date.now()) {
                return res.status(401).json({ error: 'Device certificate expired' });
              }
              try {
                const storedFp = dev.certFingerprint ? String(dev.certFingerprint) : '';
                if ((storedFp && isRevoked(storedFp)) || isRevoked(deviceId)) {
                  return res.status(401).json({ error: 'Device certificate revoked' });
                }
              } catch {}
              const fpOk = !!fpHeader && !!dev.certFingerprint && fpHeader.toLowerCase() === dev.certFingerprint.toLowerCase();
              if (!fpOk) {
                let jwtOk = false;
                const h = req.headers.authorization as string | undefined;
                if (h?.startsWith('Bearer ')) {
                  try {
                    jwt.verify(h.slice(7), JWT_SECRET_MAIN);
                    if (!(await isTokenRevoked(h.slice(7)))) jwtOk = true;
                  } catch {}
                }
                if (!jwtOk) {
                  return res.status(401).json({ error: 'Invalid or missing client cert fingerprint' });
                }
              }
            }
          }
        } catch {}
      }
    }
    return next();
  }
  if (authPath.test(url)) return next();            // pre-auth routes
  if (PUBLIC_READ && req.method === 'GET') return next();
  // Chain: verify JWT first (populates req.user), then blacklist check, then RBAC role check
  return authRequired(req as any, res, async () => {
    const token = (req.headers.authorization || '').slice(7);
    // Fail-open on the revocation check: if the cache/Redis backend is down,
    // blacklistHas rejects and an unhandled rejection here would crash the
    // process on the hottest auth path. The JWT signature is already verified
    // above (authRequired), so treating the token as NOT revoked on this
    // secondary, defense-in-depth check only risks a window where a revoked
    // token stays valid until Redis recovers — acceptable vs. a full outage.
    let revoked = false;
    try {
      revoked = await isTokenRevoked(token);
    } catch (e) {
      logger.warn({ err: e }, 'Token revocation check unavailable — failing open');
    }
    if (revoked) return res.status(401).json({ error: 'Token revoked (logged out)' });
    requireRole(...WRITE_ROLES)(req, res, next);
  });
});

app.use('/api/v1/auth', authRouter);
app.use('/api/v1/devices', inventoryRouter);
app.use('/api/v1/findings', vulnRouter);
app.use('/api/v1/lifecycle', lifecycleRouter);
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

const PORT_PARSED = parseInt(process.env.PORT || '3001', 10);
const PORT = Number.isNaN(PORT_PARSED) ? 3001 : PORT_PARSED;
// Fail-closed secrets: refuse to boot in production with default dev secrets.
const DEFAULT_JWT_SECRET = 'dev_only_change_me_32_chars_min';
const DEFAULT_ENROLL_SECRET = 'dev_enroll_secret_change_me';
if (process.env.NODE_ENV === 'production') {
  if (!process.env.JWT_SECRET || process.env.JWT_SECRET === DEFAULT_JWT_SECRET) {
    throw new Error('Refusing to boot: JWT_SECRET must be set to a non-default value in production');
  }
  if (!process.env.ENROLL_TOKEN_SECRET || process.env.ENROLL_TOKEN_SECRET === DEFAULT_ENROLL_SECRET) {
    throw new Error('Refusing to boot: ENROLL_TOKEN_SECRET must be set to a non-default value in production');
  }
}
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
