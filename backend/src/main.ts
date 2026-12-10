import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import { VmrError } from './lib/errors.js';
import helmet from 'helmet';
import pino from 'pino';
import * as pinoHttpMod from 'pino-http';
const pinoHttp: any = (pinoHttpMod as any).default ?? pinoHttpMod;
import { authRouter, enrollRouter } from './modules/auth/routes.js';
import { inventoryRouter } from './modules/inventory/routes.js';
import { vulnRouter } from './modules/vuln/routes.js';
import { lifecycleRouter } from './modules/lifecycle/routes.js';
import { remediationRouter, offlinePkgRouter } from './modules/remediation/routes.js';
import { policyRouter } from './modules/policy/routes.js';
import { scanRouter } from './modules/scan/routes.js';
import { reportRouter } from './modules/report/routes.js';
import { auditRouter } from './modules/audit/routes.js';
import { integrationRouter } from './modules/integration/routes.js';
import { intelRouter } from './modules/intel/routes.js';
import { agentRouter } from './modules/agent/routes.js';
import { estRouter } from './modules/agent/est.js';
import { postureRouter } from './modules/posture/routes.js';
import { usersRouter } from './modules/users/routes.js';
import { settingsRouter } from './modules/settings/routes.js';
import { metricsRouter, statusRouter } from './modules/status/routes.js';
import { aiRouter } from './modules/ai/routes.js';
import { rateLimitMiddleware } from './middleware/rateLimit.js';
import { errorHandler } from './middleware/errorHandler.js';
import { shutdownWorkers } from './worker/worker-registry.js';
import { asyncHandler } from './middleware/async-handler.js';
import { authRequired, requireRole } from './middleware/auth.js';
import { isTokenRevoked } from './modules/auth/routes.js';
import https from 'node:https';
import fs from 'node:fs';
import jwt from 'jsonwebtoken';
import { getCspConfig } from './lib/csp.js';
import { httpLoggerOptions } from './lib/http-logging.js';
import { csrfOriginVerdict } from './lib/csrf.js';
import { revocationStateForAny, fingerprintsEqual } from './lib/pki.js';
import { mtlsCaPath, mtlsServerOptions, isClientCertRevokedAsync, mtlsEnforceDeniesDevice } from './lib/mtls.js';
import {
  corsOriginAllowed,
  deploymentHealth,
  enforceDeploymentContract,
  formatPreflightReport,
} from './lib/deploy-contract.js';
// Worker side-effect imports: modules that self-schedule on load.
// (Pattern used by lifecycle/routes.ts for worker/lifecycle-feed.js.)
import './worker/slaChecker.js';
import './worker/exception-expiry.js';
import './worker/ingest-queue.js';
import './worker/task-timeouts.js';
import './worker/auto-dispatch.js';
import './worker/scan-scheduler.js';
import './worker/scan-watchdog.js';
import './worker/abandoned-runs-sweep.js';
import './worker/audit-checkpoint.js';
import './worker/audit-archive.js';
import './worker/report-scheduler.js';
import './worker/epss-refresh.js';
import './worker/msrc-refresh.js';
import './worker/posture-sweep.js';
import './worker/offline-bundle-gc.js';
import './worker/ai-thread-retention.js';
import { startTrivyReleaseWatcher } from './worker/trivy-release.js';
if (process.env.NODE_ENV !== 'test') startTrivyReleaseWatcher();

// Express 4 + async handlers: every async handler is registered through
// `asyncHandler` (middleware/async-handler.ts), which forwards a rejected
// promise to `next(error)` so it reaches the ONE error funnel below instead of
// becoming a process-level unhandledRejection. This listener is the LAST-RESORT
// path for rejections from code that is not a route handler (worker timers,
// fire-and-forget helpers); it logs and counts, and it must never turn an
// ordinary request failure into a process-wide outage. The only crash-fast
// case left is an explicit boot/trust-material invariant refusal, which is a
// named message from the fail-closed paths (lib/pki.ts, lib/deploy-contract.ts)
// and not a heuristic over arbitrary error text.
let unhandledCount = 0;
process.on('unhandledRejection', (reason) => {
  unhandledCount++;
  console.error(`[FATAL] unhandled rejection #${unhandledCount}:`, reason);
  const msg = String((reason as any)?.message || reason || '');
  // Named, fail-closed boot refusals only. The previous heuristic matched
  // /JWT|vault|pki|Ed25519|CRL|sign/i against ANY rejection message and exited
  // the process after 5 of them, so a routine dependency blip (a Prisma or
  // Redis message that happens to contain one of those words) could take the
  // whole backend down. A genuine trust-material refusal announces itself.
  const isBootInvariant = /Refusing to boot|TRUST_MATERIAL_MISSING|TRUST_MATERIAL_MALFORMED/i.test(msg);
  if (isBootInvariant) {
    console.error('[FATAL] boot/trust invariant violation — shutting down for restart');
    try { (globalThis as any).__vmrServer?.close?.(() => process.exit(1)); } catch {}
    setTimeout(() => process.exit(1), 3000).unref?.();
  }
});
export function getUnhandledCount(): number { return unhandledCount; }

const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

// P1 Task 33: the deployment contract is resolved ONCE at boot and is the one
// source for the CORS allow-list, the /health report, the agent/installer origin
// and the production boot gate below. Resolution is read-only (environment +
// TLS files) and never starts anything; what it REFUSES happens at the gate,
// before listen(). A production deployment with a missing/non-default secret, no
// pinned https public origin, missing or SAN-mismatched TLS, a missing vault
// key, or a webhook integration without its signing secret exits here with an
// actionable report instead of serving traffic.
let deployment!: ReturnType<typeof enforceDeploymentContract>;
try {
  deployment = enforceDeploymentContract();
} catch (e) {
  console.error(`[FATAL] ${(e as Error)?.message || String(e)}`);
  process.exit(1);
}

export const app = express();
// F09 Security Hardening: HSTS 63072000 includeSubDomains preload + CSP default-src 'self'
app.use(helmet({
  crossOriginEmbedderPolicy: false,
  hsts: { maxAge: 63072000, includeSubDomains: true, preload: true },
  contentSecurityPolicy: getCspConfig(),
}));
 // CORS strict origin list (air-gapped on-prem). Loopback variants of the
// console port are ALWAYS allowed - the frontend and backend sit on the same
// machine, and a browser typing 127.0.0.1/[::1] instead of localhost used to
// hit a headerless 500 on the preflight (user report 2026-09-16: "CORS
// Missing Allow Origin ... 500" while CORS_ORIGIN listed only localhost).
// CORS_ORIGIN adds remote consoles; it can no longer remove the loopback set.
// The loopback console origins are part of the contract's own derivation
// (lib/deploy-contract.ts), not restated here.
// P1 Task 33: the allow-list is DERIVED from the deployment contract, not
// restated here. It is the console origin the deployment published
// (VMR_CONSOLE_URL, or a single CORS_ORIGIN entry) plus any extra CORS_ORIGIN
// entries plus the loopback set. Trailing slashes are stripped: operators write
// CORS_ORIGIN=http://host:3000/ but browsers send Origin WITHOUT the slash — an
// unstripped entry never matches and produces a surprise 403.
const corsOptions: any = {
  origin: (origin: string | undefined, cb: (err: Error | null, allow?: boolean) => void) => {
    // No Origin header: this is a non-browser client (the Go agent, vmrctl,
    // curl) or a same-origin navigation. `cors` emits NO Allow-Origin header in
    // this case, so a browser cannot read the response cross-origin - which is
    // why FE-032's fix here is to say so explicitly rather than to guess. Note
    // this ALLOWS the request through: blocking it would break every agent.
    // The cross-site-write defence for cookie sessions is csrfOriginVerdict
    // below, which only fires when a session COOKIE is the credential.
    if (!origin) return cb(null, true);
    if (corsOriginAllowed(deployment, origin)) return cb(null, true);
    // Honest 403 with code instead of a generic 500 from the error funnel.
    return cb(new VmrError('FORBIDDEN', `Origin not allowed by CORS: ${origin}`));
  },
  credentials: true,
};
app.use(cors(corsOptions));
// FE-032: defence in depth for cookie-authenticated writes. The session cookie
// is SameSite=Lax, so a browser will not attach it cross-site — this catches
// the cases SameSite does not, and never touches Bearer/cert clients.
app.use((req: any, res, next) => {
  // The SAME derived set the CORS predicate uses (contract.corsOrigins, via
  // corsOriginAllowed above). Restating the list here would be a second
  // derivation that silently drifts from the first - which is precisely the bug
  // class this file has produced before, and the reason a merge once left this
  // guard referencing a `corsOriginList` constant that no longer exists.
  const verdict = csrfOriginVerdict({ method: req.method, headers: req.headers, allowedOrigins: deployment.corsOrigins });
  if (!verdict.blocked) return next();
  return res.status(403).json({ error: verdict.message, code: verdict.code });
});
// AI routes that are never cacheable, including responses terminated by the
// global rate limiter, the /api/v1 auth gate, or a body-parser failure. This
// MUST precede the rate limiter and every body parser so a 429, a malformed
// 400 or an oversized 413 on an AI path still carries no-store. Match
// Express's case-insensitive route and optional trailing-slash alias. Query
// strings (scope/refresh/type/id) do not change the route; unrelated paths
// (including a deeper sub-path) stay out.
app.use((req, res, next) => {
  if (/^\/api\/v1\/ai\/(?:models|context-preview|threads(?:\/[^/]+)?)\/?$/i.test((req.originalUrl || req.url).split('?')[0])) {
    res.set('Cache-Control', 'no-store');
  }
  next();
});
app.use(pinoHttp(httpLoggerOptions(logger)));
// Rate limiting runs BEFORE body parsing (R2-03): the inventory parser
// accepts up to 64mb and previously sat in front of both this limiter and
// the auth gate, so any unauthenticated caller could force a 64mb
// allocation + JSON parse per request, unthrottled. rateCheck needs only
// the socket IP pre-auth (user bucket keyed post-auth via req.user), so
// moving it ahead of the parsers changes no counting semantics — requests
// the parsers reject now simply consume a point first.
app.use(asyncHandler(rateLimitMiddleware));
// Body limits (per-route): 1mb is a generous default for every console/API JSON
// route; the agent inventory POST needs 64mb because a real trivy scan on Win10
// is ~23MB of JSON and a busy multi-venv host measured 31MB raw (agent-slimmed
// to ~16MB). 64mb is ~2x the worst raw payload observed, bounding parse memory
// per request; the agent guarantees delivery under it via its strip/shed retry
// ladder. This parser still sits BEFORE the auth/device-identity gate (the
// gate needs the parsed route params, not the body — but the body must be
// bounded first), so the rate limiter above is the unauthenticated-flood
// control and a declared Content-Length over the cap is rejected pre-parse.
// Posture reports are Lynis-scale (KBs), NOT inventory-scale: they get their
// own 8mb parser instead of sharing the 64mb allocation. The override must
// be matched BEFORE the global parser — body-parser sets req._body once
// parsed, so the global parser below skips requests already handled here.
const INVENTORY_POST_RE = /^\/api\/v1\/(?:agents|devices)\/[^/]+\/inventory$/;
const POSTURE_POST_RE = /^\/api\/v1\/(?:agents|devices)\/[^/]+\/posture$/;
const INVENTORY_MAX_BYTES = 64 * 1024 * 1024;
const TICKET_WEBHOOK_POST_RE = /^\/api\/v1\/integrations\/ticketing\/webhook\/(?:jira|servicenow)$/;
app.use((req: any, res, next) => {
  const routePath = (req.originalUrl || req.url).split('?')[0];
  if (req.method === 'POST' && POSTURE_POST_RE.test(routePath)) {
    return express.json({ limit: '8mb' })(req, res, next);
  }
  if (req.method === 'POST' && INVENTORY_POST_RE.test(routePath)) {
    // Per-route upload-bytes metric (log only): content-length when present.
    let declaredLen = 0;
    try {
      declaredLen = Number(req.headers?.['content-length'] || 0);
      if (Number.isFinite(declaredLen) && declaredLen > 0) logger.info({ route: 'inventory-post', bytes: declaredLen, url: routePath }, '[upload-bytes]');
    } catch {}
    // Pre-parse reject for honestly-declared oversize bodies: no allocation
    // spent reading what the limit will refuse anyway. Chunked senders skip
    // the header and are bounded by the streaming parser limit below.
    if (Number.isFinite(declaredLen) && declaredLen > INVENTORY_MAX_BYTES) {
      return res.status(413).json({ error: 'Request body too large', code: 'VALIDATION' });
    }
    return express.json({ limit: '64mb' })(req, res, next);
  }
  // F-07: the inbound ticketing signature covers the EXACT bytes the provider
  // sent. Parsing to an object first and re-serializing would make a valid
  // signature fail on key order/whitespace, so this route keeps the raw Buffer.
  if (req.method === 'POST' && TICKET_WEBHOOK_POST_RE.test((req.originalUrl || req.url).split('?')[0])) {
    return express.raw({ type: '*/*', limit: '256kb' })(req, res, next);
  }
  next();
});
app.use(express.json({ limit: '1mb' }));
// Handle preflight quickly
app.options('*', cors(corsOptions));

let lastDenormalize: { findingsSeen: number; findingsUpdated: number; tasksSeen: number; tasksUpdated: number; failed: number; at: string } | null = null;
export function getLastDenormalize() { return lastDenormalize; }

// P1 Task 15 / BE-024: an async route registered directly on Express 4 loses
// its rejection — Express ignores the returned promise, the response is never
// written, and the request hangs until the client times out. Registered through
// `asyncHandler` so a rejected `/health` probe answers the JSON error funnel
// (a load balancer must be able to see a failure, not a black hole).
app.get('/health', asyncHandler(async (_req, res) => {
  const { cacheKind } = await import('./lib/cache.js');
  // `deploy` is the preflighted deployment contract (P1 Task 33): the mode, the
  // public origin the fleet and the console were told to use, and whether the
  // configured certificate actually covers them. An operator comparing this
  // with their console URL sees a mismatch here, not as a login failure.
  res.json({ status: 'ok', version: '0.1.0', mode: 'on-prem', cache: cacheKind(), denormalize: lastDenormalize, deploy: deploymentHealth(deployment) });
}));
app.get('/api/v1/health', (_req, res) => res.json({ status: 'ok' }));
// Prometheus scrape credential is independent of console JWT auth. The router
// fails closed when METRICS_TOKEN is unset and never reads a query-string token.
app.use('/metrics', metricsRouter);

// --- AUTH GUARD: all writes require JWT + RBAC; agent endpoints use device identity; GETs require a JWT unless VMR_PUBLIC_READ=true ---
// Agent-facing paths (device identity via enroll token / device id, no user JWT):
// agents/<id>/(heartbeat|inventory|result) — result is the agent's command-report endpoint
// and remediations/<id>/result is its alias (agent posts there per shared protocol)
// P1 Task 3 / BE-006: `/api/v1/enroll*` is NOT an agent path. It is the
// enrollment alias (device identity comes from the enroll-token in the body,
// not from this gate), and classifying the whole prefix as a device path is
// exactly what let the alias bypass user auth. Only the exact enrollment
// routes below are pre-auth.
const agentPath = /^\/api\/v1\/(agents\/[^/]+\/(heartbeat|inventory|result|posture)|remediations\/[^/]+\/result($|\?)|agent\/)/;
// Auth routes that are pre-auth BY DESIGN (login, logout, enrollment). This is
// an EXACT method+path allow-list, not a prefix regex: every other
// /api/v1/auth/* path (MFA setup/enable/disable, /me, enroll-token) must fall
// through to the normal authRequired + write-role chain, so no alias can ever
// become a second, weaker front door for a route that already has stricter
// rules on its canonical path.
const PRE_AUTH_ROUTES: Record<string, true> = {
  'POST /api/v1/auth/login': true,
  'POST /api/v1/auth/logout': true,
  'POST /api/v1/auth/enroll': true,
  'POST /api/v1/auth/enroll/validate': true,
  'POST /api/v1/enroll': true,
  'POST /api/v1/enroll/enroll': true,
  'POST /api/v1/enroll/enroll/validate': true,
  // F-07 inbound ticketing: the HMAC over the exact raw body is the credential.
  'POST /api/v1/integrations/ticketing/webhook/jira': true,
  'POST /api/v1/integrations/ticketing/webhook/servicenow': true,
};
const PUBLIC_READ = process.env.VMR_PUBLIC_READ === 'true'; // opt-in: GETs require auth unless explicitly enabled
const WRITE_ROLES = ['SuperAdmin', 'TenantAdmin', 'Analyst', 'Operator']; // Auditor/Viewer = read-only (least privilege)
// Lazy secret: never capture at import (rotation/test-env safe, prod length-checked via vault helper).

// Shared device-identity decision for agent-scoped endpoints: mTLS fingerprint
// pin against the enrolled Device.certFingerprint, with a user-JWT fallback
// (operators/dashboard acting for a device). Returns:
//   'ok'          — identity verified (fingerprint or valid, unrevoked JWT)
//   'fallthrough' — unknown device id → let the route 404
//   'unavailable' — DB unreachable mid-check → gate answers 503 (fail closed;
//                   previously fell through to the route's memory fallback
//                   with NO authentication during outages)
//   {status, error} — reject with this response
// (Extracted so /remediations/:id/result can apply the SAME check after
// resolving its TASK id to a device — see the gate below.)
// Task 4 dual-trust evidence: how a device proved its identity at the gate.
//   'cert'        — verified TLS client cert (socket.authorized) matching the enrolled pin
//   'fingerprint' — X-VMR-Cert-Fingerprint pin (today's dominant path)
//   'jwt'         — write-role-JWT fallback (operators/dashboard acting for a device)
export type DeviceAuthMethod = 'cert' | 'fingerprint' | 'jwt';

/** Colon/case-blind fingerprint compare (Node gives AA:BB:.., EST stores aabb..). */
function normDeviceFp(s: string): string {
  return String(s || '').replace(/:/g, '').toLowerCase();
}

/**
 * The presented TLS client certificate, or null unless one was ACTUALLY
 * presented AND verified against the CA bundle (TLSSocket.authorized, which
 * Node still computes under requestCert+rejectUnauthorized:false — the
 * migration-mode handshake stays permissive, verification is just observed,
 * not enforced, here). Reads the TLS socket ONLY: headers can never present
 * a cert (a header-claimed cert would be a spoofing hole). Plain-HTTP sockets
 * (dev, tests, TLS-terminating proxies without cert forwarding) have no
 * getPeerCertificate and answer null — today's behavior exactly.
 */
export function getVerifiedPeerCert(req: any): { fingerprint256?: string; serialNumber?: string } | null {
  try {
    const sock: any = req?.socket;
    if (!sock || typeof sock.getPeerCertificate !== 'function') return null;
    if ((sock as any).authorized !== true) return null;
    const cert: any = sock.getPeerCertificate(true);
    if (!cert || typeof cert !== 'object' || Object.keys(cert).length === 0) return null;
    return cert;
  } catch {
    return null;
  }
}

export async function deviceIdentityCheck(req: any, deviceId: string): Promise<'ok' | 'fallthrough' | 'unavailable' | { status: number; error: string }> {
    const fpHeader = (req.headers['x-vmr-cert-fingerprint'] as string) || '';
    // Task 4 dual-trust: observe the TLS layer (null on plain HTTP — 100% of
    // current traffic — so everything cert-related below is skipped then).
    const peerCert = getVerifiedPeerCert(req);
  try {
    const { isDbAvailable } = await import('./lib/prisma.js');
    // Fail closed when the DB is unreachable: cert state lives in the DB, so
    // there is nothing to verify against. Agents retry on 503 (heartbeat
    // cadence + push retry queues); unauthenticated fallback writes are worse.
    if (!(await isDbAvailable())) return 'unavailable';
    const { prisma } = await import('./lib/prisma.js');
    // Task 5 enforce needs the device's tenant + host identity alongside the
    // cert state: tenantId for the allowlist/global verdict, os/osVersion/
    // osBuild/arch for the legacy-family exemption (numeric agentBinaryFile
    // routing — never string-compared). Scalar selects only (no JSON-text
    // WHEREs; pg-parity safe).
    const dev: any = await prisma.device.findUnique({ where: { id: deviceId }, select: { certFingerprint: true, tenantId: true, os: true, osVersion: true, osBuild: true, arch: true, agent: { select: { certExpiry: true } } } });
    // Unknown IDs fall through to the route 404 (do not 401 here).
    if (!dev) return 'fallthrough';
    // AG-029, the EST ROLL-FORWARD, and it runs BEFORE the expiry and revocation
    // decisions below so every one of them is made against the identity the
    // device actually holds.
    //
    // A certificate rotation is a two-party transition: `est.ts` no longer
    // rebinds `Device.certFingerprint` before the agent has written the new
    // pair, so between the issuance and the acknowledgement the device row
    // deliberately still pins the PREVIOUS certificate. A device that persisted
    // the new pair dials with the new pin, which no longer matches the row, and
    // this is where that pin is promoted.
    //
    // The trigger is PRESENTATION, never elapsed time. A timeout here would be
    // promoting a replacement because nobody said otherwise, which is the same
    // defect as reading a failed CRL check as "not revoked" (BE-009). A device
    // that never acknowledges keeps its old pin and keeps working — the safe
    // direction, and the reason a renewal at 80% lifetime is worth having. The
    // policy is named in `EST_PIN_PROMOTION_POLICY`, and the claim is a
    // compare-and-set on the pin the transition started from, so a transition
    // this server never issued — or one the device has already moved past —
    // cannot fire. Putting it here rather than beside the pin comparison below
    // is what keeps a device whose OLD certificate expired moments before it
    // acknowledged a new one from being refused for a certificate it no longer
    // uses.
    let fpOk = !!fpHeader && !!dev.certFingerprint && fingerprintsEqual(fpHeader, dev.certFingerprint);
    if (!fpOk && fpHeader) {
      const { acceptEstPinPresentation } = await import('./modules/agent/est-pin.js');
      const verdict = await acceptEstPinPresentation({ deviceId, storedPin: dev.certFingerprint, presentedPin: fpHeader });
      if (verdict.state === 'unavailable') {
        // The claim set could not be read. Refuse rather than guess: a 503 is
        // retried, a 401 is not, and this is exactly the case where guessing
        // would be a security decision made from an absence.
        return { status: 503, error: 'Device certificate state unavailable — retry shortly' };
      }
      if (verdict.ok && verdict.state === 'promoted') {
        // Pin and expiry committed together. Re-read so the expiry, revocation
        // and cert-vs-header decisions below are all made against the identity
        // that is now the device's, not the one it arrived with.
        const fresh: any = await prisma.device.findUnique({
          where: { id: deviceId },
          select: { certFingerprint: true, tenantId: true, os: true, osVersion: true, osBuild: true, arch: true, agent: { select: { certExpiry: true } } },
        });
        if (fresh) {
          dev.certFingerprint = fresh.certFingerprint;
          dev.tenantId = fresh.tenantId;
          dev.agent = fresh.agent;
        }
        fpOk = true;
      }
    }
    // CRL + expiry: revoked or expired device certs are rejected even
    // with an otherwise valid identity. Dashboard-created devices with
    // null fingerprint keep working via the JWT fallback below; only
    // enforce revocation/expiry when stored cert state exists.
    const expiry = dev.agent?.certExpiry ? new Date(dev.agent.certExpiry) : null;
    if (expiry && Number.isFinite(expiry.getTime()) && expiry.getTime() < Date.now()) {
      return { status: 401, error: 'Device certificate expired' };
    }
    // BE-009: the revocation answer is a THREE-STATE decision, and this gate is
    // where the third state is spent. Before, the file-CRL check sat inside a
    // bare `catch {}` and the CRL-DP path explicitly assigned `revoked = false`
    // when the checker threw — so an unreadable, torn or otherwise broken
    // revocation authority produced exactly the same answer as a clean one:
    // "not revoked". A revoked device certificate kept passing the gate for as
    // long as the revocation source was broken, which is the inverse of what a
    // revocation list is for.
    //
    // The gate now REFUSES when the authority is unavailable. 503, not 401: the
    // credential may be perfectly good, the platform simply cannot say whether
    // it has been revoked, and an agent retries on 503. A genuine revocation
    // still answers 401 and still does not retry.
    const revocation = revocationStateForAny([dev.certFingerprint, deviceId]);
    if (revocation.source === 'unavailable') {
      console.warn(`[auth] device ${deviceId}: ${revocation.reason}`);
      return { status: 503, error: 'Device revocation state unavailable — retry shortly' };
    }
    // The bounded last-known-good window was used instead of a fresh read. That
    // is a decision an operator has to be able to see, so it is logged rather
    // than silently honoured.
    if (revocation.staleServed) {
      console.warn(`[auth] device ${deviceId}: revocation list unreadable; served last-known-good (${revocation.serials} serial(s))`);
    }
    if (revocation.revoked) {
      return { status: 401, error: 'Device certificate revoked' };
    }
    // AG-029: the EST roll-forward that may have promoted a pending pin ran
    // above, BEFORE the expiry and revocation decisions, and re-read the device
    // row — so `fpOk`, the expiry and the revocation verdict below are all made
    // against the identity the device actually holds.
    // A verified cert matching the enrolled pin authenticates the DEVICE
    // itself — cryptographically bound, strictly stronger than the bearer
    // header pin. Cert MUST take precedence when agents present both during
    // migration, otherwise the 7-day evidence cannot measure cert presence.
    // A verified-but-unmatched cert (another device's, just rotated) is NOT a
    // failure here: the request falls through to the fingerprint/JWT paths
    // exactly as if no cert had been presented. Only a POSITIVE revocation
    // signal denies (see DP wiring below).
    const storedFpNorm = dev.certFingerprint ? normDeviceFp(dev.certFingerprint) : '';
    const peerFpNorm = peerCert?.fingerprint256 ? normDeviceFp(peerCert.fingerprint256) : '';
    const certOk = !!peerFpNorm && !!storedFpNorm && peerFpNorm === storedFpNorm;
    // Deferred DP wiring: consult the async CRL-DP check ONLY when a verified
    // cert was presented AND VMR_CRL_DP_URL is set (default-off: this block is
    // unreachable otherwise). Revoked serial -> 401 in the gate's standard
    // { error } envelope. Unset / no serial -> existing behavior exactly.
    //
    // BE-009: a DP outage is no longer recorded as `revoked = false`. The old
    // form read a checker failure as a clean serial, which is a verdict derived
    // from something that did not happen; the gate now answers 503 for a DP
    // that could not be consulted, exactly as it does for an unreadable file
    // CRL. The checker still degrades to its own stale cache internally — the
    // difference is that a DEGRADED answer is now a refusal, not a pass.
    const dpUrl = (process.env.VMR_CRL_DP_URL || '').trim();
    if (peerCert && dpUrl) {
      const serial = String((peerCert as any)?.serialNumber || '').trim();
      if (serial) {
        let dpRevoked = false;
        let dpError: any = null;
        try { dpRevoked = await isClientCertRevokedAsync(serial); } catch (e) { dpError = e; }
        if (dpRevoked) return { status: 401, error: 'Device certificate revoked' };
        if (dpError) {
          console.warn(`[auth] device ${deviceId}: CRL distribution point unavailable: ${String(dpError?.message || dpError).slice(0, 120)}`);
          return { status: 503, error: 'Device revocation state unavailable — retry shortly' };
        }
      }
    }
    // Round-8 finding 2: stamp the device-authenticated device id for
    // downstream route guards (remediation result/rollback bind task.deviceId
    // to it). Stamped on fingerprint AND cert success — both authenticate a
    // DEVICE (cert more strongly). The JWT fallback below authenticates a
    // USER, not a device, and must not gain device authority. authMethod rides
    // alongside for the Task-4 audit event (cert|fingerprint|jwt).
    if (certOk) {
      try { (req as any).authDeviceId = deviceId; } catch {}
      try { (req as any).authMethod = 'cert'; } catch {}
    } else if (fpOk) {
      try { (req as any).authDeviceId = deviceId; } catch {}
      try { (req as any).authMethod = 'fingerprint'; } catch {}
    }
    if (!certOk && !fpOk) {
      let jwtOk = false;
      let roleDenied = false;
      const h = req.headers.authorization as string | undefined;
      if (h?.startsWith('Bearer ')) {
        try {
          const { getJwtSecret } = await import('./lib/vault.js');
          const decoded: any = jwt.verify(h.slice(7), getJwtSecret(), { algorithms: ['HS256'] });
          // Security fix: the agent-path JWT fallback previously accepted ANY valid
          // user JWT, so a read-only Viewer/Auditor could POST inventory/heartbeat/
          // result data for any device. Restrict to the write-privilege set
          // (WRITE_ROLES already lists SuperAdmin/TenantAdmin/Analyst/Operator);
          // a valid-but-read-only token gets 403, not the 401 invalid-token path.
          const role = String(decoded?.role || '');
          if (!WRITE_ROLES.includes(role)) {
            roleDenied = true;
          } else if (!(await isTokenRevoked(h.slice(7)))) {
            // P1 Task 3 / BE-005: the agent-path JWT fallback gets the SAME
            // current-state check as authRequired. Signature + blacklist alone
            // let a token minted before a delete/disable/demote keep driving
            // inventory, heartbeat and result posts for a device. 401 on a
            // stale session (fail closed), 503 when the session state cannot be
            // read at all.
            const { resolveSessionUser } = await import('./lib/session.js');
            const session = await resolveSessionUser(decoded);
            if (!session.ok) return { status: session.status as 401, error: session.error };
            // S3: bind the JWT to THIS device's tenant. Previously any
            // tenant's write-role JWT passed the gate for any device, and
            // downstream req.user stayed unset so tenant guards degraded to
            // the default tenant (cross-tenant drive + self-404 for
            // non-default tenants). SuperAdmin bypasses (platform view).
            // 404 (not 403) on mismatch: do not disclose cross-tenant
            // existence — same convention as the route-level tenant guards.
            if (session.user.role !== 'SuperAdmin') {
              // A FAILED READ IS NOT A MISMATCH. This used to be
              // `catch { jwtTenantId = null; }`, and the `null` then fell into the
              // 404 below - so a busy or locked database told an AGENT that its
              // device did not exist. That is the most confident and most cacheable
              // lie available: the operator goes looking for a bad device id while
              // the real fault is the database, and a cached 404 keeps saying it
              // after the database recovers.
              //
              // `resolveJwtTenantStrict` already draws the distinction and documents
              // that a caller which catches the throw can still see it. This was
              // that caller, and it threw the distinction away. The 404 itself is
              // correct and deliberate - a genuine MISMATCH must not disclose
              // cross-tenant existence - so the fix is not to weaken the 404 but to
              // stop manufacturing mismatches out of outages.
              //
              // 503 is the same answer this function already gives for an unreadable
              // device state a few lines up ("Device revocation state unavailable -
              // retry shortly"), for the same reason: the caller is who it says it
              // is, the request is well formed, and retrying is the correct response.
              // Anything that is not specifically DB_UNAVAILABLE is re-thrown rather
              // than relabelled, so a programming error cannot be reported as an
              // outage an operator retries forever.
              let jwtTenantId: string | null = null;
              try {
                const { resolveJwtTenantStrict } = await import('./lib/tenant.js');
                jwtTenantId = await resolveJwtTenantStrict(session.user.tenantId);
              } catch (e: any) {
                if (String(e?.code ?? '') === 'DB_UNAVAILABLE') {
                  return { status: 503, error: 'Device tenant could not be resolved - retry shortly' };
                }
                throw e;
              }
              if (!jwtTenantId || String(jwtTenantId) !== String((dev as any)?.tenantId)) {
                return { status: 404, error: 'Not found' };
              }
            }
            // S3: populate req.user so downstream tenant guards
            // (assertTaskInTenant/deviceInTenant) resolve the real tenant.
            try { (req as any).user = session.user; } catch {}
            jwtOk = true;
          }
        } catch {}
      }
      if (!jwtOk) {
        if (roleDenied) return { status: 403, error: 'Insufficient role for agent endpoints' };
        return { status: 401, error: 'Invalid or missing client cert fingerprint' };
      }
      try { (req as any).authMethod = 'jwt'; } catch {}
    }
    // Task 5 enforce (default-off: predicate false with flags unset, verdicts
    // byte-identical). Enforced tenants MUST present a verified client cert
    // (authMethod cert): fingerprint-only or device-path JWT-fallback auth
    // here answers 401 — same denial class as revocation (known device, bad
    // credential), same { error } envelope, no success audit row. Legacy
    // build-family hosts (<10240 via numeric agentBinaryFile routing) keep
    // fingerprint fallback unless their tenant is ALSO strict-listed (see
    // lib/mtls.ts mtlsEnforceDeniesDevice). Human operator JWT on console
    // paths never reaches this gate — enforce constrains device-credential
    // auth only. Deliberately outside try/catch: a predicate throw must fail
    // closed via the outer catch (503), never grant device authority.
    {
      const method: DeviceAuthMethod =
        (req as any).authMethod || (certOk ? 'cert' : fpOk ? 'fingerprint' : 'jwt');
      const host = { os: dev.os, osVersion: dev.osVersion, osBuild: dev.osBuild, arch: dev.arch };
      if (mtlsEnforceDeniesDevice(host, dev.tenantId, method)) {
        return { status: 401, error: 'mTLS client certificate required' };
      }
    }
    // Task 4 Step 1 (additive only): stamp HOW the device authenticated on the
    // gate's audit path. `device.authenticated` details JSON carries the
    // authMethod string — no schema change (appendAudit already stringifies
    // details JSON on sqlite via isSqliteUrl; both providers append-only).
    // Success-only (rejections keep their status codes, no rows), best-effort:
    // an audit-write failure must never change the gate verdict, so it is
    // swallowed here exactly like the other non-fatal gate catches.
    try {
      const method: DeviceAuthMethod =
        (req as any).authMethod || (certOk ? 'cert' : fpOk ? 'fingerprint' : 'jwt');
      const { appendAudit } = await import('./modules/audit/routes.js');
      await appendAudit({
        action: 'device.authenticated',
        targetType: 'device',
        targetId: deviceId,
        afterJson: { authMethod: method },
      });
    } catch {}
    return 'ok';
  } catch {
    // DB flaked mid-check (or revocation-list read failed): fail closed, do
    // NOT fall through to an unauthenticated route fallback.
    return 'unavailable';
  }
}

// P1 Task 15 / BE-024: the global API gate is an ASYNC middleware (device
// identity checks, session resolution, agent-path JWT fallback). Unwrapped, a
// rejection here never reaches `errorHandler`: EVERY authenticated request
// would hang and every rejection would count toward the process-level policy.
app.use('/api/v1', asyncHandler(async (req: any, res, next) => {
  if (req.path === '/health') return next();
  const url = req.originalUrl || req.url;
  if (agentPath.test(url)) {
    // F09 mTLS: agent endpoints accept EITHER a valid X-VMR-Cert-Fingerprint
    // (device identity, fail-closed against the enrolled fingerprint) OR a valid
    // user JWT (operators/dashboard acting for a device). Anonymous callers are
    // rejected for existing devices; unknown IDs fall through to the route 404.
    //
    // Security fix: /remediations/<id>/result carries a TASK id, not a device
    // id — the old code looked the task id up as a device, always missed, and
    // skipped the identity check entirely (unauthenticated result forgery, incl.
    // confirming uninstall_agent tasks to delete devices remotely). Resolve the
    // task to its device first, then apply the same fingerprint-or-JWT check.
    const remResultMatch = url.match(/\/remediations\/([^\/\?]+)\/result/);
    if (remResultMatch) {
      const taskId = remResultMatch[1];
      // self_update results are not remediation tasks: the command id embeds
      // the device (selfupdate-<deviceId>-<ts>). Identity-check against THAT
      // device, then pass through (the route records the outcome).
      const selfUpdate = taskId.match(/^selfupdate-(.+)-(\d+)$/);
      if (selfUpdate) {
        const chk = await deviceIdentityCheck(req, selfUpdate[1]);
        if (chk === 'unavailable') return res.status(503).json({ error: 'Database unavailable — retry shortly', code: 'DB_UNAVAILABLE' });
        if (chk !== 'ok' && chk !== 'fallthrough') {
          return res.status(chk.status).json({ error: chk.error });
        }
        // Unknown device: uniform 404 fallthrough (do not disclose via 401
        // whether the id exists — same as every other unknown device path).
        if (chk === 'fallthrough') return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
        return next();
      }
      try {
        const { isDbAvailable, prisma } = await import('./lib/prisma.js');
        if (await isDbAvailable()) {
          const task: any = await prisma.remediationTask.findUnique({ where: { id: taskId }, select: { deviceId: true } });
          if (!task) {
            // Posture workflow commands (audit requests + posture
            // remediations) also report here with their own ids - resolve
            // them the SAME fail-closed way against their device.
            //
            // A delivery-only SCAN envelope does too: its taskId is the Scan
            // row id (modules/scan/routes.ts). The route acknowledges that
            // result without writing a remediation row (LVM-006); this gate
            // still has to bind it to the scan's OWN device before the route
            // can answer, otherwise every scan result is 404'd here.
            const auditReq: any = await prisma.postureAuditRequest.findUnique({ where: { id: taskId }, select: { deviceId: true } });
            const owner: any = auditReq
              || await prisma.postureRemediation.findUnique({ where: { id: taskId }, select: { deviceId: true } })
              || await prisma.scan.findUnique({ where: { id: taskId }, select: { deviceId: true } });
            if (!owner) return res.status(404).json({ error: 'Remediation task not found' });
            const pchk = await deviceIdentityCheck(req, owner.deviceId);
            if (pchk === 'unavailable') return res.status(503).json({ error: 'Database unavailable — retry shortly', code: 'DB_UNAVAILABLE' });
            if (pchk !== 'ok') {
              // AGENTS.md contract: resolvable task IDs fail closed (401);
              // only UNKNOWN device IDs fall through to route 404.
              if (pchk === 'fallthrough') return res.status(401).json({ error: 'Invalid or missing client cert fingerprint' });
              return res.status(pchk.status).json({ error: pchk.error });
            }
            return next();
          }
          const chk = await deviceIdentityCheck(req, task.deviceId);
          if (chk === 'unavailable') return res.status(503).json({ error: 'Database unavailable — retry shortly', code: 'DB_UNAVAILABLE' });
          if (chk !== 'ok') {
            // AGENTS.md contract: resolvable task IDs fail closed (401) — a
            // resolvable task with an unknown device is a referential anomaly,
            // never an unauthenticated result post. Unknown device IDs (no
            // resolvable task) fall through to route 404 elsewhere.
            if (chk === 'fallthrough') return res.status(401).json({ error: 'Invalid or missing client cert fingerprint' });
            return res.status(chk.status).json({ error: chk.error });
          }
        } else {
          // DB unreachable: task ids cannot be resolved to devices, so no
          // identity check is possible — refuse rather than accept an
          // unauthenticated result post (task-result forgery window).
          return res.status(503).json({ error: 'Database unavailable — retry shortly', code: 'DB_UNAVAILABLE' });
        }
      } catch {
        return res.status(503).json({ error: 'Database unavailable — retry shortly', code: 'DB_UNAVAILABLE' });
      }
      return next();
    }
    // Posture ingest (POST /devices/:id/posture and /agents/:id/posture) is
    // device-identity gated EXACTLY like inventory: fingerprint pin or
    // write-role JWT, plus the route's own deviceInTenant guard. Console
    // READS (GET /devices/:id/posture) stay on the user-JWT path below —
    // gating them on a device fingerprint would 401 the console and 403
    // read-only roles (Viewer/Auditor) that may legitimately read posture.
    const devMatch = url.match(/\/agents\/([^\/\?]+)\/(heartbeat|inventory|result|posture)/) || (req.method === 'POST' ? url.match(/\/devices\/([^\/\?]+)\/(inventory|posture)/) : url.match(/\/devices\/([^\/\?]+)\/inventory/));
    if (devMatch) {
      const deviceId = devMatch[1];
      if (deviceId && deviceId !== 'enroll' && deviceId !== 'agent' && deviceId !== 'enroll-token') {
        const chk = await deviceIdentityCheck(req, deviceId);
        if (chk === 'unavailable') return res.status(503).json({ error: 'Database unavailable — retry shortly', code: 'DB_UNAVAILABLE' });
        if (chk !== 'ok' && chk !== 'fallthrough') {
          return res.status(chk.status).json({ error: chk.error });
        }
      }
    }
    // H5 anon-surface reduction: installer scripts + binary downloads stay
    // anonymous (bootstrap needs them), but discovery manifests (LAN
    // topology, mirror catalogs) require device identity or a user JWT —
    // anonymous callers must not enumerate fleet mirrors/addresses.
    const manifestMatch = url.match(/^\/api\/v1\/agent\/(server-urls|msu-catalog|trivy\/manifest|posture\/manifest|managers\/manifest|packages\/manifest)(\?|$)/);
    if (manifestMatch) {
      const fp = (req.headers['x-vmr-cert-fingerprint'] as string) || '';
      let deviceOk = false;
      if (fp) {
        try {
          const { isDbAvailable, prisma } = await import('./lib/prisma.js');
          if (await isDbAvailable()) {
            // P3: colon/case-blind match — a client sending AA:BB:.. must hit
            // the stored aabb.. pin instead of 401ing spuriously.
            const raw = String(fp);
            const norm = normDeviceFp(raw);
            const variants = Array.from(new Set([
              raw, norm, norm.toUpperCase(),
              norm.replace(/(..)(?=.)/g, '$1:'),
              norm.toUpperCase().replace(/(..)(?=.)/g, '$1:'),
            ]));
            const hit: any = await prisma.device.findFirst({ where: { certFingerprint: { in: variants } }, select: { id: true } });
            deviceOk = !!hit;
          }
        } catch { deviceOk = false; }
      }
      if (!deviceOk) {
        // User-JWT fallback (reads: any authenticated, unrevoked role).
        let jwtOk = false;
        const h = req.headers.authorization as string | undefined;
        if (h?.startsWith('Bearer ')) {
          try {
            const { getJwtSecret } = await import('./lib/vault.js');
            const decoded: any = jwt.verify(h.slice(7), getJwtSecret(), { algorithms: ['HS256'] });
            // P1 Task 3 / BE-005: same current-state check as everywhere else,
            // so a stale session cannot enumerate fleet mirror/LAN manifests.
            const { resolveSessionUser } = await import('./lib/session.js');
            if (!(await isTokenRevoked(h.slice(7))) && (await resolveSessionUser(decoded)).ok) jwtOk = true;
          } catch { jwtOk = false; }
        }
        if (!jwtOk) return res.status(401).json({ error: 'Authentication required', code: 'AUTH_REQUIRED' });
      }
      return next();
    }
    return next();
  }
  if (PRE_AUTH_ROUTES[`${req.method} ${url.split('?')[0]}`]) return next(); // pre-auth routes (exact method+path)
  // POST /auth/logout is intentionally unauthenticated at the gate: it revokes
  // the Bearer token when one is presented AND always clears the HttpOnly
  // session cookie. Gating it behind the write-role check 403'd read-only
  // roles (their cookie survived logout to JWT expiry), and requiring a
  // Bearer would strand cookie-only sessions. Abuse potential is nil:
  // SameSite=Lax cookies don't ride cross-site POSTs, so a foreign page
  // cannot log the victim out.
  if (req.path === '/auth/logout') return next();
  if (PUBLIC_READ && req.method === 'GET') return next();
  // Chain: verify JWT first (populates req.user), then blacklist check, then RBAC role check.
  // `authRequired` is async: invoked as a bare call its rejected promise would
  // belong to nobody (the outer async gate already returned), so the SAME
  // boundary that wraps the gate wraps the inner call.
  return asyncHandler(authRequired)(req as any, res, async () => {
    if (req.method === 'GET') return next(); // reads: any authenticated role (Viewer/Auditor included); router-level RBAC still applies
    // AI carries the same WRITE_ROLES gate in its own router so its stable
    // AI_FORBIDDEN taxonomy survives. Delegating here does not widen access:
    // aiAuthentication re-checks the role on every mounted AI route.
    if (req.path === '/ai' || req.path.startsWith('/ai/')) return next();
    requireRole(...WRITE_ROLES)(req, res, next);
  });
}));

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
// Track C: content-addressed offline package bundles (handlers live in
// remediation/routes.ts as offlinePkgRouter; device-identity auth enforced
// in-route like sibling agent paths). Mounted before the generic agent
// router so bundle ids never collide with agent subpaths.
app.use('/api/v1/agent/offline-pkg', offlinePkgRouter);
app.use('/api/v1/agent', agentRouter);
app.use('/api/v1/agent/est', estRouter);
app.use('/api/v1/posture', postureRouter);
// Users management — SuperAdmin only.
// P0 / BE-052: the `asyncHandler(authRequired), requireRole('SuperAdmin')` pair
// that used to sit HERE has moved INTO modules/users/routes.ts, as the router's
// own first layer, so the control travels with the routes it protects. `users`
// was the only router in this file whose role gate was external, and a
// mount-time guard is a convention a second mount can silently drop: deleting
// this one argument removed the whole user-management authorization with every
// test still green. `users-guard.test.ts` is the acceptance test, and it drives
// the router BARE (no help from main.ts) as well as through this mount, so the
// gate is proved to be a property of the router rather than of this line.
// NOTHING else about this file's authorization changed: the global WRITE_ROLES
// write gate above is a separate, tested control and is untouched.
app.use('/api/v1/users', usersRouter);
// Platform settings — all authenticated users can read, SuperAdmin only for writes
app.use('/api/v1/settings', settingsRouter);
app.use('/api/v1/status', statusRouter);
// The AI router owns its public-read-closing auth guard and Analyst+ role gate.
app.use('/api/v1/ai', aiRouter);

// agent compatibility (legacy)
app.use('/api/v1/agents', inventoryRouter);
// Enrollment alias: the ENROLLMENT-ONLY router (P1 Task 3 / BE-006), not the
// whole authRouter. `POST /api/v1/enroll` is the agent one-liner; MFA, /me,
// login, logout, enroll-token and verify-cert are deliberately NOT served here
// — they keep their canonical, properly gated paths under /api/v1/auth.
app.use('/api/v1/enroll', enrollRouter);

// API catch-all: unmatched /api/v1 paths answer the JSON envelope (round-5
// A6.2: they used to fall through to Express' HTML 404, breaking clients that
// parse `code` on every response).
app.use('/api/v1', (_req, res) => res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' }));

app.use(errorHandler);

const PORT_PARSED = parseInt(process.env.PORT || '3001', 10);
const PORT = Number.isNaN(PORT_PARSED) ? 3001 : PORT_PARSED;
// P1 Task 33: the fail-closed production preflight ran at the top of this file
// (it has to, because CORS and /health read the same contract) and it already
// refuses, for NODE_ENV=production: shipped/placeholder/short secrets, an
// unpinned or plain-http public origin, a missing or non-bare origin, a missing
// console origin, a console/API scheme mismatch, a baked frontend API URL that
// does not match the public origin, missing TLS files, a certificate that is
// unreadable/expired/mismatched with its key or does not cover the public host,
// a missing VAULT_MASTER_KEY, and an enabled webhook integration without its
// signing secret. Logged once here so the refusal is visible in the log the
// operator reads after the process exits; a development deployment gets the
// honest "not a production security boundary" report instead.
console.error(formatPreflightReport(deployment));
const TLS_KEY = process.env.TLS_KEY_PATH;
const TLS_CERT = process.env.TLS_CERT_PATH;
// Captured from the listen() call below so SIGINT/SIGTERM can drain connections
// before process exit (graceful shutdown). Also exposed for unhandledRejection handler.
let server: any = null;
(globalThis as any).__vmrServer = { close: (cb: any) => { try { return server?.close(cb) ?? cb?.(); } catch { try { cb?.(); } catch {} } } };
if (process.env.NODE_ENV !== 'test') {
  if (TLS_KEY && TLS_CERT && fs.existsSync(TLS_KEY) && fs.existsSync(TLS_CERT)) {
    // Task 6 Phase B: request (never require) client certs ONLY when
    // MTLS_CA_PATH is set. Default off — the app-layer fingerprint+JWT gate
    // above stays authoritative, so agent auth semantics are byte-identical
    // with the flag unset and during client migration.
    let mtlsExtra = {};
    try {
      const caPath = mtlsCaPath();
      if (caPath && fs.existsSync(caPath)) {
        mtlsExtra = mtlsServerOptions(fs.readFileSync(caPath, 'utf8'));
        logger.info('[mtls] requesting client certificates (migration mode: app-layer gate authoritative)');
      }
    } catch (e) {
      logger.warn({ err: String(e).slice(0, 120) }, '[mtls] client-CA unreadable — TLS without client-cert request');
    }
    server = https.createServer(
      { key: fs.readFileSync(TLS_KEY), cert: fs.readFileSync(TLS_CERT), ...mtlsExtra },
      app as any
    ).listen(PORT, () => logger.info(`VMR backend on https://:${PORT} (on-prem, TLS)`));
  } else {
    server = app.listen(PORT, () => logger.info(`VMR backend on :${PORT} (on-prem, HTTP dev — set TLS_KEY_PATH/TLS_CERT_PATH for https)`));
  }
  // Legacy queue hygiene: quarantine pre-hardening tasks that can never
  // execute or were false-verified under the old absence rules. One-time
  // per boot, audited, never blocks startup. See legacy-sweep.ts.
  void (async () => {
    try {
      const { sweepLegacyTasks } = await import('./legacy-sweep.js');
      const r = await sweepLegacyTasks();
      if (r.invalidPkgQuarantined || r.falseVerifiedFlipped) {
        logger.info({ ...r }, '[legacy-sweep] quarantined stale remediation tasks');
      }
    } catch (e) {
      logger.warn({ err: String(e).slice(0, 160) }, '[legacy-sweep] skipped (non-fatal)');
    }
  })();
  // Round-6 self-heal: denormalize the dialect-safe search/dedup index
  // columns for rows written before they existed (fresh seed, imports,
  // older deployments). Idempotent comparator; never blocks startup.
  void (async () => {
    try {
      const { denormalizeJsonIndexes } = await import('./lib/denormalize.js');
      const r = await denormalizeJsonIndexes();
      lastDenormalize = { ...r, at: new Date().toISOString() };
      if (r.findingsUpdated || r.tasksUpdated || r.failed) {
        logger.info({ ...r }, '[denormalize] index columns healed');
      }
    } catch (e) {
      logger.warn({ err: String(e).slice(0, 160) }, '[denormalize] skipped (non-fatal)');
    }
  })();
}

// Graceful shutdown: stop accepting new connections, let in-flight requests
// finish, then disconnect Prisma. Agents long-poll heartbeats for up to 25s and
// keep sockets open — server.close() waits for them, so a force-exit timer
// guarantees the process still terminates (container orchestrators escalate to
// SIGKILL otherwise, killing requests mid-flight anyway).
//
// P2 Task 24: the background workers are drained FIRST and the order is the
// whole point. `prisma.$disconnect()` while a worker's tick is in flight hands
// that tick a client that can no longer serve it, and what the worker then does
// with the failure is what decides whether the operator gets a true count or a
// fabricated one. Measured against the pre-fix code, in a real process with the
// shipped workers: 21 armed worker timer handles across 11 self-scheduling
// workers, and 15 worker timer callbacks firing AFTER the shutdown signal — so
// during every restart the fleet had pollers claiming and starting work that
// `process.exit(0)` killed part way through.
//
// The sequence, and why each step is where it is:
//   1. stopWorkers   — synchronous. No worker accepts new work from here on.
//   2. server.close  — stop accepting new requests, in parallel with the drain
//                      so a long-polling agent socket does not serialise it.
//   3. drainWorkers — awaited and BOUNDED. In-flight work finishes so its
//                      outcome is real; a worker that overruns is reported as
//                      undrained, never folded into "drained".
//   4. $disconnect  — last, and only after every worker is off the client.
//   5. exit         — the force timer from step 1 is what guarantees this
//                      happens even if 3 or 4 hang.
//
// Idempotent: a terminal sends SIGINT after SIGTERM and a container runtime
// sends SIGTERM twice, and a second pass over a half-drained registry would
// double-release ingest leases and re-report workers that already drained.
let shuttingDown = false;
async function shutdown(signal: string) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.warn(`[shutdown] ${signal} received — stopping workers, then closing server`);
  // Armed FIRST so the whole sequence is bounded, not just the server close.
  const force = setTimeout(() => process.exit(0), 10000);
  force.unref?.();

  // 1 + 3: stop claiming, clear timers, then drain what is already running.
  // Both are safe with no server: a worker must not keep working because the
  // HTTP layer is gone.
  const drained = shutdownWorkers().then(
    (report) => {
      // The report is the only thing that may be read as "the work finished".
      // Naming the undrained workers is what makes an operator-visible
      // shutdown honest instead of quiet.
      if (report.undrained.length) {
        console.warn(`[shutdown] workers did not drain: ${report.undrained.join(', ')}`);
      }
      if (report.errors.length) {
        console.warn(`[shutdown] worker shutdown errors: ${report.errors.join('; ')}`);
      }
      console.warn(`[shutdown] workers stopped: ${report.stopped.length}, drained: ${report.drained.length}, timers cleared: ${report.clearedTimers.length}`);
      return true;
    },
    (e) => {
      console.warn('[shutdown] worker drain threw', String((e as any)?.message || e).slice(0, 200));
      return false;
    },
  );

  if (!server) {
    // No listener (NODE_ENV=test, or a boot that failed before listen): still
    // drain the workers, then disconnect. The old form exited immediately.
    await drained;
    await disconnectPrisma();
    return process.exit(0);
  }

  // 2: stop accepting, concurrently with the drain. `close` resolves when the
  // last socket is gone, which for a long-polling agent can be most of the
  // 10s budget — so it must not be the thing the drain waits behind.
  const closed = new Promise<void>((resolve) => {
    try { server.close(() => resolve()); }
    catch { resolve(); }
  });
  await Promise.all([drained, closed]);
  // 4: every worker is off the client; only now tear it down.
  await disconnectPrisma();
  clearTimeout(force);
  return process.exit(0);
}

/** `$disconnect` exactly once, and a failure here must not skip the exit. */
async function disconnectPrisma(): Promise<void> {
  try {
    const { prisma } = await import('./lib/prisma.js');
    await prisma.$disconnect();
  } catch (e) {
    console.warn('[shutdown] prisma $disconnect failed', String((e as any)?.message || e).slice(0, 160));
  }
}
process.on('SIGTERM', () => { void shutdown('SIGTERM'); });
process.on('SIGINT', () => { void shutdown('SIGINT'); });
