/**
 * THE AUTHORIZATION MODEL, stated once and checked against `src/main.ts`.
 *
 * The global gate in main.ts is a single async middleware, so its decisions are
 * code rather than metadata on the routes. This module restates the decisions
 * in a form the generator can attach to every operation, and
 * `backend/tests/openapi.contract.test.ts` extracts `WRITE_ROLES` and the
 * exact `PRE_AUTH_ROUTES` keys back out of main.ts and fails on disagreement.
 * Restating is unavoidable (the gate exports nothing); the test is what keeps
 * the restatement honest.
 *
 * Order matters, because it mirrors the gate's order:
 *   app-level public probes -> exact pre-auth routes -> agent prefix rules ->
 *   ordinary JWT + write-role rule.
 */

export const WRITE_ROLES = ['SuperAdmin', 'TenantAdmin', 'Analyst', 'Operator'] as const;
export const ALL_ROLES = [...WRITE_ROLES, 'Auditor', 'Viewer'] as const;

export type AuthClass =
  | 'public'
  | 'pre-auth'
  | 'hmac'
  | 'metrics-token'
  | 'device'
  | 'device-or-user'
  | 'user-read'
  | 'user-write';

export interface AuthDecision {
  class: AuthClass;
  /** OpenAPI security requirement objects, already scheme-keyed. */
  security: Array<Record<string, string[]>>;
  /** Gate-level write roles for ordinary non-GET operations. */
  writeRoles?: string[];
  /** A router-level gate STRICTER than the global one, when the handler enforces it. */
  requiredRoles?: string[];
  /** Where the decision is enforced. */
  enforcedAt: 'gate' | 'route';
  note?: string;
}

/** Exactly the keys of main.ts's `PRE_AUTH_ROUTES`, plus the paths whose credential is in the body. */
export const PRE_AUTH_OPERATIONS: ReadonlySet<string> = new Set([
  'POST /api/v1/auth/login',
  'POST /api/v1/auth/logout',
  'POST /api/v1/auth/enroll',
  'POST /api/v1/auth/enroll/validate',
  'POST /api/v1/enroll',
  'POST /api/v1/enroll/enroll',
  'POST /api/v1/enroll/enroll/validate',
  // EST consumes the same enrollment bearer token as /enroll; the gate lets it
  // through because it is under /agent for the manifest check, but the routes
  // authenticate the token themselves.
  'POST /api/v1/agent/est/simpleenroll',
  'POST /api/v1/agent/est/simplereenroll',
  // Result-key enrollment: the challenge token in the body is the credential.
  'POST /api/v1/agent/result-key/challenge',
  'POST /api/v1/agent/result-key',
]);

/** No user JWT and no device pin: bootstrap surfaces and content-addressed mirrors. */
export const PUBLIC_OPERATIONS: ReadonlySet<string> = new Set([
  'GET /health',
  'GET /api/v1/health',
  'GET /api/v1/agent/install.ps1',
  'GET /api/v1/agent/install-win7.ps1',
  'GET /api/v1/agent/install.sh',
  'GET /api/v1/agent/collector.py',
  'GET /api/v1/agent/install-manifest',
  'GET /api/v1/agent/download/:file',
  'GET /api/v1/agent/downloads',
  'GET /api/v1/agent/msu/:kb',
  'GET /api/v1/agent/health',
  'GET /api/v1/agent/trivy/binary',
  'GET /api/v1/agent/trivy/db',
  'GET /api/v1/agent/posture/lynis',
  'GET /api/v1/agent/posture/apotrope',
  'GET /api/v1/agent/managers/:kind',
  'GET /api/v1/agent/packages/:app',
]);

/** The global gate's device-identity match (main.ts `agentPath` + `devMatch`). */
const DEVICE_GATE_PATTERNS: RegExp[] = [
  /^\/api\/v1\/agents\/[^/]+\/(heartbeat|inventory|result|posture)$/,
  /^\/api\/v1\/remediations\/[^/]+\/result$/,
  /^\/api\/v1\/devices\/[^/]+\/(inventory|posture)$/,
];

/**
 * Discovery-manifest reads under /agent: device fingerprint OR any authenticated
 * user JWT. This is the gate's `manifestMatch` list, not every /agent path.
 */
const DEVICE_OR_USER_PATTERNS: RegExp[] = [
  /^\/api\/v1\/agent\/(server-urls|msu-catalog|trivy\/manifest|posture\/manifest|managers\/manifest|packages\/manifest)$/,
];

/** Stricter router-level gates. Every entry must name a live operation; the contract test checks it. */
export const REQUIRED_ROLE_OVERRIDES: Readonly<Record<string, readonly string[]>> = {
  'GET /api/v1/users': ['SuperAdmin'],
  'POST /api/v1/users': ['SuperAdmin'],
  'PATCH /api/v1/users/:id': ['SuperAdmin'],
  'DELETE /api/v1/users/:id': ['SuperAdmin'],

  'GET /api/v1/status': WRITE_ROLES,

  'GET /api/v1/settings/integrations': ['SuperAdmin'],
  'PUT /api/v1/settings': ['SuperAdmin'],
  'PUT /api/v1/settings/integrations/:provider': ['SuperAdmin'],
  'POST /api/v1/settings/vault/rotate': ['SuperAdmin'],
  'POST /api/v1/settings/trivy/check': ['SuperAdmin'],
  'POST /api/v1/settings/trivy/install': ['SuperAdmin'],
  'POST /api/v1/settings/posture/install': ['SuperAdmin'],
  'POST /api/v1/settings/packages/stage': ['SuperAdmin'],
  'POST /api/v1/settings/reset': ['SuperAdmin'],

  'PUT /api/v1/reports/schedule': ['SuperAdmin', 'TenantAdmin'],
  'POST /api/v1/reports/schedule/test': ['SuperAdmin', 'TenantAdmin'],
  'POST /api/v1/reports/schedule/run': ['SuperAdmin', 'TenantAdmin'],
  'GET /api/v1/reports/export/csv': WRITE_ROLES,

  'POST /api/v1/audit': ['SuperAdmin'],
  'POST /api/v1/audit/checkpoints/run': ['SuperAdmin'],
  'POST /api/v1/audit/archives/run': ['SuperAdmin'],
};

/** The ticketing webhook authenticates with an HMAC over the raw body, not a user. */
export const HMAC_OPERATIONS: ReadonlySet<string> = new Set([
  'POST /api/v1/integrations/ticketing/webhook/:provider',
]);

/** Route-level device checks where the global gate sees only `/agent/*` and passes. */
export const ROUTE_ENFORCED_DEVICE_OPERATIONS: ReadonlySet<string> = new Set([
  'GET /api/v1/agent/offline-pkg/:sha256',
]);

const bearer: Array<Record<string, string[]>> = [{ bearerAuth: [] }];
const deviceOrBearer: Array<Record<string, string[]>> = [{ deviceFingerprint: [] }, { bearerAuth: [] }];

export function authFor(method: string, path: string): AuthDecision {
  const key = `${method.toUpperCase()} ${path}`;
  const write = method.toUpperCase() !== 'GET' && method.toUpperCase() !== 'HEAD';

  if (path === '/metrics') {
    return {
      class: 'metrics-token',
      security: [{ metricsToken: [] }],
      enforcedAt: 'route',
      note: 'METRICS_TOKEN bearer; fails closed with 503 when the token is unset. Console JWTs are not accepted.',
    };
  }
  if (PUBLIC_OPERATIONS.has(key)) {
    return { class: 'public', security: [], enforcedAt: 'gate', note: 'Bootstrap surface; no user or device credential.' };
  }
  if (HMAC_OPERATIONS.has(key)) {
    return {
      class: 'hmac',
      security: [{ hmacSignature: [] }],
      enforcedAt: 'route',
      note: 'X-VMR-Signature HMAC over the exact raw request bytes.',
    };
  }
  if (PRE_AUTH_OPERATIONS.has(key)) {
    return { class: 'pre-auth', security: [], enforcedAt: 'gate', note: 'Pre-auth by design; any credential is in the request body.' };
  }

  if (ROUTE_ENFORCED_DEVICE_OPERATIONS.has(key)) {
    return {
      class: 'device',
      security: deviceOrBearer,
      enforcedAt: 'route',
      note: 'The global gate passes /agent/*; the handler requires the enrolled device fingerprint or a write-role JWT.',
    };
  }
  if (DEVICE_OR_USER_PATTERNS.some((re) => re.test(path))) {
    return {
      class: 'device-or-user',
      security: deviceOrBearer,
      enforcedAt: 'gate',
      note: 'Device fingerprint OR any authenticated (unrevoked) user JWT; this manifest read is not anonymous.',
    };
  }
  if (DEVICE_GATE_PATTERNS.some((re) => re.test(path))) {
    return {
      class: 'device',
      security: deviceOrBearer,
      enforcedAt: 'gate',
      note: 'Enrolled device fingerprint, or a write-role JWT acting for the device (read-only JWTs answer 403).',
    };
  }

  if (!write) {
    return {
      class: 'user-read',
      security: bearer,
      requiredRoles: REQUIRED_ROLE_OVERRIDES[key] ? [...REQUIRED_ROLE_OVERRIDES[key]] : undefined,
      enforcedAt: 'gate',
      note: 'Any authenticated role. When VMR_PUBLIC_READ=true (development opt-in) the gate lets GETs through without a JWT.',
    };
  }
  return {
    class: 'user-write',
    security: bearer,
    writeRoles: [...WRITE_ROLES],
    requiredRoles: REQUIRED_ROLE_OVERRIDES[key] ? [...REQUIRED_ROLE_OVERRIDES[key]] : undefined,
    enforcedAt: 'gate',
    note: 'Global gate requires a write role; Auditor and Viewer are read-only.',
  };
}
