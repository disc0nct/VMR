/**
 * Deterministic OpenAPI 3.1 assembly.
 *
 * Determinism is a property of the pipeline, not of a sort call at the end:
 * discovery sorts operations, path parameters are emitted in template order,
 * query parameters are authored in a fixed order, object keys are deep-sorted
 * at serialization time, and nothing in the document is derived from a clock,
 * a random id or the environment. `openapi:check` re-runs this module and
 * compares bytes, so any drift (a mount, a route, a schema key) fails.
 */
import {
  COMPONENT_SCHEMAS,
  QUERY_PARAMETERS,
  REQUEST_CONTENT_TYPES,
  RESPONSE_CONTENT_TYPES,
  RESPONSE_SCHEMAS,
  ZOD_REQUEST_SCHEMAS,
} from './schemas.js';
import { OPERATION_META } from './operations.js';
import { authFor, WRITE_ROLES } from './policy.js';
import { discoverOperations, pathParameters, type DiscoveredOperation, type DiscoveryResult } from './discover.js';

export const SPEC_PATH = 'docs/api/openapi.json';
export const README_PATH = 'docs/api/README.md';
export const ROUTE_COUNT_START = '<!-- openapi:route-count:start -->';
export const ROUTE_COUNT_END = '<!-- openapi:route-count:end -->';

const TAG_DESCRIPTIONS: Record<string, string> = {
  agent: 'Agent bootstrap, mirrors and device-facing command surfaces.',
  audit: 'Append-only audit chain, checkpoints and archives.',
  auth: 'Authentication, MFA and enrollment.',
  devices: 'Device inventory and heartbeat.',
  est: 'EST certificate enrollment and renewal.',
  findings: 'Vulnerability findings and triage.',
  integrations: 'Ticketing, SIEM, webhook and orchestrator integrations.',
  intel: 'Threat-intelligence feeds.',
  lifecycle: 'End-of-life lifecycle and Windows update/KB operations.',
  metrics: 'Prometheus scrape surface (separate metrics token).',
  policies: 'Scan, SLA, auto-remediation, window and exclusion policies.',
  posture: 'Posture audits and posture remediations.',
  remediation: 'Remediation task lifecycle and dispatch.',
  reports: 'Report, compliance and evidence exports.',
  scans: 'Scan history and scan triggers.',
  settings: 'Platform and integration settings.',
  status: 'Operational status.',
  system: 'App-level probes.',
  users: 'User management.',
};

const TAG_BY_MOUNT: Record<string, string> = {
  '/metrics': 'metrics',
  '/api/v1/auth': 'auth',
  '/api/v1/enroll': 'auth',
  '/api/v1/devices': 'devices',
  '/api/v1/agents': 'devices',
  '/api/v1/findings': 'findings',
  '/api/v1/lifecycle': 'lifecycle',
  '/api/v1/remediations': 'remediation',
  '/api/v1/agent/offline-pkg': 'agent',
  '/api/v1/policies': 'policies',
  '/api/v1/scans': 'scans',
  '/api/v1/reports': 'reports',
  '/api/v1/audit': 'audit',
  '/api/v1/integrations': 'integrations',
  '/api/v1/intel': 'intel',
  '/api/v1/agent': 'agent',
  '/api/v1/agent/est': 'est',
  '/api/v1/posture': 'posture',
  '/api/v1/users': 'users',
  '/api/v1/settings': 'settings',
  '/api/v1/status': 'status',
  app: 'system',
};

function tagFor(topMount: string): string {
  return TAG_BY_MOUNT[topMount] || 'system';
}

function operationIdFor(method: string, path: string): string {
  const parts = path
    .split('/')
    .filter(Boolean)
    .map((segment) => {
      if (segment.startsWith('{') && segment.endsWith('}')) return `by_${segment.slice(1, -1)}`;
      return segment.replace(/[^A-Za-z0-9]+/g, '_').replace(/^_+|_+$/g, '');
    })
    .filter(Boolean);
  const raw = `${method.toLowerCase()}_${parts.join('_')}`;
  return raw.replace(/_+/g, '_').replace(/_$/, '');
}

const PATH_PARAM_SCHEMAS: Record<string, Record<string, unknown>> = {
  checkpointSeq: { type: 'integer', minimum: 1 },
  sha256: { type: 'string', pattern: '^[0-9a-fA-F]{64}$' },
  kb: { type: 'string', pattern: '^(kb)?[0-9]+$', description: 'KB number, optionally prefixed with kb.' },
  cveId: { type: 'string', pattern: '^CVE-[0-9]{4}-[0-9]+$' },
};

function pathParameter(name: string): Record<string, unknown> {
  return {
    name,
    in: 'path',
    required: true,
    description: 'Path parameter from the mounted route template.',
    schema: PATH_PARAM_SCHEMAS[name] || { type: 'string' },
  };
}

function queryParameter(name: string, description: string, schema: Record<string, unknown>): Record<string, unknown> {
  return { name, in: 'query', required: false, description, schema };
}

/**
 * Deep key sort plus the two arrays whose order is semantically irrelevant.
 * `security` and `parameters` keep their order: the first is alternation, the
 * second is presentation.
 */
function stable(value: unknown, key = ''): unknown {
  if (Array.isArray(value)) {
    const out = value.map((item) => stable(item));
    if (key === 'required' && out.every((item) => typeof item === 'string')) return [...out].sort();
    if (key === 'tags' && out.every((item) => typeof item === 'string')) return [...out].sort();
    return out;
  }
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(record).sort()) out[k] = stable(record[k], k);
    return out;
  }
  return value;
}

export function serializeSpec(spec: unknown): string {
  return `${JSON.stringify(stable(spec), null, 2)}\n`;
}

function requestBodyFor(op: DiscoveredOperation): Record<string, unknown> {
  const key = `${op.method.toUpperCase()} ${op.expressPath}`;
  if (op.method === 'get' || op.method === 'head' || op.method === 'delete' || op.method === 'options') return {};
  const contentType = REQUEST_CONTENT_TYPES[key] || 'application/json';
  const zodSchema = ZOD_REQUEST_SCHEMAS[key];
  const schema = zodSchema
    ? { $ref: `#/components/schemas/${zodSchema}` }
    : { $ref: '#/components/schemas/JsonObject' };
  return {
    requestBody: {
      required: false,
      description: zodSchema
        ? 'Validated by the route\'s exported Zod schema; unknown keys are refused.'
        : 'JSON body parsed by express.json; the route validates it by hand. No key list is claimed.',
      content: { [contentType]: { schema } },
    },
  };
}

function successResponse(op: DiscoveredOperation): Record<string, unknown> {
  const key = `${op.method.toUpperCase()} ${op.expressPath}`;
  const mediaType = RESPONSE_CONTENT_TYPES[key] || 'application/json';
  const schemaName = RESPONSE_SCHEMAS[key];
  let schema: Record<string, unknown>;
  if (schemaName) {
    schema = { $ref: `#/components/schemas/${schemaName}` };
  } else if (mediaType !== 'application/json') {
    const textual = mediaType.startsWith('text/') || /json$/.test(mediaType);
    schema = textual ? { type: 'string' } : { type: 'string', format: 'binary' };
  } else {
    schema = { $ref: '#/components/schemas/JsonObject' };
  }
  return {
    '200': {
      description: 'Success. The error envelope below is the only failure shape.',
      content: { [mediaType]: { schema } },
    },
  };
}

export interface BuiltSpec {
  spec: Record<string, unknown>;
  discovery: DiscoveryResult;
  /** Operations discovered but absent from OPERATION_META. Non-fatal; reported by the CLI. */
  unsummarised: string[];
  counts: { total: number; byMount: Array<{ mount: string; operations: number }> };
}

export function buildSpec(discovery: DiscoveryResult): BuiltSpec {
  const paths: Record<string, Record<string, unknown>> = {};
  const usedOperationIds = new Map<string, string>();
  const unsummarised: string[] = [];
  const byMount = new Map<string, number>();
  const byTag = new Map<string, number>();

  for (const op of discovery.operations) {
    const key = `${op.method.toUpperCase()} ${op.expressPath}`;
    const tag = tagFor(op.topMount);
    const meta = OPERATION_META[key];
    if (!meta) unsummarised.push(key);
    byMount.set(op.topMount, (byMount.get(op.topMount) || 0) + 1);
    byTag.set(tag, (byTag.get(tag) || 0) + 1);

    let operationId = operationIdFor(op.method, op.path);
    const previous = usedOperationIds.get(operationId);
    if (previous) {
      // Deterministic disambiguation: operations are sorted before this loop, so
      // the first holder of a colliding id is stable across runs.
      let suffix = 2;
      while (usedOperationIds.has(`${operationId}_${suffix}`)) suffix++;
      operationId = `${operationId}_${suffix}`;
    }
    usedOperationIds.set(operationId, key);

    const auth = authFor(op.method, op.expressPath);
    const params: Record<string, unknown>[] = pathParameters(op.path).map((name) => pathParameter(name));
    for (const query of QUERY_PARAMETERS[key] || []) {
      if (params.some((p) => p.in === 'path' && p.name === query.name)) continue;
      params.push(queryParameter(query.name, query.description, query.schema));
    }

    const opObject: Record<string, unknown> = {
      operationId,
      summary: meta?.summary || `${op.method.toUpperCase()} ${op.path}`,
      description: `Mounted at ${op.topMount} by ${op.routerModule}.`,
      tags: [tag],
      security: auth.security,
      'x-vmr-auth': {
        class: auth.class,
        enforcedAt: auth.enforcedAt,
        ...(auth.writeRoles ? { writeRoles: auth.writeRoles } : {}),
        ...(auth.requiredRoles ? { requiredRoles: auth.requiredRoles } : {}),
        ...(auth.note ? { note: auth.note } : {}),
      },
      'x-vmr-mount': op.topMount,
      'x-vmr-router': op.routerModule,
      'x-vmr-authored': Boolean(meta),
      'x-vmr-validation': ZOD_REQUEST_SCHEMAS[key] ? 'zod' : REQUEST_CONTENT_TYPES[key] ? 'multipart-hand' : 'hand',
      responses: {
        ...successResponse(op),
        '4XX': { $ref: '#/components/responses/Error' },
        '5XX': { $ref: '#/components/responses/Error' },
      },
      ...(params.length ? { parameters: params } : {}),
      ...requestBodyFor(op),
    };

    if (!paths[op.path]) paths[op.path] = {};
    paths[op.path][op.method] = opObject;
  }

  const tags = [...byTag.keys()].sort().map((name) => ({ name, description: TAG_DESCRIPTIONS[name] || `Routes tagged ${name}.` }));

  const spec: Record<string, unknown> = {
    openapi: '3.1.0',
    info: {
      title: 'VMR API',
      version: '0.1.0',
      description: [
        'Generated from the live Express 4 route tree of backend/src/main.ts by `npm --prefix backend run openapi:generate`.',
        'Do not edit docs/api/openapi.json by hand: `openapi:check` fails on drift.',
        '',
        'Every mounted operation is present, including the agent-compatibility `/api/v1/agents` mount. Request bodies are `JsonObject` unless a route exports a Zod request schema (`x-vmr-validation: zod`) or declares multipart; success bodies are `JsonObject` unless the handler shape was read and named by a component `$ref`. No Zod-to-OpenAPI generator was used.',
        '',
        'Authorization is stated per operation in `x-vmr-auth`: the global gate uses device identity for agent result/heartbeat/inventory/posture paths, exact pre-auth routes for enrollment/login, and a JWT plus write role for everything else. `VMR_PUBLIC_READ=true` is a development opt-in that makes GETs anonymous; the document records the default.',
      ].join('\n'),
    },
    tags,
    paths: stable(paths),
    components: {
      securitySchemes: {
        bearerAuth: {
          type: 'http',
          scheme: 'bearer',
          bearerFormat: 'JWT',
          description: `HS256 console JWT. Writes require one of ${WRITE_ROLES.join(', ')}; Auditor and Viewer are read-only.`,
        },
        deviceFingerprint: {
          type: 'apiKey',
          in: 'header',
          name: 'X-VMR-Cert-Fingerprint',
          description: 'Enrolled device certificate fingerprint, compared colon- and case-blind against Device.certFingerprint.',
        },
        metricsToken: {
          type: 'http',
          scheme: 'bearer',
          description: 'METRICS_TOKEN, independent of console JWTs. The router fails closed with 503 when unset and never reads a query-string token.',
        },
        hmacSignature: {
          type: 'apiKey',
          in: 'header',
          name: 'X-VMR-Signature',
          description: 'HMAC-SHA256 over the exact raw request bytes, using the provider signing secret.',
        },
      },
      responses: {
        Error: {
          description: 'The flat `{error, code}` envelope from middleware/errorHandler.ts, plus `details`/`fixPath` on some routes.',
          content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorEnvelope' } } },
        },
      },
      schemas: COMPONENT_SCHEMAS,
    },
  };

  return {
    spec,
    discovery,
    unsummarised: unsummarised.sort(),
    counts: {
      total: discovery.operations.length,
      byMount: [...byMount.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([mount, operations]) => ({ mount, operations })),
    },
  };
}

export function renderRouteCountBlock(discovery: DiscoveryResult): string {
  const counts = new Map<string, number>();
  for (const op of discovery.operations) counts.set(op.topMount, (counts.get(op.topMount) || 0) + 1);
  const lines = [
    ROUTE_COUNT_START,
    '<!-- Generated from the mounted Express app. Edit the generator, never this block. -->',
    '',
    '| Mount | Operations |',
    '| --- | --- |',
  ];
  let total = 0;
  for (const [mount, count] of [...counts.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    total += count;
    lines.push(`| \`${mount}\` | ${count} |`);
  }
  lines.push(`| **Total** | **${total}** |`);
  lines.push(ROUTE_COUNT_END);
  return lines.join('\n');
}

/** Replace the marked block, preserving every byte outside it. */
export function applyRouteCountBlock(readme: string, block: string): string {
  const start = readme.indexOf(ROUTE_COUNT_START);
  const end = readme.indexOf(ROUTE_COUNT_END);
  if (start === -1 || end === -1 || end < start) {
    throw new Error(
      `docs/api/README.md must contain the generated block markers:\n${ROUTE_COUNT_START}\n${ROUTE_COUNT_END}`,
    );
  }
  const before = readme.slice(0, start);
  const after = readme.slice(end + ROUTE_COUNT_END.length);
  return `${before}${block}${after}`;
}

/** One entry point used by the CLI and by the contract test, so both see the same document. */
export function generateFromApp(app: any): BuiltSpec {
  return buildSpec(discoverOperations(app));
}

export { discoverOperations };
