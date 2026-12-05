/**
 * Curated JSON Schemas for the PUBLIC API contract.
 *
 * These are AUTHORED documents, not a reflection of a runtime validator. Every
 * schema here is referenced by a route whose source was read before it was
 * written, and each one is deliberately conservative: `additionalProperties`
 * is left open wherever the handler returns a Prisma row or a spread of one,
 * because a closed schema would claim enforcement the route does not have.
 *
 * WHAT IS NOT HERE, and why: `backend/src/modules/**` hand-validates almost
 * every request body (only `remediation/task-helpers.ts createSchema` is an
 * exported Zod object). Those routes get `JsonObject` with
 * `x-vmr-validation: hand`, which is the truth. There is no Zod-to-OpenAPI
 * dependency and there must not be one: it would turn "not declared" into a
 * generated claim.
 */

const ref = (name: string) => ({ $ref: `#/components/schemas/${name}` });

const nullableString = { type: ['string', 'null'] } as const;
const nullableNumber = { type: ['number', 'null'] } as const;

/** The one error shape every route's funnel emits: flat, never nested. */
export const ERROR_ENVELOPE = {
  type: 'object',
  description:
    'The flat error envelope from middleware/errorHandler.ts: `error` is a human message, `code` a machine code. Some routes add `details`; none nests the message under `error`.',
  required: ['error'],
  properties: {
    error: { type: 'string' },
    code: { type: 'string', description: 'Machine-readable refusal code (for example NOT_FOUND, VALIDATION, DB_UNAVAILABLE).' },
    details: {},
    fixPath: { type: 'string', description: 'Operator guidance returned by some remediation refusals.' },
  },
  additionalProperties: true,
} as const;

const DEVICE = {
  type: 'object',
  description:
    'A managed host as returned by the device routes. Required fields are the ones shared/types.ts marks non-optional; rows also carry Prisma relations and computed context (online, lifecycle, hotfixCoverage, provisionHealth), which is why additional properties are allowed.',
  required: ['id', 'hostname', 'os', 'osVersion', 'arch', 'criticality', 'lastSeen', 'group'],
  properties: {
    id: { type: 'string' },
    tenantId: { type: 'string' },
    hostId: { type: ['string', 'null'], description: 'Stable display identity: HOST-<hostname-slug>-<8 chars>. Derived when the row predates the column.' },
    hostname: { type: 'string' },
    os: { type: 'string' },
    osVersion: { type: 'string' },
    osBuild: nullableString,
    arch: { type: 'string' },
    criticality: { type: 'integer', minimum: 1, maximum: 4 },
    lastSeen: { type: 'string', format: 'date-time' },
    group: { type: 'string' },
    owner: nullableString,
    environment: nullableString,
    internetFacing: { type: ['boolean', 'null'] },
    portsAt: { type: ['string', 'null'], format: 'date-time' },
    certFingerprint: nullableString,
    lifecycleState: { type: 'string' },
    lifecycleCheckedAt: { type: ['string', 'null'], format: 'date-time' },
    daysSinceEol: { type: ['integer', 'null'] },
    online: { type: 'boolean', description: 'Real-time liveness from the heartbeat registry, with the DB lastHeartbeat as fallback.' },
    lastHeartbeat: { type: ['string', 'null'], format: 'date-time' },
    heartbeatAgeSeconds: { type: ['integer', 'null'] },
    ip: nullableString,
    assetExposure: {
      type: 'object',
      properties: {
        exposure: { type: 'number' },
        internetFacing: { type: 'boolean' },
        source: { type: 'string', enum: ['operator', 'observed'] },
        listeningPorts: { type: 'integer' },
        runningServices: { type: 'integer' },
      },
      additionalProperties: true,
    },
    riskModel: {
      type: 'object',
      properties: { enabled: { type: 'boolean' }, version: { type: 'string', enum: ['v1', 'v2'] } },
      additionalProperties: true,
    },
  },
  additionalProperties: true,
} as const;

const VULNERABILITY = {
  type: 'object',
  description: 'The vulnerability catalog row joined onto a finding.',
  required: ['id', 'cveId'],
  properties: {
    id: { type: 'string' },
    cveId: { type: 'string' },
    cvss: nullableNumber,
    kev: { type: 'boolean' },
    description: { type: 'string' },
    advisoryUrl: { type: 'string' },
    fixedVersion: { type: 'string' },
  },
  additionalProperties: true,
} as const;

const FINDING = {
  type: 'object',
  description:
    'A finding as shared/types.ts declares it plus the server-enriched fields (hostname, effectiveDue, overdue, linkedTasks). `status` is the vocabulary from lib/statuses.ts; `verified` is the legacy alias of `verified_fixed`.',
  required: ['id', 'deviceId', 'vulnerabilityId', 'status', 'riskScore', 'firstSeen', 'lastSeen'],
  properties: {
    id: { type: 'string' },
    tenantId: { type: 'string' },
    deviceId: { type: 'string' },
    vulnerabilityId: { type: 'string' },
    vulnerability: ref('Vulnerability'),
    status: {
      type: 'string',
      description: 'Lifecycle status. Operator-closed statuses are dismissed, false_positive and risk_accepted.',
      enum: [
        'open', 'triaged', 'remediation_approved', 'in_progress', 'mitigated', 'failed',
        'verified', 'verified_fixed', 'dismissed', 'false_positive', 'risk_accepted',
      ],
    },
    assigneeId: nullableString,
    riskScore: { type: 'integer' },
    slaDue: { type: ['string', 'null'], format: 'date-time' },
    effectiveDue: { type: ['string', 'null'], format: 'date-time' },
    overdue: { type: 'boolean' },
    overdueSource: { type: 'string' },
    firstSeen: { type: 'string', format: 'date-time' },
    lastSeen: { type: 'string', format: 'date-time' },
    evidenceJson: {},
    mitigationJson: {},
    mitigation: {},
    mitigationExpiresAt: { type: ['string', 'null'], format: 'date-time' },
    hostname: { type: 'string' },
    linkedTasks: { type: 'array', items: { type: 'object', additionalProperties: true } },
  },
  additionalProperties: true,
} as const;

const REMEDIATION_ACTION = {
  type: 'string',
  description:
    'The 20 actions the /remediations create schema accepts. This is deliberately a SUBSET of the canonical shared/types.ts union: self_update_windows/_linux are agent-only aliases and posture_audit flows through /posture/*. Both gaps are declared in agent/supervisor/action_vocabulary_contract_test.go.',
  enum: [
    'patch_install', 'pkg_update', 'software_remove', 'service_disable', 'registry_set',
    'firewall_rule', 'config_hardening', 'script_run_sandboxed', 'wua_update', 'pip_update',
    'npm_update', 'offline_pkg_install', 'system_reboot', 'snapshot_create', 'self_update',
    'run_scan', 'precheck', 'postcheck', 'rollback', 'uninstall_agent',
  ],
} as const;

const REMEDIATION_TASK = {
  type: 'object',
  description:
    'A remediation task as serializeTask() returns it. The row stores paramsJson as JSON text; the API parses it to an object under the same key. `status` is the task lifecycle vocabulary; `verified_fixed` is the finding verdict, not a task status.',
  required: ['id', 'deviceId', 'action', 'paramsJson', 'status', 'dryRun', 'payloadHash', 'createdAt', 'updatedAt'],
  properties: {
    id: { type: 'string' },
    tenantId: { type: 'string' },
    deviceId: { type: 'string' },
    findingId: nullableString,
    action: REMEDIATION_ACTION,
    paramsJson: { type: 'object', additionalProperties: true, description: 'Parsed task params.' },
    status: {
      type: 'string',
      enum: ['pending_approval', 'scheduled', 'dispatched', 'executing', 'success', 'failed', 'rolled_back', 'verified', 'verify_failed', 'rejected', 'cancelled'],
    },
    dryRun: { type: 'boolean' },
    payloadHash: { type: 'string' },
    signature: nullableString,
    attestation: { type: 'string', enum: ['device', 'none', 'operator-claimed'] },
    resultReceiptId: nullableString,
    proofVerifiedAt: { type: ['string', 'null'], format: 'date-time' },
    approvalId: nullableString,
    resultJson: {},
    rollbackJson: {},
    createdAt: { type: 'string', format: 'date-time' },
    updatedAt: { type: 'string', format: 'date-time' },
  },
  additionalProperties: true,
} as const;

const AUDIT_EVENT = {
  type: 'object',
  description:
    'One append-only audit row. `hashChain` is the row hash and `prevHash` the link; `beforeJson`/`afterJson` are parsed JSON, not text. `reason` and `taskId` are presentation-only enrichments added by the list route and are NOT part of the hashed payload.',
  required: ['id', 'action', 'targetType', 'hashChain', 'createdAt'],
  properties: {
    id: { type: 'string' },
    tenantId: { type: 'string' },
    actorId: nullableString,
    action: { type: 'string' },
    targetType: { type: 'string' },
    targetId: nullableString,
    beforeJson: {},
    afterJson: {},
    hashChain: { type: 'string' },
    prevHash: nullableString,
    createdAt: { type: 'string', format: 'date-time' },
    reason: { type: 'string' },
    taskId: { type: 'string' },
  },
  additionalProperties: true,
} as const;

export const COMPONENT_SCHEMAS: Record<string, unknown> = {
  ErrorEnvelope: ERROR_ENVELOPE,

  JsonObject: {
    type: 'object',
    description: 'A JSON object whose shape this route builds by hand. No key list is claimed, because the server does not enforce one.',
    additionalProperties: true,
  },
  JsonValue: {
    description: 'Any JSON value. Used where a handler forwards an unvalidated payload.',
  },

  Health: {
    type: 'object',
    description:
      'GET /api/v1/health answers exactly `{status}`; GET /health is the richer boot/preflight report. Optional fields below document the richer form only.',
    required: ['status'],
    properties: {
      status: { type: 'string', enum: ['ok'] },
      version: { type: 'string' },
      mode: { type: 'string' },
      cache: { type: 'string' },
      denormalize: {
        type: ['object', 'null'],
        properties: {
          findingsSeen: { type: 'integer' },
          findingsUpdated: { type: 'integer' },
          tasksSeen: { type: 'integer' },
          tasksUpdated: { type: 'integer' },
          failed: { type: 'integer' },
          at: { type: 'string', format: 'date-time' },
        },
        additionalProperties: true,
      },
      deploy: { type: 'object', additionalProperties: true },
    },
    additionalProperties: true,
  },

  MetricsText: {
    type: 'string',
    description:
      'Prometheus text exposition format (version 0.0.4). Scraped with the METRICS_TOKEN bearer; the route answers 503 METRICS_DISABLED when the token is unset.',
  },

  StatusSnapshot: {    type: 'object',
    description:
      'The operational snapshot from lib/status.ts collectStatusSnapshot(). Timestamps are ISO strings; worker freshness uses the registry vocabulary.',
    required: ['asOf', 'service', 'database', 'workers', 'queues'],
    properties: {
      asOf: { type: 'string', format: 'date-time' },
      service: {
        type: 'object',
        required: ['status', 'uptimeSeconds'],
        properties: { status: { type: 'string', enum: ['ok', 'degraded'] }, uptimeSeconds: { type: 'number' } },
        additionalProperties: true,
      },
      database: {
        type: 'object',
        required: ['status'],
        properties: { status: { type: 'string', enum: ['up', 'down', 'unconfigured'] } },
        additionalProperties: true,
      },
      workers: {
        type: 'array',
        items: {
          type: 'object',
          required: ['name', 'runs', 'failures', 'freshness'],
          properties: {
            name: { type: 'string' },
            runs: { type: 'integer' },
            failures: { type: 'integer' },
            intervalMs: { type: ['integer', 'null'] },
            lastTickAt: { type: ['string', 'null'], format: 'date-time' },
            lastSuccessAt: { type: ['string', 'null'], format: 'date-time' },
            lastDurationSeconds: { type: ['number', 'null'] },
            lagSeconds: { type: ['number', 'null'] },
            freshness: { type: 'string', enum: ['fresh', 'stale', 'never'] },
          },
          additionalProperties: true,
        },
      },
      unownedTimers: {
        type: 'array',
        items: {
          type: 'object',
          properties: { name: { type: 'string' }, module: { type: 'string' }, intervalMs: { type: 'integer' }, drained: { type: 'boolean' } },
          additionalProperties: true,
        },
      },
      queues: { type: 'object', additionalProperties: true },
      scans: { type: 'object', additionalProperties: true },
    },
    additionalProperties: true,
  },

  Device: DEVICE,
  DeviceList: {
    type: 'object',
    required: ['devices', 'total'],
    properties: {
      devices: { type: 'array', items: ref('Device') },
      total: { type: 'integer' },
      online: { type: 'integer' },
      offline: { type: 'integer' },
      source: { type: 'string', enum: ['db', 'fallback'] },
    },
    additionalProperties: true,
  },
  DeviceDetail: {
    type: 'object',
    required: ['device', 'software'],
    properties: {
      device: ref('Device'),
      software: { type: 'array', items: { type: 'object', additionalProperties: true } },
      scannerPatchedNames: { type: 'array', items: { type: 'string' } },
      source: { type: 'string', enum: ['db', 'fallback'] },
    },
    additionalProperties: true,
  },

  Vulnerability: VULNERABILITY,
  Finding: FINDING,
  FindingList: {
    type: 'object',
    required: ['findings', 'total', 'limit', 'offset'],
    properties: {
      findings: { type: 'array', items: ref('Finding') },
      total: { type: 'integer' },
      limit: { type: 'integer' },
      offset: { type: 'integer' },
      stats: ref('FindingStats'),
      scopedStats: ref('FindingStats'),
      source: { type: 'string', enum: ['db', 'fallback'] },
      searchNotice: { type: 'string' },
      kbHint: { type: 'object', additionalProperties: true },
    },
    additionalProperties: true,
  },
  FindingStats: {
    type: 'object',
    required: ['total', 'kevCount', 'critical', 'overdue'],
    properties: {
      total: { type: 'integer' },
      kevCount: { type: 'integer' },
      critical: { type: 'integer' },
      overdue: { type: 'integer' },
    },
    additionalProperties: true,
  },
  FindingDetail: {
    type: 'object',
    required: ['finding'],
    properties: { finding: ref('Finding'), source: { type: 'string', enum: ['db', 'fallback'] } },
    additionalProperties: true,
  },

  RemediationTask: REMEDIATION_TASK,
  RemediationTaskCreate: {
    type: 'object',
    description:
      'The request body accepted by POST /api/v1/remediations. Authored to mirror the exported Zod object createSchema (remediation/task-helpers.ts); backend/tests/openapi.contract.test.ts key-compares it against the live Zod shape.',
    required: ['deviceId', 'action', 'params'],
    properties: {
      deviceId: { type: 'string' },
      findingId: { type: 'string' },
      action: REMEDIATION_ACTION,
      params: { type: 'object', additionalProperties: true },
      dryRun: { type: 'boolean' },
    },
    additionalProperties: false,
  },
  RemediationTaskList: {
    type: 'object',
    required: ['tasks', 'total'],
    properties: {
      tasks: { type: 'array', items: ref('RemediationTask') },
      total: { type: 'integer' },
      limit: { type: 'integer' },
      offset: { type: 'integer' },
      sort: { type: 'string' },
      dir: { type: 'string', enum: ['asc', 'desc'] },
      source: { type: 'string', enum: ['db', 'fallback'] },
    },
    additionalProperties: true,
  },
  RemediationTaskDetail: {
    type: 'object',
    required: ['task'],
    properties: { task: ref('RemediationTask'), source: { type: 'string', enum: ['db', 'fallback'] } },
    additionalProperties: true,
  },

  AuditEvent: AUDIT_EVENT,
  AuditEventList: {
    type: 'object',
    required: ['events', 'total', 'limit', 'offset'],
    properties: {
      events: { type: 'array', items: ref('AuditEvent') },
      total: { type: 'integer' },
      limit: { type: 'integer' },
      offset: { type: 'integer' },
      asOf: { type: ['string', 'null'], format: 'date-time' },
      chainValid: { type: ['boolean', 'null'] },
      source: { type: 'string', enum: ['db', 'fallback'] },
    },
    additionalProperties: true,
  },
};

/** Multipart routes whose body is NOT JSON; named here so the generator never has to guess. */
export const REQUEST_CONTENT_TYPES: Record<string, string> = {
  'POST /api/v1/intel/import': 'multipart/form-data',
  'POST /api/v1/lifecycle/msu-upload': 'multipart/form-data',
  'POST /api/v1/settings/packages/stage': 'multipart/form-data',
};

/** Operations that answer bytes/text instead of JSON, keyed by `METHOD path`. */
export const RESPONSE_CONTENT_TYPES: Record<string, string> = {
  'GET /metrics': 'text/plain',
  'GET /api/v1/agent/install.ps1': 'text/plain',
  'GET /api/v1/agent/install-win7.ps1': 'text/plain',
  'GET /api/v1/agent/install.sh': 'text/plain',
  'GET /api/v1/agent/collector.py': 'text/plain',
  'GET /api/v1/reports/export/csv': 'text/csv',
  'GET /api/v1/audit/export': 'application/x-ndjson',
  'GET /api/v1/reports/compliance/pdf': 'application/pdf',
  'GET /api/v1/reports/evidence/bundle.zip': 'application/zip',
  'GET /api/v1/agent/download/:file': 'application/octet-stream',
  'GET /api/v1/agent/msu/:kb': 'application/octet-stream',
  'GET /api/v1/agent/trivy/binary': 'application/octet-stream',
  'GET /api/v1/agent/trivy/db': 'application/octet-stream',
  'GET /api/v1/agent/posture/lynis': 'application/octet-stream',
  'GET /api/v1/agent/posture/apotrope': 'application/octet-stream',
  'GET /api/v1/agent/managers/:kind': 'application/octet-stream',
  'GET /api/v1/agent/packages/:app': 'application/octet-stream',
  'GET /api/v1/audit/archives/:checkpointSeq/download': 'application/octet-stream',
};

/** Response schemas where the handler's shape was read and is stable enough to name. */
export const RESPONSE_SCHEMAS: Record<string, string> = {
  'GET /health': 'Health',
  'GET /api/v1/health': 'Health',
  'GET /metrics': 'MetricsText',
  'GET /api/v1/status': 'StatusSnapshot',
  'GET /api/v1/devices': 'DeviceList',
  'GET /api/v1/agents': 'DeviceList',
  'GET /api/v1/devices/:id': 'DeviceDetail',
  'GET /api/v1/agents/:id': 'DeviceDetail',
  'GET /api/v1/findings': 'FindingList',
  'GET /api/v1/findings/:id': 'FindingDetail',
  'GET /api/v1/remediations': 'RemediationTaskList',
  'GET /api/v1/remediations/:id': 'RemediationTaskDetail',
  'GET /api/v1/audit': 'AuditEventList',
};

/** The one exported Zod request schema in the backend, named so both sides reference the same route. */
export const ZOD_REQUEST_SCHEMAS: Record<string, string> = {
  'POST /api/v1/remediations': 'RemediationTaskCreate',
};

/** Query parameters that are actually read by the named handler. */
export const QUERY_PARAMETERS: Record<string, Array<{ name: string; description: string; schema: Record<string, unknown> }>> = {
  'GET /api/v1/devices': [
    { name: 'q', description: 'Case-insensitive match over hostname, group and os.', schema: { type: 'string' } },
    { name: 'group', description: 'Exact device-group filter.', schema: { type: 'string' } },
  ],
  'GET /api/v1/agents': [
    { name: 'q', description: 'Case-insensitive match over hostname, group and os.', schema: { type: 'string' } },
    { name: 'group', description: 'Exact device-group filter.', schema: { type: 'string' } },
  ],
  'GET /api/v1/findings': [
    { name: 'q', description: 'Free-text search; `cve` and `search` are accepted aliases.', schema: { type: 'string' } },
    { name: 'severity', description: 'Severity band filter.', schema: { type: 'string' } },
    { name: 'status', description: 'Lifecycle status filter.', schema: { type: 'string' } },
    { name: 'kev', description: 'Filter to KEV-listed findings.', schema: { type: 'boolean' } },
    { name: 'deviceId', description: 'One device.', schema: { type: 'string' } },
    { name: 'group', description: 'One device group.', schema: { type: 'string' } },
    { name: 'assigneeId', description: 'Individual assignee.', schema: { type: 'string' } },
    { name: 'includeDismissed', description: 'Include operator-closed rows.', schema: { type: 'boolean' } },
    { name: 'risk_min', description: 'Lower risk-score bound; `riskMin` is an alias.', schema: { type: 'integer' } },
    { name: 'risk_max', description: 'Upper risk-score bound; `riskMax` is an alias.', schema: { type: 'integer' } },
    { name: 'limit', description: 'Page size, clamped by the handler.', schema: { type: 'integer', minimum: 1 } },
    { name: 'offset', description: 'Page offset.', schema: { type: 'integer', minimum: 0 } },
    { name: 'sort', description: 'Sort key.', schema: { type: 'string' } },
    { name: 'dir', description: 'Sort direction.', schema: { type: 'string', enum: ['asc', 'desc'] } },
  ],
  'GET /api/v1/remediations': [
    { name: 'status', description: 'Task-status filter.', schema: { type: 'string' } },
    { name: 'deviceId', description: 'One device.', schema: { type: 'string' } },
    { name: 'errorCode', description: 'Failure classification filter.', schema: { type: 'string' } },
    { name: 'limit', description: 'Page size.', schema: { type: 'integer', minimum: 1 } },
    { name: 'offset', description: 'Page offset.', schema: { type: 'integer', minimum: 0 } },
    { name: 'sort', description: 'Sort key.', schema: { type: 'string' } },
    { name: 'dir', description: 'Sort direction.', schema: { type: 'string', enum: ['asc', 'desc'] } },
  ],
  'GET /api/v1/audit': [
    { name: 'action', description: 'Exact audit action.', schema: { type: 'string' } },
    { name: 'targetType', description: 'Target type; `target` is an alias.', schema: { type: 'string' } },
    { name: 'q', description: 'Free-text search over action/target/actor.', schema: { type: 'string' } },
    { name: 'from', description: 'Inclusive lower time bound.', schema: { type: 'string', format: 'date-time' } },
    { name: 'to', description: 'Inclusive upper time bound.', schema: { type: 'string', format: 'date-time' } },
    { name: 'asOf', description: 'Pin the walk to this instant for stable paging.', schema: { type: 'string', format: 'date-time' } },
    { name: 'limit', description: 'Page size.', schema: { type: 'integer', minimum: 1 } },
    { name: 'offset', description: 'Page offset.', schema: { type: 'integer', minimum: 0 } },
  ],
  'GET /api/v1/audit/export': [
    { name: 'action', description: 'Exact audit action.', schema: { type: 'string' } },
    { name: 'targetType', description: 'Target type; `target` is an alias.', schema: { type: 'string' } },
    { name: 'q', description: 'Free-text search over action/target/actor.', schema: { type: 'string' } },
    { name: 'from', description: 'Inclusive lower time bound.', schema: { type: 'string', format: 'date-time' } },
    { name: 'to', description: 'Inclusive upper time bound.', schema: { type: 'string', format: 'date-time' } },
    { name: 'asOf', description: 'Pin the export to this instant.', schema: { type: 'string', format: 'date-time' } },
    { name: 'format', description: 'Export encoding.', schema: { type: 'string', enum: ['jsonl'] } },
  ],
  'GET /api/v1/reports/summary': [
    { name: 'period', description: 'Report window.', schema: { type: 'string' } },
    { name: 'limit', description: 'Row budget for the underlying computation.', schema: { type: 'integer', minimum: 1 } },
  ],
  'GET /api/v1/reports/compliance': [
    { name: 'period', description: 'Report window.', schema: { type: 'string' } },
    { name: 'limit', description: 'Row budget for the underlying computation.', schema: { type: 'integer', minimum: 1 } },
  ],
  'GET /api/v1/reports/trends': [
    { name: 'period', description: 'Report window.', schema: { type: 'string' } },
    { name: 'limit', description: 'Row budget for the underlying computation.', schema: { type: 'integer', minimum: 1 } },
  ],
};
