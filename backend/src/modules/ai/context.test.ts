import { randomUUID } from 'node:crypto';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { requireDb } from '../../../tests/require-db.js';
import { defaultTenantId } from '../../../tests/jwt-test-helper.js';
import { isSqliteUrl, stringifyJsonField } from '../../lib/db.js';
import { prisma } from '../../lib/prisma.js';
import { resolveAiContext, type ContextPointer } from './context.js';
import { AiError } from './errors.js';
import type { AiActor } from './types.js';

const TENANT_B = `ai-task4-tenant-b-${randomUUID()}`;
const USER_A = `ai-task4-user-a-${randomUUID()}`;
const USER_B = `ai-task4-user-b-${randomUUID()}`;
const CVE = 'CVE-2099-40001';
const PACKAGE = 'openssl';
const HOSTNAME = 'ai-task4-host-a.test';
const HOST_IP = '192.0.2.44';
const IPV6_COMPRESSED = '2001:db8:abcd:0012::0:1';
const IPV6_BRACKETED = '[2001:db8::feed]';
const IPV6_MAPPED = '::ffff:192.0.2.128';
const ORDINARY_IPV6_CONTROL = 'Ordinary text 12:34:56 release 1.2.3 remains.';
const RAW_STDOUT = 'RAW_STDOUT_SENTINEL';
const RAW_STDERR = 'RAW_STDERR_SENTINEL';
const COMMAND = 'RAW_COMMAND_SENTINEL';
const MFA = 'MFA_SECRET_SENTINEL';
const ENROLLMENT = 'ENROLLMENT_TOKEN_SENTINEL';
const FINGERPRINT = 'CERT_FINGERPRINT_SENTINEL';
const API_KEY = 'sk-abcdefghijklmnopqrstuvwxyz123456';
const ACCESS_TOKEN = 'ACCESS_TOKEN_SENTINEL';
const DESCRIPTION = `Unsafe <description> token=description-secret Bearer abcdefghijklmnopqrstuvwxyz api_key=description-key ${API_KEY} https://alice:url-password@example.test/path?api_key=query-key`;

let tenantA: string;
let actorA: AiActor;
let actorB: AiActor;
let deviceA: string;
let deviceB: string;
let findingA: string;
let mismatchedFinding: string;
let taskA: string;
let bulkDevice: string;
const bulkVulnerabilityIds: string[] = [];

function json(value: unknown): any {
  return stringifyJsonField(value, isSqliteUrl());
}

function model(context: NonNullable<Awaited<ReturnType<typeof resolveAiContext>>>): Record<string, any> {
  expect(context.modelText.startsWith('{')).toBe(true);
  return JSON.parse(context.modelText) as Record<string, any>;
}

async function findingContext(policy: 'metadata_only' | 'full') {
  const resolved = await resolveAiContext(actorA, { type: 'finding', id: findingA }, policy);
  expect(resolved).not.toBeNull();
  return resolved!;
}

beforeAll(async () => {
  await requireDb('AI context');
  tenantA = await defaultTenantId();
  await prisma.tenant.create({ data: { id: TENANT_B, name: `ai-task4-${randomUUID()}` } });
  await prisma.user.createMany({
    data: [USER_A, USER_B].map((id, index) => ({
      id,
      email: `${id}@test.local`,
      passwordHash: 'test-fixture-not-a-real-hash',
      role: 'Analyst',
      tenantId: index === 0 ? tenantA : TENANT_B,
      sessionVersion: 1,
    })),
  });
  actorA = { id: USER_A, email: `${USER_A}@test.local`, role: 'Analyst', tenantId: tenantA };
  actorB = { id: USER_B, email: `${USER_B}@test.local`, role: 'Analyst', tenantId: TENANT_B };

  deviceA = `ai-task4-device-a-${randomUUID()}`;
  await prisma.device.create({
    data: {
      id: deviceA,
      tenantId: tenantA,
      hostname: HOSTNAME,
      hostId: `HOST_ID_${randomUUID()}`,
      os: 'Debian',
      osVersion: '12',
      arch: 'x86_64',
      criticality: 4,
      group: 'servers',
      certFingerprint: FINGERPRINT,
    },
  });
  deviceB = `ai-task4-device-b-${randomUUID()}`;
  await prisma.device.create({
    data: { id: deviceB, tenantId: TENANT_B, hostname: 'foreign-device.test', os: 'Linux', osVersion: '1', arch: 'x86_64' },
  });
  const vulnerability = await prisma.vulnerability.create({
    data: {
      cveId: CVE,
      cvss: 9.8,
      kev: true,
      epss: 0.42,
      fixedVersion: '3.0.14',
      description: DESCRIPTION,
    },
  });
  const evidence = {
    scanner: 'trivy',
    pkg: PACKAGE,
    installed: '3.0.2',
    fixed: '3.0.14',
    severity: 'CRITICAL',
    title: `Curated <title> at ${HOST_IP}`,
    target: '/usr/lib/openssl',
    stdout: RAW_STDOUT,
    stderr: RAW_STDERR,
    command: COMMAND,
    apiKey: API_KEY,
    accessToken: ACCESS_TOKEN,
    mfaSecret: MFA,
    enrollmentToken: ENROLLMENT,
    hostIp: HOST_IP,
    nested: { password: 'NESTED_PASSWORD_SENTINEL' },
  };
  const finding = await prisma.finding.create({
    data: {
      tenantId: tenantA,
      deviceId: deviceA,
      vulnerabilityId: vulnerability.id,
      status: 'triaged',
      riskScore: 98,
      evidenceKind: 'trivy',
      evidencePkg: PACKAGE,
      evidenceJson: json(evidence),
    },
  });
  findingA = finding.id;
  const task = await prisma.remediationTask.create({
    data: {
      tenantId: tenantA,
      deviceId: deviceA,
      findingId: finding.id,
      action: 'pkg_update',
      status: 'pending_approval',
      targetCve: CVE,
      targetPkg: PACKAGE,
      paramsJson: json({ pkg: PACKAGE, targetVersion: '3.0.14', command: COMMAND, token: ACCESS_TOKEN }),
      resultJson: json({ exitCode: 0, stdout: RAW_STDOUT, attestationSig: 'SIGNATURE_SENTINEL' }),
      payloadHash: randomUUID().replaceAll('-', ''),
    },
  });
  taskA = task.id;

  const mismatched = await prisma.finding.create({
    data: {
      tenantId: tenantA,
      deviceId: deviceB,
      vulnerabilityId: vulnerability.id,
      status: 'open',
      evidenceKind: 'trivy',
      evidencePkg: PACKAGE,
      evidenceJson: json({ scanner: 'trivy', pkg: PACKAGE, installed: '3.0.2', fixed: '3.0.14' }),
    },
  });
  mismatchedFinding = mismatched.id;

  bulkDevice = `ai-task4-device-bulk-${randomUUID()}`;
  await prisma.device.create({
    data: { id: bulkDevice, tenantId: tenantA, hostname: 'bulk.test', os: 'Linux', osVersion: '1', arch: 'x86_64' },
  });
  const bulkRows = Array.from({ length: 55 }, (_, i) => ({
    cveId: `CVE-2099-41${String(i).padStart(4, '0')}`,
    cvss: 7.5,
    kev: i % 10 === 0,
    description: 'bulk fixture',
  }));
  await prisma.vulnerability.createMany({ data: bulkRows });
  const bulkVulns = await prisma.vulnerability.findMany({ where: { cveId: { in: bulkRows.map((row) => row.cveId) } } });
  bulkVulnerabilityIds.push(...bulkVulns.map((row) => row.id));
  await prisma.finding.createMany({
    data: bulkVulns.map((vuln, i) => ({
      tenantId: tenantA,
      deviceId: bulkDevice,
      vulnerabilityId: vuln.id,
      status: 'open',
      evidenceKind: 'trivy',
      evidencePkg: `package-${i}-${'x'.repeat(180)}`,
      evidenceJson: json({ scanner: 'trivy', pkg: `package-${i}-${'x'.repeat(180)}`, installed: '1', fixed: '2' }),
    })),
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

afterAll(async () => {
  await prisma.remediationTask.deleteMany({ where: { id: taskA } });
  await prisma.finding.deleteMany({ where: { deviceId: { in: [deviceA, deviceB, bulkDevice] } } });
  await prisma.device.deleteMany({ where: { id: { in: [deviceA, deviceB, bulkDevice] } } });
  await prisma.vulnerability.deleteMany({ where: { OR: [{ cveId: CVE }, { id: { in: bulkVulnerabilityIds } }] } });
  await prisma.user.deleteMany({ where: { id: { in: [USER_A, USER_B] } } });
  await prisma.tenant.delete({ where: { id: TENANT_B } });
});

describe('AI tenant-scoped context resolver', () => {
  it('off returns no context and performs no record read; metadata is the positive control', async () => {
    const read = vi.spyOn(prisma.finding, 'findFirst');
    await expect(resolveAiContext(actorA, { type: 'finding', id: findingA }, 'off')).resolves.toBeNull();
    expect(read).not.toHaveBeenCalled();

    const resolved = await findingContext('metadata_only');
    expect(resolved.policy).toBe('metadata_only');
    expect(resolved.modelText.length).toBeGreaterThan(0);
    expect(read).toHaveBeenCalledTimes(1);
  });

  it('metadata_only emits exactly the vulnerability metadata allowlist and no host or evidence bytes', async () => {
    const resolved = await findingContext('metadata_only');
    const data = model(resolved);

    expect(resolved.label).toBe(`${CVE} · ${PACKAGE}`);
    expect(resolved.truncated).toBe(false);
    expect(Object.keys(data).sort()).toEqual([
      'cvss', 'cveId', 'epss', 'firstSeen', 'fixedVersion', 'installedVersion', 'kev', 'packageName', 'riskScore', 'severity', 'status', 'type',
    ].sort());
    expect(data).toEqual({
      type: 'finding',
      cveId: CVE,
      packageName: PACKAGE,
      installedVersion: '3.0.2',
      fixedVersion: '3.0.14',
      cvss: 9.8,
      severity: 'CRITICAL',
      kev: true,
      epss: 0.42,
      status: 'triaged',
      riskScore: 98,
      firstSeen: expect.any(String),
    });
    for (const forbidden of [HOSTNAME, HOST_IP, DESCRIPTION, RAW_STDOUT, RAW_STDERR, COMMAND, MFA, ENROLLMENT, FINGERPRINT, API_KEY, ACCESS_TOKEN, 'evidenceJson']) {
      expect(resolved.modelText).not.toContain(forbidden);
    }
  });

  it('full adds hostname, OS, scrubbed description, curated evidence and linked-task summaries only', async () => {
    const tasksBefore = await prisma.remediationTask.count();
    const commandsBefore = await prisma.commandNonce.count();
    const resolved = await findingContext('full');
    const data = model(resolved);

    expect(Object.keys(data).sort()).toEqual([
      'cveId', 'cvss', 'description', 'epss', 'evidence', 'firstSeen', 'fixedVersion', 'hostname', 'installedVersion',
      'kev', 'os', 'packageName', 'remediationTasks', 'riskScore', 'severity', 'status', 'type',
    ].sort());
    expect(Object.keys(data.evidence[0]).sort()).toEqual(['kind', 'scanner', 'target', 'title'].sort());
    expect(Object.keys(data.remediationTasks[0]).sort()).toEqual([
      'action', 'createdAt', 'exitCode', 'id', 'status', 'targetCve', 'targetPkg', 'updatedAt',
    ].sort());
    expect(data.remediationTasks[0].exitCode).toBe(0);
    expect(data).toMatchObject({
      type: 'finding',
      hostname: HOSTNAME,
      os: 'Debian 12',
      packageName: PACKAGE,
      installedVersion: '3.0.2',
      fixedVersion: '3.0.14',
      status: 'triaged',
      evidence: [{ kind: 'trivy', scanner: 'trivy', title: 'Curated <title> at [redacted]', target: '/usr/lib/openssl' }],
      remediationTasks: [{ id: taskA, action: 'pkg_update', status: 'pending_approval', targetCve: CVE, targetPkg: PACKAGE }],
    });
    expect(data.description).toContain('Unsafe <description>');
    expect(data.description).toContain('[redacted]');
    expect(resolved.modelText).not.toContain('<description>');
    for (const forbidden of [HOST_IP, RAW_STDOUT, RAW_STDERR, COMMAND, MFA, ENROLLMENT, FINGERPRINT, API_KEY, ACCESS_TOKEN, 'NESTED_PASSWORD_SENTINEL', 'SIGNATURE_SENTINEL', 'evidenceJson', 'paramsJson', 'resultJson', 'stdout', 'stderr', 'certFingerprint', 'hostIp']) {
      expect(resolved.modelText).not.toContain(forbidden);
    }
    expect(await prisma.remediationTask.count()).toBe(tasksBefore);
    expect(await prisma.commandNonce.count()).toBe(commandsBefore);
  });

  it('uses curated package, version, severity and evidence fields from priorEvidence after resolver rewrites', async () => {
    const before = await prisma.finding.findUniqueOrThrow({ where: { id: findingA } });
    try {
      await prisma.finding.update({
        where: { id: findingA },
        data: {
          evidencePkg: null,
          evidenceJson: json({
            method: 'scanner-absent',
            priorEvidence: {
              software: { name: PACKAGE, version: '3.0.2' },
              fixed: '3.0.14',
              severity: 'HIGH',
              title: 'Prior <title>',
              target: '/prior/openssl',
            },
          }),
        },
      });
      const metadata = model((await findingContext('metadata_only'))!);
      expect(metadata).toMatchObject({ packageName: PACKAGE, installedVersion: '3.0.2', fixedVersion: '3.0.14', severity: 'HIGH' });
      const full = model((await findingContext('full'))!);
      expect(full.evidence).toEqual([expect.objectContaining({ title: 'Prior <title>', target: '/prior/openssl' })]);
    } finally {
      await prisma.finding.update({ where: { id: findingA }, data: { evidencePkg: before.evidencePkg, evidenceJson: before.evidenceJson } });
    }
  });

  it('device metadata excludes host identity while full includes the bounded device allowlist', async () => {
    const metadata = await resolveAiContext(actorA, { type: 'device', id: deviceA }, 'metadata_only');
    expect(metadata).not.toBeNull();
    const meta = model(metadata!);
    expect(Object.keys(meta).sort()).toEqual(['criticality', 'findings', 'findingsByStatus', 'group', 'lifecycleState', 'os', 'type'].sort());
    expect(Object.keys(meta.findings[0]).sort()).toEqual([
      'cvss', 'cveId', 'epss', 'firstSeen', 'fixedVersion', 'installedVersion', 'kev', 'packageName', 'riskScore', 'severity', 'status', 'type',
    ].sort());
    expect(meta.findings).toEqual([expect.objectContaining({ packageName: PACKAGE, status: 'triaged', kev: true })]);
    expect(meta.os).toBe('Debian 12');
    expect(meta.criticality).toBe(4);
    expect(meta).not.toHaveProperty('hostname');
    expect(metadata!.modelText).not.toContain(HOSTNAME);
    expect(metadata!.modelText).not.toContain(HOST_IP);

    const full = await resolveAiContext(actorA, { type: 'device', id: deviceA }, 'full');
    expect(full).not.toBeNull();
    expect(model(full!)).toMatchObject({
      type: 'device', hostname: HOSTNAME, os: 'Debian 12',
    });
    const fullData = model(full!);
    expect(Object.keys(fullData).sort()).toEqual([
      'arch', 'criticality', 'findings', 'findingsByStatus', 'group', 'hostname', 'lifecycleState', 'os', 'remediationTasks', 'softwareCount', 'type',
    ].sort());
    expect(Object.keys(fullData.findings[0]).sort()).toEqual([
      'cveId', 'cvss', 'description', 'epss', 'evidence', 'firstSeen', 'fixedVersion', 'hostname', 'installedVersion',
      'kev', 'os', 'packageName', 'riskScore', 'severity', 'status', 'type',
    ].sort());
    expect(Object.keys(fullData.findings[0].evidence[0]).sort()).toEqual(['kind', 'scanner', 'target', 'title'].sort());
    expect(Object.keys(fullData.remediationTasks[0]).sort()).toEqual([
      'action', 'createdAt', 'exitCode', 'id', 'status', 'targetCve', 'targetPkg', 'updatedAt',
    ].sort());
    expect(fullData.remediationTasks).toEqual([expect.objectContaining({ id: taskA, action: 'pkg_update', status: 'pending_approval' })]);
    // arch/criticality/group/lifecycleState are now intended full-tier device
    // facts (see the keys assertion above); the secret/identity exclusions
    // below still hold at full tier.
    for (const forbidden of [HOST_IP, FINGERPRINT, MFA, ENROLLMENT, ACCESS_TOKEN, RAW_STDOUT, 'certFingerprint', 'hostId', 'osVersion', 'lastSeen', 'postureScore']) {
      expect(full!.modelText).not.toContain(forbidden);
    }
  });

  it.each(['finding', 'device'] as const)('returns 404 for a cross-tenant %s and an unknown id, while own-tenant resolution succeeds', async (type) => {
    const ownId = type === 'finding' ? findingA : deviceA;
    await expect(resolveAiContext(actorB, { type, id: ownId }, 'full')).rejects.toMatchObject({ code: 'AI_CONTEXT_NOT_FOUND', status: 404 });
    await expect(resolveAiContext(actorA, { type, id: `missing-${randomUUID()}` }, 'metadata_only')).rejects.toMatchObject({ code: 'AI_CONTEXT_NOT_FOUND', status: 404 });
    await expect(resolveAiContext(actorA, { type, id: ownId }, 'metadata_only')).resolves.toMatchObject({ pointer: { type, id: ownId } });
  });

  it('returns 404 when an own-tenant finding is related to a foreign-tenant device, with an own-tenant positive control', async () => {
    const finding = await prisma.finding.findUniqueOrThrow({ where: { id: mismatchedFinding } });
    const device = await prisma.device.findUniqueOrThrow({ where: { id: deviceB } });
    expect(finding.tenantId).toBe(tenantA);
    expect(device.tenantId).toBe(TENANT_B);
    expect(finding.deviceId).toBe(device.id);

    await expect(resolveAiContext(actorA, { type: 'finding', id: mismatchedFinding }, 'full'))
      .rejects.toMatchObject({ code: 'AI_CONTEXT_NOT_FOUND', status: 404 });
    await expect(resolveAiContext(actorA, { type: 'finding', id: findingA }, 'metadata_only'))
      .resolves.toMatchObject({ pointer: { type: 'finding', id: findingA }, policy: 'metadata_only' });
  });

  it('rejects an unknown pointer type and malformed id with 400', async () => {
    await expect(resolveAiContext(actorA, { type: 'scan', id: deviceA } as unknown as ContextPointer, 'full'))
      .rejects.toMatchObject({ code: 'VALIDATION', status: 400 });
    await expect(resolveAiContext(actorA, { type: 'device', id: '   ' }, 'full'))
      .rejects.toMatchObject({ code: 'VALIDATION', status: 400 });
  });

  it.each(['finding', 'device'] as const)('turns a configured-database %s read failure into DB_UNAVAILABLE, never an empty context', async (type) => {
    const injected = Object.assign(new Error('P2024 connection pool timeout'), { code: 'P2024' });
    vi.spyOn(type === 'finding' ? prisma.finding : prisma.device, 'findFirst').mockRejectedValueOnce(injected);
    await expect(resolveAiContext(actorA, { type, id: type === 'finding' ? findingA : deviceA }, 'full'))
      .rejects.toMatchObject({ code: 'DB_UNAVAILABLE', status: 503 });
  });

  it('keeps modelText valid JSON and reports truncation at the metadata cap', async () => {
    const resolved = await resolveAiContext(actorA, { type: 'device', id: bulkDevice }, 'metadata_only');
    expect(resolved).not.toBeNull();
    expect(resolved!.truncated).toBe(true);
    expect(resolved!.modelText.length).toBeLessThanOrEqual(8_000);
    const data = model(resolved!);
    expect(data.type).toBe('device');
    expect(data.findings.length).toBeGreaterThan(0);
    expect(data.findings.length).toBeLessThan(55);
  });

  it('scrubs diagnostic assignments, bearer values, AI keys and URL credentials from included free text', async () => {
    const resolved = await findingContext('full');
    const data = model(resolved);
    expect(data.description).toContain('[redacted]');
    for (const secret of [API_KEY, 'description-secret', 'description-key', 'abcdefghijklmnopqrstuvwxyz', 'url-password', 'query-key']) {
      expect(resolved.modelText).not.toContain(secret);
    }
    expect(resolved.modelText).toContain('\\u003c');
  });

  it('scrubs compressed, bracketed and IPv4-mapped IPv6 from description and curated evidence without redacting ordinary text', async () => {
    const findingBefore = await prisma.finding.findUniqueOrThrow({ where: { id: findingA } });
    const vulnerabilityBefore = await prisma.vulnerability.findUniqueOrThrow({ where: { cveId: CVE } });
    try {
      await prisma.vulnerability.update({
        where: { id: vulnerabilityBefore.id },
        data: { description: `${IPV6_COMPRESSED} ${IPV6_BRACKETED} ${IPV6_MAPPED} ${ORDINARY_IPV6_CONTROL}` },
      });
      await prisma.finding.update({
        where: { id: findingA },
        data: {
          evidenceJson: json({
            scanner: 'trivy',
            pkg: PACKAGE,
            title: `${IPV6_COMPRESSED} ${IPV6_BRACKETED} ${IPV6_MAPPED} ${ORDINARY_IPV6_CONTROL}`,
          }),
        },
      });
      const resolved = await findingContext('full');
      const data = model(resolved);
      for (const forbidden of [IPV6_COMPRESSED, IPV6_BRACKETED, IPV6_MAPPED, '::ffff:']) {
        expect(resolved.modelText).not.toContain(forbidden);
      }
      expect(data.description).toContain(ORDINARY_IPV6_CONTROL);
      expect(data.evidence[0].title).toContain(ORDINARY_IPV6_CONTROL);
      expect(data.description).toContain('[redacted]');
      expect(data.evidence[0].title).toContain('[redacted]');
    } finally {
      await prisma.vulnerability.update({ where: { id: vulnerabilityBefore.id }, data: { description: vulnerabilityBefore.description } });
      await prisma.finding.update({ where: { id: findingA }, data: { evidenceJson: findingBefore.evidenceJson } });
    }
  });

  it('exposes the stable not-found error class rather than a null miss', async () => {
    await expect(resolveAiContext(actorA, { type: 'finding', id: 'not-here' }, 'metadata_only')).rejects.toBeInstanceOf(AiError);
  });
});

describe('AI context preview manifest', () => {
  it('metadata finding preview lists field names only, never context values', async () => {
    const resolved = await findingContext('metadata_only');
    const preview = resolved.preview;

    expect(Object.keys(preview).sort()).toEqual(['fields', 'grounding', 'label', 'pointer', 'policy', 'truncated']);
    expect(preview.pointer).toEqual({ type: 'finding', id: findingA });
    expect(preview.label).toBe(`${CVE} · ${PACKAGE}`);
    expect(preview.policy).toBe('metadata_only');
    expect(preview.truncated).toBe(false);
    for (const field of ['cveId', 'packageName', 'installedVersion', 'fixedVersion', 'cvss', 'severity', 'kev', 'epss', 'status']) {
      expect(preview.fields).toContain(field);
    }
    for (const absent of ['hostname', 'description', 'evidence', 'remediationTasks']) {
      expect(preview.fields).not.toContain(absent);
    }
    expect(preview.fields.some((field) => field.startsWith('evidence.') || field.startsWith('remediationTasks.'))).toBe(false);

    const names = JSON.stringify(preview.fields);
    for (const value of [CVE, PACKAGE, '3.0.2', '3.0.14', 'CRITICAL', 'triaged', HOSTNAME, DESCRIPTION, HOST_IP, RAW_STDOUT, RAW_STDERR, COMMAND, MFA, ENROLLMENT, FINGERPRINT, API_KEY, ACCESS_TOKEN]) {
      expect(names).not.toContain(value);
    }
    for (const field of preview.fields) {
      expect(field).toMatch(/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)*$/);
    }
  });

  it('full finding preview exposes nested field names but no description or evidence bytes', async () => {
    const resolved = await findingContext('full');
    const preview = resolved.preview;

    for (const field of ['hostname', 'os', 'description', 'evidence', 'evidence.kind', 'evidence.scanner', 'evidence.title', 'remediationTasks', 'remediationTasks.id', 'remediationTasks.action', 'remediationTasks.targetPkg']) {
      expect(preview.fields).toContain(field);
    }
    expect(preview.fields).not.toContain('evidenceJson');
    expect(preview.fields.some((field) => field.includes('stdout') || field.includes('stderr') || field.includes('command'))).toBe(false);

    const serialized = JSON.stringify(preview);
    for (const secret of [RAW_STDOUT, RAW_STDERR, COMMAND, MFA, ENROLLMENT, FINGERPRINT, API_KEY, ACCESS_TOKEN, 'NESTED_PASSWORD_SENTINEL', 'SIGNATURE_SENTINEL', 'description-secret', 'description-key']) {
      expect(serialized).not.toContain(secret);
    }
    expect(serialized).not.toContain('Unsafe <description>');
    expect(serialized).not.toContain(HOST_IP);
  });

  it('device preview includes type and findings names, adding host identity only under full', async () => {
    const metadata = await resolveAiContext(actorA, { type: 'device', id: deviceA }, 'metadata_only');
    expect(metadata).not.toBeNull();
    expect(metadata!.preview.pointer).toEqual({ type: 'device', id: deviceA });
    expect(metadata!.preview.policy).toBe('metadata_only');
    for (const field of ['type', 'findings', 'findings.cveId', 'findings.packageName', 'findings.status']) {
      expect(metadata!.preview.fields).toContain(field);
    }
    expect(metadata!.preview.fields).not.toContain('hostname');
    // OS is fleet metadata (shared with every list view); hostname stays
    // full-tier host identity.
    expect(metadata!.preview.fields).toContain('os');

    const full = await resolveAiContext(actorA, { type: 'device', id: deviceA }, 'full');
    expect(full).not.toBeNull();
    expect(full!.preview.fields).toEqual(expect.arrayContaining(['hostname', 'os']));
  });

  it('unions nested field names across heterogeneous list elements and keeps empty-list keys', async () => {
    const deviceId = `ai-task4-hetero-${randomUUID()}`;
    const emptyDeviceId = `ai-task4-empty-${randomUUID()}`;
    const firstCve = `CVE-2099-42${randomUUID().slice(0, 8)}`;
    const secondCve = `CVE-2099-43${randomUUID().slice(0, 8)}`;
    const vulnerabilityIds: string[] = [];
    try {
      await prisma.device.create({
        data: { id: deviceId, tenantId: tenantA, hostname: 'hetero.test', os: 'Linux', osVersion: '1', arch: 'x86_64' },
      });
      await prisma.device.create({
        data: { id: emptyDeviceId, tenantId: tenantA, hostname: 'empty.test', os: 'Linux', osVersion: '1', arch: 'x86_64' },
      });
      // Deliberately heterogeneous: the first finding (higher risk, listed
      // first) has an installed version but no CVSS/EPSS/fixed version; the
      // second has those but no evidence-derived installed version.
      const first = await prisma.vulnerability.create({ data: { cveId: firstCve } });
      const second = await prisma.vulnerability.create({
        data: { cveId: secondCve, cvss: 9.1, epss: 0.5, fixedVersion: '2.0' },
      });
      vulnerabilityIds.push(first.id, second.id);
      await prisma.finding.create({
        data: {
          tenantId: tenantA,
          deviceId,
          vulnerabilityId: first.id,
          status: 'open',
          riskScore: 90,
          evidenceKind: 'trivy',
          evidencePkg: 'first-pkg',
          evidenceJson: json({ installed: '1.0', fixed: null }),
        },
      });
      await prisma.finding.create({
        data: {
          tenantId: tenantA,
          deviceId,
          vulnerabilityId: second.id,
          status: 'open',
          riskScore: 10,
          evidenceKind: 'trivy',
          evidencePkg: 'second-pkg',
        },
      });

      const resolved = await resolveAiContext(actorA, { type: 'device', id: deviceId }, 'metadata_only');
      expect(resolved).not.toBeNull();
      const fields = resolved!.preview.fields;
      // First element only.
      expect(fields).toContain('findings.installedVersion');
      // Second element only: a first-element-only walk would miss all three.
      expect(fields).toContain('findings.cvss');
      expect(fields).toContain('findings.epss');
      expect(fields).toContain('findings.fixedVersion');

      const empty = await resolveAiContext(actorA, { type: 'device', id: emptyDeviceId }, 'metadata_only');
      expect(empty).not.toBeNull();
      expect(empty!.preview.fields, 'a present empty list still contributes its key').toContain('findings');
      expect(empty!.preview.fields).not.toContain('findings.cveId');
    } finally {
      await prisma.finding.deleteMany({ where: { deviceId: { in: [deviceId, emptyDeviceId] } } });
      await prisma.vulnerability.deleteMany({ where: { id: { in: vulnerabilityIds } } });
      await prisma.device.deleteMany({ where: { id: { in: [deviceId, emptyDeviceId] } } });
    }
  });

  it('reports preview truncation and field names that match the fitted model text', async () => {
    const resolved = await resolveAiContext(actorA, { type: 'device', id: bulkDevice }, 'metadata_only');
    expect(resolved).not.toBeNull();
    expect(resolved!.truncated).toBe(true);
    expect(resolved!.preview.truncated).toBe(true);
    expect(resolved!.preview.fields).toContain('findings');
    const data = JSON.parse(resolved!.modelText) as Record<string, unknown> & { findings: unknown[] };
    expect(data.findings.length).toBeGreaterThan(0);
    expect(data.findings.length).toBeLessThan(55);
    const roots = [...new Set(resolved!.preview.fields.map((field) => field.split('.')[0]))].sort();
    expect(roots).toEqual(Object.keys(data).sort());
  });

  it('returns no preview for foreign and unknown ids, with an own-tenant positive control', async () => {
    await expect(resolveAiContext(actorB, { type: 'finding', id: findingA }, 'full'))
      .rejects.toMatchObject({ code: 'AI_CONTEXT_NOT_FOUND', status: 404 });
    await expect(resolveAiContext(actorA, { type: 'finding', id: `missing-${randomUUID()}` }, 'full'))
      .rejects.toMatchObject({ code: 'AI_CONTEXT_NOT_FOUND', status: 404 });
    const own = await resolveAiContext(actorA, { type: 'finding', id: findingA }, 'full');
    expect(own!.preview.pointer).toEqual({ type: 'finding', id: findingA });
  });

  it('builds deterministic finding, evidence and task links with encoded ids, primary first', async () => {
    const resolved = await findingContext('full');
    const links = resolved.preview.grounding;

    expect(links.length).toBeGreaterThanOrEqual(3);
    expect(links.length).toBeLessThanOrEqual(5);
    expect(links[0]).toEqual({
      kind: 'finding',
      id: findingA,
      label: `${CVE} · ${PACKAGE}`,
      href: `/findings?deviceId=${encodeURIComponent(deviceA)}&q=${encodeURIComponent(CVE)}`,
    });
    expect(links).toContainEqual({
      kind: 'evidence',
      id: deviceA,
      label: expect.stringContaining('trivy'),
      href: `/devices/${encodeURIComponent(deviceA)}#evidence`,
    });
    expect(links).toContainEqual({
      kind: 'task',
      id: taskA,
      label: expect.stringContaining('pkg_update'),
      href: `/remediations?task=${encodeURIComponent(taskA)}`,
    });
    for (const link of links) {
      expect(Object.keys(link).sort()).toEqual(['href', 'id', 'kind', 'label']);
    }
    expect(new Set(links.map((link) => `${link.kind}:${link.id}`)).size).toBe(links.length);
  });

  it('percent-encodes URL-unsafe device, CVE and task values in every grounding href', async () => {
    const unsafeDeviceId = `ai-task4-device-${randomUUID()}&+#%`;
    const unsafeCve = `CVE-2099-41${randomUUID().slice(0, 8)}&+#%`;
    const unsafeTaskId = `ai-task4-task-${randomUUID()}&+#%`;
    let unsafeFindingId = '';
    try {
      expect(encodeURIComponent(unsafeDeviceId)).not.toBe(unsafeDeviceId);
      expect(encodeURIComponent(unsafeCve)).not.toBe(unsafeCve);
      expect(encodeURIComponent(unsafeTaskId)).not.toBe(unsafeTaskId);

      await prisma.device.create({
        data: { id: unsafeDeviceId, tenantId: tenantA, hostname: 'unsafe.test', os: 'Linux', osVersion: '1', arch: 'x86_64' },
      });
      const vulnerability = await prisma.vulnerability.create({
        data: { cveId: unsafeCve, cvss: 7.5, description: 'unsafe-url fixture' },
      });
      const finding = await prisma.finding.create({
        data: {
          tenantId: tenantA,
          deviceId: unsafeDeviceId,
          vulnerabilityId: vulnerability.id,
          status: 'open',
          evidenceKind: 'trivy',
          evidencePkg: 'openssl',
          evidenceJson: json({ scanner: 'trivy', pkg: 'openssl', installed: '1', fixed: '2' }),
        },
      });
      unsafeFindingId = finding.id;
      await prisma.remediationTask.create({
        data: {
          id: unsafeTaskId,
          tenantId: tenantA,
          deviceId: unsafeDeviceId,
          findingId: finding.id,
          action: 'pkg_update',
          status: 'pending_approval',
          targetCve: unsafeCve,
          targetPkg: 'openssl',
          paramsJson: json({}),
          payloadHash: randomUUID().replaceAll('-', ''),
        },
      });

      const findingPreview = await resolveAiContext(actorA, { type: 'finding', id: finding.id }, 'full');
      const findingLinks = findingPreview!.preview.grounding;
      const findingLink = findingLinks.find((link) => link.kind === 'finding')!;
      const evidenceLink = findingLinks.find((link) => link.kind === 'evidence')!;
      const taskLink = findingLinks.find((link) => link.kind === 'task' && link.id === unsafeTaskId)!;

      expect(findingLink.href).toContain(`deviceId=${encodeURIComponent(unsafeDeviceId)}`);
      expect(findingLink.href).toContain(`q=${encodeURIComponent(unsafeCve)}`);
      expect(findingLink.href).not.toContain(unsafeDeviceId);
      expect(findingLink.href).not.toContain(unsafeCve);
      expect(evidenceLink.href).toContain(`/devices/${encodeURIComponent(unsafeDeviceId)}#evidence`);
      expect(evidenceLink.href).not.toContain(unsafeDeviceId);
      expect(taskLink.href).toContain(`task=${encodeURIComponent(unsafeTaskId)}`);
      expect(taskLink.href).not.toContain(unsafeTaskId);

      const devicePreview = await resolveAiContext(actorA, { type: 'device', id: unsafeDeviceId }, 'full');
      const deviceLink = devicePreview!.preview.grounding[0];
      expect(deviceLink.href).toBe(`/devices/${encodeURIComponent(unsafeDeviceId)}`);
      expect(deviceLink.href).not.toContain(unsafeDeviceId);
    } finally {
      await prisma.remediationTask.deleteMany({ where: { id: unsafeTaskId } });
      await prisma.finding.deleteMany({ where: { id: unsafeFindingId } });
      await prisma.vulnerability.deleteMany({ where: { cveId: unsafeCve } });
      await prisma.device.deleteMany({ where: { id: unsafeDeviceId } });
    }
  });

  it('redacts IP-like task target packages in grounding labels while preserving the task link', async () => {
    const task = await prisma.remediationTask.create({
      data: {
        tenantId: tenantA,
        deviceId: deviceA,
        findingId: findingA,
        action: 'pkg_update',
        status: 'pending_approval',
        targetCve: CVE,
        targetPkg: 'openssl 192.0.2.77',
        paramsJson: json({}),
        payloadHash: randomUUID().replaceAll('-', ''),
      },
    });
    try {
      const resolved = await findingContext('full');
      const link = resolved.preview.grounding.find((candidate) => candidate.kind === 'task' && candidate.id === task.id);
      expect(link).toBeDefined();
      expect(link!.label).toContain('[redacted]');
      expect(link!.label).not.toContain('192.0.2.77');
      expect(link!.href).toBe(`/remediations?task=${encodeURIComponent(task.id)}`);
    } finally {
      await prisma.remediationTask.deleteMany({ where: { id: task.id } });
    }
  });

  it('caps grounding at five links and keeps the primary finding first', async () => {
    const extraIds: string[] = [];
    try {
      for (let i = 0; i < 6; i += 1) {
        const task = await prisma.remediationTask.create({
          data: {
            tenantId: tenantA,
            deviceId: deviceA,
            findingId: findingA,
            action: 'pkg_update',
            status: 'pending_approval',
            targetCve: CVE,
            targetPkg: `extra-package-${i}`,
            paramsJson: json({}),
            payloadHash: randomUUID().replaceAll('-', ''),
          },
        });
        extraIds.push(task.id);
      }
      const resolved = await findingContext('full');
      const links = resolved.preview.grounding;
      expect(links).toHaveLength(5);
      expect(links[0].kind).toBe('finding');
      expect(links.filter((link) => link.kind === 'task')).toHaveLength(3);
    } finally {
      await prisma.remediationTask.deleteMany({ where: { id: { in: extraIds } } });
    }
  });

  it('builds the device grounding link from the resolved device id', async () => {
    const resolved = await resolveAiContext(actorA, { type: 'device', id: deviceA }, 'full');
    expect(resolved).not.toBeNull();
    expect(resolved!.preview.grounding).toEqual([
      { kind: 'device', id: deviceA, label: HOSTNAME, href: `/devices/${encodeURIComponent(deviceA)}` },
    ]);
  });
});

describe('AI page context resolver', () => {
  const page = (path: string, policy: 'metadata_only' | 'full' = 'metadata_only', actor: AiActor = actorA) =>
    resolveAiContext(actor, { type: 'page', id: path }, policy);

  it('dashboard metadata carries fleet aggregates without host identity or evidence bytes', async () => {
    const resolved = await page('/');
    expect(resolved).not.toBeNull();
    const data = model(resolved!);
    expect(data.type).toBe('page');
    expect(data.page).toBe('/');
    expect(resolved!.label).toContain('Dashboard');
    expect(data.findings.total).toBeGreaterThanOrEqual(1);
    expect(data.findings.highestRiskOpen).toBeGreaterThanOrEqual(1);
    expect(data.findings.kevOpen).toBeGreaterThanOrEqual(1);
    expect(data.devices.total).toBeGreaterThanOrEqual(1);
    for (const forbidden of [HOSTNAME, HOST_IP, RAW_STDOUT, RAW_STDERR, FINGERPRINT, 'evidenceJson']) {
      expect(resolved!.modelText).not.toContain(forbidden);
    }
    expect(resolved!.preview.grounding.some((l) => l.kind === 'page' && l.href === '/findings')).toBe(true);
  });

  it('dashboard full adds bounded host detail the metadata tier withholds', async () => {
    const resolved = await page('/', 'full');
    expect(resolved).not.toBeNull();
    const data = model(resolved!);
    expect(data.topDevicesByOpenFindings.length).toBeGreaterThanOrEqual(1);
    expect(data.topDevicesByOpenFindings.map((d: any) => d.hostname)).toContain(HOSTNAME);
    // Recent = newest firstSeen; the bulk fixtures are newer than CVE, so
    // assert shape/recency keys rather than this fixture's CVE being present.
    expect(data.recentFindings).toHaveLength(5);
    expect(data.recentFindings.every((f: any) => typeof f.cveId === 'string')).toBe(true);
  });

  it('findings page aggregates match the tenant queue and stay tenant-scoped', async () => {
    const mine = model((await page('/findings'))!);
    expect(mine.findings.highestRiskOpen).toBeGreaterThanOrEqual(1);
    const foreign = await page('/findings', 'metadata_only', actorB);
    expect(foreign).not.toBeNull();
    const foreignData = model(foreign!);
    // TENANT_B owns deviceB but no findings of its own in this fixture set:
    // tenant A's KEV/risk-98 finding must not leak into B's aggregates.
    expect(foreignData.findings.total).toBe(0);
    expect(foreignData.devices.total).toBe(1);
  });

  it('reports page resolves the canonical compliance summary fields', async () => {
    const resolved = await page('/reports');
    expect(resolved).not.toBeNull();
    const data = model(resolved!);
    expect(data.period).toBe('30d');
    expect(typeof data.compliance.cisScore).toBe('number');
    expect(data.findings.highestRiskOpen).toBeGreaterThanOrEqual(1);
    expect(data.remediation.validationRatePercent).toBeGreaterThanOrEqual(0);
    expect(data.remediation.validationRatePercent).toBeLessThanOrEqual(100);
  });

  it('devices full lists the fleet device with its open-findings count', async () => {
    const resolved = await page('/devices', 'full');
    expect(resolved).not.toBeNull();
    const data = model(resolved!);
    expect(data.devices.total).toBeGreaterThanOrEqual(1);
    expect(data.devices.byOs.Debian).toBeGreaterThanOrEqual(1);
    const mine = (data.deviceList as any[]).find((d: any) => d.hostname === HOSTNAME);
    expect(mine, 'full device list must include the fixture device').toBeTruthy();
    expect(mine.openFindings).toBeGreaterThanOrEqual(1);
  });

  it('settings page exposes AI feature state, never secrets', async () => {
    const resolved = await page('/settings');
    expect(resolved).not.toBeNull();
    const data = model(resolved!);
    expect(typeof data.ai.enabled).toBe('boolean');
    expect(data.ai.contextPolicy).toBe('metadata_only');
    expect(resolved!.modelText).not.toContain('secretEnc');
    expect(resolved!.modelText).not.toContain(API_KEY);
  });

  it('role-gates page contexts by the route allowlist', async () => {
    // /users is SuperAdmin-only in VMR_ROUTES: an Analyst gets no context
    // (chat continues ungrounded rather than erroring).
    await expect(page('/users')).resolves.toBeNull();
    const admin: AiActor = { ...actorA, role: 'SuperAdmin' };
    const resolved = await page('/users', 'metadata_only', admin);
    expect(resolved).not.toBeNull();
    expect(model(resolved!).usersByRole.Analyst).toBeGreaterThanOrEqual(1);
  });

  it('rejects an unsupported page key and returns null when policy is off', async () => {
    await expect(page('/admin-secrets')).rejects.toMatchObject({ code: 'VALIDATION', status: 400 });
    await expect(resolveAiContext(actorA, { type: 'page', id: '/reports' }, 'off')).resolves.toBeNull();
  });
});
