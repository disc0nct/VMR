import { isIPv6 } from 'node:net';
import { hasConfiguredDatabase, parseJsonField } from '../../lib/db.js';
import { VmrError } from '../../lib/errors.js';
import { deriveFindingPackage } from '../../lib/finding-package.js';
import { classifyFindingEvidence } from '../../lib/finding-index.js';
import { prisma } from '../../lib/prisma.js';
import { resolveTenantScope } from '../../lib/tenant.js';
import { redactDiagnosticStream } from '../../lib/diagnostic-redaction.js';
import { AiError } from './errors.js';
import type { AiActor, AiContextPolicy, AiContextPreview, AiGroundingLink } from './types.js';

export type ContextPolicy = AiContextPolicy;
export type ContextPointer = { type: 'finding' | 'device'; id: string };

export interface ResolvedContext {
  pointer: ContextPointer;
  label: string;
  policy: ContextPolicy;
  modelText: string;
  truncated: boolean;
  preview: AiContextPreview;
}

const POLICIES: ReadonlySet<string> = new Set(['off', 'metadata_only', 'full']);
const METADATA_CAP = 8_000;
const FULL_CAP = 24_000;
const MAX_EVIDENCE_PARSE_CHARS = 256 * 1024;
const MAX_FINDINGS = 50;
const MAX_TASKS = 20;
const MAX_GROUNDING_LINKS = 5;

const AI_REDACTION_PATTERNS = [
  /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g,
  /\b(?:sk|rk|pk)-(?:proj-|svcacct-|ant-)?[A-Za-z0-9_-]{16,}\b/g,
  /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bAIza[0-9A-Za-z_-]{35}\b/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
] as const;

const MAX_IPV6_CANDIDATE_CHARS = 64;
const IPV6_BRACKETED_CANDIDATE = /\[[0-9A-Fa-f:.]+\]/g;
const IPV6_TEXT_CANDIDATE = /(?<![0-9A-Za-z_.:])(?:[0-9A-Fa-f]{0,4}:){2,}[0-9A-Fa-f:.]*(?:%[0-9A-Za-z_.-]+)?(?![0-9A-Za-z_:])/g;

/** Validate bounded candidates with Node's IPv6 parser; time/MAC-like text survives. */
function redactIPv6(input: string): string {
  const candidate = (value: string): string => {
    if (value.length > MAX_IPV6_CANDIDATE_CHARS) return value;
    const address = value.startsWith('[') ? value.slice(1, -1) : value;
    return isIPv6(address) ? '[redacted]' : value;
  };
  return input
    .replace(IPV6_BRACKETED_CANDIDATE, candidate)
    .replace(IPV6_TEXT_CANDIDATE, (value) => {
      const punctuation = /\.+$/.exec(value)?.[0] ?? '';
      return candidate(punctuation ? value.slice(0, -punctuation.length) : value) + punctuation;
    });
}

type TrimState = { truncated: boolean };
type JsonObject = Record<string, any>;

function byteLength(value: string): number {
  return Buffer.byteLength(value, 'utf8');
}

function clampBytes(value: string, cap: number): string {
  if (byteLength(value) <= cap) return value;
  let cut = value.slice(0, cap);
  while (cut && byteLength(cut) > cap) cut = cut.slice(0, -1);
  return cut;
}

/** The shared diagnostic redactor is bounded before its expensive regex pass. */
function safeText(value: unknown, cap: number, state: TrimState): string {
  if (value === null || value === undefined || value === '') return '';
  const raw = typeof value === 'string' ? value : String(value);
  const redacted = redactDiagnosticStream(raw, cap);
  let text = redactIPv6(redacted.text);
  for (const pattern of AI_REDACTION_PATTERNS) text = text.replace(pattern, '[redacted]');
  text = text
    .replace(/\r\n?/g, '\n')
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '')
    .replace(/[\u202a-\u202e\u2066-\u2069]/g, '');
  const bounded = clampBytes(text, cap);
  if (redacted.truncated || bounded !== text) state.truncated = true;
  return bounded;
}

function putText(target: JsonObject, key: string, value: unknown, cap: number, state: TrimState): void {
  const text = safeText(value, cap, state);
  if (text) target[key] = text;
}

function evidenceObject(raw: unknown, state: TrimState): JsonObject {
  if (raw === null || raw === undefined || raw === '') return {};
  if (typeof raw === 'string' && raw.length > MAX_EVIDENCE_PARSE_CHARS) {
    state.truncated = true;
    return {};
  }
  const parsed = parseJsonField(raw);
  return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed as JsonObject : {};
}

function evidenceSource(evidence: JsonObject): JsonObject {
  return evidence.priorEvidence && typeof evidence.priorEvidence === 'object' && !Array.isArray(evidence.priorEvidence)
    ? evidence.priorEvidence as JsonObject
    : evidence;
}

function firstText(...values: unknown[]): string {
  for (const value of values) {
    if (typeof value === 'string' && value.trim()) return value.trim();
    if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  }
  return '';
}

function severityFor(evidence: JsonObject, cvss: number | null | undefined): string {
  const reported = firstText(evidence.severity).toUpperCase();
  if (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'].includes(reported)) return reported;
  if (typeof cvss !== 'number' || !Number.isFinite(cvss)) return 'UNKNOWN';
  if (cvss >= 9) return 'CRITICAL';
  if (cvss >= 7) return 'HIGH';
  if (cvss >= 4) return 'MEDIUM';
  if (cvss > 0) return 'LOW';
  return 'UNKNOWN';
}

function osLabel(os: unknown, version: unknown, state: TrimState): string {
  const name = safeText(os, 128, state);
  const release = safeText(version, 64, state);
  return [name, release].filter(Boolean).join(' ');
}

function curatedEvidence(row: any, evidence: JsonObject, state: TrimState): JsonObject[] {
  const curated: JsonObject = {};
  const source = evidenceSource(evidence);
  const kind = row.evidenceKind || classifyFindingEvidence(evidence);
  if (kind) curated.kind = safeText(kind, 64, state);
  putText(curated, 'scanner', firstText(source.scanner, evidence.scanner), 64, state);
  putText(curated, 'method', firstText(evidence.method, source.method), 128, state);
  putText(curated, 'title', firstText(source.title, evidence.title), 512, state);
  putText(curated, 'target', firstText(source.target, evidence.target), 512, state);
  putText(curated, 'kb', row.evidenceKb, 32, state);
  return Object.keys(curated).length ? [curated] : [];
}

function taskSummary(row: any, state: TrimState): JsonObject {
  const summary: JsonObject = {};
  putText(summary, 'id', row.id, 128, state);
  putText(summary, 'action', row.action, 64, state);
  putText(summary, 'status', row.status, 64, state);
  putText(summary, 'targetCve', row.targetCve, 64, state);
  putText(summary, 'targetPkg', row.targetPkg, 256, state);
  if (row.createdAt instanceof Date && Number.isFinite(row.createdAt.getTime())) summary.createdAt = row.createdAt.toISOString();
  return summary;
}

function projectFinding(row: any, policy: ContextPolicy, state: TrimState, host?: { hostname?: string | null; os?: string | null; osVersion?: string | null }): JsonObject {
  const vulnerability = row.vulnerability || {};
  const evidence = evidenceObject(row.evidenceJson, state);
  const source = evidenceSource(evidence);
  const software = source.software && typeof source.software === 'object'
    ? source.software
    : evidence.software && typeof evidence.software === 'object' ? evidence.software : {};
  const data: JsonObject = { type: 'finding' };

  // Metadata allowlist: no host identity, description, evidence bag, IP or command output.
  putText(data, 'cveId', vulnerability.cveId, 64, state);
  putText(data, 'packageName', row.evidencePkg || deriveFindingPackage(evidence), 256, state);
  putText(data, 'installedVersion', firstText(source.installedVersion, source.installed, software.version), 128, state);
  putText(data, 'fixedVersion', firstText(source.fixedVersion, source.fixed, vulnerability.fixedVersion), 128, state);
  if (typeof vulnerability.cvss === 'number' && Number.isFinite(vulnerability.cvss)) data.cvss = vulnerability.cvss;
  data.severity = severityFor(source, vulnerability.cvss);
  data.kev = vulnerability.kev === true;
  if (typeof vulnerability.epss === 'number' && Number.isFinite(vulnerability.epss)) data.epss = vulnerability.epss;
  putText(data, 'status', row.status, 64, state);

  if (policy === 'full') {
    const device = host || row.device || {};
    putText(data, 'hostname', device.hostname, 255, state);
    const os = osLabel(device.os, device.osVersion, state);
    if (os) data.os = os;
    putText(data, 'description', vulnerability.description, 2_000, state);
    data.evidence = curatedEvidence(row, evidence, state);
    // A device read projects its findings from a nested select that does not
    // load each finding's remediation tasks. Only claim the field when the
    // relation was actually loaded; `undefined` must not become a false `[]`.
    if (Array.isArray(row.remediationTasks)) {
      data.remediationTasks = row.remediationTasks.map((task: any) => taskSummary(task, state));
    }
  }
  return data;
}

function projectDevice(row: any, policy: ContextPolicy, state: TrimState): JsonObject {
  const data: JsonObject = {
    type: 'device',
    findings: (row.findings || []).map((finding: any) => projectFinding(finding, policy, state, row)),
  };
  if (policy === 'full') {
    putText(data, 'hostname', row.hostname, 255, state);
    const os = osLabel(row.os, row.osVersion, state);
    if (os) data.os = os;
    data.remediationTasks = (row.remediationTasks || []).map((task: any) => taskSummary(task, state));
  }
  return data;
}

function serializeContext(value: unknown): string {
  return JSON.stringify(value)
    .replace(/</g, '\\u003c')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

function longestArray(value: unknown): any[] | null {
  let found: any[] | null = null;
  const visit = (node: unknown): void => {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      if (node.length > 1 && (!found || node.length > found.length)) found = node;
      for (const child of node) visit(child);
      return;
    }
    for (const child of Object.values(node as JsonObject)) visit(child);
  };
  visit(value);
  return found;
}

function longestString(value: unknown): { parent: JsonObject | any[]; key: string | number; text: string } | null {
  let found: { parent: JsonObject | any[]; key: string | number; text: string } | null = null;
  const visit = (node: unknown): void => {
    if (!node || typeof node !== 'object') return;
    for (const [key, child] of Object.entries(node as JsonObject)) {
      if (typeof child === 'string') {
        if (key !== 'type' && child.length > 1 && (!found || child.length > found.text.length)) {
          found = { parent: node as JsonObject, key: key as string | number, text: child };
        }
      } else visit(child);
    }
  };
  visit(value);
  return found;
}

/** Drop whole optional list entries first, then shorten free text; always retain valid JSON. */
function fitModelText(data: JsonObject, cap: number): { modelText: string; truncated: boolean } {
  let truncated = false;
  while (serializeContext(data).length > cap) {
    truncated = true;
    const list = longestArray(data);
    if (list) {
      list.pop();
      continue;
    }
    const field = longestString(data);
    if (field) {
      (field.parent as any)[field.key] = field.text.slice(0, Math.max(1, Math.floor(field.text.length / 2)));
      continue;
    }
    return { modelText: serializeContext({ type: data.type }), truncated: true };
  }
  return { modelText: serializeContext(data), truncated };
}

function flattenFieldNames(value: JsonObject, prefix = ''): string[] {
  const out: string[] = [];
  for (const [key, child] of Object.entries(value)) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (Array.isArray(child)) {
      // The key is present in the context even when the list is empty, so it
      // still contributes its own path. Names below it are unioned across
      // EVERY element, not just the first: a heterogeneous list (findings with
      // different optional fields) must not hide the second element's fields.
      // The lists are already bounded by MAX_FINDINGS/MAX_TASKS before this.
      out.push(path);
      for (const element of child) {
        if (element && typeof element === 'object' && !Array.isArray(element)) {
          out.push(...flattenFieldNames(element as JsonObject, path));
        }
      }
    } else if (child && typeof child === 'object') {
      out.push(path);
      out.push(...flattenFieldNames(child as JsonObject, path));
    } else {
      out.push(path);
    }
  }
  return [...new Set(out)];
}

function appendGroundingLink(links: AiGroundingLink[], link: AiGroundingLink): void {
  if (links.length >= MAX_GROUNDING_LINKS) return;
  if (!link.id || !link.href) return;
  if (links.some((existing) => existing.kind === link.kind && existing.id === link.id)) return;
  links.push({ kind: link.kind, id: link.id, label: clampBytes(link.label, 160), href: link.href });
}

function findingGroundingLinks(input: {
  id: string;
  deviceId: string;
  cveId: string;
  packageName: string;
  label: string;
  evidenceKind: string;
  tasks: any[];
  state: TrimState;
}): AiGroundingLink[] {
  const links: AiGroundingLink[] = [];
  const evidenceKind = safeText(input.evidenceKind, 64, input.state);
  const queryValue = input.cveId || input.packageName;
  const query = [
    input.deviceId ? `deviceId=${encodeURIComponent(input.deviceId)}` : '',
    queryValue ? `q=${encodeURIComponent(queryValue)}` : '',
  ].filter(Boolean).join('&');
  appendGroundingLink(links, {
    kind: 'finding',
    id: input.id,
    label: input.label,
    href: `/findings${query ? `?${query}` : ''}`,
  });
  if (input.deviceId) {
    appendGroundingLink(links, {
      kind: 'evidence',
      id: input.deviceId,
      label: evidenceKind ? `${evidenceKind} evidence` : 'Evidence',
      href: `/devices/${encodeURIComponent(input.deviceId)}#evidence`,
    });
  }
  for (const task of input.tasks) {
    const taskId = firstText(task.id);
    if (!taskId) continue;
    const action = safeText(task.action, 64, input.state);
    const targetPkg = safeText(task.targetPkg, 256, input.state);
    appendGroundingLink(links, {
      kind: 'task',
      id: taskId,
      label: [action, targetPkg].filter(Boolean).join(' · ') || 'Remediation task',
      href: `/remediations?task=${encodeURIComponent(taskId)}`,
    });
  }
  return links;
}

function deviceGroundingLinks(id: string, label: string): AiGroundingLink[] {
  const links: AiGroundingLink[] = [];
  appendGroundingLink(links, { kind: 'device', id, label, href: `/devices/${encodeURIComponent(id)}` });
  return links;
}

function previewFor(input: {
  pointer: ContextPointer;
  label: string;
  policy: ContextPolicy;
  truncated: boolean;
  data: JsonObject;
  grounding: AiGroundingLink[];
}): AiContextPreview {
  return {
    pointer: input.pointer,
    label: input.label,
    policy: input.policy,
    truncated: input.truncated,
    fields: flattenFieldNames(input.data),
    grounding: input.grounding,
  };
}

function validatePointer(pointer: ContextPointer): ContextPointer {
  if (!pointer || typeof pointer !== 'object' || (pointer.type !== 'finding' && pointer.type !== 'device')) {
    throw new VmrError('VALIDATION', 'AI context type must be finding or device');
  }
  if (typeof pointer.id !== 'string' || !pointer.id || pointer.id !== pointer.id.trim() || pointer.id.length > 512 || /[\u0000-\u001f\u007f]/.test(pointer.id)) {
    throw new VmrError('VALIDATION', 'AI context id must be a bounded non-empty string');
  }
  return { type: pointer.type, id: pointer.id };
}

function dataUnavailable(): VmrError {
  return new VmrError('DB_UNAVAILABLE', 'AI context data is temporarily unavailable - retry the request', 'ai context read failed');
}

async function readInTenant<T>(tenantId: string, read: (tenantId: string) => Promise<T | null>): Promise<T | null> {
  try {
    return await read(tenantId);
  } catch (error) {
    if (error instanceof VmrError) throw error;
    throw dataUnavailable();
  }
}

const TASK_SELECT = {
  id: true,
  action: true,
  status: true,
  targetCve: true,
  targetPkg: true,
  createdAt: true,
} as const;

export async function resolveAiContext(
  user: AiActor,
  pointer: ContextPointer,
  policy: ContextPolicy,
): Promise<ResolvedContext | null> {
  const safePointer = validatePointer(pointer);
  if (!POLICIES.has(policy)) throw new VmrError('VALIDATION', 'AI context policy must be off, metadata_only, or full');
  if (policy === 'off') return null;
  if (!hasConfiguredDatabase()) return null;

  let scope;
  try {
    scope = await resolveTenantScope({ user });
  } catch {
    throw dataUnavailable();
  }
  if (scope.kind !== 'tenant') throw dataUnavailable();
  const tenantId = scope.tenantId;
  const state: TrimState = { truncated: false };
  let label: string;
  let data: JsonObject;
  let grounding: AiGroundingLink[] = [];

  if (safePointer.type === 'finding') {
    const full = policy === 'full';
    const row = await readInTenant(tenantId, (id) => prisma.finding.findFirst({
      where: { id: safePointer.id, tenantId: id, device: { tenantId: id } },
      select: {
        id: true,
        deviceId: true,
        status: true,
        evidenceKind: true,
        evidencePkg: true,
        evidenceKb: true,
        evidenceJson: true,
        vulnerability: {
          select: {
            cveId: true, cvss: true, kev: true, epss: true, fixedVersion: true,
            ...(full ? { description: true } : {}),
          },
        },
        ...(full ? {
          device: { select: { hostname: true, os: true, osVersion: true } },
          remediationTasks: { where: { tenantId: id }, select: TASK_SELECT, orderBy: [{ createdAt: 'desc' }, { id: 'asc' }], take: MAX_TASKS },
        } : {}),
      },
    } as any) as Promise<any | null>);
    if (!row) throw new AiError('AI_CONTEXT_NOT_FOUND', 'The requested AI context was not found');
    data = projectFinding(row, policy, state);
    const cve = safeText(row.vulnerability?.cveId, 64, state);
    const pkg = safeText(row.evidencePkg || deriveFindingPackage(evidenceObject(row.evidenceJson, state)), 96, state);
    label = clampBytes([cve, pkg].filter(Boolean).join(' · ') || 'Finding', 160);
    grounding = findingGroundingLinks({
      id: firstText(row.id),
      deviceId: firstText(row.deviceId),
      cveId: cve,
      packageName: pkg,
      label,
      evidenceKind: firstText(row.evidenceKind),
      tasks: policy === 'full' ? row.remediationTasks || [] : [],
      state,
    });
  } else {
    const full = policy === 'full';
    const row = await readInTenant(tenantId, (id) => prisma.device.findFirst({
      where: { id: safePointer.id, tenantId: id },
      select: {
        id: true,
        hostname: true,
        os: true,
        osVersion: true,
        findings: {
          where: { tenantId: id },
          orderBy: [{ riskScore: 'desc' }, { id: 'asc' }],
          take: MAX_FINDINGS,
          select: {
            id: true,
            status: true,
            riskScore: true,
            evidenceKind: true,
            evidencePkg: true,
            evidenceKb: true,
            evidenceJson: true,
            vulnerability: {
              select: {
                cveId: true, cvss: true, kev: true, epss: true, fixedVersion: true,
                ...(full ? { description: true } : {}),
              },
            },
          },
        },
        ...(full ? {
          remediationTasks: { where: { tenantId: id }, select: TASK_SELECT, orderBy: [{ createdAt: 'desc' }, { id: 'asc' }], take: MAX_TASKS },
        } : {}),
      },
    } as any) as Promise<any | null>);
    if (!row) throw new AiError('AI_CONTEXT_NOT_FOUND', 'The requested AI context was not found');
    data = projectDevice(row, policy, state);
    label = clampBytes(safeText(row.hostname, 160, state) || 'Device', 160);
    grounding = deviceGroundingLinks(firstText(row.id), label);
  }

  const fitted = fitModelText(data, policy === 'full' ? FULL_CAP : METADATA_CAP);
  const truncated = state.truncated || fitted.truncated;
  return {
    pointer: safePointer,
    label,
    policy,
    modelText: fitted.modelText,
    truncated,
    preview: previewFor({ pointer: safePointer, label, policy, truncated, data, grounding }),
  };
}
