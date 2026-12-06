import { isIPv6 } from 'node:net';
import { hasConfiguredDatabase, parseJsonField } from '../../lib/db.js';
import { VmrError } from '../../lib/errors.js';
import { deriveFindingPackage } from '../../lib/finding-package.js';
import { classifyFindingEvidence } from '../../lib/finding-index.js';
import { FINDING_SETTLED } from '../../lib/statuses.js';
import { prisma } from '../../lib/prisma.js';
import { resolveTenantScope } from '../../lib/tenant.js';
import { redactDiagnosticStream } from '../../lib/diagnostic-redaction.js';
import { auditDegradedState } from '../audit/routes.js';
import { periodWindow } from '../report/period-contract.js';
import { computeSummaryData } from '../report/summary.js';
import { SETTING_KEYS } from '../settings/routes.js';
import { getEffectiveAiConfig } from './config.js';
import { AiError } from './errors.js';
import { VMR_ROUTES } from './knowledge.js';
import type { AiActor, AiContextPolicy, AiContextPreview, AiGroundingLink } from './types.js';

export type ContextPolicy = AiContextPolicy;
/**
 * The client supplies only a server-resolved pointer: a finding id, a device
 * id, or a page route key (the `id` then carries the allowlisted console
 * path). Record data is always resolved server-side under the caller's
 * tenant - a page pointer widens WHICH aggregates are resolved, never who
 * supplies the data.
 */
export type ContextPointer =
  | { type: 'finding' | 'device'; id: string }
  | { type: 'page'; id: string };

/** Console routes that have a page-context resolver. '/devices/[id]' is
 * covered by the device pointer; everything else in VMR_ROUTES is a page. */
export const PAGE_CONTEXT_PATHS: ReadonlySet<string> = new Set(
  VMR_ROUTES.filter((route) => route.path !== '/devices/[id]').map((route) => route.path),
);

function pageRoute(path: string) {
  return VMR_ROUTES.find((route) => route.path === path) ?? null;
}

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
  if (row.updatedAt instanceof Date && Number.isFinite(row.updatedAt.getTime())) summary.updatedAt = row.updatedAt.toISOString();
  // Exit code only, parsed bounded: resultJson can carry raw stdout, which
  // never reaches the model - the numeric verdict is the safe projection.
  const result = evidenceObject(row.resultJson, state);
  if (typeof result.exitCode === 'number' && Number.isFinite(result.exitCode)) summary.exitCode = result.exitCode;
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
  if (typeof row.riskScore === 'number' && Number.isFinite(row.riskScore)) data.riskScore = row.riskScore;
  if (row.slaDue instanceof Date && Number.isFinite(row.slaDue.getTime())) data.slaDue = row.slaDue.toISOString();
  if (row.firstSeen instanceof Date && Number.isFinite(row.firstSeen.getTime())) data.firstSeen = row.firstSeen.toISOString();
  if (vulnerability.kevDueDate instanceof Date && Number.isFinite(vulnerability.kevDueDate.getTime())) data.kevDueDate = vulnerability.kevDueDate.toISOString();

  if (policy === 'full') {
    const device = host || row.device || {};
    putText(data, 'hostname', device.hostname, 255, state);
    const os = osLabel(device.os, device.osVersion, state);
    if (os) data.os = os;
    putText(data, 'description', vulnerability.description, 2_000, state);
    putText(data, 'aliases', vulnerability.aliases, 512, state);
    if (vulnerability.publishedAt instanceof Date && Number.isFinite(vulnerability.publishedAt.getTime())) data.publishedAt = vulnerability.publishedAt.toISOString();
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

function projectDevice(
  row: any,
  policy: ContextPolicy,
  state: TrimState,
  extras?: { findingsByStatus?: Record<string, number>; softwareCount?: number },
): JsonObject {
  const data: JsonObject = {
    type: 'device',
    findings: (row.findings || []).map((finding: any) => projectFinding(finding, policy, state, row)),
  };
  // Metadata tier: OS/lifecycle identity is fleet metadata the operator
  // already sees on every list view. Hostname stays full-tier, matching the
  // finding projection's "no host identity in metadata" allowlist.
  const os = osLabel(row.os, row.osVersion, state);
  if (os) data.os = os;
  if (typeof row.criticality === 'number' && Number.isFinite(row.criticality)) data.criticality = row.criticality;
  putText(data, 'group', row.group, 128, state);
  putText(data, 'lifecycleState', row.lifecycleState, 64, state);
  if (extras?.findingsByStatus) data.findingsByStatus = extras.findingsByStatus;
  if (policy === 'full') {
    putText(data, 'hostname', row.hostname, 255, state);
    putText(data, 'arch', row.arch, 64, state);
    if (typeof row.daysSinceEol === 'number' && Number.isFinite(row.daysSinceEol)) data.daysSinceEol = row.daysSinceEol;
    if (row.agent) {
      const agent: JsonObject = {};
      putText(agent, 'version', row.agent.version, 64, state);
      putText(agent, 'status', row.agent.status, 64, state);
      if (row.agent.lastHeartbeat instanceof Date && Number.isFinite(row.agent.lastHeartbeat.getTime())) agent.lastHeartbeat = row.agent.lastHeartbeat.toISOString();
      if (Object.keys(agent).length) data.agent = agent;
    }
    if (typeof row.postureScore === 'number' && Number.isFinite(row.postureScore)) {
      const posture: JsonObject = { score: row.postureScore };
      putText(posture, 'grade', row.postureGrade, 8, state);
      if (row.postureAt instanceof Date && Number.isFinite(row.postureAt.getTime())) posture.auditedAt = row.postureAt.toISOString();
      data.posture = posture;
    }
    if (extras?.softwareCount !== undefined) data.softwareCount = extras.softwareCount;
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
  if (!pointer || typeof pointer !== 'object' || (pointer.type !== 'finding' && pointer.type !== 'device' && pointer.type !== 'page')) {
    throw new VmrError('VALIDATION', 'AI context type must be finding, device, or page');
  }
  if (typeof pointer.id !== 'string' || !pointer.id || pointer.id !== pointer.id.trim() || pointer.id.length > 512 || /[\u0000-\u001f\u007f]/.test(pointer.id)) {
    throw new VmrError('VALIDATION', 'AI context id must be a bounded non-empty string');
  }
  if (pointer.type === 'page' && !PAGE_CONTEXT_PATHS.has(pointer.id)) {
    throw new VmrError('VALIDATION', 'AI context page is not supported');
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

// ---------------------------------------------------------------------------
// Page contexts. The client supplies only the route key; every datum below
// is resolved server-side under the caller's tenant (the same scope rules as
// the finding/device pointers), role-gated by the route's own allowlist, and
// split by policy: metadata_only carries aggregates/counts, full adds
// bounded detail lists (take-capped, redacted through safeText). Secrets,
// raw evidence/command output, host IPs and enrollment material never
// appear at either tier - the same exclusions as the record projections.
// ---------------------------------------------------------------------------

type PageContextResult = { label: string; data: JsonObject; grounding: AiGroundingLink[] };

function pageLinks(paths: string[]): AiGroundingLink[] {
  const links: AiGroundingLink[] = [];
  for (const p of paths) {
    const route = pageRoute(p);
    appendGroundingLink(links, { kind: 'page', id: p, label: route?.label ?? p, href: p });
  }
  return links;
}

async function fleetFindingsSummary(tenantId: string): Promise<JsonObject> {
  const openWhere: any = { tenantId, status: { notIn: [...FINDING_SETTLED] } };
  const now = new Date();
  const [total, open, kevOpen, overdue, band90, band70, band40, byStatusRows] = await Promise.all([
    prisma.finding.count({ where: { tenantId } }),
    prisma.finding.count({ where: openWhere }),
    prisma.finding.count({ where: { ...openWhere, vulnerability: { kev: true } } }),
    prisma.finding.count({ where: { ...openWhere, OR: [{ slaDue: { lt: now } }, { vulnerability: { kevDueDate: { lt: now } } }] } }),
    prisma.finding.count({ where: { ...openWhere, riskScore: { gte: 90 } } }),
    prisma.finding.count({ where: { ...openWhere, riskScore: { gte: 70, lt: 90 } } }),
    prisma.finding.count({ where: { ...openWhere, riskScore: { gte: 40, lt: 70 } } }),
    prisma.finding.groupBy({ by: ['status'], where: { tenantId }, _count: { _all: true } } as any),
  ]);
  const byStatus: Record<string, number> = {};
  for (const r of byStatusRows as any[]) byStatus[String(r.status)] = Number(r._count?._all ?? 0);
  return {
    total,
    open,
    kevOpen,
    overdue,
    highestRiskOpen: band90,
    risk70To89Open: band70,
    risk40To69Open: band40,
    riskBelow40Open: Math.max(0, open - band90 - band70 - band40),
    byStatus,
  };
}

const PAGE_FINDING_SELECT = {
  id: true,
  status: true,
  riskScore: true,
  slaDue: true,
  firstSeen: true,
  evidenceKind: true,
  evidencePkg: true,
  evidenceKb: true,
  evidenceJson: true,
} as const;

function pageFindingSelect(full: boolean) {
  return {
    ...PAGE_FINDING_SELECT,
    vulnerability: {
      select: {
        cveId: true, cvss: true, kev: true, kevDueDate: true, epss: true, fixedVersion: true,
        ...(full ? { description: true, aliases: true, publishedAt: true } : {}),
      },
    },
  };
}

async function resolvePageContext(
  user: AiActor,
  path: string,
  policy: ContextPolicy,
  tenantId: string,
  scope: any,
  state: TrimState,
): Promise<PageContextResult | null> {
  const route = pageRoute(path);
  if (!route || !(route.roles as readonly string[]).includes(user.role)) return null;
  const full = policy === 'full';
  const openWhere: any = { tenantId, status: { notIn: [...FINDING_SETTLED] } };

  switch (path) {
    case '/':
    case '/findings': {
      const summary = await readInTenant(tenantId, async (id) => {
        const findings = await fleetFindingsSummary(id);
        const deviceCount = await prisma.device.count({ where: { tenantId: id } });
        const onlineCutoff = new Date(Date.now() - 5 * 60_000);
        const [online, eolCount, taskRows] = await Promise.all([
          prisma.device.count({ where: { tenantId: id, lastSeen: { gte: onlineCutoff } } }),
          prisma.device.count({ where: { tenantId: id, lifecycleState: { in: ['eol', 'extended_support'] } } }),
          prisma.remediationTask.groupBy({ by: ['status'], where: { tenantId: id }, _count: { _all: true } } as any),
        ]);
        const byStatus: Record<string, number> = {};
        for (const r of taskRows as any[]) byStatus[String(r.status)] = Number(r._count?._all ?? 0);
        const extra: JsonObject = {};
        if (full) {
          const [topGroups, recent, expiring] = await Promise.all([
            prisma.finding.groupBy({
              by: ['deviceId'], where: openWhere,
              _count: { _all: true }, _max: { riskScore: true },
            } as any),
            prisma.finding.findMany({
              where: { tenantId: id }, orderBy: [{ firstSeen: 'desc' }, { id: 'asc' }], take: 5,
              select: pageFindingSelect(true),
            } as any),
            prisma.finding.findMany({
              where: { ...openWhere, slaDue: { gte: new Date() } }, orderBy: [{ slaDue: 'asc' }, { id: 'asc' }], take: 5,
              select: pageFindingSelect(true),
            } as any),
          ]);
          const topIds = (topGroups as any[])
            .sort((a, b) => Number(b._count?._all ?? 0) - Number(a._count?._all ?? 0))
            .slice(0, 5);
          const hosts = topIds.length
            ? await prisma.device.findMany({ where: { id: { in: topIds.map((g: any) => String(g.deviceId)) }, tenantId: id }, select: { id: true, hostname: true } })
            : [];
          const hostById = new Map((hosts as any[]).map((h: any) => [String(h.id), String(h.hostname ?? '')]));
          extra.topDevicesByOpenFindings = topIds.map((g: any) => ({
            hostname: safeText(hostById.get(String(g.deviceId)) ?? '', 255, state),
            openFindings: Number(g._count?._all ?? 0),
            maxRiskScore: Number(g._max?.riskScore ?? 0),
          }));
          extra.recentFindings = (recent as any[]).map((f: any) => projectFinding(f, policy, state));
          extra.expiringSoon = (expiring as any[]).map((f: any) => projectFinding(f, policy, state));
        }
        return { findings, deviceCount, online, eolCount, tasksByStatus: byStatus, extra };
      });
      if (!summary) return null;
      return {
        label: path === '/' ? 'Dashboard — fleet summary' : 'Findings — queue summary',
        data: {
          type: 'page', page: path,
          findings: summary.findings,
          devices: { total: summary.deviceCount, online: summary.online, pastOrExtendedEol: summary.eolCount },
          remediationTasksByStatus: summary.tasksByStatus,
          ...summary.extra,
        },
        grounding: pageLinks(path === '/' ? ['/findings', '/devices', '/reports', '/eol'] : ['/findings', '/reports', '/remediations']),
      };
    }
    case '/devices': {
      const result = await readInTenant(tenantId, async (id) => {
        const onlineCutoff = new Date(Date.now() - 5 * 60_000);
        const [total, online, stale, byOs, byCriticality, byLifecycle, byVersion, agentActive] = await Promise.all([
          prisma.device.count({ where: { tenantId: id } }),
          prisma.device.count({ where: { tenantId: id, lastSeen: { gte: onlineCutoff } } }),
          prisma.device.count({ where: { tenantId: id, lastSeen: { lt: new Date(Date.now() - 30 * 86_400_000) } } }),
          prisma.device.groupBy({ by: ['os'], where: { tenantId: id }, _count: { _all: true } } as any),
          prisma.device.groupBy({ by: ['criticality'], where: { tenantId: id }, _count: { _all: true } } as any),
          prisma.device.groupBy({ by: ['lifecycleState'], where: { tenantId: id }, _count: { _all: true } } as any),
          prisma.agent.groupBy({ by: ['version'], where: { device: { tenantId: id } }, _count: { _all: true } } as any),
          prisma.agent.count({ where: { device: { tenantId: id }, status: 'active' } }),
        ]);
        const tally = (rows: any[], key: string): Record<string, number> => {
          const out: Record<string, number> = {};
          for (const r of rows) out[String(r[key] ?? 'unknown')] = Number(r._count?._all ?? 0);
          return out;
        };
        const extra: JsonObject = {};
        if (full) {
          const devices = await prisma.device.findMany({
            where: { tenantId: id }, orderBy: [{ hostname: 'asc' }, { id: 'asc' }], take: 20,
            select: {
              id: true, hostname: true, os: true, osVersion: true, criticality: true, group: true,
              lifecycleState: true, daysSinceEol: true, lastSeen: true,
              agent: { select: { version: true, status: true, lastHeartbeat: true } },
            },
          } as any);
          const openGroups = await prisma.finding.groupBy({
            by: ['deviceId'], where: openWhere, _count: { _all: true },
          } as any);
          const openByDevice = new Map((openGroups as any[]).map((g: any) => [String(g.deviceId), Number(g._count?._all ?? 0)]));
          extra.deviceList = (devices as any[]).map((d: any) => {
            const item: JsonObject = {
              hostname: safeText(d.hostname, 255, state),
              criticality: d.criticality,
              group: safeText(d.group, 128, state),
              lifecycleState: safeText(d.lifecycleState, 64, state),
              openFindings: openByDevice.get(String(d.id)) ?? 0,
            };
            const os = osLabel(d.os, d.osVersion, state);
            if (os) item.os = os;
            if (d.lastSeen instanceof Date) item.lastSeen = d.lastSeen.toISOString();
            if (d.agent) {
              item.agentVersion = safeText(d.agent.version, 64, state);
              item.agentStatus = safeText(d.agent.status, 64, state);
            }
            return item;
          });
        }
        return {
          devices: {
            total, online, staleOver30d: stale,
            byOs: tally(byOs as any[], 'os'),
            byCriticality: tally(byCriticality as any[], 'criticality'),
            byLifecycleState: tally(byLifecycle as any[], 'lifecycleState'),
          },
          agents: { total: (byVersion as any[]).reduce((n: number, r: any) => n + Number(r._count?._all ?? 0), 0), active: agentActive, byVersion: tally(byVersion as any[], 'version') },
          extra,
        };
      });
      if (!result) return null;
      return {
        label: 'Devices — fleet inventory',
        data: { type: 'page', page: path, devices: result.devices, agents: result.agents, ...result.extra },
        grounding: pageLinks(['/devices', '/eol', '/posture']),
      };
    }
    case '/scans': {
      const result = await readInTenant(tenantId, async (id) => {
        const since = new Date(Date.now() - 86_400_000);
        const [byStatus, last24h, recent] = await Promise.all([
          prisma.scan.groupBy({ by: ['status'], where: { device: { tenantId: id } }, _count: { _all: true } } as any),
          prisma.scan.count({ where: { device: { tenantId: id }, startedAt: { gte: since } } }),
          full
            ? prisma.scan.findMany({
                where: { device: { tenantId: id } }, orderBy: [{ startedAt: 'desc' }, { id: 'asc' }], take: 10,
                select: { status: true, startedAt: true, finishedAt: true, reportHash: true, device: { select: { hostname: true } } },
              } as any)
            : Promise.resolve([]),
        ]);
        const counts: Record<string, number> = {};
        for (const r of byStatus as any[]) counts[String(r.status)] = Number(r._count?._all ?? 0);
        const extra: JsonObject = {};
        if (full) {
          extra.recentScans = (recent as any[]).map((s: any) => {
            const item: JsonObject = { hostname: safeText(s.device?.hostname, 255, state), status: safeText(s.status, 64, state) };
            if (s.startedAt instanceof Date) item.startedAt = s.startedAt.toISOString();
            if (s.finishedAt instanceof Date) item.finishedAt = s.finishedAt.toISOString();
            if (s.startedAt instanceof Date && s.finishedAt instanceof Date) item.durationSeconds = Math.round((s.finishedAt.getTime() - s.startedAt.getTime()) / 1000);
            item.hasReportHash = typeof s.reportHash === 'string' && s.reportHash.length > 0;
            return item;
          });
        }
        return { scans: { byStatus: counts, startedLast24h: last24h }, extra };
      });
      if (!result) return null;
      return {
        label: 'Scans — scan history',
        data: { type: 'page', page: path, ...result.scans, ...result.extra },
        grounding: pageLinks(['/scans', '/devices']),
      };
    }
    case '/remediations': {
      const result = await readInTenant(tenantId, async (id) => {
        const since = new Date(Date.now() - 86_400_000);
        const [byStatus, byAction, failed24h, recent, pending] = await Promise.all([
          prisma.remediationTask.groupBy({ by: ['status'], where: { tenantId: id }, _count: { _all: true } } as any),
          prisma.remediationTask.groupBy({ by: ['action'], where: { tenantId: id }, _count: { _all: true } } as any),
          prisma.remediationTask.count({ where: { tenantId: id, status: 'failed', updatedAt: { gte: since } } }),
          full
            ? prisma.remediationTask.findMany({
                where: { tenantId: id }, orderBy: [{ createdAt: 'desc' }, { id: 'asc' }], take: 10,
                select: { ...TASK_SELECT, device: { select: { hostname: true } } },
              } as any)
            : Promise.resolve([]),
          full
            ? prisma.remediationTask.findMany({
                where: { tenantId: id, status: 'pending_approval' }, orderBy: [{ createdAt: 'asc' }, { id: 'asc' }], take: 10,
                select: { ...TASK_SELECT, device: { select: { hostname: true } } },
              } as any)
            : Promise.resolve([]),
        ]);
        const tally = (rows: any[], key: string): Record<string, number> => {
          const out: Record<string, number> = {};
          for (const r of rows) out[String(r[key] ?? 'unknown')] = Number(r._count?._all ?? 0);
          return out;
        };
        const withHost = (t: any) => ({ ...taskSummary(t, state), hostname: safeText(t.device?.hostname, 255, state) });
        const extra: JsonObject = {};
        if (full) {
          extra.recentTasks = (recent as any[]).map(withHost);
          extra.pendingApprovals = (pending as any[]).map(withHost);
        }
        return {
          tasks: {
            byStatus: tally(byStatus as any[], 'status'),
            byAction: tally(byAction as any[], 'action'),
            failedLast24h: failed24h,
          },
          extra,
        };
      });
      if (!result) return null;
      return {
        label: 'Remediations — task queue',
        data: { type: 'page', page: path, tasks: result.tasks, ...result.extra },
        grounding: pageLinks(['/remediations', '/findings', '/policies']),
      };
    }
    case '/posture': {
      const result = await readInTenant(tenantId, async (id) => {
        const rows = await prisma.postureAudit.findMany({
          where: { device: { tenantId: id } },
          orderBy: [{ auditedAt: 'desc' }, { createdAt: 'desc' }, { id: 'asc' }],
          take: 300,
          select: {
            id: true, deviceId: true, tool: true, score: true, grade: true,
            passedCount: true, failedCount: true, warnedCount: true, auditedAt: true, createdAt: true,
            device: { select: { hostname: true } },
          },
        } as any);
        const latestByDevice = new Map<string, any>();
        for (const r of rows as any[]) {
          if (!latestByDevice.has(String(r.deviceId))) latestByDevice.set(String(r.deviceId), r);
        }
        const latest = [...latestByDevice.values()];
        const grades: Record<string, number> = {};
        let failed = 0;
        let warned = 0;
        let scoreSum = 0;
        for (const r of latest) {
          const g = String(r.grade ?? 'ungraded');
          grades[g] = (grades[g] ?? 0) + 1;
          failed += Number(r.failedCount ?? 0);
          warned += Number(r.warnedCount ?? 0);
          scoreSum += Number(r.score ?? 0);
        }
        const extra: JsonObject = {};
        if (full && latest.length) {
          const worst = [...latest].sort((a, b) => Number(a.score ?? 0) - Number(b.score ?? 0)).slice(0, 5);
          extra.worstDevices = worst.map((r: any) => ({
            hostname: safeText(r.device?.hostname, 255, state),
            score: r.score,
            grade: safeText(r.grade, 8, state),
            auditedAt: r.auditedAt instanceof Date ? r.auditedAt.toISOString() : undefined,
          }));
          const topFailures = await prisma.postureFinding.groupBy({
            by: ['checkId', 'title', 'severity'],
            where: { status: 'fail', auditId: { in: latest.map((r: any) => String(r.id)) } },
            _count: { _all: true },
            orderBy: [{ _count: { id: 'desc' } }],
            take: 8,
          } as any);
          extra.topFailingChecks = (topFailures as any[]).map((g: any) => ({
            checkId: safeText(g.checkId, 64, state),
            title: safeText(g.title, 256, state),
            severity: safeText(g.severity, 32, state),
            occurrences: Number(g._count?._all ?? 0),
          }));
        }
        return {
          posture: {
            devicesWithPosture: latest.length,
            averageScore: latest.length ? Math.round(scoreSum / latest.length) : null,
            gradeDistribution: grades,
            failedChecksLatest: failed,
            warnedChecksLatest: warned,
          },
          extra,
        };
      });
      if (!result) return null;
      return {
        label: 'Posture — configuration audit summary',
        data: { type: 'page', page: path, ...result.posture, ...result.extra },
        grounding: pageLinks(['/posture', '/devices']),
      };
    }
    case '/eol': {
      const result = await readInTenant(tenantId, async (id) => {
        const [byState, exceptions] = await Promise.all([
          prisma.device.groupBy({ by: ['lifecycleState'], where: { tenantId: id }, _count: { _all: true } } as any),
          prisma.eolException.count({ where: { tenantId: id } }),
        ]);
        const counts: Record<string, number> = {};
        for (const r of byState as any[]) counts[String(r.lifecycleState ?? 'unknown')] = Number(r._count?._all ?? 0);
        const extra: JsonObject = {};
        if (full) {
          const past = await prisma.device.findMany({
            where: { tenantId: id, lifecycleState: { in: ['eol', 'extended_support'] } },
            orderBy: [{ daysSinceEol: 'desc' }, { id: 'asc' }], take: 10,
            select: { id: true, hostname: true, os: true, osVersion: true, lifecycleState: true, daysSinceEol: true },
          } as any);
          const openGroups = (past as any[]).length
            ? await prisma.finding.groupBy({ by: ['deviceId'], where: { ...openWhere, deviceId: { in: (past as any[]).map((d: any) => String(d.id)) } }, _count: { _all: true } } as any)
            : [];
          const openByDevice = new Map((openGroups as any[]).map((g: any) => [String(g.deviceId), Number(g._count?._all ?? 0)]));
          extra.pastEndOfLife = (past as any[]).map((d: any) => ({
            hostname: safeText(d.hostname, 255, state),
            os: osLabel(d.os, d.osVersion, state),
            state: safeText(d.lifecycleState, 64, state),
            daysSinceEol: typeof d.daysSinceEol === 'number' ? d.daysSinceEol : undefined,
            openFindings: openByDevice.get(String(d.id)) ?? 0,
          }));
        }
        return { lifecycle: { byState: counts, acceptedExceptions: exceptions }, extra };
      });
      if (!result) return null;
      return {
        label: 'Lifecycle — end-of-life exposure',
        data: { type: 'page', page: path, ...result.lifecycle, ...result.extra },
        grounding: pageLinks(['/eol', '/devices', '/reports']),
      };
    }
    case '/reports': {
      const summary = await readInTenant(tenantId, async () => computeSummaryData(periodWindow('30d'), undefined, scope)) as any;
      if (!summary) return null;
      // computeSummaryData nests the projected metrics under `metrics`
      // (the report route unwraps the same way for its wire shape).
      const m = summary.metrics ?? summary;
      const f = m.findings ?? {};
      const r = m.remediation ?? {};
      const c = m.compliance ?? {};
      const data: JsonObject = {
        type: 'page', page: path, period: '30d',
        compliance: {
          cisScore: c.cisScore ?? null,
          slaCompliancePercent: c.slaCompliance ?? null,
          conformite: c.conformite ?? null,
        },
        findings: {
          total: f.total ?? null,
          totalUncapped: f.totalUncapped ?? null,
          active: f.active ?? null,
          introducedInWindow: f.introduced ?? null,
          fixedInWindow: f.fixedInWindow ?? null,
          highestRisk: f.critical ?? null,
          highestRiskOpen: f.criticalOpen ?? null,
          highestRiskFixed: f.criticalFixed ?? null,
          kev: f.kev ?? null,
          overdue: f.overdue ?? null,
          reappeared: f.reappeared ?? null,
        },
        remediation: {
          totalTasks: r.total ?? null,
          autoRatePercent: r.autoRate ?? null,
          playbookSuccessRatePercent: r.playbookSuccessRate ?? null,
          mttrHours: r.mttrHours ?? null,
          validationRatePercent: r.validationRate ?? null,
          validationRateRawPercent: r.validationRateRaw ?? null,
        },
        osRiskMatrix: (m.osSeverityMatrix ?? summary.osSeverityMatrix ?? []).slice(0, 8).map((row: any) => ({
          os: safeText(row.os, 128, state),
          risk90Plus: Number(row.critical ?? 0),
          risk70To89: Number(row.high ?? 0),
          risk40To69: Number(row.medium ?? 0),
          riskBelow40: Number(row.low ?? 0),
        })),
      };
      return {
        label: 'Reports — compliance summary (30d)',
        data,
        grounding: pageLinks(['/reports', '/findings', '/audit']),
      };
    }
    case '/policies': {
      const rows = await readInTenant(tenantId, (id) => prisma.policy.findMany({
        where: { tenantId: id }, orderBy: [{ type: 'asc' }, { name: 'asc' }, { id: 'asc' }], take: 50,
        select: { type: true, name: true, enabled: true, configJson: true },
      } as any) as Promise<any[] | null>);
      if (!rows) return null;
      const policies = (rows as any[]).map((p: any) => {
        const item: JsonObject = {
          name: safeText(p.name, 255, state),
          type: safeText(p.type, 64, state),
          enabled: p.enabled === true,
        };
        if (full) item.config = policyConfigSummary(p.configJson, state);
        return item;
      });
      return {
        label: 'Policies — policy set',
        data: { type: 'page', page: path, policies },
        grounding: pageLinks(['/policies', '/settings']),
      };
    }
    case '/users': {
      const result = await readInTenant(tenantId, async (id) => {
        const byRoleRows = await prisma.user.groupBy({ by: ['role'], where: { tenantId: id }, _count: { _all: true } } as any);
        const byRole: Record<string, number> = {};
        for (const r of byRoleRows as any[]) byRole[String(r.role)] = Number(r._count?._all ?? 0);
        const extra: JsonObject = {};
        if (full) {
          const users = await prisma.user.findMany({
            where: { tenantId: id }, orderBy: [{ email: 'asc' }, { id: 'asc' }], take: 20,
            select: { email: true, role: true, enabled: true, mfaEnabled: true },
          } as any);
          extra.users = (users as any[]).map((u: any) => ({
            email: safeText(u.email, 320, state),
            role: safeText(u.role, 64, state),
            enabled: u.enabled === true,
            mfaEnabled: u.mfaEnabled === true,
          }));
        }
        return { usersByRole: byRole, extra };
      });
      if (!result) return null;
      return {
        label: 'Users — directory summary',
        data: { type: 'page', page: path, usersByRole: result.usersByRole, ...result.extra },
        grounding: pageLinks(['/users', '/audit']),
      };
    }
    case '/audit': {
      const result = await readInTenant(tenantId, async (id) => {
        const [total, last, recent] = await Promise.all([
          prisma.auditEvent.count({ where: { tenantId: id } }),
          prisma.auditEvent.findFirst({
            where: { tenantId: id }, orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
            select: { action: true, targetType: true, createdAt: true },
          } as any),
          full
            ? prisma.auditEvent.findMany({
                where: { tenantId: id }, orderBy: [{ createdAt: 'desc' }, { id: 'desc' }], take: 10,
                select: { action: true, targetType: true, createdAt: true },
              } as any)
            : Promise.resolve([]),
        ]);
        let degraded: JsonObject | null = null;
        try {
          const d = auditDegradedState();
          degraded = { degraded: d.degraded, memoryAppends: d.memoryAppends, durableFailures: d.durableFailures };
        } catch { degraded = null; }
        const extra: JsonObject = {};
        if (full) {
          extra.recentActions = (recent as any[]).map((e: any) => ({
            action: safeText(e.action, 128, state),
            targetType: safeText(e.targetType, 64, state),
            createdAt: e.createdAt instanceof Date ? e.createdAt.toISOString() : undefined,
          }));
        }
        return {
          audit: {
            totalEvents: total,
            lastAction: last ? safeText((last as any).action, 128, state) : null,
            lastEventAt: last && (last as any).createdAt instanceof Date ? (last as any).createdAt.toISOString() : null,
            chainDegraded: degraded,
            note: 'Integrity verification is not run for this snapshot; counts and recency only.',
          },
          extra,
        };
      });
      if (!result) return null;
      return {
        label: 'Audit — chain activity',
        data: { type: 'page', page: path, ...result.audit, ...result.extra },
        grounding: pageLinks(['/audit', '/reports']),
      };
    }
    case '/integrations': {
      const result = await readInTenant(tenantId, async (id) => {
        const [byState, byProvider, vaultRows, recent] = await Promise.all([
          prisma.ticketLink.groupBy({ by: ['state'], where: { tenantId: id }, _count: { _all: true } } as any),
          prisma.ticketLink.groupBy({ by: ['provider'], where: { tenantId: id }, _count: { _all: true } } as any),
          prisma.secretVault.findMany({ where: { key: { startsWith: 'integration:' } }, select: { key: true } } as any),
          full
            ? prisma.ticketLink.findMany({
                where: { tenantId: id }, orderBy: [{ updatedAt: 'desc' }, { id: 'asc' }], take: 5,
                select: { provider: true, externalKey: true, state: true, lastSyncedAt: true },
              } as any)
            : Promise.resolve([]),
        ]);
        const tally = (rows: any[], key: string): Record<string, number> => {
          const out: Record<string, number> = {};
          for (const r of rows) out[String(r[key] ?? 'unknown')] = Number(r._count?._all ?? 0);
          return out;
        };
        const providers = [...new Set((vaultRows as any[]).map((r: any) => String(r.key).split(':')[1]).filter(Boolean))].sort();
        const extra: JsonObject = {};
        if (full) {
          extra.recentTicketLinks = (recent as any[]).map((t: any) => ({
            provider: safeText(t.provider, 64, state),
            externalKey: safeText(t.externalKey, 128, state),
            state: safeText(t.state, 64, state),
            lastSyncedAt: t.lastSyncedAt instanceof Date ? t.lastSyncedAt.toISOString() : undefined,
          }));
        }
        return {
          ticketLinks: { byState: tally(byState as any[], 'state'), byProvider: tally(byProvider as any[], 'provider') },
          configuredProviders: providers,
          extra,
        };
      });
      if (!result) return null;
      return {
        label: 'Integrations — outbound providers',
        data: { type: 'page', page: path, ticketLinks: result.ticketLinks, configuredProviders: result.configuredProviders, ...result.extra },
        grounding: pageLinks(['/integrations', '/settings']),
      };
    }
    case '/settings': {
      const result = await readInTenant(tenantId, async (id) => {
        const eff = await getEffectiveAiConfig(id);
        const settingRows = await prisma.platformSetting.findMany({ where: { key: { in: [...SETTING_KEYS] } } });
        const platformSettings: JsonObject = {};
        for (const row of settingRows as any[]) {
          const v = String(row.value ?? '');
          if (v === 'true') platformSettings[String(row.key)] = true;
          else if (v === 'false') platformSettings[String(row.key)] = false;
          else if (full && /^-?\d+(\.\d+)?$/.test(v.trim())) platformSettings[String(row.key)] = Number(v);
          else if (full && v.trim()) platformSettings[String(row.key)] = safeText(v, 200, state);
        }
        const ai: JsonObject = {
          enabled: eff.enabled === true,
          operatorDisabled: eff.operatorDisabled === true,
          assistantEnabled: eff.assistantEnabled === true,
          contextPolicy: safeText(eff.effectiveContextPolicy, 32, state),
          features: { ...eff.features },
        };
        if (full) ai.monthlyTokenCap = eff.monthlyTokenCap ?? null;
        return { ai, platformSettings };
      });
      if (!result) return null;
      return {
        label: 'Settings — platform configuration',
        data: { type: 'page', page: path, ai: result.ai, platformSettings: result.platformSettings },
        grounding: pageLinks(['/settings', '/policies']),
      };
    }
    default:
      return null;
  }
}

function policyConfigSummary(raw: unknown, state: TrimState): JsonObject {
  const cfg = evidenceObject(raw, state);
  const out: JsonObject = {};
  for (const [key, value] of Object.entries(cfg)) {
    if (typeof value === 'string') {
      const s = safeText(value, 200, state);
      if (s) out[key] = s;
    } else if (typeof value === 'number' && Number.isFinite(value)) {
      out[key] = value;
    } else if (typeof value === 'boolean') {
      out[key] = value;
    } else if (Array.isArray(value)) {
      out[key] = value.slice(0, 10).map((v) => safeText(v, 120, state)).filter(Boolean);
    } else if (value && typeof value === 'object') {
      out[key] = Object.keys(value as JsonObject).slice(0, 10);
    }
  }
  return out;
}

const TASK_SELECT = {
  id: true,
  action: true,
  status: true,
  targetCve: true,
  targetPkg: true,
  createdAt: true,
  updatedAt: true,
  // Only the numeric exitCode is projected (see taskSummary); the raw result
  // (stdout included) never reaches the model. Selected because the bounded
  // projection needs it, capped by the take limits at the call sites.
  resultJson: true,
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
        riskScore: true,
        slaDue: true,
        firstSeen: true,
        evidenceKind: true,
        evidencePkg: true,
        evidenceKb: true,
        evidenceJson: true,
        vulnerability: {
          select: { cveId: true, cvss: true, kev: true, kevDueDate: true, epss: true, fixedVersion: true,
            ...(full ? { description: true, aliases: true, publishedAt: true } : {}),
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
  } else if (safePointer.type === 'device') {
    const full = policy === 'full';
    const row = await readInTenant(tenantId, (id) => prisma.device.findFirst({
      where: { id: safePointer.id, tenantId: id },
      select: {
        id: true,
        hostname: true,
        os: true,
        osVersion: true,
        arch: true,
        criticality: true,
        group: true,
        lifecycleState: true,
        daysSinceEol: true,
        postureScore: true,
        postureGrade: true,
        postureAt: true,
        findings: {
          where: { tenantId: id },
          orderBy: [{ riskScore: 'desc' }, { id: 'asc' }],
          take: MAX_FINDINGS,
          select: {
            id: true,
            status: true,
            riskScore: true,
            slaDue: true,
            firstSeen: true,
            evidenceKind: true,
            evidencePkg: true,
            evidenceKb: true,
            evidenceJson: true,
            vulnerability: {
              select: {
                cveId: true, cvss: true, kev: true, kevDueDate: true, epss: true, fixedVersion: true,
                ...(full ? { description: true, aliases: true, publishedAt: true } : {}),
              },
            },
          },
        },
        ...(full ? {
          remediationTasks: { where: { tenantId: id }, select: TASK_SELECT, orderBy: [{ createdAt: 'desc' }, { id: 'asc' }], take: MAX_TASKS },
          agent: { select: { version: true, status: true, lastHeartbeat: true } },
        } : {}),
      },
    } as any) as Promise<any | null>);
    if (!row) throw new AiError('AI_CONTEXT_NOT_FOUND', 'The requested AI context was not found');
    // Status counts cover ALL of the device's findings, not just the top-50
    // projection above, so "how many open?" stays exact at fleet scale.
    const statusRows = await readInTenant(tenantId, (id) => prisma.finding.groupBy({
      by: ['status'],
      where: { tenantId: id, deviceId: row.id },
      _count: { _all: true },
    } as any) as Promise<any[] | null>) ?? [];
    const findingsByStatus: Record<string, number> = {};
    for (const r of statusRows) findingsByStatus[String(r.status)] = Number(r._count?._all ?? 0);
    const softwareCount = full
      ? await readInTenant(tenantId, (id) => prisma.software.count({ where: { deviceId: row.id, device: { tenantId: id } } }) as Promise<number | null>) ?? undefined
      : undefined;
    data = projectDevice(row, policy, state, { findingsByStatus, softwareCount });
    label = clampBytes(safeText(row.hostname, 160, state) || 'Device', 160);
    grounding = deviceGroundingLinks(firstText(row.id), label);
  } else {
    const pageContext = await resolvePageContext(user, safePointer.id, policy, tenantId, scope, state);
    if (!pageContext) return null;
    data = pageContext.data;
    label = pageContext.label;
    grounding = pageContext.grounding;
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
