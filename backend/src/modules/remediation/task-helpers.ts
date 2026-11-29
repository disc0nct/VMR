// F-18 stage 9: the remediation request contracts and validation grammar,
// shared by the main router and the task-lifecycle sub-router.
import { z } from 'zod';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { deriveFindingPackage } from '../../lib/finding-package.js';
import { type DuplicateRefusal, DUPLICATE_OPEN_TASK_CODE } from '../../lib/remediation-dedupe.js';
import { offlineBundleUrlShapeError } from './offline-contract.js';

export function nextVersionStamp(prev: unknown): Date {
  const prevMs = prev instanceof Date ? prev.getTime() : new Date(String(prev ?? '')).getTime();
  const base = Number.isFinite(prevMs) ? prevMs : 0;
  return new Date(Math.max(Date.now(), base + 1));
}

export function bulkRoleOrder(role: string | null): number {
  const m: Record<string, number> = { Viewer: 0, Auditor: 1, Analyst: 2, Operator: 3, TenantAdmin: 4, SuperAdmin: 5 };
  return role ? (m[role] ?? -1) : -1;
}


export type TaskStatus = 'pending_approval'|'scheduled'|'dispatched'|'executing'|'success'|'failed'|'rolled_back'|'verified'|'verify_failed'|'rejected'|'cancelled';

// Command-injection guard: remediation params are interpolated by the agent
// into PowerShell -Command / sh -c. Server-side allow-lists for the params
// that end up in shell command lines (the agent refuses them again, and must,
// but a task that can never execute should not be created or dispatched at all):
//   patch_install.kb / wua_update.kb / rollback.kb → bare KB number, optional
//     kb/KB prefix. The agent's WUA path passes the value to PowerShell through
//     an ENVIRONMENT boundary, but the value still has to reduce to digits
//     before it gets there.
//   pkg / name / targetVersion → package-name characters only
//   script_run_sandboxed.script / config_hardening.script → bounded size, the
//     same 64KB cap the agent enforces before it writes the file to disk.
// Everything else stays permissive this round (agent treats those as data).
export const SAFE_PKG_RE = /^[A-Za-z0-9._+-]+$/;
export const SAFE_KB_RE = /^(kb)?\d+$/i;

/** Actions whose params carry a KB article the agent turns into a wusa/WUA call. */
export const KB_PARAM_ACTIONS: ReadonlySet<string> = new Set(['patch_install', 'wua_update', 'rollback']);

/**
 * The single numeric-KB grammar, shared by every action that names a KB.
 * Returns null when the value is acceptable, or the message to reject with.
 * The rejected value is never echoed: this message is stored as evidence and
 * shown in the console.
 */
export function kbParamError(kb: unknown): string | null {
  if (kb === undefined || kb === null) return null;
  const s = String(kb).trim();
  if (s === '') return null;
  if (!SAFE_KB_RE.test(s)) {
    return 'kb must be a KB number (matches /^kb?\\d+$/i, e.g. "KB5031354" or "5031354")';
  }
  return null;
}

/**
 * Actions whose `script` param is written to disk and executed by the agent.
 * The cap mirrors the agent's own maxScriptBytes, so a task that passes here is
 * a task the device will actually run (and a 1MB body-limit script is refused
 * at the door instead of becoming a guaranteed failure on the host).
 */
export const SCRIPT_PARAM_ACTIONS: ReadonlySet<string> = new Set(['script_run_sandboxed', 'config_hardening']);
export const MAX_SCRIPT_BYTES = 64 * 1024;

export function scriptParamError(script: unknown): string | null {
  if (script === undefined || script === null) return null;
  if (typeof script !== 'string') return 'script must be a string';
  const bytes = Buffer.byteLength(script, 'utf8');
  if (bytes > MAX_SCRIPT_BYTES) {
    return `script must be at most ${MAX_SCRIPT_BYTES} bytes (got ${bytes})`;
  }
  return null;
}

// Detector/vulnerability ids are never installable package names: the live
// E2E caught remediation tasks created with pkg=CVE-… / EOL-… (usually a
// cveId wired into the pkg field by automation). Such tasks can never
// verify and their agent commands are nonsense — refuse at creation.
export const INVALID_PKG_RE = /^(CVE-|EOL-)/i;

export const createSchema = z.object({
  deviceId: z.string(),
  findingId: z.string().optional(),
  // Aligned with shared/types.ts and the AGENT'S REAL GATE (commandAllowedActions in
  // command_envelope.go, 23 actions) — NOT with main.go's `allowList`, which is TEST-ONLY and
  // has 21. Reading the wrong map is how this enum drifted in the first place: `reboot` was a
  // member here that no gate contained. Every member below is executable by the agent, and
  // agent/supervisor/action_vocabulary_contract_test.go now pins that in BOTH directions.
  // Includes agent-valid ops that previously bypassed this endpoint
  // (run_scan/precheck/postcheck/rollback/uninstall_agent).
  // posture_audit stays EXCLUDED by design (measurement via PostureAuditRequest, not remediation),
  // and that exclusion is DECLARED in the contract rather than merely tolerated.
  action: z.enum(['patch_install','pkg_update','software_remove','service_disable','registry_set','firewall_rule','config_hardening','script_run_sandboxed','wua_update','pip_update','npm_update','offline_pkg_install','system_reboot','snapshot_create','self_update','run_scan','precheck','postcheck','rollback','uninstall_agent']),
  // NOTE: 'reboot' was here and has been REMOVED (AG-038). It was the one member of this enum
  // that the agent could not execute — the gate has `system_reboot` and never had `reboot` — so
  // a POST carrying action 'reboot' passed validation here, created a task, and dispatched it to
  // a host that would never run it: a task that silently never completes, with no handler
  // anywhere and the literal string appearing in exactly ONE place in the whole repository, this
  // enum. It is now refused at creation with a 400, which is loud and correct.
  //
  // Removing it rather than teaching the agent a second spelling of a reboot, because `system_reboot`
  // already does the work and two names for one action is how the vocabulary drifted at all.
  //
  // `offline_pkg_install` was ALSO absent from shared/types.ts until AG-034: the agent could
  // execute it and the server could accept it, so the type that calls itself the canonical union
  // could not express an action the system really dispatches.
  // NOTE: posture_audit was REMOVED from this enum - posture audits are
  // measurements, not remediations. On-demand audits flow through
  // PostureAuditRequest (posture module) instead of the remediation pipeline.
  params: z.record(z.any()),
  dryRun: z.boolean().optional(),
}).superRefine((val, ctx) => {
  const p = val.params;
  if (!p || typeof p !== 'object' || Array.isArray(p)) return; // z.record already rejects non-objects
  const add = (key: string, msg: string) => ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['params', key], message: msg });
  if (KB_PARAM_ACTIONS.has(val.action)) {
    const kbErr = kbParamError(p.kb);
    if (kbErr) add('kb', kbErr);
  }
  if (SCRIPT_PARAM_ACTIONS.has(val.action)) {
    const scriptErr = scriptParamError(p.script);
    if (scriptErr) add('script', scriptErr);
  }
  if (val.action === 'pkg_update' || val.action === 'software_remove' || val.action === 'pip_update' || val.action === 'npm_update' || val.action === 'offline_pkg_install') {
    for (const key of ['pkg', 'name', 'targetVersion'] as const) {
      if (p[key] !== undefined && !SAFE_PKG_RE.test(String(p[key]))) {
        add(key, `${key} must match ^[A-Za-z0-9._+-]+$`);
      }
    }
    // CVE/EOL detector ids in pkg/name are a wiring bug, not a package.
    for (const key of ['pkg', 'name'] as const) {
      if (p[key] !== undefined && INVALID_PKG_RE.test(String(p[key]).trim())) {
        add(key, `${key} must be a package name, not a vulnerability/detector id (matches /^CVE-/i or /^EOL-/i) [INVALID_PKG]`);
      }
    }
  }
  if (val.action === 'offline_pkg_install') {
    // Fail-closed bundle reference (mirrors self_update binaryUrl/binarySha256):
    // the agent only fetches server-pinned bytes, never an open URL. Kinds are
    // deb|rpm|apk|arch (agent legs for apk/arch; the resolver already emits them).
    if (p.kind !== undefined && p.kind !== 'deb' && p.kind !== 'rpm' && p.kind !== 'apk' && p.kind !== 'arch') {
      add('kind', `kind must be 'deb', 'rpm', 'apk' or 'arch'`);
    }
    if (p.sha256 !== undefined && !/^[0-9a-fA-F]{64}$/.test(String(p.sha256).trim())) {
      add('sha256', 'sha256 must be a 64-char hex sha256');
    }
    // Shape check only (no req here): url must point at this server's bundle
    // path. Same-origin pinning against resolveServerUrl(req) happens in the
    // create route + dispatchTaskCore (offlineBundleParamsError), which see req.
    if (p.url !== undefined) {
      const shapeErr = offlineBundleUrlShapeError(p.url);
      if (shapeErr) add('url', shapeErr);
    }
    // S8: offline bundles require a pinned exact version — the resolver
    // refuses 'latest'/empty, so creation must too (fail at the door, not at
    // the mirror).
    const tv = (p as any).targetVersion;
    if (tv === undefined || String(tv).trim() === '') {
      add('targetVersion', 'targetVersion is required for offline_pkg_install (pinned exact version, never "latest")');
    } else if (String(tv).trim().toLowerCase() === 'latest') {
      add('targetVersion', 'targetVersion must be a pinned exact version, not "latest"');
    }
  }
  if (val.action === 'system_reboot') {
    if (p.delaySeconds !== undefined) {
      const n = Number(p.delaySeconds);
      if (!Number.isFinite(n) || n < 0 || n > 3600) add('delaySeconds', 'delaySeconds must be a number 0..3600');
    }
    if (p.message !== undefined && (typeof p.message !== 'string' || p.message.length > 200 || /[;&|$`"'\n\r]/.test(p.message))) {
      add('message', 'message must be a string <= 200 chars without shell metacharacters');
    }
  }
  if (val.action === 'self_update') {
    // Fleet rollout: the agent requires binaryUrl + binarySha256 (fail-closed
    // download) — reject at create time instead of dispatching a doomed task.
    if (typeof p.binaryUrl !== 'string' || !p.binaryUrl.trim()) add('binaryUrl', 'binaryUrl is required');
    if (typeof p.binarySha256 !== 'string' || !/^[0-9a-fA-F]{64}$/.test(p.binarySha256.trim())) add('binarySha256', 'binarySha256 must be a 64-char hex sha256');
  }
});

// Normalize action params to the agent's execution contract (see create
// route). Returns a shallow copy; unknown actions pass through untouched.
export function normalizeActionParams(action: string, params: any): any {
  if (!params || typeof params !== 'object') return params;
  const p: any = { ...params };
  // firewall_rule/service port: the agent requires a STRING port (a JSON
  // number silently failed execution with "firewall_rule requires port").
  if (action === 'firewall_rule' && typeof p.port === 'number' && Number.isFinite(p.port)) p.port = String(Math.trunc(p.port));
  // Package targets: accept `pkg` or `name` interchangeably; the agent's
  // software_remove/pip/npm paths read `name`, pkg_update reads `pkg`.
  const pkgActions = ['pkg_update', 'software_remove', 'pip_update', 'npm_update', 'offline_pkg_install'];
  if (pkgActions.includes(action)) {
    if (!p.pkg && typeof p.name === 'string') p.pkg = p.name;
    if (!p.name && typeof p.pkg === 'string') p.name = p.pkg;
  }
  return p;
}

export async function suggestFindingIds(deviceId: string, pkg: string, limit = 5): Promise<string[]> {
  const want = String(pkg || '').trim().toLowerCase();
  if (!deviceId || !want) return [];
  try {
    if (await isDbAvailable()) {
      // Narrow at the DB level first: the device may have thousands of open
      // findings, and the match is often low-risk (never in a top-N by score).
      // evidenceJson is a string column on sqlite: contains keeps every row
      // that merely mentions the package; exact name equality below decides.
      const rows: any[] = await prisma.finding.findMany({
        where: { deviceId, status: 'open', evidencePkg: { contains: want } },
        select: { id: true, evidenceJson: true },
        take: 100,
        orderBy: { riskScore: 'desc' },
      });
      const out: string[] = [];
      for (const r of rows) {
        let ev: any = null;
        try { ev = typeof r.evidenceJson === 'string' ? JSON.parse(r.evidenceJson) : r.evidenceJson; } catch { ev = null; }
        // Package identity via the canonical derivation (lib/finding-package):
        // software.name > pkg > package > OS/lifecycle labels >
        // priorEvidence > target. Case-insensitive exact match decides.
        const name = deriveFindingPackage(ev).toLowerCase();
        if (name && name === want) {
          out.push(String(r.id));
          if (out.length >= limit) break;
        }
      }
      return out;
    }
  } catch { /* fall through to memory */ }
  try {
    const { findings: memFindings } = await import('../vuln/routes.js');
    const out: string[] = [];
    for (const f of (memFindings as any[]) || []) {
      if (String((f as any).deviceId) !== String(deviceId)) continue;
      if (String((f as any).status) !== 'open') continue;
      let ev: any = (f as any).evidenceJson;
      try { ev = typeof ev === 'string' ? JSON.parse(ev) : ev; } catch { ev = null; }
      // Canonical package derivation (lib/finding-package), same as the DB arm.
      const name = deriveFindingPackage(ev).toLowerCase();
      if (name && name === want) {
        out.push(String((f as any).id));
        if (out.length >= limit) break;
      }
    }
    return out;
  } catch { return []; }
}

/**
 * The FE-002 refusal for the in-memory (DB-down) store. Same code and same
 * shape as the DB-backed guard, so a caller cannot tell which door stopped
 * it - the client contract is one contract.
 */
export function memoryDuplicateRefusal(findingId: string, openMem: any): DuplicateRefusal {
  const existingTask = { id: String(openMem.id), status: String(openMem.status), action: String(openMem.action || '') };
  return {
    status: 409,
    body: {
      error: `A remediation task for this finding is already ${existingTask.status} (${existingTask.id}) - approve or cancel it instead of queueing a second one, or two patch attempts will run against the host.`,
      code: DUPLICATE_OPEN_TASK_CODE,
      details: { findingId, existingTask },
    },
  };
}
