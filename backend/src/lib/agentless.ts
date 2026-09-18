/**
 * Task 6 Phase C — agentless devices (SSH key / WinRM negotiate).
 *
 * Spec L29/L63/L81-96: agentless SSH/WinRM inventory + patch tasks as a new
 * device kind. Design decisions (recorded in docs/adr/0017-spec-drift-closure.md):
 *
 *   - NO new Device columns and NO migration. Membership + connection config
 *     live in the existing PlatformSetting model (`agentless:{deviceId}` →
 *     JSON, String on BOTH sqlite and postgres so DB duality is trivially
 *     satisfied). Key material NEVER lands here — only a `credentialRef`
 *     pointing at SecretVault (AES-GCM at rest, vault.ts). A dedicated
 *     `kind` column can ride a future migration when a real SSH/WinRM
 *     executor lands; today there is no executor to read it.
 *   - NO second task-dispatch path. Agentless tasks are created through the
 *     normal POST /remediations flow and dispatched by the unchanged
 *     dispatchTaskCore (KB/manager gates, mutex, window, freeze,
 *     blast-radius, rollback snapshot, audits). buildAgentlessTaskParams()
 *     only shapes params + reuses taskIndexFields() stamping so the round-6
 *     indexed columns stay in lockstep.
 *   - Execution today: the command-bus has no agent long-poll for agentless
 *     hosts, so tasks queue as `dispatched` until a runner (AWX playbook with
 *     limit=host, or a future SSH worker) picks them up; the timeout sweeper
 *     (Task 2 race-free) bounds the wait. This is an honest stub, not a
 *     silent no-op — the params carry agentless+transport+host for the runner.
 */
import { taskIndexFields } from './finding-index.js';

export const AGENTLESS_TRANSPORTS = ['ssh', 'winrm'] as const;
export type AgentlessTransport = (typeof AGENTLESS_TRANSPORTS)[number];

export interface AgentlessTarget {
  transport: AgentlessTransport;
  host: string;
  port?: number;
  username: string;
  /** WinRM Negotiate domain (optional). */
  domain?: string;
  /** WinRM over HTTPS (default port 5986 instead of 5985). */
  tls?: boolean;
  /** SecretVault key for the SSH key / WinRM credential. Plaintext key
   *  material is NEVER accepted (see validateAgentlessTarget). */
  credentialRef: string;
}

export interface NormalizedAgentlessTarget extends AgentlessTarget {
  port: number;
}

/** Plaintext secret fields that must never appear on an agentless target. */
const FORBIDDEN_SECRET_FIELDS = ['password', 'privatekey', 'passphrase', 'secret', 'token'];

export function isAgentlessTransport(v: unknown): v is AgentlessTransport {
  return typeof v === 'string' && (AGENTLESS_TRANSPORTS as readonly string[]).includes(v);
}

/** Default port per transport (WinRM 5985, 5986 over TLS). */
export function defaultAgentlessPort(transport: AgentlessTransport, tls = false): number {
  if (transport === 'ssh') return 22;
  return tls ? 5986 : 5985;
}

export type TargetValidation =
  | { ok: true; target: NormalizedAgentlessTarget }
  | { ok: false; error: string };

/** Strict validation for agentless connection targets. Never throws. */
export function validateAgentlessTarget(raw: unknown): TargetValidation {
  const t: any = raw && typeof raw === 'object' ? raw : {};
  if (!isAgentlessTransport(t.transport)) {
    return { ok: false, error: `transport must be one of ${AGENTLESS_TRANSPORTS.join('|')}` };
  }
  const host = typeof t.host === 'string' ? t.host.trim() : '';
  if (!host) return { ok: false, error: 'host is required' };
  if (host.length > 253) return { ok: false, error: 'host too long (max 253 chars)' };
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(host)) {
    return { ok: false, error: 'host must be a bare hostname/IP, not a URL' };
  }
  if (/\s/.test(host)) return { ok: false, error: 'host must not contain whitespace' };
  const username = typeof t.username === 'string' ? t.username.trim() : '';
  if (!username) return { ok: false, error: 'username is required' };
  if (username.length > 128) return { ok: false, error: 'username too long (max 128 chars)' };
  // Least privilege on secrets: plaintext key material is refused outright —
  // operators store it via SecretVault and pass credentialRef.
  for (const f of FORBIDDEN_SECRET_FIELDS) {
    const hit = Object.keys(t).find((k) => k.toLowerCase() === f);
    if (hit && t[hit] !== undefined && t[hit] !== '') {
      return { ok: false, error: `plaintext '${hit}' refused — store key material in SecretVault and pass credentialRef` };
    }
  }
  const credentialRef = typeof t.credentialRef === 'string' ? t.credentialRef.trim() : '';
  if (!credentialRef) return { ok: false, error: 'credentialRef is required (SecretVault key for the SSH key / WinRM credential)' };
  if (credentialRef.length > 256) return { ok: false, error: 'credentialRef too long (max 256 chars)' };
  const tls = t.tls === true;
  let port = t.port === undefined ? defaultAgentlessPort(t.transport, tls) : Number(t.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { ok: false, error: 'port must be an integer 1-65535' };
  }
  const out: NormalizedAgentlessTarget = {
    transport: t.transport,
    host,
    port,
    username,
    credentialRef,
  };
  if (typeof t.domain === 'string' && t.domain.trim()) {
    if (t.domain.trim().length > 128) return { ok: false, error: 'domain too long (max 128 chars)' };
    out.domain = t.domain.trim();
  }
  if (tls) out.tls = true;
  return { ok: true, target: out };
}

/**
 * Shape task params for an agentless device WITHOUT creating a dispatch
 * path: the caller posts these params through the normal remediation create
 * route, and dispatchTaskCore applies every gate unchanged. targetCve/
 * targetPkg reuse taskIndexFields() so the round-6 index columns are stamped
 * exactly like agent-backed tasks.
 */
export function buildAgentlessTaskParams(
  target: NormalizedAgentlessTarget,
  action: string,
  params: Record<string, any>,
): { action: string; params: Record<string, any>; index: { targetCve: string | null; targetPkg: string | null } } {
  const merged: Record<string, any> = {
    ...(params || {}),
    agentless: true,
    transport: target.transport,
    host: target.host,
    port: target.port,
    username: target.username,
    credentialRef: target.credentialRef,
  };
  if (target.domain) merged.domain = target.domain;
  if ((target as any).tls) merged.tls = true;
  return { action, params: merged, index: taskIndexFields(merged) };
}

/** PlatformSetting key carrying one device's agentless config. */
export function agentlessSettingKey(deviceId: string): string {
  return `agentless:${deviceId}`;
}

export interface AgentlessRegistry {
  register(deviceId: string, tenantId: string, target: unknown): Promise<NormalizedAgentlessTarget>;
  get(deviceId: string, tenantId: string): Promise<NormalizedAgentlessTarget | null>;
  remove(deviceId: string, tenantId: string): Promise<void>;
}

/**
 * Tenant-scoped agentless registry. `db` is the Prisma client (PlatformSetting
 * upsert) or null for the hermetic in-memory store (tests / DB outage).
 * PlatformSetting.value is String on both dialects — no duality guard needed.
 */
export function createAgentlessRegistry(db: any | null): AgentlessRegistry {
  const mem = new Map<string, { tenantId: string; target: NormalizedAgentlessTarget }>();
  const checkTenant = (rowTenant: string, tenantId: string) => rowTenant === tenantId;

  function parseRow(value: unknown): { tenantId: string; target: NormalizedAgentlessTarget } | null {
    try {
      const v = typeof value === 'string' ? JSON.parse(value) : value;
      if (!v || typeof v !== 'object') return null;
      if (typeof v.tenantId !== 'string') return null;
      const chk = validateAgentlessTarget(v.target);
      if (!chk.ok) return null;
      return { tenantId: v.tenantId, target: chk.target };
    } catch {
      return null;
    }
  }

  return {
    async register(deviceId: string, tenantId: string, target: unknown): Promise<NormalizedAgentlessTarget> {
      if (!deviceId || !tenantId) throw new Error('deviceId and tenantId are required');
      const chk = validateAgentlessTarget(target);
      if (!chk.ok) throw new Error(`invalid agentless target: ${chk.error}`);
      const value = JSON.stringify({ tenantId, target: chk.target });
      if (db?.platformSetting) {
        await db.platformSetting.upsert({
          where: { key: agentlessSettingKey(deviceId) },
          update: { value },
          create: { key: agentlessSettingKey(deviceId), value },
        });
      } else {
        mem.set(deviceId, { tenantId, target: chk.target });
      }
      return chk.target;
    },
    async get(deviceId: string, tenantId: string): Promise<NormalizedAgentlessTarget | null> {
      if (!deviceId || !tenantId) return null;
      if (db?.platformSetting) {
        const row: any = await db.platformSetting.findUnique({ where: { key: agentlessSettingKey(deviceId) } });
        if (!row) return null;
        const parsed = parseRow(row.value);
        if (!parsed || !checkTenant(parsed.tenantId, tenantId)) return null;
        return parsed.target;
      }
      const hit = mem.get(deviceId);
      if (!hit || !checkTenant(hit.tenantId, tenantId)) return null;
      return hit.target;
    },
    async remove(deviceId: string, tenantId: string): Promise<void> {
      if (!deviceId || !tenantId) return;
      if (db?.platformSetting) {
        const cur: any = await db.platformSetting.findUnique({ where: { key: agentlessSettingKey(deviceId) } });
        const parsed = cur ? parseRow(cur.value) : null;
        if (parsed && !checkTenant(parsed.tenantId, tenantId)) return; // never delete another tenant's row
        try { await db.platformSetting.delete({ where: { key: agentlessSettingKey(deviceId) } }); } catch { /* already gone */ }
        return;
      }
      const hit = mem.get(deviceId);
      if (hit && checkTenant(hit.tenantId, tenantId)) mem.delete(deviceId);
    },
  };
}
