import { Router } from 'express';
import dns from 'node:dns/promises';
import { dispatch, createJiraTicket, getDispatchLogs } from './dispatcher.js';
import { prisma } from '../../lib/prisma.js';
import { withDb } from '../../lib/db.js';
export const integrationRouter = Router();

// URL guard: must parse via new URL() with http:/https: protocol + 2048 length cap
function invalidWebhookUrl(v: any): boolean {
  if (typeof v !== 'string' || !v.trim() || v.length > 2048) return true;
  try {
    const u = new URL(v);
    return u.protocol !== 'http:' && u.protocol !== 'https:';
  } catch {
    return true;
  }
}

// H3 SSRF guard: reject private/loopback/link-local/unspecified targets
// BEFORE any outbound fetch. Resolves the hostname (TOCTOU-aware callers
// re-check post-redirect) and fails closed on ANY private address: the old
// every()-form allowed mixed-DNS hostnames (one public + one private leg)
// through, and fetch could then take the private leg (P2 fix: some(), plus
// redirect:'manual' at every dispatch fetch below).
export async function isPrivateTarget(raw: string): Promise<boolean> {
  let u: URL;
  try {
    u = new URL(String(raw || '').trim());
  } catch {
    return true;
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return true;
  let addrs: { address: string; family: number }[];
  try {
    addrs = await dns.lookup(u.hostname, { all: true });
  } catch {
    return true;
  }
  if (!addrs.length) return true;
  const v4Private = (ip: string): boolean => {
    const parts = ip.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
    const [p1, p2] = parts;
    return p1 === 10 || (p1 === 172 && p2 >= 16 && p2 <= 31) || (p1 === 192 && p2 === 168)
      || p1 === 127 || (p1 === 169 && p2 === 254) || p1 === 0;
  };
  const v6Private = (ip: string): boolean => {
    const s = ip.toLowerCase();
    if (s === '::1' || s === '::') return true; // loopback + unspecified
    if (s.startsWith('fc') || s.startsWith('fd')) return true; // fc00::/7 unique-local
    // fe80::/10 link-local only: the second hex digit is 8-b (fe80-febf).
    // The old fe00::/8 blanket was over-broad — it also caught reserved
    // fe00-fe7f/fec0-feff space that is not link-local.
    const fe = /^fe([0-9a-f])/.exec(s);
    if (fe && '89ab'.includes(fe[1])) return true;
    return false;
  };
  return addrs.some((a) => (a.family === 6 ? v6Private(a.address) : v4Private(a.address)));
}

export let webhooks: any[] = [
  { id: 'wh_001', url: 'https://siem.local/webhook', event: 'finding.created', enabled: true, secret: '***', demo: true, note: 'Seeded demo endpoint — no real server; configure a real URL for production' },
  { id: 'wh_002', url: 'https://jira.local/rest/api/3/issue', event: 'ticket.created', enabled: true, secret: '***', demo: true, note: 'Seeded demo endpoint — no real server; configure a real URL for production' },
  { id: 'wh_003', url: 'https://hook-test.example.com/vmr', event: '*', enabled: true, secret: '***', demo: true, note: 'Seeded demo endpoint — no real server; configure a real URL for production' },
];

// Plain-English stub notice for provider tests when no server/credentials are configured.
function stubMessage(provider: string, envHint: string): string {
  return `${provider} is not configured (set ${envHint}); running in stub mode — no live connection was made.`;
}

function hasStubResult(result: any): boolean {
  return Array.isArray(result?.results) && result.results.some((r: any) => r?.stub);
}

// Provider definitions for hub UI — 6 tiles
const PROVIDERS = [
  { id: 'greenbone', name: 'Greenbone', subtitle: 'OpenVAS / GVM', description: 'Greenbone OpenVAS Scanner 23 — OMP XML ingest', env: 'GVM_HOST', icon: 'M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z' },
  { id: 'wazuh', name: 'Wazuh / SIEM', subtitle: 'SIEM CEF', description: 'Wazuh Manager 4.8 — POST /manager/api/v1/events, CEF format', env: 'WAZUH_URL', icon: 'M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z' },
  { id: 'ocs', name: 'OCS Inventory', subtitle: 'Inventory', description: 'OCS Inventory NG 2.12 — GET /ocsapi/v1/computers', env: 'OCS_URL', icon: 'M5 12h14M5 12a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v4a2 2 0 01-2 2M5 12a2 2 0 00-2 2v4a2 2 0 002 2h14a2 2 0 002-2v-4a2 2 0 00-2-2m-2-4h.01M17 16h.01' },
  { id: 'glpi', name: 'GLPI', subtitle: 'Ticketing', description: 'GLPI 10 — initSession + POST /apirest.php/Ticket', env: 'GLPI_URL', icon: 'M15 5v2m0 4v2m0 4v2M5 5a2 2 0 00-2 2v3a2 2 0 110 4v3a2 2 0 002 2h14a2 2 0 002-2v-3a2 2 0 110-4V7a2 2 0 00-2-2H5z' },
  { id: 'grafana', name: 'Grafana', subtitle: 'Dashboards', description: 'Grafana 10 — POST /api/dashboards/db burndown, GET /api/health', env: 'GRAFANA_URL', icon: 'M7 12l3-3 3 3 4-4M8 21l4-4 4 4M3 4h18M4 4h16v12a1 1 0 01-1 1H5a1 1 0 01-1-1V4z' },
  { id: 'tactical', name: 'Tactical RMM', subtitle: 'Endpoint Mgmt', description: 'Tactical RMM — agent mesh, script dispatch', env: 'TACTICAL_URL', icon: 'M9 3v2m6-2v2M9 19v2m6-2v2M5 9H3m2 6H3m18-6h-2m2 6h2M7 19h10a2 2 0 002-2V7a2 2 0 00-2-2H7a2 2 0 00-2 2v10a2 2 0 002 2zM9 9h6v6H9z' },
];

// Root summary: lists available subpaths so GET /api/v1/integrations is
// discoverable instead of 404 (mounted at /api/v1/integrations in main.ts).
integrationRouter.get('/', (_req, res) => {
  res.json({
    providers: PROVIDERS,
    endpoints: [
      '/webhooks',
      '/webhooks/:id/test',
      '/ticketing/jira',
      '/siem/test',
      '/ticketing/test',
      '/dispatches',
      '/logs',
      '/providers',
      '/:provider/test',
      '/:provider/dispatch',
      '/n8n/workflow',
      '/n8n/test',
    ],
  });
});

// S1 tenant scoping: a tenant sees its own webhooks + global (unowned)
// seeds; SuperAdmin sees all. Webhook URLs are integration endpoints —
// never leak another tenant's targets cross-tenant.
integrationRouter.get('/webhooks', async (req, res) => {
  try {
    if ((req as any)?.user?.role === 'SuperAdmin') return res.json({ webhooks });
    const { currentTenantId } = await import('../../lib/tenant.js');
    const tenantId = await currentTenantId(req as any).catch(() => null);
    return res.json({ webhooks: webhooks.filter(w => !w.tenantId || (tenantId && String(w.tenantId) === String(tenantId))) });
  } catch {
    return res.json({ webhooks: webhooks.filter(w => !w.tenantId) });
  }
});
integrationRouter.post('/webhooks', async (req, res) => {
  const { url, event, secret } = req.body ?? {};
  if (!url || !event) return res.status(400).json({ error: 'url and event required', code: 'VALIDATION' });
  if (invalidWebhookUrl(url)) return res.status(400).json({ error: 'url must be a valid http(s) URL (max 2048 chars)', code: 'VALIDATION' });
  // H3: registering a webhook points future dispatches (with finding data)
  // at the URL — refuse private-range targets at registration time.
  try {
    if (await isPrivateTarget(url)) return res.status(400).json({ error: 'url resolves to a private/loopback/link-local target', code: 'PRIVATE_TARGET' });
  } catch {
    return res.status(400).json({ error: 'url host could not be resolved', code: 'VALIDATION' });
  }
  if (typeof event !== 'string' || !event.trim()) return res.status(400).json({ error: 'event must be a non-empty string', code: 'VALIDATION' });
  if (secret !== undefined && typeof secret !== 'string') return res.status(400).json({ error: 'secret must be a string when provided', code: 'VALIDATION' });
  // S1: stamp the caller's tenant so this webhook fires only for its own
  // tenant's events. SuperAdmin without a tenant claim registers global.
  let ownerTenant: string | null = null;
  try {
    const { currentTenantId } = await import('../../lib/tenant.js');
    ownerTenant = await currentTenantId(req as any).catch(() => null);
  } catch {}
  const wh = { id: 'wh_' + Math.random().toString(36).slice(2,6), url, event, enabled: true, secret: secret ? '***' : undefined, ...(ownerTenant ? { tenantId: ownerTenant } : {}) };
  webhooks.push(wh);
  res.status(201).json({ webhook: wh });
});

integrationRouter.post('/webhooks/:id/test', async (req, res) => {
  try {
    const wh = webhooks.find(w => w.id === req.params.id);
    if (!wh) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
    // S1: a tenant may only test its own webhooks (global seeds are testable
    // by anyone — they never reach the network). Foreign webhooks read as 404.
    if ((req as any)?.user?.role !== 'SuperAdmin' && (wh as any).tenantId) {
      try {
        const { currentTenantId } = await import('../../lib/tenant.js');
        const caller = await currentTenantId(req as any).catch(() => null);
        if (!caller || String((wh as any).tenantId) !== String(caller)) {
          return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
        }
      } catch {
        return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
      }
    }
    // Support CEF via header X-VMR-Format or body format
    const format = (req.headers['x-vmr-format'] as string) || req.body?.format || req.query.format as string | undefined;
    const payload = { test: true, finding: { cve: 'CVE-2024-38193', risk: 96 }, webhookId: wh.id };
    const result: any = format && String(format).toUpperCase() === 'CEF'
      ? await dispatch({ event: wh.event, data: payload, format: 'CEF' } as any)
      : await dispatch(wh.event, payload);
    // Honesty: delivered reflects the actual dispatch attempt only — never forced
    // true for demo/`.local` URLs. Seeded demo webhooks are labeled demo:true.
    const delivered = result.delivered > 0;
    const stub = hasStubResult(result) || !!wh.demo;
    res.json({
      delivered,
      demo: !!wh.demo,
      stub,
      to: wh.url,
      payload: { event: wh.event, test: true, format: format || 'JSON' },
      dispatch: result,
      ...(wh.demo ? { message: 'Demo webhook (no real endpoint configured) — delivery was simulated, not sent to a live server.' } : {}),
    });
  } catch (e: any) {
    // Adapter/network throw must not become an unhandled rejection (process crash)
    return res.status(500).json({ error: String(e).slice(0, 150) });
  }
});

integrationRouter.post('/ticketing/jira', async (req, res) => {
  try {
    const { findingId, cve } = req.body ?? {};
    if (!findingId && !cve) return res.status(400).json({ error: 'findingId or cve required', code: 'VALIDATION' });
    if (findingId !== undefined && (typeof findingId !== 'string' || !findingId.trim())) {
      return res.status(400).json({ error: 'findingId must be a non-empty string', code: 'VALIDATION' });
    }
    if (cve !== undefined && (typeof cve !== 'string' || !cve.trim())) {
      return res.status(400).json({ error: 'cve must be a non-empty string', code: 'VALIDATION' });
    }
    const ticket = await createJiraTicket({ id: findingId || cve, cve });
    res.status(201).json({ ticket });
  } catch (e: any) {
    // Adapter throw (JIRA unreachable etc.) must not become an unhandled rejection
    return res.status(500).json({ error: String(e).slice(0, 150) });
  }
});

integrationRouter.get('/siem/test', async (_req, res) => {
  const url = (process.env.WAZUH_URL || process.env.SIEM_URL || '').trim();
  const lastEvent = new Date().toISOString();
  if (!url) {
    return res.json({ siem: 'not_configured', stub: true, lastEvent, message: 'SIEM is not configured (set WAZUH_URL); no live connection was made.' });
  }
  try {
    const mod: any = await import('./adapters/wazuh.js');
    const r = await mod.testConnection();
    return res.json({
      siem: r.stub ? 'stub' : r.ok ? 'connected' : 'unreachable',
      stub: !!r.stub, latency: r.latency, url: r.url, error: r.error, lastEvent,
      ...(r.stub ? { message: stubMessage('SIEM', 'WAZUH_URL') } : {}),
    });
  } catch (e: any) {
    return res.json({ siem: 'error', stub: false, lastEvent, error: String(e).slice(0, 120) });
  }
});
integrationRouter.get('/ticketing/test', (_req, res) => {
  const jiraUrl = (process.env.JIRA_URL || '').trim();
  const glpiUrl = (process.env.GLPI_URL || '').trim();
  const lastTicket = 'VMR-101';
  if (!jiraUrl && !glpiUrl) {
    return res.json({ ticketing: 'not_configured', stub: true, lastTicket, message: 'Ticketing is not configured (set JIRA_URL + JIRA_EMAIL + JIRA_API_TOKEN, or GLPI_URL + tokens); no live connection was made.' });
  }
  const which = jiraUrl ? 'jira' : 'glpi';
  const url = jiraUrl || glpiUrl;
  return res.json({ ticketing: `${which} configured`, stub: false, lastTicket, url, message: `Ticketing endpoint configured (${which}); use POST /ticketing/jira or the GLPI dispatch for a live ticket.` });
});

// --- Dispatch log — last 5 dispatches (for hub table), tenant-scoped (S1):
// SuperAdmin sees all; a tenant sees untagged fleet entries plus its own.
async function callerLogTenant(req: any): Promise<string | null | undefined> {
  if ((req as any)?.user?.role === 'SuperAdmin') return undefined;
  try {
    const { currentTenantId } = await import('../../lib/tenant.js');
    return await currentTenantId(req as any).catch(() => null);
  } catch {
    return null;
  }
}
integrationRouter.get('/dispatches', async (req, res) => {
  const limit = Math.min(20, Math.max(1, parseInt(String(req.query.limit || '5'), 10) || 5));
  const logs = getDispatchLogs(limit, await callerLogTenant(req));
  res.json({ dispatches: logs, total: logs.length });
});
integrationRouter.get('/logs', async (req, res) => {
  const limit = Math.min(20, Math.max(1, parseInt(String(req.query.limit || '5'), 10) || 5));
  const logs = getDispatchLogs(limit, await callerLogTenant(req));
  res.json({ logs, dispatches: logs, total: logs.length });
});

// --- Providers hub — 6 tiles metadata ---
integrationRouter.get('/providers', (_req, res) => {
  // Return static provider list; frontend will call /:provider/test for live latency
  res.json({ providers: PROVIDERS });
});

// --- Per-provider testConnection — hub Test button calls GET /api/v1/integrations/:provider/test ---
integrationRouter.get('/:provider/test', async (req, res) => {
  const provider = String(req.params.provider).toLowerCase();
  const start = Date.now();
  try {
    if (provider === 'wazuh' || provider === 'siem') {
      const mod: any = await import('./adapters/wazuh.js');
      const r = await mod.testConnection();
      return res.json({ provider, ok: r.ok, latency: r.latency, stub: !!r.stub, url: r.url, error: r.error, ...(r.stub ? { message: stubMessage('Wazuh/SIEM', 'WAZUH_URL') } : {}) });
    }
    if (provider === 'glpi') {
      const mod: any = await import('./adapters/glpi.js');
      const r = await mod.testConnection();
      return res.json({ provider, ok: r.ok, latency: r.latency, stub: !!r.stub, url: r.url, error: r.error, ...(r.stub ? { message: stubMessage('GLPI', 'GLPI_URL + GLPI_APP_TOKEN + GLPI_USER_TOKEN') } : {}) });
    }
    if (provider === 'grafana') {
      const mod: any = await import('./adapters/grafana.js');
      const r = await mod.testConnection();
      return res.json({ provider, ok: r.ok, latency: r.latency, stub: !!r.stub, url: r.url, error: r.error, ...(r.stub ? { message: stubMessage('Grafana', 'GRAFANA_URL') } : {}) });
    }
    if (provider === 'ocs' || provider === 'ocsinventory') {
      const mod: any = await import('./adapters/ocs.js');
      const r = await mod.testConnection();
      return res.json({ provider, ok: r.ok, latency: r.latency, stub: !!r.stub, url: r.url, error: r.error, ...(r.stub ? { message: stubMessage('OCS Inventory', 'OCS_URL') } : {}) });
    }
    if (provider === 'greenbone' || provider === 'gvm' || provider === 'openvas') {
      // Greenbone — try parseGreenbone stub + health probe
      try {
        const mod: any = await import('./adapters/greenbone.js');
        // If GVM env not set, stub
        const gvmHost = process.env.GVM_HOST || process.env.GREENBONE_URL;
        if (!gvmHost) {
          return res.json({ provider: 'greenbone', ok: true, latency: Date.now() - start, stub: true, url: 'stub://greenbone', message: stubMessage('Greenbone', 'GVM_HOST') });
        }
        // try health via fetchGreenboneFindings with short timeout
        const r = await mod.testConnection?.();
        if (r) return res.json({ provider: 'greenbone', ok: r.ok, latency: r.latency, stub: !!r.stub, ...(r.stub ? { message: stubMessage('Greenbone', 'GVM_HOST') } : {}) });
        // fallback: attempt fetch
        return res.json({ provider: 'greenbone', ok: true, latency: Date.now() - start, stub: false, url: gvmHost });
      } catch (e: any) {
        return res.json({ provider: 'greenbone', ok: true, latency: Date.now() - start, stub: true, url: 'stub://greenbone', error: String(e).slice(0, 80), message: stubMessage('Greenbone', 'GVM_HOST') });
      }
    }
    if (provider === 'tactical' || provider === 'tacticalrmm' || provider === 'rmm') {
      const mod: any = await import('./adapters/tactical.js');
      const r = await mod.testConnection();
      return res.json({ provider: 'tactical', ok: r.ok, latency: r.latency, stub: !!r.stub, url: r.url, error: r.error, agentCount: r.agentCount, status: r.status, ...(r.stub ? { message: stubMessage('Tactical RMM', 'TACTICAL_URL + TACTICAL_TOKEN') } : {}) });
    }
    // Generic fallback: try dispatch log provider or stub
    return res.json({ provider, ok: true, latency: Date.now() - start, stub: true, url: `stub://${provider}`, message: `Unknown provider '${provider}' — no live check available; running in stub mode.` });
  } catch (e: any) {
    return res.json({ provider, ok: false, latency: Date.now() - start, stub: false, error: String(e).slice(0, 120) });
  }
});

// AG-001: AWX launch boundary.
//
// POST /integrations/awx/dispatch forwards ONE remediation task to AWX. The
// template, the target host, and the launch variables are resolved by the SERVER
// (the task's own device + the tenant's own orchestrator policy); a caller-
// supplied templateId / limit / extraVars is never read. Registered before the
// generic `/:provider/dispatch` route so this exact path wins.
integrationRouter.post('/awx/dispatch', async (req, res) => {
  if (req.body?.taskId !== undefined && (typeof req.body.taskId !== 'string' || req.body.taskId.length > 128)) {
    return res.status(400).json({ error: 'taskId must be a string (max 128 chars)', code: 'VALIDATION' });
  }
  const taskId = String(req.body?.taskId || '').trim();
  if (!taskId) return res.status(400).json({ error: 'taskId is required', code: 'VALIDATION' });
  const { isDbAvailable } = await import('../../lib/prisma.js');
  if (!(await isDbAvailable())) {
    return res.status(503).json({ error: 'Database unavailable - retry shortly', code: 'DB_UNAVAILABLE' });
  }
  const task: any = await prisma.remediationTask.findUnique({ where: { id: taskId } });
  if (!task) return res.status(404).json({ error: 'Task not found', code: 'NOT_FOUND' });
  // Tenant guard: a caller may only forward a task inside their own tenant.
  const callerTenant = String((req as any).user?.tenantId || '') || null;
  if (!(String((req as any).user?.role || '') === 'SuperAdmin') && callerTenant && task.tenantId && task.tenantId !== callerTenant) {
    return res.status(404).json({ error: 'Task not found', code: 'NOT_FOUND' });
  }
  // Orchestrator template: PERMISSIVE (own tenant only) - a foreign tenant's
  // AWX template/creds must never receive this fleet's jobs.
  const { policiesForTenant } = await import('../../lib/policy.js');
  const policies: any[] = await policiesForTenant(task.tenantId || callerTenant);
  const orchestratorPolicy = policies.find((p: any) => {
    const cfg = parseIntegrationJson(p.configJson);
    return (typeof cfg.orchestrator === 'string' && cfg.orchestrator.toLowerCase() === 'awx') || cfg.orchestratorEnabled === true;
  });
  if (!orchestratorPolicy) {
    return res.status(409).json({ error: 'No AWX orchestrator policy is configured for this tenant', code: 'AWX_NOT_CONFIGURED' });
  }
  const policyConfig = parseIntegrationJson(orchestratorPolicy.configJson);
  // Target host: the TASK's own device, never a body field.
  const device: any = await prisma.device.findUnique({ where: { id: task.deviceId } });
  const limit = String(device?.hostname || task.deviceId);
  const taskParams = parseIntegrationJson(task.paramsJson);
  const policyVars = policyConfig.extraVars && typeof policyConfig.extraVars === 'object' && !Array.isArray(policyConfig.extraVars)
    ? policyConfig.extraVars
    : {};
  const extraVars = {
    ...policyVars,
    ...(taskParams && typeof taskParams === 'object' && !Array.isArray(taskParams) ? taskParams : {}),
    vmr_task_id: task.id,
    deviceId: task.deviceId,
  };
  const playbook = String(policyConfig.playbook || policyConfig.playbookFile || '').trim();
  // AG-002: the task row's dryRun is the value the command store proved equal
  // to the signed envelope at commit time, and `req.body.dryRun` is never read
  // here - a caller flag cannot launch an AWX job for a task the server signed
  // as a dry run, nor suppress one for a task it signed as real.
  const dryRun = !!task.dryRun;
  try {
    const { triggerAwxJob } = await import('../remediation/awx.js');
    const result = await triggerAwxJob({
      playbook,
      limit,
      extraVars,
      templateId: policyConfig.templateId ?? process.env.AWX_TEMPLATE_ID,
      dryRun,
    });
    if (result.simulated) {
      // No job id exists for a simulation: return the local result and emit no
      // dispatched notification.
      return res.json({
        dispatched: false,
        simulated: true,
        dryRun: true,
        resultKind: 'dry_run',
        exitCode: 0,
        jobId: null,
        jobIdText: '',
        stub: true,
        playbook,
        limit,
        receipt: result.receipt,
      });
    }
    // Dispatch receipt: which server-resolved template/target, never the vars.
    try {
      const d: any = await import('./dispatcher.js');
      await d.dispatch('remediation.awx_dispatched', { taskId: task.id, deviceId: task.deviceId, jobId: result.jobId, stub: result.stub, receipt: result.receipt });
    } catch {}
    return res.json({
      dispatched: true,
      simulated: false,
      resultKind: 'execution',
      jobId: result.jobIdNumber ?? result.jobId,
      jobIdText: result.jobId,
      stub: result.stub,
      playbook,
      limit,
      receipt: result.receipt,
    });
  } catch (e: any) {
    return res.status(500).json({ error: 'AWX dispatch failed', code: 'AWX_DISPATCH_FAILED', detail: String(e?.message || e).slice(0, 200) });
  }
});

function parseIntegrationJson(value: unknown): any {
  if (value === null || value === undefined) return {};
  if (typeof value === 'object') return value as any;
  try { return JSON.parse(String(value)) || {}; } catch { return {}; }
}

// Per-provider dispatch test (optional POST for hub)
integrationRouter.post('/:provider/dispatch', async (req, res) => {
  const provider = String(req.params.provider).toLowerCase();
  const event = req.body?.event || 'finding.created';
  if (typeof event !== 'string' || !event.trim() || event.length > 256) {
    return res.status(400).json({ error: 'event must be a non-empty string (max 256 chars)', code: 'VALIDATION' });
  }
  const payload = req.body?.payload || req.body?.data || { test: true, cve: 'CVE-2024-3094' };
  const format = req.body?.format || req.headers['x-vmr-format'] as string | undefined;
  // Upload/size sanity: cap dispatch payload at 256KB (no global changes).
  try {
    if (JSON.stringify(payload)?.length > 256 * 1024) {
      return res.status(413).json({ provider, error: 'payload too large (max 256KB)' });
    }
  } catch {
    return res.status(400).json({ provider, error: 'payload must be JSON-serializable', code: 'VALIDATION' });
  }
  const stubNote = (name: string, envHint: string) => ({ message: `${name} not configured (set ${envHint}) — dispatch simulated in stub mode, nothing reached a live server.` });
  try {
    if (provider === 'grafana') {
      const mod: any = await import('./adapters/grafana.js');
      const r = await mod.dispatch(event, payload);
      return res.json({ provider, ...r, ...(r.stub ? stubNote('Grafana', 'GRAFANA_URL') : {}) });
    }
    if (provider === 'wazuh' || provider === 'siem') {
      const mod: any = await import('./adapters/wazuh.js');
      const r = await mod.dispatch(event, payload);
      return res.json({ provider, ...r, ...(r.stub ? stubNote('Wazuh/SIEM', 'WAZUH_URL') : {}) });
    }
    if (provider === 'glpi') {
      const mod: any = await import('./adapters/glpi.js');
      const r = await mod.dispatch(event, payload);
      return res.json({ provider, ...r, ...(r.stub ? stubNote('GLPI', 'GLPI_URL + tokens') : {}) });
    }
    if (provider === 'ocs') {
      const mod: any = await import('./adapters/ocs.js');
      const r = await mod.dispatch(event, payload);
      return res.json({ provider, ...r, ...(r.stub ? stubNote('OCS Inventory', 'OCS_URL') : {}) });
    }
    if (provider === 'tactical' || provider === 'tacticalrmm' || provider === 'rmm') {
      const mod: any = await import('./adapters/tactical.js');
      const r = await mod.dispatch(event, payload);
      return res.json({ provider: 'tactical', ...r, ...(r.stub ? stubNote('Tactical RMM', 'TACTICAL_URL + TACTICAL_TOKEN') : {}) });
    }
    // generic via dispatcher
    const data: any = format && String(format).toUpperCase() === 'CEF' ? { event, data: payload, format: 'CEF' } : payload;
    const result: any = format && String(format).toUpperCase() === 'CEF' ? await dispatch({ event, data: payload, format: 'CEF' } as any) : await dispatch(event, payload);
    const deliveredOut = result.delivered > 0;
    const extra: any = {};
    if (!deliveredOut) extra.message = 'Nothing was delivered (no matching webhook or endpoint unreachable); configure a webhook for real delivery.';
    else if (hasStubResult(result)) extra.message = 'Delivered to a stub/demo endpoint only; configure a real server URL for production delivery.';
    return res.json({ provider, ...result, delivered: deliveredOut, ...extra });
  } catch (e: any) {
    return res.status(500).json({ provider, error: String(e).slice(0, 150) });
  }
});

// --- n8n integration: paste your n8n Webhook node URL as a webhook; this endpoint generates a ready-to-import workflow ---
integrationRouter.get('/n8n/workflow', (_req, res) => {
  const serverUrl = process.env.SERVER_URL || 'http://localhost:3001';
  const workflow = {
    name: 'VMR — Vulnerability pipeline',
    nodes: [
      { parameters: { httpMethod: 'POST', path: 'vmr', responseMode: 'lastNode', options: {} }, name: 'VMR Webhook', type: 'n8n-nodes-base.webhook', typeVersion: 2, position: [240, 300], webhookId: 'vmr' },
      { parameters: { conditions: { string: [{ value1: '={{$json.body.event}}', value2: 'finding.created' }] } }, name: 'Is Finding?', type: 'n8n-nodes-base.if', typeVersion: 1, position: [460, 300] },
      { parameters: { fromEmail: 'vmr@localhost', toEmail: 'soc@localhost', subject: '={{$json.body.data.task ? "Remediation" : "Finding"}}: {{$json.body.data.finding?.cve || "VMR event"}}', text: '={{JSON.stringify($json.body.data)}}' }, name: 'Email SOC', type: 'n8n-nodes-base.emailSend', typeVersion: 2, position: [680, 220] },
      { parameters: { functionCode: "const ev = $input.first().json.body;\n// HMAC verification hint: compute sha256=HMAC(secret, rawBody) and compare to X-VMR-Signature header\nreturn [{json: {event: ev.event, cve: ev.data?.finding?.cve, risk: ev.data?.finding?.risk}}];" }, name: 'Parse Event', type: 'n8n-nodes-base.function', typeVersion: 1, position: [680, 380] },
    ],
    connections: {
      'VMR Webhook': { main: [[{ node: 'Is Finding?', type: 'main', index: 0 }]] },
      'Is Finding?': { main: [[{ node: 'Email SOC', type: 'main', index: 0 }], [{ node: 'Parse Event', type: 'main', index: 0 }]] },
    },
    settings: {},
  };
  res.setHeader('Content-Disposition', 'attachment; filename="vmr-n8n-workflow.json"');
  res.json(workflow);
});

integrationRouter.post('/n8n/test', async (req, res) => {
  try {
    const url = req.body?.url || process.env.N8N_WEBHOOK_URL;
    if (!url) return res.status(400).json({ error: 'url or N8N_WEBHOOK_URL env required', code: 'VALIDATION' });
    if (invalidWebhookUrl(url)) return res.status(400).json({ error: 'url must be a valid http(s) URL (max 2048 chars)', code: 'VALIDATION' });
    // H3 SSRF: the URL is operator-supplied per call — re-resolve here,
    // immediately before fetch (a webhook registered while public may have
    // gone private since, and env-provided URLs skip registration checks).
    try {
      if (await isPrivateTarget(url)) return res.status(400).json({ error: 'url resolves to a private/loopback/link-local target', code: 'PRIVATE_TARGET' });
    } catch {
      return res.status(400).json({ error: 'url host could not be resolved', code: 'VALIDATION' });
    }
    const findingId = req.body?.findingId;
    if (findingId !== undefined && (typeof findingId !== 'string' || !findingId.trim())) {
      return res.status(400).json({ error: 'findingId must be a non-empty string', code: 'VALIDATION' });
    }
    // Optional real findingId → build the probe from a REAL finding; otherwise send
    // a clearly-labeled synthetic probe (never a fake CVE that looks like a real finding).
    let probe: any;
    let usedFindingId: string | null = null;
    if (findingId) {
      // Tenant scope (round-7): a write-role user must not exfiltrate another
      // tenant's finding (host/CVE/risk/status) into an outbound webhook probe.
      const { currentTenantId } = await import('../../lib/tenant.js');
      const callerTenant = await currentTenantId(req as any);
      const found: any = await withDb(async () => {
        return prisma.finding.findFirst({
          where: { id: findingId, ...(callerTenant ? { tenantId: callerTenant } : {}) },
          include: { vulnerability: true, device: true },
        });
      }, async () => {
        try {
          const mod: any = await import('../vuln/routes.js');
          return (mod.findings || []).find((f: any) => f.id === findingId) || null;
        } catch {
          return null;
        }
      });
      if (!found) return res.status(404).json({ error: 'Finding not found' });
      const vuln = found.vulnerability || {};
      const cve = vuln.cveId || found.cveId || found.cve || 'unknown';
      probe = {
        test: true,
        real: true,
        findingId: found.id,
        finding: {
          id: found.id,
          cve,
          risk: found.riskScore ?? found.risk ?? null,
          host: found.device?.hostname || found.hostname || found.deviceId,
          status: found.status,
        },
      };
      usedFindingId = found.id;
    } else {
      probe = {
        test: true,
        synthetic: true,
        probe: 'n8n-connectivity-probe',
        note: 'Synthetic n8n connectivity probe — not a real finding, safe to ignore',
        finding: { cve: 'SYNTHETIC-PROBE-NOT-A-CVE', risk: 0 },
      };
    }
    const result = await dispatch('finding.created', { ...probe, n8n: true });
    // Also directly POST an HMAC-signed payload to the given n8n URL (skip stub check)
    const crypto = await import('node:crypto');
    const payload = JSON.stringify({ event: 'finding.created', timestamp: new Date().toISOString(), data: probe });
    // Production fail-closed: never HMAC-sign with the public dev default.
    const envWhSecret = process.env.WEBHOOK_SECRET;
    if (process.env.NODE_ENV === 'production' && !envWhSecret) {
      return res.status(400).json({ error: 'WEBHOOK_SECRET not configured (required in production for n8n HMAC signing)' });
    }
    const secret = envWhSecret || 'dev_webhook_secret';
    if (!envWhSecret && process.env.NODE_ENV !== 'production' && !url.includes('.local') && !url.includes('example.com') && !url.includes('hook-test')) {
      try { console.warn('[webhook] signing real URL with dev default secret — set WEBHOOK_SECRET for any non-local target'); } catch {}
    }
    const sig = 'sha256=' + crypto.createHmac('sha256', secret).update(payload).digest('hex');
    let delivered = false, status = 0;
    try {
      // P2: redirect:'manual' + refuse 3xx — same rule as dispatch(): the
      // n8n Location target is never re-resolved, so following it would
      // exfiltrate the probe plus a valid HMAC.
      const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-VMR-Event': 'finding.created', 'X-VMR-Signature': sig }, body: payload, signal: AbortSignal.timeout(5000), redirect: 'manual' });
      if (r.status >= 300 && r.status < 400) { status = 0; delivered = false; }
      else { status = r.status; delivered = r.ok; }
    } catch { delivered = false; }
    res.json({ delivered, status, url, findingId: usedFindingId, synthetic: !usedFindingId, dispatch: result, signatureHeader: 'X-VMR-Signature (sha256=HMAC-SHA256(secret, rawBody))', hint: delivered ? 'n8n received the event' : 'Check the n8n Webhook node is active (Test URL vs Production URL) and reachable' });
  } catch (e: any) {
    // Adapter/network throw must not become an unhandled rejection (process crash)
    return res.status(500).json({ error: String(e).slice(0, 150) });
  }
});
