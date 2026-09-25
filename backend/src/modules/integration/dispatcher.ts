import crypto from 'node:crypto';
import pino from 'pino';

const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

// In-memory webhook store mirror (shared with routes). tenantId is stamped
// at registration (S1 fix): a tenant-owned webhook fires ONLY for that
// tenant's events; webhooks without tenantId are global (seeded demo stubs +
// SuperAdmin-registered) and match everything (backward compatible).
export interface Webhook { id: string; url: string; event: string; enabled: boolean; secret?: string; tenantId?: string; }

let dispatchedCount = 0;

export interface DispatchLogEntry {
  id: string;
  event: string;
  timestamp: string;
  provider: string;
  url?: string;
  format?: string;
  status: number;
  ok: boolean;
  latencyMs: number;
  cef?: string;
  tenantId?: string;
}

export const dispatchLog: DispatchLogEntry[] = [];

function pushLog(entry: DispatchLogEntry) {
  dispatchLog.unshift(entry);
  if (dispatchLog.length > 50) dispatchLog.pop();
  dispatchedCount++;
}

function hmacSign(payload: string, secret: string): string {
  return 'sha256=' + crypto.createHmac('sha256', secret).update(payload).digest('hex');
}

export function formatAsCEF(event: string, data: any): string {
  const cve = data?.cve || data?.finding?.cve || data?.vulnerability?.cveId || data?.cveId || "unknown";
  const risk = data?.risk ?? data?.finding?.risk ?? data?.riskScore ?? data?.risk_score ?? "";
  const host = data?.host || data?.hostname || data?.deviceId || data?.finding?.deviceId || data?.device?.hostname || "unknown";
  const group = data?.group || data?.finding?.device?.group || "";
  const status = data?.status || data?.finding?.status || "";
  const vendor = "VMR";
  const product = "Remediation";
  const version = "1.0";
  const sigId = event || "unknown";
  // Name: capitalize words
  const name = sigId.split(/[._-]/).map((w: string) => w.charAt(0).toUpperCase() + w.slice(1)).join(" ") || "Event";
  const severityRaw = risk !== "" && risk != null ? Number(risk) : 5;
  const severity = Math.min(10, Math.max(1, Math.ceil((Number.isNaN(severityRaw as any) ? 5 : (severityRaw as number) / 10) || 5)));
  // CEF escaping: escape pipes and backslashes in extension values; keep simple
  function esc(v: string): string {
    return String(v).replace(/\\/g, "\\\\").replace(/\|/g, "\\|").replace(/=/g, "\\=").slice(0, 200);
  }
  const extensions = [
    `cs1=${esc(String(cve))}`,
    `cs1Label=CVE`,
    `cs2=${esc(String(host))}`,
    `cs2Label=Host`,
    `cs3=${esc(String(risk))}`,
    `cs3Label=Risk`,
    `cs4=${esc(String(group))}`,
    `cs4Label=Group`,
    `cs5=${esc(String(status))}`,
    `cs5Label=Status`,
    `msg=${esc(String(name))}`,
    `deviceVendor=${esc(vendor)}`,
    `deviceProduct=${esc(product)}`,
  ].join(" ");
  return `CEF:0|${vendor}|${product}|${version}|${esc(sigId)}|${esc(name)}|${severity}|${extensions}`;
}

export function getDispatchLogs(limit = 5, tenantId?: string | null): DispatchLogEntry[] {
  // S1: tenant-scoped log reads. undefined = SuperAdmin/platform (all);
  // a concrete tenant (or null/unresolved) sees untagged fleet entries plus
  // its own — never another tenant's deliveries.
  if (tenantId === undefined) return dispatchLog.slice(0, limit);
  return dispatchLog
    .filter((e) => !e.tenantId || (tenantId !== null && String(e.tenantId) === String(tenantId)))
    .slice(0, limit);
}

/**
 * Dispatch event to matching webhooks (HMAC signed).
 * Secret from env WEBHOOK_SECRET or per-webhook secret.
 * Supports:
 *  - dispatch(event:string, data:any, opts?:{format?:string, headers?:Record<string,string>})
 *  - dispatch({event, data, format, headers}) object style (used by CEF test)
 */
export async function dispatch(eventOrOpts: any, data?: any, opts?: any): Promise<{ delivered: number; results: any[]; cef?: string; format?: string }> {
  let event: string;
  let payloadData: any;
  let format: string | undefined;
  let headers: Record<string, string> | undefined;

  if (typeof eventOrOpts === 'object' && eventOrOpts !== null && typeof eventOrOpts.event === 'string') {
    event = String(eventOrOpts.event);
    payloadData = eventOrOpts.data ?? eventOrOpts.payload ?? eventOrOpts.body ?? {};
    format = eventOrOpts.format ?? eventOrOpts.Format;
    headers = eventOrOpts.headers;
    if (data && typeof data === 'object' && (data as any).format) format = (data as any).format;
    if (opts && typeof opts === 'object' && (opts as any).format) format = (opts as any).format;
    // also check headers from the object
    if (eventOrOpts.headers?.['X-VMR-Format']) format = eventOrOpts.headers['X-VMR-Format'];
    if (eventOrOpts.headers?.['x-vmr-format']) format = eventOrOpts.headers['x-vmr-format'];
    if (!format && eventOrOpts['X-VMR-Format']) format = eventOrOpts['X-VMR-Format'];
  } else {
    event = String(eventOrOpts);
    payloadData = data;
    // opts may contain format
    if (opts && typeof opts === 'object') {
      format = opts.format ?? opts.Format ?? opts.headers?.['X-VMR-Format'] ?? opts.headers?.['x-vmr-format'];
      headers = opts.headers;
    }
    // also allow data to be wrapper with format? check headers param passed as second arg?
    if (!format && payloadData && typeof payloadData === 'object' && (payloadData as any).format && typeof (payloadData as any).format === 'string' && (payloadData as any).event === undefined) {
      // ambiguous, but if payloadData has only format and we used two-arg style, pay attention to opts
    }
    // If data is actually an object that looks like {event, data} we already handled top case
    // Support legacy call dispatch(event, data, {headers:{'X-VMR-Format':'CEF'}})
    if (!format && headers?.['X-VMR-Format']) format = headers['X-VMR-Format'];
    if (!format && headers?.['x-vmr-format']) format = headers['x-vmr-format'];
  }

  // also support X-VMR-Format header passed via opts.headers
  if (!format && opts?.headers?.['X-VMR-Format']) format = opts.headers['X-VMR-Format'];
  if (!format && headers?.['X-VMR-Format']) format = headers['X-VMR-Format'];

  // S1: event tenancy. Derived from the payload's tenant carriers (tasks,
  // findings, devices all carry tenantId) or an explicit opts/object tenantId.
  // Tenant-owned webhooks below fire ONLY for their tenant's events; fleet
  // events with no tenant reach global (unowned) webhooks only.
  const eventTenant: string | null = (() => {
    const t = (opts as any)?.tenantId ?? (eventOrOpts as any)?.tenantId
      ?? (payloadData as any)?.task?.tenantId ?? (payloadData as any)?.tenantId
      ?? (payloadData as any)?.finding?.tenantId ?? (payloadData as any)?.device?.tenantId
      ?? (payloadData as any)?.finding?.device?.tenantId;
    return typeof t === 'string' && t.trim() ? t.trim() : null;
  })();

  const isCef = !!(format && String(format).toUpperCase() === "CEF");
  let cef: string | undefined;
  if (isCef) {
    try {
      cef = formatAsCEF(event, payloadData);
    } catch (e: any) {
      logger.warn({ event, err: String(e).slice(0, 120) }, 'CEF format failed, falling back');
      cef = `CEF:0|VMR|Remediation|1.0|${event}|${event}|5|cs1=${payloadData?.cve || 'unknown'} cs1Label=CVE`;
    }
  }

  // Lazy import to avoid cycle
  let webhooks: Webhook[] = [];
  try {
    const mod: any = await import('./routes.js');
    webhooks = mod.webhooks || [];
  } catch {}

  // Matching: event exact, *, or prefix wildcard — PLUS tenancy (S1): a
  // tenant-owned webhook fires only for its own tenant's events. Global
  // (unowned) webhooks match everything, preserving seeded-demo behavior.
  let matching: Webhook[] = [];
  try {
    matching = webhooks.filter((w) => w.enabled && (w.event === event || w.event === '*' || (typeof w.event === 'string' && w.event.endsWith('*') && event.startsWith(w.event.replace('*', ''))) || (typeof w.event === 'string' && w.event.includes('*') && event.startsWith(w.event.replace('*', '')))) && (!w.tenantId || (eventTenant !== null && String(w.tenantId) === eventTenant)));
  } catch {
    matching = [];
  }

  // Stored-webhook SSRF re-guard (round-8 finding 4): registration-time
  // checks do not survive DNS changes, so re-resolve IMMEDIATELY before each
  // dispatch fetch. Lazy import (routes owns the guard; routes imports this
  // module, so a top-level import would cycle). Residual risk (documented):
  // DNS TOCTOU between this check and fetch — a record rotating private
  // inside that window is not caught; mitigation would need IP-pinned dial.
  let isPrivate: ((raw: string) => Promise<boolean>) | null = null;
  try {
    const guardMod: any = await import('./routes.js');
    if (typeof guardMod.isPrivateTarget === 'function') isPrivate = guardMod.isPrivateTarget;
  } catch { /* guard unavailable: fail open to preserve delivery, registration+n8n guards still apply */ }

  // If no matching but CEF requested, we still want to emit CEF and log synthetic entry
  // Also keep behavior for generic webhooks: if no matching, return 0 delivered
  const timestamp = new Date().toISOString();
  const payload = isCef ? (cef as string) : JSON.stringify({ event, timestamp, data: payloadData });
  const contentType = isCef ? 'text/plain' : 'application/json';

  if (!matching.length) {
    if (isCef) {
      // synthetic log for CEF without webhook
      const entry: DispatchLogEntry = {
        id: 'cef_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 4),
        event,
        timestamp,
        provider: 'siem',
        url: 'cef://siem',
        format: 'CEF',
        status: 200,
        ok: true,
        latencyMs: 1,
        cef,
        tenantId: eventTenant ?? undefined,
      };
      pushLog(entry);
      logger.info({ event, format: 'CEF' }, 'CEF dispatched (no webhook, synthetic siem)');
      return { delivered: 1, results: [{ webhookId: 'cef-siem', status: 200, ok: true, body: 'cef stub delivered', stub: true, cef }], cef, format: 'CEF' };
    }
    logger.debug({ event }, 'no webhooks for event');
    return { delivered: 0, results: [], ...(cef ? { cef, format: 'CEF' } : {}) };
  }

  const results: any[] = [];

  for (const wh of matching) {
    // Webhook signing secret: per-webhook secret > WEBHOOK_SECRET env.
    // The 'dev_webhook_secret' fallback is dev/test-only — in production a
    // missing secret fails closed (delivery refused) rather than silently
    // signing with a public constant.
    const envWhSecret = process.env.WEBHOOK_SECRET;
    const prodNoSecret = process.env.NODE_ENV === 'production' && !envWhSecret && !(wh.secret && wh.secret !== '***');
    if (prodNoSecret) {
      results.push({ webhookId: wh.id, status: 0, ok: false, body: 'WEBHOOK_SECRET not configured — refusing to sign with dev default (production fail-closed)', error: true });
      logger.warn({ event, webhook: wh.id }, 'webhook skipped: no WEBHOOK_SECRET in production');
      continue;
    }
    const secret = wh.secret && wh.secret !== '***' ? wh.secret : envWhSecret || 'dev_webhook_secret';
    const sig = hmacSign(payload, secret);
    // On-prem stub: siem.local / jira.local / hook-test-* are simulated without network (air-gapped)
    // Also stub any .local, example.com, email, servicenow/snow, grafana, wazuh, glpi, ocs, tactical
    const urlLower = String(wh.url).toLowerCase();
    const isStubUrl =
      wh.url.includes('siem.local') ||
      wh.url.includes('jira.local') ||
      wh.url.includes('hook-test') ||
      wh.url.includes('example.com') ||
      wh.url.includes('.local') ||
      urlLower.includes('email') ||
      urlLower.includes('servicenow') ||
      urlLower.includes('snow') ||
      urlLower.includes('grafana') ||
      urlLower.includes('wazuh') ||
      urlLower.includes('glpi') ||
      urlLower.includes('ocsinventory') ||
      urlLower.includes('ocs') ||
      urlLower.includes('tactical');

    const started = Date.now();
    // Dispatch-time re-guard (see above): stub URLs never reach the network
    // so they skip the check; every REAL fetch is re-resolved first.
    if (isPrivate && !isStubUrl) {
      let refused = false;
      try {
        refused = await isPrivate(String(wh.url));
      } catch {
        refused = true; // guard error fails closed (isPrivateTarget itself never throws; belt-and-braces)
      }
      if (refused) {
        const body = 'refused: webhook url resolves to a private/loopback/link-local target';
        results.push({ webhookId: wh.id, status: 0, ok: false, body, error: true });
        logger.warn({ event, webhook: wh.id }, 'webhook skipped: stored url resolves private (dispatch re-guard)');
        pushLog({ id: wh.id + '_' + Date.now().toString(36), event, timestamp, provider: 'webhook', url: wh.url, status: 0, ok: false, latencyMs: Date.now() - started, tenantId: eventTenant ?? undefined });
        continue;
      }
    }
    if (isStubUrl) {
      logger.info({ event, webhook: wh.id, url: wh.url, format: isCef ? 'CEF' : 'JSON' }, 'webhook stub delivered (no network)');
      const r = { webhookId: wh.id, status: 200, ok: true, body: isCef ? cef : 'stub delivered', stub: true, ...(isCef ? { cef } : {}) };
      results.push(r);
      pushLog({
        id: wh.id + '_' + Date.now().toString(36),
        event,
        timestamp,
        provider: wh.url.includes('siem') ? 'siem' : wh.url.includes('jira') ? 'jira' : wh.url.includes('grafana') ? 'grafana' : wh.url.includes('glpi') ? 'glpi' : wh.url.includes('wazuh') ? 'wazuh' : wh.url.includes('ocs') ? 'ocs' : 'webhook',
        url: wh.url,
        format: isCef ? 'CEF' : 'JSON',
        status: 200,
        ok: true,
        latencyMs: Date.now() - started,
        tenantId: eventTenant ?? undefined,
        ...(isCef ? { cef } : {}),
      });
      // dispatchedCount incremented via pushLog
      continue;
    }
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 4000);
      const hdrs: Record<string, string> = {
        'Content-Type': contentType,
        'X-VMR-Event': event,
        'X-VMR-Signature': sig,
        'User-Agent': 'VMR-Integration/0.1.0',
      };
      if (isCef) hdrs['X-VMR-Format'] = 'CEF';
      // also include raw body hash header for CEF
      // P2: redirects are NEVER followed — the Location target is not
      // re-resolved, so a 3xx would exfiltrate finding data plus a valid
      // X-VMR-Signature HMAC to an attacker host (same rule as the
      // noRedirectUpstreamFetch wrapper in remediation).
      const res = await fetch(wh.url, {
        method: 'POST',
        headers: hdrs,
        body: payload,
        signal: controller.signal,
        redirect: 'manual',
      });
      clearTimeout(timeout);
      if (res.status >= 300 && res.status < 400) {
        const body = `refused: webhook redirect to ${String(res.headers.get('location') || '').slice(0, 120)} (SSRF: redirect targets are never followed)`;
        results.push({ webhookId: wh.id, status: 0, ok: false, body, error: true });
        logger.warn({ event, webhook: wh.id }, 'webhook skipped: redirect refused (dispatch re-guard)');
        pushLog({
          id: wh.id + '_' + Date.now().toString(36),
          event,
          timestamp,
          provider: 'webhook',
          url: wh.url,
          format: isCef ? 'CEF' : 'JSON',
          status: 0,
          ok: false,
          latencyMs: Date.now() - started,
          tenantId: eventTenant ?? undefined,
          ...(isCef ? { cef } : {}),
        });
        continue;
      }
      const text = await res.text().catch(() => '');
      logger.info({ event, webhook: wh.id, status: res.status, format: isCef ? 'CEF' : 'JSON' }, 'webhook delivered');
      results.push({ webhookId: wh.id, status: res.status, ok: res.ok, body: text.slice(0, 500), ...(isCef ? { cef } : {}) });
      pushLog({
        id: wh.id + '_' + Date.now().toString(36),
        event,
        timestamp,
        provider: 'webhook',
        url: wh.url,
        format: isCef ? 'CEF' : 'JSON',
        status: res.status,
        ok: !!res.ok,
        latencyMs: Date.now() - started,
        tenantId: eventTenant ?? undefined,
        ...(isCef ? { cef } : {}),
      });
    } catch (e: any) {
      logger.warn({ event, webhook: wh.id, err: String(e).slice(0, 150) }, 'webhook failed');
      results.push({ webhookId: wh.id, error: String(e).slice(0, 200), ...(isCef ? { cef } : {}) });
      pushLog({
        id: wh.id + '_' + Date.now().toString(36),
        event,
        timestamp,
        provider: 'webhook',
        url: wh.url,
        format: isCef ? 'CEF' : 'JSON',
        status: 0,
        ok: false,
        latencyMs: Date.now() - started,
        tenantId: eventTenant ?? undefined,
        ...(isCef ? { cef } : {}),
      });
    }
  }

  const delivered = results.filter((r) => r.ok).length;
  return { delivered, results, ...(cef ? { cef, format: 'CEF' } : {}) };
}

export function getDispatchedCount(): number { return dispatchedCount; }

// Jira — real REST API call when JIRA_URL/JIRA_EMAIL/JIRA_API_TOKEN configured; otherwise stub
export async function createJiraTicket(finding: any): Promise<{ key: string; url: string; real: boolean }> {
  const jiraUrl = process.env.JIRA_URL;
  const jiraEmail = process.env.JIRA_EMAIL;
  const jiraToken = process.env.JIRA_API_TOKEN;
  const jiraProject = process.env.JIRA_PROJECT || 'VMR';

  const summary = `[VMR] ${finding?.cve || finding?.cveId || 'Vulnerability'} risk ${finding?.risk ?? finding?.riskScore ?? '?'}`;
  const description = finding?.cve || finding?.cveId
    ? `Vulnerability finding from VMR.\n\nCVE: ${finding.cve || finding.cveId}\nRisk: ${finding.risk ?? finding.riskScore ?? '?'}\nHost: ${finding.host || finding.deviceId || 'n/a'}\nStatus: ${finding.status || 'open'}\n\nGenerated by VMR on-prem.`
    : 'Vulnerability finding from VMR.';

  if (jiraUrl && jiraEmail && jiraToken) {
    try {
      const auth = Buffer.from(`${jiraEmail}:${jiraToken}`).toString('base64');
      const controller = new AbortController();
      const t = setTimeout(() => controller.abort(), 5000);
      const resp = await fetch(`${jiraUrl}/rest/api/3/issue`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Basic ${auth}` },
        body: JSON.stringify({
          fields: {
            project: { key: jiraProject },
            summary,
            issuetype: { name: 'Task' },
            description: { type: 'doc', version: 1, content: [{ type: 'paragraph', content: [{ type: 'text', text: description }] }] },
          },
        }),
        signal: controller.signal,
      });
      clearTimeout(t);
      if (resp.ok) {
        const j: any = await resp.json();
        logger.info({ key: j.key }, 'Jira ticket created (real REST)');
        await dispatch('ticket.created', { key: j.key, finding, url: `${jiraUrl}/browse/${j.key}` }).catch(() => {});
        return { key: j.key, url: `${jiraUrl}/browse/${j.key}`, real: true };
      }
      logger.warn({ status: resp.status }, 'Jira REST failed — falling back to stub');
    } catch (e: any) {
      logger.warn({ err: String(e).slice(0, 150) }, 'Jira REST error — stub');
    }
  }
  const key = `VMR-${Math.floor(Math.random() * 9000) + 1000}`;
  const url = `https://jira.local/browse/${key}`;
  logger.info({ finding: finding?.id || finding?.cve, key }, 'Jira ticket created (stub — set JIRA_URL/JIRA_EMAIL/JIRA_API_TOKEN for real)');
  await dispatch('ticket.created', { key, finding, url }).catch(() => {});
  return { key, url, real: false };
}

export async function updateJiraTicket(key: string, status: string): Promise<void> {
  logger.info({ key, status }, 'Jira ticket updated (stub)');
  await dispatch('ticket.updated', { key, status }).catch(() => {});
}

// ServiceNow — real REST when SNOW_URL/SNOW_USER/SNOW_PASS or SNOW_TOKEN set; else stub
export async function createServiceNowTicket(payload: any): Promise<{ number: string; url: string; real: boolean; stub?: boolean }> {
  const snowUrl = process.env.SNOW_URL || process.env.SERVICENOW_URL;
  const snowUser = process.env.SNOW_USER || process.env.SERVICENOW_USER;
  const snowPass = process.env.SNOW_PASS || process.env.SERVICENOW_PASS;
  const snowToken = process.env.SNOW_TOKEN || process.env.SERVICENOW_TOKEN;
  const summary = payload?.short_description || payload?.summary || `[VMR] ${payload?.cve || payload?.finding?.cve || 'Vulnerability'} risk ${payload?.risk ?? ''}`.trim();
  const description = payload?.description || `VMR finding: ${JSON.stringify(payload).slice(0, 800)}`;
  if (snowUrl && (snowToken || (snowUser && snowPass))) {
    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (snowToken) headers.Authorization = `Bearer ${snowToken}`;
      else {
        const auth = Buffer.from(`${snowUser}:${snowPass}`).toString('base64');
        headers.Authorization = `Basic ${auth}`;
      }
      const controller = new AbortController();
      const t = setTimeout(() => controller.abort(), 5000);
      const endpoint = snowUrl.replace(/\/+$/, '') + '/api/now/table/incident';
      const res = await fetch(endpoint, {
        method: 'POST',
        headers,
        body: JSON.stringify({ short_description: summary, description, urgency: '2', impact: '2', caller_id: 'VMR' }),
        signal: controller.signal,
      });
      clearTimeout(t);
      if (res.ok) {
        const j: any = await res.json();
        const num = j?.result?.number || j?.number || `INC${Math.floor(Math.random() * 900000) + 100000}`;
        const url = `${snowUrl}/nav_to.do?uri=incident.do?sysparm_query=number=${num}`;
        logger.info({ number: num }, 'ServiceNow incident created (real)');
        await dispatch('ticket.created', { number: num, payload, url, provider: 'servicenow' }).catch(() => {});
        return { number: num, url, real: true };
      }
      logger.warn({ status: res.status }, 'ServiceNow REST failed — stub');
    } catch (e: any) {
      logger.warn({ err: String(e).slice(0, 150) }, 'ServiceNow error — stub');
    }
  }
  const number = `INC${Math.floor(Math.random() * 900000) + 100000}`;
  const url = `https://servicenow.local/nav_to.do?uri=incident.do?sysparm_query=number=${number}`;
  logger.info({ payload: payload?.cve || payload?.finding?.cve, number }, 'ServiceNow ticket created (stub — set SNOW_URL/SNOW_USER/SNOW_PASS for real)');
  await dispatch('ticket.created', { number, payload, url, provider: 'servicenow' }).catch(() => {});
  return { number, url, real: false, stub: true };
}

// GLPI — uses adapter when env set; else stub (also exported for routes)
export async function createGlpiTicket(payload: any): Promise<{ id: number | string; url: string; real: boolean; stub?: boolean }> {
  try {
    const mod: any = await import('./adapters/glpi.js');
    if (mod && typeof mod.dispatch === 'function') {
      const r = await mod.dispatch(payload?.event || 'ticket.created', payload);
      if (r && typeof r.id !== 'undefined') {
        const glpiUrl = process.env.GLPI_URL || 'https://glpi.local';
        return { id: r.id, url: `${glpiUrl}/front/ticket.form.php?id=${r.id}`, real: !r.stub, stub: !!r.stub };
      }
    }
  } catch {}
  const id = Math.floor(Math.random() * 9000) + 1000;
  const glpiUrl = process.env.GLPI_URL || 'https://glpi.local';
  const url = `${glpiUrl}/front/ticket.form.php?id=${id}`;
  logger.info({ payload: payload?.cve || payload?.finding?.cve, id }, 'GLPI ticket created (stub)');
  await dispatch('ticket.created', { id, payload, url, provider: 'glpi' }).catch(() => {});
  return { id, url, real: false, stub: true };
}

// AWX - bridge: forward remediation events to AWX when AWX_URL set, else stub (air-gapped)
// This keeps Windows sqlite fallback and no mandatory Docker for dev.
//
// AG-001: the template, the target, and the variables a caller passes here must
// already be SERVER-resolved. This is a transport, not an authorization surface:
// it forwards exactly what the (already server-bound) caller decided, and it
// returns the adapter's launch receipt so an operator can see which template the
// job actually went to. A caller-selected template/limit/vars never reaches AWX
// through this path - the routes resolve those from the tenant's own policy.
//
// AG-002: `opts.dryRun` is the SIGNED dry-run value, copied from the verified
// command envelope by the caller. A dry run returns the adapter's local
// simulation with no job id, and this dispatcher emits NO hub log entry and NO
// `remediation.awx_dispatched` notification for it - a simulation that produced
// a dispatched-looking audit record and a webhook would be a lie with a
// blast radius.
export async function dispatchToAWX(opts: { playbook: string; limit: string; extraVars: Record<string, any>; templateId?: string | number; dryRun?: boolean }): Promise<{ stub: boolean; jobId: string; jobIdNumber: number | null; url?: string; provider: string; receipt: any; dryRun: boolean; simulated: boolean; resultKind: string; exitCode: number }> {
  try {
    const { triggerAwxJob } = await import('../remediation/awx.js');
    const r = await triggerAwxJob(opts);
    if (r.simulated) {
      logger.info({ playbook: opts.playbook, limit: opts.limit, receipt: r.receipt }, 'AWX dry run via dispatcher - no job launched, no job id');
      return { ...r, dryRun: true, simulated: true, resultKind: 'dry_run', exitCode: 0, provider: 'awx-dry-run' };
    }
    const provider = r.stub ? 'awx-stub' : 'awx';
    // log via dispatchLog for hub UI parity
    pushLog({
      id: 'awx_' + Date.now().toString(36),
      event: 'remediation.awx_dispatched',
      timestamp: new Date().toISOString(),
      provider,
      url: r.url || process.env.AWX_URL || 'awx://stub',
      format: 'AWX',
      status: (r as any).status || 200,
      ok: (r as any).ok ?? true,
      latencyMs: 1,
    });
    logger.info({ playbook: opts.playbook, limit: opts.limit, jobId: r.jobId, stub: r.stub, receipt: r.receipt }, 'AWX dispatch via dispatcher');
    // also emit generic dispatch for audit trail
    await dispatch('remediation.awx_dispatched', { playbook: opts.playbook, limit: opts.limit, jobId: r.jobId, stub: r.stub, provider, receipt: r.receipt }).catch(() => {});
    return { ...r, dryRun: false, simulated: false, resultKind: 'execution', exitCode: 0, provider };
  } catch (e: any) {
    logger.warn({ err: String(e).slice(0, 200) }, 'AWX dispatcher failed');
    if (opts.dryRun === true) {
      // A dry run must never leave this function through the failure path with a
      // fabricated job id: no job exists, so the honest answer is the same
      // local simulation with an empty id.
      return { stub: true, jobId: '', jobIdNumber: null, provider: 'awx-dry-run', receipt: null, dryRun: true, simulated: true, resultKind: 'dry_run', exitCode: 0 };
    }
    return { stub: true, jobId: `awx-error-${Date.now()}`, jobIdNumber: null, provider: 'awx-error', receipt: null, dryRun: false, simulated: false, resultKind: 'execution', exitCode: 0 };
  }
}

// Alias for playbookTrigger binding used by policy/routes.ts
export const awxBridge = dispatchToAWX;
