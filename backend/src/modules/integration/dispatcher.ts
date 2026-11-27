import crypto from 'node:crypto';
import pino from 'pino';
import {
  PublicDestinationError,
  requestPinnedPublicUrl,
  type PinnedRequestInit,
} from '../../lib/public-destination.js';
import { readIntegrationConfig } from '../../lib/integration-credentials.js';

const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

// In-memory webhook store mirror (shared with routes). Ownership is a STATED
// claim, never an absence:
//
//   tenantId  - fires ONLY for that tenant's events
//   global     - explicitly platform-wide (seeded demo stubs, or a SuperAdmin
//                that asked for it with `global: true`). Reserved for rows that
//                DECLARED it.
//
// P1 Task 5: the pre-fix matcher read `!w.tenantId` as global, so any
// registration path that failed to stamp ownership silently produced a
// platform-wide matcher that received every tenant's findings. A row with
// neither `tenantId` nor `global` is now INVALID and matches nothing.
export interface Webhook { id: string; url: string; event: string; enabled: boolean; secret?: string; tenantId?: string; global?: boolean; }

/** Does this webhook claim the event's tenant? `false` = never, by design. */
function webhookOwnsEvent(w: Webhook, eventTenant: string | null): boolean {
  if (w.global === true) return true;
  const owner = w.tenantId === undefined || w.tenantId === null ? '' : String(w.tenantId).trim();
  if (!owner) return false; // absent ownership is invalid, not global
  return eventTenant !== null && owner === eventTenant;
}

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
  // tenant-owned webhook fires only for its own tenant's events. `global: true`
  // rows match everything (seeded demo behavior), and a row with NO ownership
  // at all matches NOTHING (P1 Task 5: absence is not a global grant).
  let matching: Webhook[] = [];
  try {
    matching = webhooks.filter((w) => w.enabled && (w.event === event || w.event === '*' || (typeof w.event === 'string' && w.event.endsWith('*') && event.startsWith(w.event.replace('*', ''))) || (typeof w.event === 'string' && w.event.includes('*') && event.startsWith(w.event.replace('*', '')))) && webhookOwnsEvent(w, eventTenant));
  } catch {
    matching = [];
  }

  // SSRF guard (BE-004): there is deliberately no separate "re-resolve, then
  // fetch by name" step here any more. Registration-time checks do not survive
  // DNS changes, so the guard is the dial itself - see the pinned request in
  // the delivery loop below. Stub URLs never reach the network and skip it.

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

  // F-14: the signing secret can live in the encrypted vault; the environment is
  // the deployment fallback. Read it once per fan-out, not once per webhook.
  const configuredWhSecret = (await readIntegrationConfig('webhook')).secret;

  for (const wh of matching) {
    // Webhook signing secret: per-webhook secret > configured WEBHOOK_SECRET.
    // The 'dev_webhook_secret' fallback is dev/test-only — in production a
    // missing secret fails closed (delivery refused) rather than silently
    // signing with a public constant.
    const prodNoSecret = process.env.NODE_ENV === 'production' && !configuredWhSecret && !(wh.secret && wh.secret !== '***');
    if (prodNoSecret) {
      results.push({ webhookId: wh.id, status: 0, ok: false, body: 'WEBHOOK_SECRET not configured — refusing to sign with dev default (production fail-closed)', error: true });
      logger.warn({ event, webhook: wh.id }, 'webhook skipped: no WEBHOOK_SECRET in production');
      continue;
    }
    const secret = wh.secret && wh.secret !== '***' ? wh.secret : configuredWhSecret || 'dev_webhook_secret';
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
      // Pinned outbound delivery (BE-004). One resolve, refuse any non-public
      // answer, connect to the pinned address with the caller's Host/SNI, and
      // never follow a redirect - the Location target is not re-resolved, so
      // following it would exfiltrate finding data plus a valid
      // X-VMR-Signature HMAC to an attacker host.
      const res = await requestPinnedPublicUrl(wh.url, {
        method: 'POST',
        headers: hdrs,
        body: payload,
        signal: controller.signal,
      } as PinnedRequestInit);
      clearTimeout(timeout);
      if (res.status >= 300 && res.status < 400) {
        const body = `refused: webhook redirect to ${String(res.headers.get('location') || '').slice(0, 120)} (SSRF: redirect targets are never followed)`;
        results.push({ webhookId: wh.id, status: 0, ok: false, body, error: true });
        logger.warn({ event, webhook: wh.id }, 'webhook skipped: redirect refused (pinned dial never follows a Location)');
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
      // A refusal is not a delivery failure of the same kind as a timeout: say
      // so, with the stable code, so an operator can tell "VMR would not make
      // this request" from "the endpoint is down".
      const refused = e instanceof PublicDestinationError;
      logger.warn({ event, webhook: wh.id, err: String(e).slice(0, 150), code: (e as any)?.code }, 'webhook failed');
      results.push({
        webhookId: wh.id,
        error: String(e).slice(0, 200),
        ...(refused ? { status: 0, ok: false, body: `refused: ${e.message}`, code: (e as any).code } : {}),
        ...(isCef ? { cef } : {}),
      });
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

// Jira — real REST API call when JIRA_URL/JIRA_EMAIL/JIRA_API_TOKEN configured.
//
// BE-047 — WHAT THIS FUNCTION FABRICATED, AND WHY THAT WAS WORSE THAN A WRONG
// RESPONSE BODY
//
// The pre-fix body minted `VMR-${1000..9999}` and a `https://jira.local/browse/
// VMR-xxxx` URL whenever Jira was unconfigured OR its REST call failed, returned
// them as `{ key, url, real: false }`, and — the part that escaped the process —
// fired `dispatch('ticket.created', { key, finding, url })`. That event goes to
// every enabled `ticket.created` / `*` webhook, HMAC-signed, so a real downstream
// consumer was told "Jira ticket VMR-9491 created" for a ticket that does not
// exist. BE-045 stopped the RESPONSE from presenting the minted key; the
// NOTIFICATION was still going out, and still is the defect this closes.
//
// It also minted a key when Jira answered 2xx with a body carrying no `key`:
// `if (resp.ok)` trusted the status alone, so a proxy's 200 `{error: ...}` became
// a confident ticket. And it answered `real: false` identically for "Jira is not
// configured" and "Jira refused your token", which are different operator
// actions — the route above this function turned that single boolean into
// `not-configured`, so an operator with an expired API token was told to go and
// configure a Jira they had already configured.
//
// WHAT "DID ANYTHING ARRIVE" MEANS HERE
//
// A ticket exists if and only if JIRA ITSELF issued a key. A confirmed 2xx is
// necessary and not sufficient: a success status with no `key` in the body is
// the same "error in a success envelope" shape BE-045 named
// `error-shaped-response`, and it is that reason, not a new one. So this
// function reports a `provider-receipt` fact bag and never an id of its own.
export interface TicketCreationFact {
  /** `true` ONLY when JIRA issued the key. Never a minted value. */
  real: boolean;
  /** The key JIRA issued. `null` on every other arm — there is no other key. */
  key: string | null;
  /** A URL built from the upstream key. `null` when no key exists. */
  url: string | null;
  /** The provider's own identifier when it issued one (Jira id, ServiceNow sys_id). */
  externalId?: string | null;
  /**
   * The fact bag `provider-receipt.classifyProviderDelivery` judges. It is
   * produced by this function, not by the caller, so a caller that forgets to
   * classify still cannot read `real: true` over a refusal.
   */
  fact: {
    delivered: boolean;
    status: number | null;
    stub?: boolean;
    notConfigured?: boolean;
    bodyOk?: boolean;
    id?: string;
    error?: string;
    provider: string;
  };
}

export async function createJiraTicket(finding: any): Promise<TicketCreationFact> {
  const cfg = await readIntegrationConfig('jira');
  const jiraUrl = (cfg.url || '').trim();
  const jiraEmail = (cfg.email || '').trim();
  const jiraToken = (cfg.apiToken || '').trim();
  const jiraProject = cfg.project || 'VMR';
  const provider = 'jira';

  const summary = `[VMR] ${finding?.cve || finding?.cveId || 'Vulnerability'} risk ${finding?.risk ?? finding?.riskScore ?? '?'}`;
  const description = finding?.cve || finding?.cveId
    ? `Vulnerability finding from VMR.\n\nCVE: ${finding.cve || finding.cveId}\nRisk: ${finding.risk ?? finding.riskScore ?? '?'}\nHost: ${finding.host || finding.deviceId || 'n/a'}\nStatus: ${finding.status || 'open'}\n\nGenerated by VMR on-prem.`
    : 'Vulnerability finding from VMR.';

  // 1. The call was NEVER MADE. The most distinct fact here, and the one the old
  //    code could not express: it answered with a minted key and a `jira.local`
  //    URL, so "we did not try" was reported as "here is your ticket".
  if (!(jiraUrl && jiraEmail && jiraToken)) {
    logger.info({ finding: finding?.id || finding?.cve }, 'Jira not configured - no request made, no ticket created, no ticket.created notification');
    return { real: false, key: null, url: null, fact: { delivered: false, status: null, stub: true, notConfigured: true, provider } };
  }

  let bodyOk: boolean | undefined;
  let detail: string | undefined;
  // Declared OUTSIDE the try so the catch arm can clear the abort timer on the
  // same path the success arm does. A timer that outlives its request holds the
  // event loop open and later aborts a controller nobody is awaiting.
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const auth = Buffer.from(`${jiraEmail}:${jiraToken}`).toString('base64');
    const controller = new AbortController();
    timer = setTimeout(() => controller.abort(), 5000);
    // Pinned outbound (BE-004): the configured JIRA_URL gets the same
    // validated-public dial as a caller-registered webhook, so an operator
    // typo cannot aim the Basic-authenticated request at loopback or
    // metadata. Redirects are not followed.
    const resp = await requestPinnedPublicUrl(`${jiraUrl}/rest/api/3/issue`, {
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
    } as PinnedRequestInit);
    clearTimeout(timer);
    const raw = await resp.text().catch(() => '');
    let j: any = null;
    try { j = raw ? JSON.parse(raw) : null; } catch { j = null; }
    // A success status whose body says it failed is an error in a success
    // envelope, not a ticket.
    bodyOk = typeof j?.ok === 'boolean' ? j.ok : undefined;
    const key = typeof j?.key === 'string' && j.key.trim() ? j.key.trim() : null;
    const httpOk = resp.status >= 200 && resp.status < 300;
    if (httpOk && bodyOk !== false && key) {
      const url = `${jiraUrl}/browse/${key}`;
      logger.info({ key, status: resp.status }, 'Jira ticket created (real REST)');
      // The ONE arm that may announce a ticket, and it announces the key Jira
      // issued.
      await dispatch('ticket.created', { key, finding, url, provider }).catch(() => {});
      return {
        real: true,
        key,
        url,
        externalId: j?.id == null ? null : String(j.id),
        fact: { delivered: true, status: resp.status, ...(bodyOk === undefined ? {} : { bodyOk }), id: key, provider },
      };
    }
    // 2xx with no key: Jira did not issue a ticket, whatever the status said.
    const why = bodyOk === false
      ? `Jira answered ${resp.status} with ok:false`
      : httpOk
        ? `Jira answered ${resp.status} with no issue key in the body`
        : `Jira answered ${resp.status}`;
    detail = raw ? `${why}: ${raw.slice(0, 160)}` : why;
    logger.warn({ status: resp.status, hasKey: !!key, bodyOk }, detail);
    return { real: false, key: null, url: null, fact: { delivered: false, status: resp.status, ...(bodyOk === undefined ? {} : { bodyOk }), error: detail, provider } };
  } catch (e: any) {
    // A request went out and never came back. Distinct from a refusal: this one
    // is retryable, and it is NOT "Jira is not configured".
    clearTimeout(timer);
    detail = String(e?.name === 'AbortError' ? 'timeout' : e).slice(0, 200);
    logger.warn({ err: detail }, 'Jira REST unreachable - no ticket created, no ticket.created notification');
    return { real: false, key: null, url: null, fact: { delivered: false, status: null, error: detail, provider } };
  }
}


export async function updateJiraTicket(key: string, status: string): Promise<void> {
  logger.info({ key, status }, 'Jira ticket updated (stub)');
  await dispatch('ticket.updated', { key, status }).catch(() => {});
}

// ServiceNow — real REST when SNOW_URL/SNOW_USER/SNOW_PASS or SNOW_TOKEN set.
//
// BE-047 — the worst of the four, because its REAL arm also fabricated.
//
//   `j?.result?.number || j?.number || 'INC${random}'` ran INSIDE the `res.ok`
//   branch, so a 2xx whose body carried no incident number produced a locally
//   minted `INC#########`, a URL pointing at that non-existent incident, a
//   `ticket.created` notification carrying it — and `real: true`. `real: true`
//   was therefore NOT proof of anything: the one field a caller would trust to
//   mean "a ticket exists" was set by a `??` on a body field that was allowed to
//   be absent. That is `no-job-receipt` with a ticket number instead of a job
//   id, and it was reachable with ServiceNow correctly configured and answering.
//
// WHAT "DID ANYTHING ARRIVE" MEANS HERE
//
// An incident exists if and only if ServiceNow issued its NUMBER. A 2xx with no
// number is the same "error in a success envelope" shape as everywhere else in
// this campaign, so it is reported as `error-shaped-response` through the shared
// receipt — no new reason, no second table.
export async function createServiceNowTicket(payload: any): Promise<TicketCreationFact> {
  const cfg = await readIntegrationConfig('servicenow');
  const snowUrl = (cfg.url || '').trim().replace(/\/+$/, '');
  const snowUser = cfg.user;
  const snowPass = cfg.pass;
  const snowToken = cfg.token;
  const provider = 'servicenow';
  const summary = payload?.short_description || payload?.summary || `[VMR] ${payload?.cve || payload?.finding?.cve || 'Vulnerability'} risk ${payload?.risk ?? ''}`.trim();
  const description = payload?.description || `VMR finding: ${JSON.stringify(payload).slice(0, 800)}`;

  // 1. The call was NEVER MADE. The old code reported this as a created
  //    incident with a random `INC#########`.
  if (!(snowUrl && (snowToken || (snowUser && snowPass)))) {
    logger.info({ payload: payload?.cve || payload?.finding?.cve }, 'ServiceNow not configured - no request made, no incident created, no ticket.created notification');
    return { real: false, key: null, url: null, fact: { delivered: false, status: null, stub: true, notConfigured: true, provider } };
  }

  let bodyOk: boolean | undefined;
  let detail: string | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (snowToken) headers.Authorization = `Bearer ${snowToken}`;
    else {
      const auth = Buffer.from(`${snowUser}:${snowPass}`).toString('base64');
      headers.Authorization = `Basic ${auth}`;
    }
    const controller = new AbortController();
    timer = setTimeout(() => controller.abort(), 5000);
    const endpoint = snowUrl + '/api/now/table/incident';
    // Pinned outbound (BE-004): same validated-public dial as every other
    // integration egress, carrying the configured ServiceNow credentials.
    const res = await requestPinnedPublicUrl(endpoint, {
      method: 'POST',
      headers,
      body: JSON.stringify({ short_description: summary, description, urgency: '2', impact: '2', caller_id: 'VMR' }),
      signal: controller.signal,
    } as PinnedRequestInit);
    clearTimeout(timer);
    const raw = await res.text().catch(() => '');
    let j: any = null;
    try { j = raw ? JSON.parse(raw) : null; } catch { j = null; }
    bodyOk = typeof j?.ok === 'boolean' ? j.ok : undefined;
    const number = typeof j?.result?.number === 'string' && j.result.number.trim()
      ? j.result.number.trim()
      : typeof j?.number === 'string' && j.number.trim()
        ? j.number.trim()
        : null;
    const httpOk = res.status >= 200 && res.status < 300;
    if (httpOk && bodyOk !== false && number) {
      const url = `${snowUrl}/nav_to.do?uri=incident.do?sysparm_query=number=${number}`;
      logger.info({ number, status: res.status }, 'ServiceNow incident created (real)');
      await dispatch('ticket.created', { number, payload, url, provider }).catch(() => {});
      return {
        real: true,
        key: number,
        url,
        externalId: typeof j?.result?.sys_id === 'string' ? j.result.sys_id : null,
        fact: { delivered: true, status: res.status, ...(bodyOk === undefined ? {} : { bodyOk }), id: number, provider },
      };
    }
    // A 2xx with no number: ServiceNow did not create an incident we can point
    // at, so this is NOT a ticket however the status reads.
    const why = bodyOk === false
      ? `ServiceNow answered ${res.status} with ok:false`
      : httpOk
        ? `ServiceNow answered ${res.status} with no incident number in the body`
        : `ServiceNow answered ${res.status}`;
    detail = raw ? `${why}: ${raw.slice(0, 160)}` : why;
    logger.warn({ status: res.status, hasNumber: !!number, bodyOk }, detail);
    return { real: false, key: null, url: null, fact: { delivered: false, status: res.status, ...(bodyOk === undefined ? {} : { bodyOk }), error: detail, provider } };
  } catch (e: any) {
    clearTimeout(timer);
    detail = String(e?.name === 'AbortError' ? 'timeout' : e).slice(0, 200);
    logger.warn({ err: detail }, 'ServiceNow unreachable - no incident created, no ticket.created notification');
    return { real: false, key: null, url: null, fact: { delivered: false, status: null, error: detail, provider } };
  }
}

// GLPI — uses adapter when env set; else stub (also exported for routes)
export async function createGlpiTicket(payload: any): Promise<{ id: number | string; url: string; real: boolean; stub?: boolean }> {
  const cfg = await readIntegrationConfig('glpi');
  try {
    const mod: any = await import('./adapters/glpi.js');
    if (mod && typeof mod.dispatch === 'function') {
      const r = await mod.dispatch(payload?.event || 'ticket.created', payload);
      if (r && typeof r.id !== 'undefined') {
        const glpiUrl = cfg.url || 'https://glpi.local';
        return { id: r.id, url: `${glpiUrl}/front/ticket.form.php?id=${r.id}`, real: !r.stub, stub: !!r.stub };
      }
    }
  } catch {}
  const id = Math.floor(Math.random() * 9000) + 1000;
  const glpiUrl = cfg.url || 'https://glpi.local';
  const url = `${glpiUrl}/front/ticket.form.php?id=${id}`;
  logger.info({ payload: payload?.cve || payload?.finding?.cve, id }, 'GLPI ticket created (stub)');
  await dispatch('ticket.created', { id, payload, url, provider: 'glpi' }).catch(() => {});
  return { id, url, real: false, stub: true };
}

// BE-047 — the second AWX launch path is GONE. It used to live here, as
// `dispatchToAWX` plus an `awxBridge` alias, and it carried the identical
// defect BE-045 closed on the routes: on a not-configured or unreachable launch
// it wrote a hub log row, fired a `remediation.awx_dispatched` event, and
// returned a `jobId` of `awx-error-<timestamp>` for a job that does not exist.
// Its return type made the fabrication MANDATORY — `jobId: string`, not
// `string | null` — so every non-launch arm was forced to invent one, and
// `ok: (r as any).ok ?? true` defaulted a missing verdict to success.
//
// WHY DELETION AND NOT A FIX (the ledger row recommended deciding at the moment
// a caller appears; this is that moment)
//
//   - It had no caller. Zero production references in the repository, and the
//     `awxBridge` alias existed to serve a `policy/routes.ts` binding that
//     `policy/routes.ts` does not have. It was written FOR a caller that was
//     never written.
//   - It was not a public contract. No route, no CLI command, no documented
//     flag, no ADR. The only prose that named it (`lib/playbooks.ts`) described
//     it as the execution path, which stopped being true at BE-045, and has
//     been corrected there.
//   - There is exactly ONE launch path and it is classified: `remediation/awx.ts`
//     `triggerAwxJob`, whose every result is judged by
//     `remediation/awx-receipt.ts` `classifyAwxLaunch` on all three doors
//     (`POST /remediations/:id/dispatch`, `POST /policies/:id/trigger`,
//     `POST /integrations/awx/dispatch`). A second, unclassified copy of that
//     answer is not redundancy; it is the reason a future caller would have
//     inherited the lie. Deleting it also STRENGTHENS the AG-002 property
//     `remediation/dry-run-contract.test.ts` locks — "the signed dry run
//     survives every hop" — because there is now only one hop to survive.
//   - The alternative was rejected on the ledger's own terms: routing it
//     through `classifyAwxLaunch` produces a function whose only exerciser
//     would be a test, i.e. a test of the test.
//
// A new launch must be added to `awx.ts` and classified, not restored here.
