import { Router } from 'express';
import crypto from 'node:crypto';
import { dispatch, createJiraTicket, createServiceNowTicket, getDispatchLogs } from './dispatcher.js';
import { isPrivateTarget, requestPinnedPublicUrl } from '../../lib/public-destination.js';
import { prisma } from '../../lib/prisma.js';
import { withDb, withDurableWrite } from '../../lib/db.js';
import { resolveTenantScope, unresolvedScopeResponse } from '../../lib/tenant.js';
import { asyncHandler } from '../../middleware/async-handler.js';
import { warn, VmrError } from '../../lib/errors.js';
import { readIntegrationConfig } from '../../lib/integration-credentials.js';
import {
  applyInboundTicket,
  createTicketLink,
  getTicketLink,
  listTicketLinks,
  normalizeInboundTicket,
  requireTicketProvider,
  TicketLinkError,
  verifyTicketSignature,
} from './ticketing-links.js';
import { closeTicket, commentTicket, type TicketActionResult } from './ticketing-actions.js';
export const integrationRouter = Router();

/**
 * BE-025: an adapter's exception text is LOGGED, not returned.
 *
 * Six route catches here answered `detail: String(e).slice(0, N)`, which put
 * whatever the adapter happened to say - an upstream hostname and port on a
 * network failure, Prisma's SQL and the model's column names on a query
 * failure, an absolute Windows path on a filesystem failure - into an
 * authenticated operator's browser, and from there into support bundles. The
 * central `toErrorBody()` already collapses an unknown throw to
 * `INTERNAL`/`Internal error`; these local catches bypassed it entirely.
 *
 * What replaces it is the recommended shape: the message stays generic and
 * bounded, the full exception is logged server-side, and the response carries
 * a short `trace` id so an operator can quote one token that ties their
 * screenshot to the log line. The id is per-throw, so two concurrent failures
 * never share one — an absence nobody can correlate is the same defect one
 * level down.
 */
function internalTrace(tag: string, e: unknown): { trace: string } {
  const trace = crypto.randomBytes(4).toString('hex');
  warn(`${tag} trace=${trace}`, e, 600);
  return { trace };
}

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

// H3 SSRF guard (BE-004): reject private/loopback/link-local/unique-local/
// reserved/metadata targets BEFORE any outbound request. The implementation is
// lib/public-destination.ts - ONE classifier and ONE pinned dialer for every
// integration egress. The two defects it closes in this file were:
//
//   - The old inline classifier knew only ::1, ::, fc00::/7 and fe80::/10, so
//     an IPv4-mapped literal (`::ffff:169.254.169.254`, `::ffff:127.0.0.1`,
//     `::ffff:10.0.0.1`) read as PUBLIC and a registration/probe was allowed.
//   - It resolved once here and the later global fetch() resolved the name
//     AGAIN, so a rebinding record reached an internal service carrying a
//     valid HMAC. Every outbound POST below now goes through
//     requestPinnedPublicUrl: resolve once, pin the first public answer, dial
//     that address, and re-check the connected peer.
//
// Re-exported so the dispatcher's lazy import (and any other caller) keeps one
// name for the guard instead of growing a second copy.
export { isPrivateTarget };

export let webhooks: any[] = [
  // P1 Task 5: the seeded demo rows declare `global: true` EXPLICITLY. They
  // used to be global by ABSENCE of a tenantId, and the dispatcher read absence
  // as "matches everything" — so any registration path that failed to stamp
  // ownership produced a platform-wide matcher too. Global is now a stated
  // claim, reserved for these seeds and for a SuperAdmin that asks for it.
  { id: 'wh_001', url: 'https://siem.local/webhook', event: 'finding.created', enabled: true, secret: '***', demo: true, global: true, note: 'Seeded demo endpoint — no real server; configure a real URL for production' },
  { id: 'wh_002', url: 'https://jira.local/rest/api/3/issue', event: 'ticket.created', enabled: true, secret: '***', demo: true, global: true, note: 'Seeded demo endpoint — no real server; configure a real URL for production' },
  { id: 'wh_003', url: 'https://hook-test.example.com/vmr', event: '*', enabled: true, secret: '***', demo: true, global: true, note: 'Seeded demo endpoint — no real server; configure a real URL for production' },
];

// Plain-English stub notice for provider tests when no server/credentials are configured.
function stubMessage(provider: string, envHint: string): string {
  return `${provider} is not configured (set ${envHint}); running in stub mode — no live connection was made.`;
}

// BE-045: `hasStubResult` used to decide, on its own, whether a fan-out reached
// a real server — and `stub: true` on a result row is set by the branch that
// decided NOT to open a socket, so it could only ever have been used to soften a
// message, never to make a claim. It is gone; `provider-receipt.ts` now judges a
// fan-out from the same facts the provider arms are judged from.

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
//
// P1 Task 5: a caller whose tenant does not resolve is answered 503 rather
// than handed the global seeds. "I could not tell which tenant you are" is
// not "here is every tenant's integration endpoint".
integrationRouter.get('/webhooks', asyncHandler(async (req, res) => {
  try {
    if ((req as any)?.user?.role === 'SuperAdmin') return res.json({ webhooks });
    const scope = await resolveTenantScope(req);
    if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
    const tenantId = scope.tenantId;
    return res.json({ webhooks: webhooks.filter(w => w.global === true || (tenantId && String(w.tenantId) === String(tenantId))) });
  } catch {
    return res.status(503).json({ error: 'Tenant scope could not be resolved for this request', code: 'TENANT_SCOPE_UNRESOLVED' });
  }
}));
integrationRouter.post('/webhooks', asyncHandler(async (req, res) => {
  const { url, event, secret, global } = req.body ?? {};
  if (url === undefined || event === undefined) return res.status(400).json({ error: 'url and event required', code: 'VALIDATION' });
  if (global !== undefined && typeof global !== 'boolean') return res.status(400).json({ error: 'global must be a boolean when provided', code: 'VALIDATION' });
  // P1 Task 5: a platform-wide matcher is a privilege, so it is authorized
  // explicitly. Everything else is stamped with the caller's own tenant, and
  // an unresolvable tenant is refused — it must never become an unowned row,
  // because "unowned" is what the dispatcher used to read as "global".
  const isSuper = (req as any)?.user?.role === 'SuperAdmin';
  if (global === true && !isSuper) {
    return res.status(403).json({ error: 'Forbidden: a global webhook requires SuperAdmin', code: 'FORBIDDEN' });
  }
  // A SuperAdmin that explicitly asked for a global matcher IS the authorized
  // platform decision, so the platform scope is available on this door only.
  const scope = await resolveTenantScope(req, { allowPlatform: global === true && isSuper });
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
  if (global !== true && scope.kind !== 'tenant') {
    return res.status(403).json({ error: 'Forbidden: a tenant webhook requires a resolvable tenant (or global:true as SuperAdmin)', code: 'FORBIDDEN' });
  }
  if (!url || !event) return res.status(400).json({ error: 'url and event required', code: 'VALIDATION' });
  if (invalidWebhookUrl(url)) return res.status(400).json({ error: 'url must be a valid http(s) URL (max 2048 chars)', code: 'VALIDATION' });
  // H3: registering a webhook points future dispatches (with finding data)
  // at the URL - refuse private-range targets at registration time.
  //
  // THE ABSENCE THIS PASS FOUND, and it was found by being bitten by it rather
  // than by reading. `isPrivateTarget` is
  // `try { resolvePublicDestination(...); return false } catch { return true }`
  // — it converts EVERY throw into "this target is private". So a resolver that
  // timed out, SERVFAILed, or has no network came back as `true`, and this route
  // answered 400 `{code: 'PRIVATE_TARGET', error: 'url resolves to a
  // private/loopback/link-local target'}`: a confident, specific,
  // security-flavoured VERDICT about a check that never completed, blaming the
  // caller's URL for the server's own resolver. The `catch` that used to sit
  // around this call was dead code for exactly the failures it was written for.
  //
  // MEASURED, as suite flakes rather than a reading: on a loaded box the DNS
  // timeout took that branch and failed `webhook-scope.test.ts` ("registration
  // stamps the caller tenant", 400 against a valid
  // `https://example.com/vmr`) and `dispatch-receipt.test.ts` (400 against
  // `https://example.net/be045`). Both pass in isolation; both assertions are
  // reasonable; both were failing on the SERVER's fault.
  //
  // WHY THE FIX IS THE MESSAGE AND NOT THE MECHANISM. The obvious repair — call
  // `resolvePublicDestination` directly and branch on its typed code — was
  // written and reverted: it bypasses the module-level resolver seam
  // (`__setPinnedTransportForTests`), which only `isPrivateTarget` and
  // `requestPinnedPublicUrl` consult, so every suite that installs a fake
  // resolver then hit REAL DNS and answered 503 (measured:
  // `ssrf-pinned.test.ts` and `webhook-scope.test.ts` both went red). The seam
  // lives in a file this lane does not own.
  //
  // So the SECURITY POSTURE is left exactly as strict (a target that cannot be
  // confirmed public is refused, which is the safe direction) and only the CLAIM
  // is corrected: the message no longer asserts a private address it did not
  // observe, and it names the second possible cause. The status and the
  // `PRIVATE_TARGET` code are unchanged, so no client's handling moves.
  if (await isPrivateTarget(url)) {
    return res.status(400).json({
      error: 'url could not be confirmed as a public target: it either resolves to a private/loopback/link-local address, or this server\'s resolver could not check it. Nothing was registered.',
      code: 'PRIVATE_TARGET',
    });
  }
  if (typeof event !== 'string' || !event.trim()) return res.status(400).json({ error: 'event must be a non-empty string', code: 'VALIDATION' });
  if (secret !== undefined && typeof secret !== 'string') return res.status(400).json({ error: 'secret must be a string when provided', code: 'VALIDATION' });
  // S1: stamp the caller's tenant so this webhook fires only for its own
  // tenant's events. P1 Task 5: ownership is stamped from the ALREADY-RESOLVED
  // typed scope above — this block used to re-resolve and, on failure, omit the
  // field, which the dispatcher read as global.
  const ownerTenant = scope.kind === 'tenant' ? scope.tenantId : null;
  const isGlobal = global === true;
  const wh = {
    id: 'wh_' + Math.random().toString(36).slice(2,6),
    url,
    event,
    enabled: true,
    secret: secret ? '***' : undefined,
    ...(ownerTenant ? { tenantId: ownerTenant } : {}),
    ...(isGlobal ? { global: true } : {}),
  };
  webhooks.push(wh);
  res.status(201).json({ webhook: wh });
}));

integrationRouter.post('/webhooks/:id/test', asyncHandler(async (req, res) => {
  try {
    // P1 Task 5: typed scope BEFORE the outbound dispatch. A global seed is
    // testable by any authenticated caller, but only a caller the platform can
    // actually place in a tenant may do so — an unresolvable claim used to walk
    // straight through the `wh.tenantId` guard into a live dispatch.
    const scope = await resolveTenantScope(req);
    if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
    const wh = webhooks.find(w => w.id === req.params.id);
    if (!wh) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
    // BE-048: ownership is a STATED claim on the row (P1 Task 5), read ONCE
    // here because it answers two different questions below — who may press
    // this control, and whose event the press sends. Deriving them from two
    // separate reads of the same row is how the two drifted apart before.
    const isGlobalRow = (wh as any).global === true;
    const ownerTenant = (wh as any).tenantId == null ? '' : String((wh as any).tenantId).trim();
    // S1: a tenant may only test its own webhooks (explicitly-global seeds are
    // testable by anyone — they never reach the network). Foreign webhooks read
    // as 404.
    if ((req as any)?.user?.role !== 'SuperAdmin' && ownerTenant) {
      if (scope.kind !== 'tenant' || ownerTenant !== String(scope.tenantId)) {
        return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
      }
    }
    // A row with NEITHER an owner nor an explicit global claim is invalid by
    // P1 Task 5's own definition (absence of ownership is not a global grant),
    // and the dispatcher's matcher agrees: it matches nothing, ever. So a "send
    // a test event" control on such a row can never work, and the pre-fix answer
    // was a 200 reporting `not-configured` — a dead control that reads like a
    // healthy one. Refuse it as what it is: a row that is not there.
    if (!isGlobalRow && !ownerTenant) {
      return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
    }
    // Support CEF via header X-VMR-Format or body format
    const format = (req.headers['x-vmr-format'] as string) || req.body?.format || req.query.format as string | undefined;
    // BE-048: the test event is stamped with the tenant that OWNS THE ROW BEING
    // TESTED. Pre-fix it carried no tenant at all, and the S1 matcher read the
    // absence as "this event belongs to nobody", so a tenant-owned webhook
    // never matched its own test: the control reported `not-configured` (a
    // 200!) for a row that was perfectly well configured. The stamp is the
    // row's own tenant and never the caller's, for two reasons:
    //
    //   - the CALLER's tenant would make a SuperAdmin's test of a tenant's
    //     webhook fire an event owned by the admin's own scope, which the
    //     tenant's row would then refuse — the platform could not test a tenant
    //     endpoint at all;
    //   - and the CALLER's tenant on a `global:true` row would let any tenant
    //     stamp its own id onto a platform-wide claim.
    //
    // A `global:true` row keeps NO stamp on purpose: a global matcher answers
    // every event, so its test event stays a fleet event and cannot be used to
    // push anything at a tenant-owned row.
    const payload = {
      test: true,
      finding: { cve: 'CVE-2024-38193', risk: 96 },
      webhookId: wh.id,
      ...(ownerTenant ? { tenantId: ownerTenant } : {}),
    };
    const result: any = format && String(format).toUpperCase() === 'CEF'
      ? await dispatch({ event: wh.event, data: payload, format: 'CEF' } as any)
      : await dispatch(wh.event, payload);
    // Honesty: delivered reflects the actual dispatch attempt only — never forced
    // true for demo/`.local` URLs. Seeded demo webhooks are labeled demo:true.
    //
    // BE-045: `result.delivered > 0` is a real count, so the BOOLEAN here was
    // already derived from something that happened — this door was not a
    // `dispatched: true`-over-nothing instance. What it conflated was the STATUS:
    // a webhook that answered 401, or a host that never answered, still produced
    // a 200. It now classifies the fan-out through the same `provider-receipt`
    // vocabulary as `/:provider/dispatch`, so a refused test is a refusal in the
    // HTTP sense too — while a demo-URL test stays 200 with `delivered: false`,
    // which is what `webhook-scope.test.ts` depends on.
    //
    // BE-048: the receipt is about the row the caller NAMED, so it is classified
    // from that row's own result line. The un-narrowed fan-out reports the FIRST
    // line when every line failed, and a seeded `event: '*'` global demo stub is
    // always first — so a tenant's webhook answering 401 was reported as
    // `error-shaped-response` ("answered with a success status but an
    // error-shaped body"), which is the opposite of what happened. Narrowing is
    // not leniency: a row that is absent from the fan-out did not participate, so
    // the honest verdict is the not-delivered one, and no OTHER row's success can
    // stand in for the row that was asked about.
    const { classifyWebhookFanout, deliveredBlock, notDeliveredResponse } = await import('./provider-receipt.js');
    const ownRow = (Array.isArray(result?.results) ? result.results : []).filter((r: any) => r?.webhookId === wh.id);
    const receipt = classifyWebhookFanout({ results: ownRow }, 'webhook');
    if (!receipt.delivered) {
      const out = notDeliveredResponse(receipt, {
        demo: !!wh.demo,
        // `stub` stays on the wire in BOTH arms: it is the flag the hub UI and
        // `intel/honesty.test.ts` read to know the target was a demo endpoint,
        // and dropping it from the refusal arm would be a silent contract
        // removal rather than a correction.
        stub: receipt.simulated,
        to: wh.url,
        payload: { event: wh.event, test: true, format: format || 'JSON', tenantId: ownerTenant || null },
        dispatch: result,
        ...(wh.demo ? { message: 'Demo webhook (no real endpoint configured) — delivery was simulated, not sent to a live server.' } : {}),
      });
      return res.status(out.status).json(out.body);
    }
    return res.json({
      delivered: true,
      demo: !!wh.demo,
      stub: false,
      to: wh.url,
      payload: { event: wh.event, test: true, format: format || 'JSON', tenantId: ownerTenant || null },
      dispatch: result,
      integration: deliveredBlock(receipt),
    });
  } catch (e: any) {
    // Adapter/network throw must not become an unhandled rejection (process crash)
    return res.status(502).json({ error: 'The webhook delivery could not be attempted. Nothing was delivered.', code: 'INTEGRATION_DISPATCH_ATTEMPT_FAILED', delivered: false, ...internalTrace('integration/webhooks/test', e) });
  }
}));

integrationRouter.post('/ticketing/jira', asyncHandler(async (req, res) => {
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
    // BE-045: `createJiraTicket` answers `real: false` with a RANDOM `VMR-<n>`
    // key and a `jira.local` URL when JIRA is unset or its REST call failed. A
    // 201 for that is the same boolean-over-nothing shape as `dispatched: true`
    // over an AWX 500: a caller that stores the key as a ticket reference ends
    // up with a pointer to a ticket that does not exist, and `jira.local` is not
    // a place it can be checked. 201 is now reserved for a ticket JIRA really
    // created; the air-gapped answer is the same closed-set `integration`
    // shape the dispatch routes use, and it never presents the minted key.
    //
    // BE-047: the `real: false` arm no longer means one thing, so this route may
    // no longer collapse it into one. It used to hand the receipt a hardcoded
    // `{ notConfigured: true }`, which told an operator whose JIRA_API_TOKEN had
    // expired — or whose Jira answered 500 — that "Jira is not configured on
    // this server, set the environment variables". That is a wrong next action
    // on a server that is configured, and `not-configured` is a 200 here, so
    // the wrong advice also came with a success status. The fact bag the
    // dispatcher now produces carries the real reason (not-configured /
    // unreachable / rejected-* / error-shaped-response), is judged by the SAME
    // `classifyProviderDelivery` every other integration door uses, and decides
    // the status through the shared ladder.
    if (ticket?.real === true) {
      const { classifyProviderDelivery, notDeliveredResponse, deliveredBlock } = await import('./provider-receipt.js');
      const receipt = classifyProviderDelivery(ticket.fact, 'jira');
      // 201 is reserved for a ticket JIRA really issued, and the answer names
      // only that ticket. The internal fact bag is NOT spread onto the wire: it
      // is the classifier's input, not a client contract.
      return res.status(201).json({
        ticket: { key: ticket.key, url: ticket.url, real: true, delivered: true },
        delivered: true,
        integration: deliveredBlock(receipt),
      });
    }
    const { classifyProviderDelivery, notDeliveredResponse } = await import('./provider-receipt.js');
    const receipt = classifyProviderDelivery(ticket?.fact, 'jira');
    const out = notDeliveredResponse(receipt, { delivered: false });
    return res.status(out.status).json(out.body);
  } catch (e: any) {
    // Adapter throw (JIRA unreachable etc.) must not become an unhandled rejection
    return res.status(502).json({ error: 'The Jira ticket could not be created. No ticket exists.', code: 'INTEGRATION_DISPATCH_ATTEMPT_FAILED', delivered: false, ...internalTrace('integration/jira/test', e) });
  }
}));

integrationRouter.get('/siem/test', asyncHandler(async (_req, res) => {
  const cfg = await readIntegrationConfig('wazuh');
  const url = (cfg.url || '').trim();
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
    return res.json({ siem: 'error', ok: false, stub: false, lastEvent, error: 'The SIEM connection check could not be completed.', ...internalTrace('integration/siem/test', e) });
  }
}));
integrationRouter.get('/ticketing/test', asyncHandler(async (req, res) => {
  const jiraCfg = await readIntegrationConfig('jira');
  const glpiCfg = await readIntegrationConfig('glpi');
  const jiraUrl = (jiraCfg.url || '').trim();
  const glpiUrl = (glpiCfg.url || '').trim();
  // F-07: the honest last ticket now comes from the durable link table. It is
  // null when no ticket was ever linked, and the body says so rather than
  // inventing a `VMR-101` that no provider issued.
  let lastTicket: any = null;
  try {
    const scope = await resolveTenantScope(req);
    if (scope.kind === 'tenant') {
      const link = await prisma.ticketLink.findFirst({
        where: { tenantId: scope.tenantId },
        orderBy: { updatedAt: 'desc' },
      });
      if (link) {
        lastTicket = {
          provider: link.provider,
          key: link.externalKey,
          url: link.externalUrl,
          state: link.state,
          updatedAt: link.updatedAt,
        };
      }
    }
  } catch {
    // A status read that cannot reach the link table reports no ticket; it must
    // not fail the provider-connection answer it is attached to.
  }
  if (!jiraUrl && !glpiUrl) {
    return res.json({ ticketing: 'not_configured', stub: true, lastTicket, message: 'Ticketing is not configured (set JIRA_URL + JIRA_EMAIL + JIRA_API_TOKEN, or GLPI_URL + tokens); no live connection was made and no ticket exists.' });
  }
  const which = jiraUrl ? 'jira' : 'glpi';
  const url = jiraUrl || glpiUrl;
  return res.json({ ticketing: `${which} configured`, stub: false, lastTicket, url, message: `Ticketing endpoint configured (${which}); use POST /ticketing/jira or the GLPI dispatch for a live ticket.` });
}));

/* ------------------------------------------------------------------ *
 * F-07: per-finding ticket links, outbound comment/close, signed inbound
 * deliveries. The link is only created from a provider-issued key; an inbound
 * status changes the LINK, never the finding's lifecycle.
 * ------------------------------------------------------------------ */
function ticketActionResponse(res: any, action: TicketActionResult): any {
  if (action.ok) return res.json({ ok: true, status: action.status });
  const status = action.code === 'NOT_CONFIGURED' || action.code === 'CLOSE_TRANSITION_NOT_CONFIGURED' ? 409 : 502;
  return res.status(status).json({ delivered: false, ...action });
}

async function ticketLinkScope(req: any, res: any): Promise<{ tenantId: string } | null> {
  const scope = await resolveTenantScope(req);
  if (scope.kind !== 'tenant') {
    unresolvedScopeResponse(scope, res);
    return null;
  }
  return { tenantId: scope.tenantId };
}

integrationRouter.post('/ticketing/:provider/tickets', asyncHandler(async (req, res) => {
  let provider: 'jira' | 'servicenow';
  try {
    provider = requireTicketProvider(req.params.provider);
  } catch (error: any) {
    return res.status(400).json({ error: error.message, code: error.code });
  }
  const findingId = typeof req.body?.findingId === 'string' ? req.body.findingId.trim() : '';
  if (!findingId) return res.status(400).json({ error: 'findingId is required', code: 'VALIDATION' });
  const scoped = await ticketLinkScope(req, res);
  if (!scoped) return;

  const finding = await prisma.finding.findFirst({ where: { id: findingId, tenantId: scoped.tenantId } });
  if (!finding) return res.status(404).json({ error: 'Finding not found', code: 'NOT_FOUND' });
  const vulnerability = await prisma.vulnerability.findUnique({
    where: { id: finding.vulnerabilityId },
    select: { cveId: true },
  });
  const cve = vulnerability?.cveId ?? null;

  const existing = await prisma.ticketLink.findUnique({
    where: { findingId_provider: { findingId, provider } },
  });
  if (existing) return res.json({ link: existing, duplicate: true, delivered: true });

  const ticket = provider === 'jira'
    ? await createJiraTicket({ ...finding, cve })
    : await createServiceNowTicket({
      finding: { ...finding, cve },
      cve,
      risk: finding.riskScore,
      short_description: `[VMR] ${cve ?? finding.id} risk ${finding.riskScore}`,
    });
  if (!ticket.real || !ticket.key) {
    const { classifyProviderDelivery, notDeliveredResponse } = await import('./provider-receipt.js');
    const receipt = classifyProviderDelivery(ticket.fact, provider);
    const out = notDeliveredResponse(receipt, { delivered: false });
    return res.status(out.status).json(out.body);
  }

  const { link, created } = await withDurableWrite(
    (tx) => createTicketLink(tx, {
      tenantId: scoped.tenantId,
      findingId,
      provider,
      externalKey: ticket.key!,
      externalUrl: ticket.url,
      externalId: ticket.externalId ?? null,
    }),
    (_tx, value) => ({
      action: 'ticket.linked',
      targetType: 'finding',
      targetId: findingId,
      actorId: (req as any).user?.sub || null,
      tenantId: scoped.tenantId,
      afterJson: { provider, key: value.link.externalKey, url: value.link.externalUrl },
    }),
    () => { throw new VmrError('DB_UNAVAILABLE', 'Ticket links require a configured database'); },
  );
  await prisma.ticketLinkEvent.create({
    data: {
      linkId: link.id,
      direction: 'outbound',
      kind: 'created',
      body: JSON.stringify({ provider, key: link.externalKey, url: link.externalUrl }),
    },
  }).catch(() => {});
  return res.status(created ? 201 : 200).json({ link, duplicate: false, delivered: true });
}));

integrationRouter.get('/ticketing/tickets', asyncHandler(async (req, res) => {
  const scoped = await ticketLinkScope(req, res);
  if (!scoped) return;
  const findingId = typeof req.query.findingId === 'string' ? req.query.findingId : undefined;
  const links = await listTicketLinks(prisma, scoped.tenantId, findingId);
  return res.json({ tickets: links });
}));

integrationRouter.post('/ticketing/tickets/:id/comment', asyncHandler(async (req, res) => {
  const scoped = await ticketLinkScope(req, res);
  if (!scoped) return;
  const link = await getTicketLink(prisma, scoped.tenantId, req.params.id);
  if (!link) return res.status(404).json({ error: 'Ticket link not found', code: 'NOT_FOUND' });
  const comment = typeof req.body?.comment === 'string' ? req.body.comment : '';
  if (!comment.trim()) return res.status(400).json({ error: 'comment is required', code: 'VALIDATION' });

  const action = await commentTicket(link, comment);
  if (!action.ok) return ticketActionResponse(res, action);
  await withDurableWrite(
    (tx) => tx.ticketLinkEvent.create({
      data: { linkId: link.id, direction: 'outbound', kind: 'comment', body: comment.slice(0, 4000) },
    }),
    () => ({
      action: 'ticket.commented',
      targetType: 'ticket_link',
      targetId: link.id,
      actorId: (req as any).user?.sub || null,
      tenantId: scoped.tenantId,
      afterJson: { provider: link.provider, key: link.externalKey },
    }),
    () => { throw new VmrError('DB_UNAVAILABLE', 'Ticket links require a configured database'); },
  );
  return res.json({ ok: true, status: action.status, link });
}));

integrationRouter.post('/ticketing/tickets/:id/close', asyncHandler(async (req, res) => {
  const scoped = await ticketLinkScope(req, res);
  if (!scoped) return;
  const link = await getTicketLink(prisma, scoped.tenantId, req.params.id);
  if (!link) return res.status(404).json({ error: 'Ticket link not found', code: 'NOT_FOUND' });
  const comment = typeof req.body?.comment === 'string' ? req.body.comment : undefined;

  const action = await closeTicket(link, comment);
  if (!action.ok) return ticketActionResponse(res, action);
  const updated = await withDurableWrite(
    async (tx) => {
      await tx.ticketLinkEvent.create({
        data: {
          linkId: link.id,
          direction: 'outbound',
          kind: 'closed',
          body: JSON.stringify({ provider: link.provider, key: link.externalKey }),
        },
      });
      return tx.ticketLink.update({
        where: { id: link.id },
        data: { state: 'closed', lastSyncedAt: new Date() },
      });
    },
    () => ({
      action: 'ticket.closed',
      targetType: 'ticket_link',
      targetId: link.id,
      actorId: (req as any).user?.sub || null,
      tenantId: scoped.tenantId,
      afterJson: { provider: link.provider, key: link.externalKey },
    }),
    () => { throw new VmrError('DB_UNAVAILABLE', 'Ticket links require a configured database'); },
  );
  return res.json({ ok: true, status: action.status, link: updated });
}));

/**
 * Signed inbound delivery. This route is pre-auth BY DESIGN (it is listed in
 * main.ts PRE_AUTH_ROUTES): the HMAC over the exact raw body IS the credential.
 * The raw body is captured by a pre-parser in main.ts, so the signature is
 * checked over the bytes the provider sent, not over a re-serialization.
 */
integrationRouter.post('/ticketing/webhook/:provider', asyncHandler(async (req, res) => {
  let provider: 'jira' | 'servicenow';
  try {
    provider = requireTicketProvider(req.params.provider);
  } catch (error: any) {
    return res.status(400).json({ error: error.message, code: error.code });
  }
  const raw = Buffer.isBuffer(req.body)
    ? req.body
    : Buffer.from(typeof req.body === 'string' ? req.body : JSON.stringify(req.body ?? {}));
  let signatureOk = false;
  try {
    signatureOk = verifyTicketSignature(raw, req.headers['x-vmr-signature'] as string | undefined);
  } catch (error: any) {
    return res.status(503).json({ error: error.message, code: error.code });
  }
  if (!signatureOk) return res.status(401).json({ error: 'Invalid signature', code: 'SIGNATURE_INVALID' });

  let payload: any;
  try {
    payload = JSON.parse(raw.toString('utf8'));
  } catch {
    return res.status(400).json({ error: 'Body is not JSON', code: 'PAYLOAD_INVALID' });
  }
  let envelope;
  try {
    envelope = normalizeInboundTicket(provider, payload, req.headers as any);
  } catch (error: any) {
    return res.status(400).json({ error: error.message, code: error.code });
  }

  try {
    const outcome = await withDurableWrite(
      (tx) => applyInboundTicket(tx, provider, envelope),
      (_tx, value) => value.applied
        ? ({
          action: 'ticket.synced_inbound',
          targetType: 'ticket_link',
          targetId: value.link.id,
          tenantId: value.link.tenantId,
          afterJson: { provider, state: envelope.state, key: envelope.externalKey },
        })
        : null,
      () => { throw new VmrError('DB_UNAVAILABLE', 'Ticket links require a configured database'); },
    );
    if (outcome.duplicate) return res.json({ ok: true, duplicate: true, linkId: outcome.link.id });
    return res.json({ ok: true, duplicate: false, linkId: outcome.link.id, state: outcome.link.state });
  } catch (error: any) {
    if (error instanceof TicketLinkError && error.code === 'LINK_UNRESOLVED') {
      return res.status(404).json({ error: error.message, code: error.code });
    }
    throw error;
  }
}));

// --- Dispatch log — last 5 dispatches (for hub table), tenant-scoped (S1):
// SuperAdmin sees all; a tenant sees untagged fleet entries plus its own.
//
// P1 Task 5: a dispatch log entry records WHERE a payload (host, CVE, params)
// was delivered. A caller the platform cannot place in a tenant is answered
// 503, not handed the untagged fleet entries.
async function callerLogTenant(req: any, res: any): Promise<string | null | undefined> {
  if ((req as any)?.user?.role === 'SuperAdmin') return undefined;
  const scope = await resolveTenantScope(req);
  if (scope.kind === 'unresolved') {
    unresolvedScopeResponse(scope, res);
    return null;
  }
  return scope.kind === 'tenant' ? scope.tenantId : null;
}
integrationRouter.get('/dispatches', asyncHandler(async (req, res) => {
  const limit = Math.min(20, Math.max(1, parseInt(String(req.query.limit || '5'), 10) || 5));
  const tenant = await callerLogTenant(req, res);
  if (res.headersSent) return;
  const logs = getDispatchLogs(limit, tenant);
  res.json({ dispatches: logs, total: logs.length });
}));
integrationRouter.get('/logs', asyncHandler(async (req, res) => {
  const limit = Math.min(20, Math.max(1, parseInt(String(req.query.limit || '5'), 10) || 5));
  const tenant = await callerLogTenant(req, res);
  if (res.headersSent) return;
  const logs = getDispatchLogs(limit, tenant);
  res.json({ logs, dispatches: logs, total: logs.length });
}));

// --- Providers hub — 6 tiles metadata ---
integrationRouter.get('/providers', (_req, res) => {
  // Return static provider list; frontend will call /:provider/test for live latency
  res.json({ providers: PROVIDERS });
});

// --- Per-provider testConnection — hub Test button calls GET /api/v1/integrations/:provider/test ---
integrationRouter.get('/:provider/test', asyncHandler(async (req, res) => {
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
        // The adapter exposes no health probe, so NOTHING was checked. The old
        // answer was `{ ok: true, stub: false, url: gvmHost }` — a green tile
        // with `stub: false`, which reads as "connected to a live server" for a
        // check that never ran. The honest shape is the same one the
        // unknown-provider branch below already uses: `stub: true` plus the
        // plain statement that no live check was made.
        return res.json({ provider: 'greenbone', ok: true, latency: Date.now() - start, stub: true, url: 'stub://greenbone', message: stubMessage('Greenbone', 'GVM_HOST') + ' (this adapter exposes no health probe)' });
      } catch (e: any) {
        // BE-025 / the absence class: this answered `ok: true` for a check that
        // THREW. The provider tile rendered a green "connected" for an adapter
        // that never got as far as opening a socket, and the only hint was a
        // 80-character slice of the exception. `ok` is now false and the reason
        // is a generic message plus a trace the operator can quote.
        return res.json({ provider: 'greenbone', ok: false, latency: Date.now() - start, stub: true, url: 'stub://greenbone', error: 'The Greenbone connection check could not be completed.', ...internalTrace('integration/greenbone/test', e), message: stubMessage('Greenbone', 'GVM_HOST') });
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
    return res.json({ provider, ok: false, latency: Date.now() - start, stub: false, error: 'The provider connection check could not be completed.', ...internalTrace('integration/provider/test', e) });
  }
}));

// AG-001: AWX launch boundary.
//
// POST /integrations/awx/dispatch forwards ONE remediation task to AWX. The
// template, the target host, and the launch variables are resolved by the SERVER
// (the task's own device + the tenant's own orchestrator policy); a caller-
// supplied templateId / limit / extraVars is never read. Registered before the
// generic `/:provider/dispatch` route so this exact path wins.
//
// BE-045: this route used to answer `200 { dispatched: true }` for EVERY
// non-simulated adapter result. Measured, before the fix, against the same
// fixtures: an AWX 500, 401, 409, 429, a 200 carrying `ok: false`, a 201 with no
// job id, an unreachable AWX and an unset AWX_URL were all `200 dispatched:true`.
// The receipt existed (`awx.ts` sets `state` on every arm, and BE-044 built
// `awx-receipt.ts` around it) and this route simply never read it. It now runs
// the SAME `classifyAwxLaunch` + `awxRefusalResponse` pair the remediation and
// policy routes run, so there is one answer per outcome on all three doors — and
// the `remediation.awx_dispatched` notification moved behind the accepted
// branch, so a refusal no longer fires the "it was dispatched" webhook.
integrationRouter.post('/awx/dispatch', asyncHandler(async (req, res) => {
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
  // Dynamic import to avoid a cycle; this is the SAME adapter, and the SAME
  // receipt classifier, the remediation route and the policy route use.
  let result: any;
  try {
    const { triggerAwxJob } = await import('../remediation/awx.js');
    result = await triggerAwxJob({
      playbook,
      limit,
      extraVars,
      templateId: policyConfig.templateId ?? process.env.AWX_TEMPLATE_ID,
      dryRun,
    });
  } catch (e: any) {
    // The adapter reports `unreachable` as a VALUE, so a throw here is a defect
    // on the launch path, not a refusal anybody can retry. It is still answered
    // on the flat {error, code} envelope with the same code the policy route
    // uses for the identical fact, rather than the old bare
    // `500 AWX_DISPATCH_FAILED` (which carried no `awx` discriminator, so a
    // client could not tell it from a refusal).
    return res.status(502).json({
      error: 'The AWX launch could not be attempted. No job was created and no dispatch notification was emitted.',
      code: 'AWX_LAUNCH_ATTEMPT_FAILED',
      dispatched: false,
      taskId: task.id,
      ...internalTrace('integration/awx/dispatch', e),
      awx: { outcome: 'refused', reason: 'launch-attempt-threw', retryable: true, requestSent: false, awxStatus: null, jobId: null },
    });
  }

  // BE-045: the launch state decides the answer, re-derived from the adapter's
  // own fields (HTTP 2xx + ok + a POSITIVE numeric job id) rather than read off
  // a resolved promise. This is the same function the remediation route calls on
  // the same adapter, so a refusal reason means the same thing on all three.
  const { classifyAwxLaunch, awxRefusalResponse } = await import('../remediation/awx-receipt.js');
  const decision = classifyAwxLaunch(result);
  if (decision.outcome === 'simulated') {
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
  if (decision.outcome === 'refused') {
    // Nothing is on the wire, so the `remediation.awx_dispatched` notification
    // is NOT emitted: that event is read by operators and by downstream
    // automation as "AWX has this job", and firing it over a refusal is the
    // same false operational state as answering `dispatched: true`.
    const refusal = awxRefusalResponse(decision, { taskId: task.id, deviceId: task.deviceId, playbook, limit });
    return res.status(refusal.status).json(refusal.body);
  }
  // Positive receipt: AWX returned 2xx, ok, and a positive numeric job id.
  try {
    const d: any = await import('./dispatcher.js');
    await d.dispatch('remediation.awx_dispatched', { taskId: task.id, deviceId: task.deviceId, jobId: decision.jobId, stub: false, receipt: result.receipt });
  } catch {}
  return res.json({
    dispatched: true,
    simulated: false,
    resultKind: 'execution',
    jobId: decision.jobId,
    jobIdText: decision.jobIdText,
    stub: false,
    playbook,
    limit,
    receipt: result.receipt,
    awx: { outcome: decision.outcome, reason: null, retryable: false, requestSent: true, awxStatus: decision.awxStatus, jobId: decision.jobId, templateId: decision.templateId || null, limit: decision.limit || null, extraVarsHash: decision.extraVarsHash, droppedVarKeys: decision.droppedKeys },
  });
}));

function parseIntegrationJson(value: unknown): any {
  if (value === null || value === undefined) return {};
  if (typeof value === 'object') return value as any;
  try { return JSON.parse(String(value)) || {}; } catch { return {}; }
}

// Per-provider dispatch test (optional POST for hub)
//
// BE-045: every arm of this route used to answer `200 { delivered: <whatever the
// adapter said> }` WITHOUT the route ever reading it. Measured, before the fix:
//
//   Wazuh 500/401/404/unreachable  -> 200 { delivered: false, status: 0, "all
//     endpoints failed" }   (a refusal, a wrong-path 404 and a dead host were
//     the SAME answer)
//   Wazuh 200 with ok:false       -> 200 { delivered: true, status: 200 }
//   WAZUH_URL unset               -> 200 { delivered: true, id: "wazuh-stub-<epoch>" }
//   GLPI unset                    -> 200 { delivered: true, id: 8173,
//     url: ".../ticket.form.php?id=8173" }   (a fabricated TICKET NUMBER)
//   OCS 404 (configured)          -> 200 { delivered: true, stub: true, status: 200 }
//   TACTICAL 404 (configured)     -> 200 { delivered: true, status: 200,
//     id: "tactical-stub-<epoch>" }
//
// Every one of those is a boolean derived from something that did not happen,
// and the last two are the worst shape of all: a fabricated receipt for a
// request that WAS made and WAS refused.
//
// Now every arm classifies its adapter result through
// `provider-receipt.classifyProviderDelivery` and answers with the flat
// `{ error, code }` envelope plus a closed-set `integration` discriminator, and
// the raw adapter object is NO LONGER SPREAD — a locally minted `id` can no
// longer survive into the answer body.
integrationRouter.post('/:provider/dispatch', asyncHandler(async (req, res) => {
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
  const {
    classifyProviderDelivery,
    classifyWebhookFanout,
    deliveredBlock,
    notDeliveredResponse,
  } = await import('./provider-receipt.js');
  // One place decides the answer, for every arm below. `delivered` is the
  // receipt's outcome, never a field passed through from an adapter.
  const answer = (receipt: ReturnType<typeof classifyProviderDelivery>, label: string, extra?: Record<string, unknown>) => {
    if (receipt.delivered) {
      return res.json({
        provider: label,
        delivered: true,
        stub: false,
        status: receipt.providerStatus,
        id: receipt.providerId ?? undefined,
        message: receipt.message,
        integration: deliveredBlock(receipt),
        ...(extra || {}),
      });
    }
    const out = notDeliveredResponse(receipt, { provider: label, ...(extra || {}) });
    return res.status(out.status).json(out.body);
  };
  /** Adapter arms: classify the adapter's own result. */
  const answerAdapter = (raw: any, label: string, extra?: Record<string, unknown>) =>
    answer(classifyProviderDelivery(raw, label), label, extra);
  /** The generic arm: classify the webhook fan-out with the same vocabulary. */
  const answerFanout = (result: any, label: string, extra?: Record<string, unknown>) =>
    answer(classifyWebhookFanout(result, label), label, extra);
  try {
    if (provider === 'grafana') {
      const mod: any = await import('./adapters/grafana.js');
      return answerAdapter(await mod.dispatch(event, payload), 'grafana');
    }
    if (provider === 'wazuh' || provider === 'siem') {
      const mod: any = await import('./adapters/wazuh.js');
      return answerAdapter(await mod.dispatch(event, payload), 'wazuh');
    }
    if (provider === 'glpi') {
      const mod: any = await import('./adapters/glpi.js');
      return answerAdapter(await mod.dispatch(event, payload), 'glpi');
    }
    if (provider === 'ocs') {
      const mod: any = await import('./adapters/ocs.js');
      return answerAdapter(await mod.dispatch(event, payload), 'ocs');
    }
    if (provider === 'tactical' || provider === 'tacticalrmm' || provider === 'rmm') {
      const mod: any = await import('./adapters/tactical.js');
      return answerAdapter(await mod.dispatch(event, payload), 'tactical');
    }
    // generic via dispatcher — the webhook fan-out. Same receipt vocabulary, so
    // one client reads one language across all five arms.
    const result: any = format && String(format).toUpperCase() === 'CEF'
      ? await dispatch({ event, data: payload, format: 'CEF' } as any)
      : await dispatch(event, payload);
    // `results` / `cef` stay in the body — they are the evidence an operator
    // reads — but they no longer DECIDE `delivered`.
    return answerFanout(result, provider, { results: result?.results ?? [], ...(result?.cef ? { cef: result.cef } : {}), ...(result?.format ? { format: result.format } : {}) });
  } catch (e: any) {
    // A throw out of an adapter is a defect on the launch path, not a refusal
    // anybody can retry — and it must never read as "delivered".
    return res.status(502).json({
      provider,
      error: `The ${provider} delivery could not be attempted. Nothing was delivered.`,
      code: 'INTEGRATION_DISPATCH_ATTEMPT_FAILED',
      delivered: false,
      ...internalTrace('integration/fanout/dispatch', e),
      integration: { outcome: 'not-delivered', reason: 'dispatch-attempt-threw', retryable: true, requestSent: false, simulated: false, provider, providerStatus: null, providerId: null },
    });
  }
}));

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

integrationRouter.post('/n8n/test', asyncHandler(async (req, res) => {
  try {
    const findingId = req.body?.findingId;
    if (findingId !== undefined && (typeof findingId !== 'string' || !findingId.trim())) {
      return res.status(400).json({ error: 'findingId must be a non-empty string', code: 'VALIDATION' });
    }
    // P1 Task 5: typed scope, resolved FIRST — before URL validation, before
    // DNS, before the finding read. This door sends the selected finding
    // (hostname, CVE, risk, status) to a third-party webhook, so the order is
    // the control: a caller whose tenant is unknown is refused before any of it
    // happens.
    const scope = await resolveTenantScope(req);
    if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
    const url = req.body?.url || process.env.N8N_WEBHOOK_URL;
    if (!url) return res.status(400).json({ error: 'url or N8N_WEBHOOK_URL env required', code: 'VALIDATION' });
    if (invalidWebhookUrl(url)) return res.status(400).json({ error: 'url must be a valid http(s) URL (max 2048 chars)', code: 'VALIDATION' });
    // H3 SSRF: the URL is operator-supplied per call — re-resolve here,
    // immediately before fetch (a webhook registered while public may have
    // gone private since, and env-provided URLs skip registration checks).
    // Same correction as the registration door, for the same measured reason:
    // `isPrivateTarget` reports a resolver that never answered as "private
    // target", so the message must not assert an address nobody observed. The
    // event is still not sent, and the refusal is still a 400 `PRIVATE_TARGET`.
    if (await isPrivateTarget(url)) {
      return res.status(400).json({
        error: 'The test event was not sent: the target could not be confirmed as public (it either resolves to a private/loopback/link-local address, or this server\'s resolver could not check it).',
        code: 'PRIVATE_TARGET',
        delivered: false,
      });
    }
    // Optional real findingId → build the probe from a REAL finding; otherwise send
    // a clearly-labeled synthetic probe (never a fake CVE that looks like a real finding).
    let probe: any;
    let usedFindingId: string | null = null;
    if (findingId) {
      // Tenant scope (round-7), now typed: a write-role user must not exfiltrate
      // another tenant's finding (host/CVE/risk/status) into an outbound webhook
      // probe. The in-memory fallback is GONE — those rows carry no tenant
      // attribution, so serving one answered "yes, this finding is yours" for
      // every caller, which is how the foreign-finding fallback leaked.
      const callerTenant = scope.kind === 'tenant' ? scope.tenantId : null;
      const found: any = await withDb(async () => {
        return prisma.finding.findFirst({
          where: { id: findingId, ...(callerTenant ? { tenantId: callerTenant } : {}) },
          include: { vulnerability: true, device: true },
        });
      }, async () => null);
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
    const configuredWhSecret = (await readIntegrationConfig('webhook')).secret;
    if (process.env.NODE_ENV === 'production' && !configuredWhSecret) {
      return res.status(400).json({ error: 'WEBHOOK_SECRET not configured (required in production for n8n HMAC signing)' });
    }
    const secret = configuredWhSecret || 'dev_webhook_secret';
    if (!configuredWhSecret && process.env.NODE_ENV !== 'production' && !url.includes('.local') && !url.includes('example.com') && !url.includes('hook-test')) {
      try { console.warn('[webhook] signing real URL with dev default secret — set WEBHOOK_SECRET for any non-local target'); } catch {}
    }
    const sig = 'sha256=' + crypto.createHmac('sha256', secret).update(payload).digest('hex');
    let delivered = false, status = 0;
    try {
      // Pinned outbound: resolve once, dial the validated public address with
      // the caller's Host/SNI, and never follow a redirect (the Location target
      // is not re-resolved, so following it would exfiltrate the probe plus a
      // valid HMAC). The guard above already refused private targets with a
      // 400; this is the second line for a record that changes after it.
      const r = await requestPinnedPublicUrl(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-VMR-Event': 'finding.created', 'X-VMR-Signature': sig },
        body: payload,
        signal: AbortSignal.timeout(5000),
      });
      if (r.status >= 300 && r.status < 400) { status = 0; delivered = false; }
      else { status = r.status; delivered = r.ok; }
    } catch { delivered = false; }
    res.json({ delivered, status, url, findingId: usedFindingId, synthetic: !usedFindingId, dispatch: result, signatureHeader: 'X-VMR-Signature (sha256=HMAC-SHA256(secret, rawBody))', hint: delivered ? 'n8n received the event' : 'Check the n8n Webhook node is active (Test URL vs Production URL) and reachable' });
  } catch (e: any) {
    // A DB_UNAVAILABLE is OUR boundary reporting that the finding read could not
    // be performed (lib/db.ts `withDb`), and it must not be re-labelled a
    // dispatch failure: 500 INTERNAL tells the operator the code has a bug on a
    // condition a retry converges. Same rule, same code, already used by the
    // bulk triage door (modules/vuln/routes.ts:763).
    if (e?.code === 'DB_UNAVAILABLE') throw e;
    // Adapter/network throw must not become an unhandled rejection (process crash)
    return res.status(500).json({ error: 'The n8n test dispatch could not be completed.', code: 'INTERNAL', ...internalTrace('integration/n8n/test', e) });
  }
}));
