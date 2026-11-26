/**
 * Task 6 Phase D — SIEM CEF + Jira/ServiceNow connectors behind env flags.
 *
 * Spec L179-182: SIEM (Splunk/Elastic webhook + CEF), ticketing Jira/
 * ServiceNow bi-di. Repo reality: integration/dispatcher.ts ALREADY
 * implements CEF formatting (formatAsCEF), stub-delivery for .local/demo
 * endpoints (no network in air-gap), and real REST for Jira
 * (JIRA_URL/JIRA_EMAIL/JIRA_API_TOKEN) + ServiceNow (SNOW_URL/...).
 * The per-provider Test buttons + stubMessage() pattern in
 * integration/routes.ts is the established UX.
 *
 * This module is the thin env-flag façade over that machinery (mirroring the
 * webhook-stub pattern, never inventing a second delivery path):
 *   - deliverSIEM(event, data): CEF via dispatcher.dispatch. Provider env
 *     unset (WAZUH_URL/SIEM_CEF_URL) → stub-deliver {stub:true}, no network.
 *   - deliverTicket(finding): Jira when JIRA_* set, ServiceNow when SNOW_*
 *     set (Jira preferred when both), else the Jira arm. Unset -> `real:false`
 *     with `key: null` and the reason.
 * Both never throw into schedulers (errors become `real:false` with a reason).
 *
 * BE-047: both façade functions used to hand their caller a TICKET — a minted
 * `VMR-<random>` / `INC<random>` key, a `*.local` URL, or the literal
 * `VMR-STUB` — for a ticket that did not exist. This module is the shape a
 * scheduler calls, so a fabricated key here is a fabricated key in a background
 * job nobody is watching. It now reports the provider receipt and a null id.
 */
import pino from 'pino';
import { readIntegrationConfig } from './integration-credentials.js';

const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

function env(name: string): string | null {
  const v = (process.env[name] || '').trim();
  return v ? v : null;
}

export async function siemEndpoint(): Promise<string | null> {
  const cfg = await readIntegrationConfig('wazuh');
  return cfg.url || env('SIEM_CEF_URL');
}

export interface SiemResult {
  stub: boolean;
  delivered: number;
  cef?: string;
  endpoint: string | null;
  error?: string;
}

/** Emit a SIEM event as CEF; stub-delivers (no network) when unconfigured. */
export async function deliverSIEM(event: string, data: any): Promise<SiemResult> {
  const endpoint = await siemEndpoint();
  try {
    const { dispatch } = await import('../modules/integration/dispatcher.js');
    const r: any = await dispatch({ event, data, format: 'CEF' });
    const stub = !endpoint || (Array.isArray(r?.results) && r.results.some((x: any) => x?.stub));
    return { stub: !!stub, delivered: Number(r?.delivered || 0), cef: r?.cef, endpoint };
  } catch (e: any) {
    logger.warn({ event, err: String(e).slice(0, 120) }, '[connectors] SIEM dispatch failed — stub result');
    return { stub: true, delivered: 0, endpoint, error: String(e).slice(0, 200) };
  }
}

async function jiraConfigured(): Promise<boolean> {
  const cfg = await readIntegrationConfig('jira');
  return !!(cfg.url && cfg.email && cfg.apiToken);
}

async function snowConfigured(): Promise<boolean> {
  const cfg = await readIntegrationConfig('servicenow');
  return !!(cfg.url && (cfg.token || (cfg.user && cfg.pass)));
}

export interface TicketResult {
  provider: 'jira' | 'servicenow';
  stub: boolean;
  /**
   * The key/number the UPSTREAM issued, or `null`.
   *
   * BE-047: this was `string | undefined` fed by a value that could be a
   * locally minted `VMR-<random>` / `INC<random>`, so a caller of this façade —
   * a scheduler, a report — could store a pointer to a ticket that does not
   * exist. `null` is now the only non-delivery answer, and `url` is null with
   * it: there is nowhere to send an operator who has no ticket.
   */
  key?: string | null;
  number?: string | null;
  url: string | null;
  real: boolean;
  /**
   * Why no ticket exists, in the shared closed set
   * (`provider-receipt.PROVIDER_NOT_DELIVERED_REASONS`). This is the operator's
   * next action, and it is no longer derivable from a single `stub` boolean:
   * "Jira is not configured" and "Jira rejected the token" both used to arrive
   * as `stub: true`.
   */
  reason: string | null;
}

/** Create a ticket via the configured provider. Never fabricates a ticket. */
export async function deliverTicket(finding: any): Promise<TicketResult> {
  try {
    const { createJiraTicket, createServiceNowTicket } = await import('../modules/integration/dispatcher.js');
    const { classifyProviderDelivery } = await import('../modules/integration/provider-receipt.js');
    // The classifier is imported HERE rather than in each branch, so the fact bag
    // is judged by the same function the routes judge it by and `reason` is one
    // of the shared reasons, not a word this file invented.
    //
    // Only the field the provider OWNS is populated. Setting both would let a
    // ServiceNow caller read `key` and get an incident number, or a Jira caller
    // read `number` and get a `JIRA-n` key — the same "one answer, two names"
    // drift this campaign keeps paying for.
    const shape = (
      provider: 'jira' | 'servicenow',
      fact: any,
      id: string | null,
      url: string | null,
      real: boolean,
    ) => {
      const receipt = classifyProviderDelivery(fact, provider);
      return provider === 'jira'
        ? { provider, stub: !real, key: id, url, real, reason: receipt.reason }
        : { provider, stub: !real, number: id, url, real, reason: receipt.reason };
    };
    if (await jiraConfigured()) {
      const t = await createJiraTicket(finding);
      return shape('jira', t.fact, t.key, t.url, t.real);
    }
    if (await snowConfigured()) {
      const t = await createServiceNowTicket(finding);
      return shape('servicenow', t.fact, t.key, t.url, t.real);
    }
    const t = await createJiraTicket(finding); // no network when unset
    return shape('jira', t.fact, t.key, t.url, t.real);
  } catch (e: any) {
    // A throw out of the ticketing path is a failed ATTEMPT, not a not-configured
    // answer, and it is not `VMR-STUB` either: the old literal was a fabricated
    // key that a caller could store, for a ticket that was never attempted.
    logger.warn({ err: String(e).slice(0, 120) }, '[connectors] ticket dispatch attempt failed — nothing was created');
    return { provider: 'jira', stub: true, key: null, number: null, url: null, real: false, reason: 'dispatch-attempt-threw' };
  }
}
