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
 *     set (Jira preferred when both), else the Jira stub. Unset → {stub:true}.
 * Both never throw into schedulers (errors become {stub:true, error}).
 */
import pino from 'pino';

const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

function env(name: string): string | null {
  const v = (process.env[name] || '').trim();
  return v ? v : null;
}

export function siemEndpoint(): string | null {
  return env('SIEM_CEF_URL') || env('WAZUH_URL');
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
  const endpoint = siemEndpoint();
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

function jiraConfigured(): boolean {
  return !!(env('JIRA_URL') && env('JIRA_EMAIL') && env('JIRA_API_TOKEN'));
}

function snowConfigured(): boolean {
  const url = env('SNOW_URL') || env('SERVICENOW_URL');
  const token = env('SNOW_TOKEN') || env('SERVICENOW_TOKEN');
  const user = env('SNOW_USER') || env('SERVICENOW_USER');
  const pass = env('SNOW_PASS') || env('SERVICENOW_PASS');
  return !!(url && (token || (user && pass)));
}

export interface TicketResult {
  provider: 'jira' | 'servicenow';
  stub: boolean;
  key?: string;
  number?: string;
  url: string;
  real: boolean;
}

/** Create a ticket via the configured provider; stub when none configured. */
export async function deliverTicket(finding: any): Promise<TicketResult> {
  try {
    const { createJiraTicket, createServiceNowTicket } = await import('../modules/integration/dispatcher.js');
    if (jiraConfigured()) {
      const t = await createJiraTicket(finding);
      return { provider: 'jira', stub: !t.real, key: t.key, url: t.url, real: t.real };
    }
    if (snowConfigured()) {
      const t = await createServiceNowTicket(finding);
      return { provider: 'servicenow', stub: !t.real, number: t.number, url: t.url, real: t.real };
    }
    const t = await createJiraTicket(finding); // stub path (no network when unset)
    return { provider: 'jira', stub: true, key: t.key, url: t.url, real: false };
  } catch (e: any) {
    logger.warn({ err: String(e).slice(0, 120) }, '[connectors] ticket dispatch failed — stub result');
    return { provider: 'jira', stub: true, key: 'VMR-STUB', url: 'stub://ticketing', real: false };
  }
}
