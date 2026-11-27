/**
 * F-07 outbound ticket actions: comment and close.
 *
 * Every call goes through the same pinned-public dialer as ticket creation, so
 * a configured provider URL cannot be steered at loopback or metadata. A
 * refusal is a classified fact, never a 200: the caller records an outbound
 * event only after a real 2xx.
 */
import {
  requestPinnedPublicUrl,
  type PinnedRequestInit,
} from '../../lib/public-destination.js';
import { readIntegrationConfig } from '../../lib/integration-credentials.js';
import type { TicketLinkRow, TicketProvider } from './ticketing-links.js';

export type TicketActionCode =
  | 'NOT_CONFIGURED'
  | 'CLOSE_TRANSITION_NOT_CONFIGURED'
  | 'PROVIDER_REFUSED'
  | 'PROVIDER_UNREACHABLE';

export interface TicketActionResult {
  ok: boolean;
  status: number | null;
  code: TicketActionCode | null;
  detail?: string;
}

function result(ok: boolean, status: number | null, code: TicketActionCode | null, detail?: string): TicketActionResult {
  return { ok, status, code, ...(detail ? { detail } : {}) };
}

function trimmed(value: string | null | undefined): string {
  return String(value ?? '').trim();
}

function authFor(cfg: Record<string, string | null>, kind: 'jira' | 'servicenow'): string | null {
  if (kind === 'jira') {
    const email = trimmed(cfg.email);
    const token = trimmed(cfg.apiToken);
    return email && token ? `Basic ${Buffer.from(`${email}:${token}`).toString('base64')}` : null;
  }
  const token = trimmed(cfg.token);
  if (token) return `Bearer ${token}`;
  const user = trimmed(cfg.user);
  const pass = trimmed(cfg.pass);
  return user && pass ? `Basic ${Buffer.from(`${user}:${pass}`).toString('base64')}` : null;
}

async function call(
  url: string,
  init: PinnedRequestInit,
  headers: Record<string, string>,
): Promise<TicketActionResult> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const controller = new AbortController();
    timer = setTimeout(() => controller.abort(), 5000);
    const response = await requestPinnedPublicUrl(url, { ...init, headers, signal: controller.signal } as PinnedRequestInit);
    clearTimeout(timer);
    if (response.status >= 200 && response.status < 300) return result(true, response.status, null);
    return result(false, response.status, 'PROVIDER_REFUSED', `provider answered ${response.status}`);
  } catch (error: any) {
    if (timer) clearTimeout(timer);
    return result(false, null, 'PROVIDER_UNREACHABLE', String(error?.message || error).slice(0, 200));
  }
}

/** Post a plain-text comment on the linked ticket. */
export async function commentTicket(link: TicketLinkRow, comment: string): Promise<TicketActionResult> {
  const text = String(comment ?? '').trim().slice(0, 4000);
  if (!text) return result(false, null, 'PROVIDER_REFUSED', 'comment must not be empty');
  const provider = link.provider as TicketProvider;

  if (provider === 'jira') {
    const cfg = await readIntegrationConfig('jira');
    const base = trimmed(cfg.url).replace(/\/+$/, '');
    const auth = authFor(cfg, 'jira');
    if (!base || !auth) return result(false, null, 'NOT_CONFIGURED');
    return call(
      `${base}/rest/api/3/issue/${encodeURIComponent(link.externalKey)}/comment`,
      {
        method: 'POST',
        body: JSON.stringify({
          body: { type: 'doc', version: 1, content: [{ type: 'paragraph', content: [{ type: 'text', text }] }] },
        }),
      },
      { 'Content-Type': 'application/json', Authorization: auth },
    );
  }

  const cfg = await readIntegrationConfig('servicenow');
  const base = trimmed(cfg.url).replace(/\/+$/, '');
  const auth = authFor(cfg, 'servicenow');
  if (!base || !auth) return result(false, null, 'NOT_CONFIGURED');
  const incident = encodeURIComponent(link.externalId || link.externalKey);
  return call(
    `${base}/api/now/table/incident/${incident}`,
    { method: 'PATCH', body: JSON.stringify({ comments: text }) },
    { 'Content-Type': 'application/json', Authorization: auth },
  );
}

/**
 * Close the linked ticket. Jira needs an explicit transition id (the API has no
 * universal "close"); without one this refuses BEFORE any request. ServiceNow
 * closes by setting its numeric state (default 7).
 */
export async function closeTicket(link: TicketLinkRow, comment?: string): Promise<TicketActionResult> {
  const provider = link.provider as TicketProvider;
  const text = String(comment ?? '').trim().slice(0, 4000);

  if (provider === 'jira') {
    const cfg = await readIntegrationConfig('jira');
    const base = trimmed(cfg.url).replace(/\/+$/, '');
    const auth = authFor(cfg, 'jira');
    const transitionId = trimmed(cfg.closeTransitionId);
    if (!base || !auth) return result(false, null, 'NOT_CONFIGURED');
    if (!transitionId) return result(false, null, 'CLOSE_TRANSITION_NOT_CONFIGURED');
    return call(
      `${base}/rest/api/3/issue/${encodeURIComponent(link.externalKey)}/transitions`,
      {
        method: 'POST',
        body: JSON.stringify({
          transition: { id: transitionId },
          ...(text ? { update: { comment: [{ add: { body: { type: 'doc', version: 1, content: [{ type: 'paragraph', content: [{ type: 'text', text }] }] } } }] } } : {}),
        }),
      },
      { 'Content-Type': 'application/json', Authorization: auth },
    );
  }

  const cfg = await readIntegrationConfig('servicenow');
  const base = trimmed(cfg.url).replace(/\/+$/, '');
  const auth = authFor(cfg, 'servicenow');
  if (!base || !auth) return result(false, null, 'NOT_CONFIGURED');
  const incident = encodeURIComponent(link.externalId || link.externalKey);
  const closeState = trimmed(cfg.closeState) || '7';
  return call(
    `${base}/api/now/table/incident/${incident}`,
    {
      method: 'PATCH',
      body: JSON.stringify({ state: closeState, ...(text ? { comments: text } : {}) }),
    },
    { 'Content-Type': 'application/json', Authorization: auth },
  );
}
