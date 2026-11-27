/**
 * F-07: durable per-finding ticket links + signed inbound sync.
 *
 * The one rule this module exists to enforce: a link is only ever created from
 * a ticket key the provider actually issued. Callers pass the creation receipt
 * from `dispatcher.createJiraTicket`/`createServiceNowTicket`; nothing here
 * mints a key. Inbound deliveries are accepted only with an HMAC over the raw
 * body, and an external status change updates the LINK, never the finding's
 * lifecycle - an external system cannot mark a vulnerability fixed.
 */
import crypto from 'node:crypto';
import { prisma } from '../../lib/prisma.js';

export type TicketProvider = 'jira' | 'servicenow';
export type TicketLinkState = 'open' | 'in_progress' | 'resolved' | 'closed';

export interface TicketLinkRow {
  id: string;
  tenantId: string;
  findingId: string;
  provider: string;
  externalKey: string;
  externalUrl: string | null;
  externalId: string | null;
  state: string;
  lastSyncedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

export class TicketLinkError extends Error {
  readonly code:
    | 'PROVIDER_INVALID'
    | 'LINK_CONFLICT'
    | 'LINK_NOT_FOUND'
    | 'SIGNATURE_INVALID'
    | 'SECRET_NOT_CONFIGURED'
    | 'PAYLOAD_INVALID'
    | 'LINK_UNRESOLVED';

  constructor(code: TicketLinkError['code'], message: string) {
    super(message);
    this.name = 'TicketLinkError';
    this.code = code;
  }
}

export function isTicketProvider(value: unknown): value is TicketProvider {
  return value === 'jira' || value === 'servicenow';
}

export function requireTicketProvider(value: unknown): TicketProvider {
  if (!isTicketProvider(value)) throw new TicketLinkError('PROVIDER_INVALID', 'provider must be jira or servicenow');
  return value;
}

/**
 * Insert a link, or return the existing one for the same (finding, provider).
 * A different key for the same pair is a real conflict: silently replacing it
 * would strand the previous ticket.
 */
export async function createTicketLink(
  db: any,
  input: {
    tenantId: string;
    findingId: string;
    provider: TicketProvider;
    externalKey: string;
    externalUrl?: string | null;
    externalId?: string | null;
    state?: TicketLinkState;
  },
): Promise<{ link: TicketLinkRow; created: boolean }> {
  const data = {
    tenantId: input.tenantId,
    findingId: input.findingId,
    provider: input.provider,
    externalKey: input.externalKey,
    externalUrl: input.externalUrl ?? null,
    externalId: input.externalId ?? null,
    state: input.state ?? 'open',
  };
  try {
    const link = await db.ticketLink.create({ data });
    return { link, created: true };
  } catch (error: any) {
    if (String(error?.code || '') !== 'P2002') throw error;
    const existing = await db.ticketLink.findUnique({
      where: { findingId_provider: { findingId: input.findingId, provider: input.provider } },
    });
    if (!existing) throw error;
    if (existing.externalKey !== input.externalKey) {
      throw new TicketLinkError(
        'LINK_CONFLICT',
        `finding ${input.findingId} is already linked to ${existing.provider} ticket ${existing.externalKey}`,
      );
    }
    return { link: existing, created: false };
  }
}

export async function listTicketLinks(db: any, tenantId: string, findingId?: string): Promise<TicketLinkRow[]> {
  const where: any = { tenantId };
  if (findingId) where.findingId = findingId;
  return db.ticketLink.findMany({ where, orderBy: { updatedAt: 'desc' }, take: 200 });
}

export async function getTicketLink(db: any, tenantId: string, id: string): Promise<TicketLinkRow | null> {
  return db.ticketLink.findFirst({ where: { id, tenantId } });
}

export function ticketWebhookSecret(): string {
  return String(process.env.TICKETING_WEBHOOK_SECRET || '').trim();
}

/** `sha256=<hex>` over the exact raw body. A missing secret fails closed. */
export function verifyTicketSignature(rawBody: Buffer | string, header: string | undefined, secret = ticketWebhookSecret()): boolean {
  if (!secret) throw new TicketLinkError('SECRET_NOT_CONFIGURED', 'TICKETING_WEBHOOK_SECRET is not configured');
  const presented = String(header || '').trim().replace(/^sha256=/i, '');
  if (!/^[0-9a-f]{64}$/i.test(presented)) return false;
  const expected = crypto.createHmac('sha256', secret).update(rawBody).digest();
  const actual = Buffer.from(presented, 'hex');
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

export function mapJiraState(name: string | null | undefined): TicketLinkState | null {
  const value = String(name || '').trim().toLowerCase();
  if (!value) return null;
  if (/(done|closed|resolved|complete)/.test(value)) return 'closed';
  if (/(review|resolved)/.test(value)) return 'resolved';
  if (/(progress|doing|indeterminate)/.test(value)) return 'in_progress';
  if (/(open|new|to do|backlog)/.test(value)) return 'open';
  return null;
}

export function mapServiceNowState(state: unknown): TicketLinkState | null {
  const value = String(state ?? '').trim().toLowerCase();
  if (!value) return null;
  // ServiceNow incident states: 1 New, 2 In Progress, 3 On Hold, 6 Resolved, 7 Closed.
  if (value === '7' || value === 'closed' || value === 'cancelled') return 'closed';
  if (value === '6' || value === 'resolved') return 'resolved';
  if (value === '2' || value === '3' || value === 'in_progress' || value === 'on_hold') return 'in_progress';
  if (value === '1' || value === 'new' || value === 'open') return 'open';
  return null;
}

export interface InboundTicketEnvelope {
  deliveryId: string;
  externalKey: string;
  externalId: string | null;
  state: TicketLinkState | null;
  comment: string | null;
}

/**
 * Accept either the provider's native shape or a small normalized envelope.
 * Jira: `{ issue: { key, id, fields: { status: { name } } } }` or `{ key, state }`.
 * ServiceNow: `{ number, sys_id, state }` or `{ key, id, state }`.
 * A comment is optional; a state change without a key is not resolvable.
 */
export function normalizeInboundTicket(
  provider: TicketProvider,
  payload: any,
  headers: Record<string, string | string[] | undefined> = {},
): InboundTicketEnvelope {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new TicketLinkError('PAYLOAD_INVALID', 'webhook body must be a JSON object');
  }
  const header = (name: string): string | null => {
    const raw = headers[name] ?? headers[name.toLowerCase()];
    const value = Array.isArray(raw) ? raw[0] : raw;
    return value == null ? null : String(value);
  };
  const deliveryId = String(
    payload.deliveryId ?? payload.event_id ?? payload.eventId
      ?? header('x-atlassian-webhook-identifier') ?? header('x-servicenow-webhook-id')
      ?? header('x-vmr-delivery-id') ?? '',
  ).trim();
  if (!deliveryId || deliveryId.length > 200) {
    throw new TicketLinkError('PAYLOAD_INVALID', 'a delivery id is required (body or provider header)');
  }

  if (provider === 'jira') {
    const issue = payload.issue ?? {};
    const externalKey = String(issue.key ?? payload.key ?? '').trim();
    if (!externalKey) throw new TicketLinkError('PAYLOAD_INVALID', 'Jira delivery did not name an issue key');
    const statusName = issue.fields?.status?.name ?? payload.state ?? null;
    return {
      deliveryId,
      externalKey,
      externalId: issue.id == null ? null : String(issue.id),
      state: mapJiraState(statusName),
      comment: payload.comment == null ? null : String(payload.comment).slice(0, 4000),
    };
  }

  const externalKey = String(payload.number ?? payload.key ?? payload.sys_id ?? payload.incident ?? '').trim();
  if (!externalKey) throw new TicketLinkError('PAYLOAD_INVALID', 'ServiceNow delivery did not name an incident');
  return {
    deliveryId,
    externalKey,
    externalId: payload.sys_id == null ? null : String(payload.sys_id),
    state: mapServiceNowState(payload.state ?? payload.incident_state),
    comment: payload.comment == null ? null : String(payload.comment).slice(0, 4000),
  };
}

/**
 * Apply one verified inbound delivery to its link. Idempotent by delivery id:
 * a replay returns `duplicate:true` and changes nothing. The finding is not
 * touched - see the module header.
 */
export async function applyInboundTicket(
  db: any,
  provider: TicketProvider,
  envelope: InboundTicketEnvelope,
): Promise<{ link: TicketLinkRow; applied: boolean; duplicate: boolean }> {
  const link = await db.ticketLink.findFirst({
    where: { provider, externalKey: envelope.externalKey },
  });
  if (!link) throw new TicketLinkError('LINK_UNRESOLVED', `no ${provider} link for ${envelope.externalKey}`);

  const body = JSON.stringify({
    state: envelope.state,
    comment: envelope.comment,
    externalId: envelope.externalId,
  });
  try {
    await db.ticketLinkEvent.create({
      data: {
        linkId: link.id,
        direction: 'inbound',
        kind: envelope.state ?? 'comment',
        deliveryId: envelope.deliveryId,
        body,
      },
    });
  } catch (error: any) {
    if (String(error?.code || '') !== 'P2002') throw error;
    return { link, applied: false, duplicate: true };
  }

  const updated = await db.ticketLink.update({
    where: { id: link.id },
    data: {
      ...(envelope.state ? { state: envelope.state } : {}),
      ...(envelope.externalId ? { externalId: envelope.externalId } : {}),
      lastSyncedAt: new Date(),
    },
  });
  return { link: updated, applied: true, duplicate: false };
}

/** Shared read-only access for routes/tests that do not need a transaction. */
export function ticketLinksDb(): any {
  return prisma;
}
