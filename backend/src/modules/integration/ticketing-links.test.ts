import { afterAll, beforeEach, describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import {
  applyInboundTicket,
  createTicketLink,
  listTicketLinks,
  mapJiraState,
  mapServiceNowState,
  normalizeInboundTicket,
  TicketLinkError,
  verifyTicketSignature,
} from './ticketing-links.js';

const TENANT = 'ticket-links-test';

async function clean(): Promise<void> {
  await prisma.ticketLinkEvent.deleteMany({ where: { link: { tenantId: TENANT } } }).catch(() => {});
  await prisma.ticketLink.deleteMany({ where: { tenantId: TENANT } }).catch(() => {});
}

beforeEach(async () => {
  await requireDb('modules/integration/ticketing-links.test.ts');
  await clean();
});

afterAll(clean);

describe('F-07 inbound signature', () => {
  it('accepts an HMAC over the exact bytes, rejects a changed body, and fails closed without a secret', () => {
    const secret = 'ticket-secret';
    const body = Buffer.from('{"issue":{"key":"VMR-1"}}', 'utf8');
    const hex = crypto.createHmac('sha256', secret).update(body).digest('hex');

    expect(verifyTicketSignature(body, `sha256=${hex}`, secret)).toBe(true);
    expect(verifyTicketSignature(body, hex, secret)).toBe(true);
    expect(verifyTicketSignature(Buffer.from('{"issue":{"key":"VMR-2"}}'), hex, secret)).toBe(false);
    expect(verifyTicketSignature(body, 'sha256=not-hex', secret)).toBe(false);
    expect(verifyTicketSignature(body, undefined, secret)).toBe(false);

    // POSITIVE CONTROL for the "missing secret" claim: the same call is a
    // refusal, not a quiet `false` that a caller could read as "bad signature".
    expect(() => verifyTicketSignature(body, `sha256=${hex}`, '')).toThrow(/TICKETING_WEBHOOK_SECRET/);
  });
});

describe('F-07 provider normalization', () => {
  it('maps Jira and ServiceNow native payloads, including numeric ServiceNow states', () => {
    const jira = normalizeInboundTicket('jira', {
      deliveryId: 'd-1',
      issue: { key: 'VMR-42', id: '1042', fields: { status: { name: 'In Progress' } } },
    });
    expect(jira).toMatchObject({ deliveryId: 'd-1', externalKey: 'VMR-42', externalId: '1042', state: 'in_progress' });

    const snow = normalizeInboundTicket('servicenow', {
      number: 'INC0012345', sys_id: 'sys-9', state: '6', comment: 'patched',
    }, { 'x-servicenow-webhook-id': 'delivery-9' });
    expect(snow).toMatchObject({ deliveryId: 'delivery-9', externalKey: 'INC0012345', externalId: 'sys-9', state: 'resolved', comment: 'patched' });

    expect(mapJiraState('Done')).toBe('closed');
    expect(mapJiraState('To Do')).toBe('open');
    expect(mapJiraState('Waiting for support')).toBeNull();
    expect(mapServiceNowState('2')).toBe('in_progress');
    expect(mapServiceNowState('7')).toBe('closed');
    expect(mapServiceNowState('nonsense')).toBeNull();

    expect(() => normalizeInboundTicket('jira', { deliveryId: 'd', issue: {} })).toThrow(TicketLinkError);
    expect(() => normalizeInboundTicket('jira', { issue: { key: 'VMR-1' } })).toThrow(/delivery id/);
  });
});

describe('F-07 durable links', () => {
  it('creates once, returns the same link on retry, and refuses a different key', async () => {
    const first = await createTicketLink(prisma, {
      tenantId: TENANT, findingId: 'f-1', provider: 'jira', externalKey: 'VMR-1', externalUrl: 'https://j/browse/VMR-1',
    });
    expect(first.created).toBe(true);

    const retry = await createTicketLink(prisma, {
      tenantId: TENANT, findingId: 'f-1', provider: 'jira', externalKey: 'VMR-1',
    });
    expect(retry.created).toBe(false);
    expect(retry.link.id).toBe(first.link.id);

    await expect(createTicketLink(prisma, {
      tenantId: TENANT, findingId: 'f-1', provider: 'jira', externalKey: 'VMR-2',
    })).rejects.toMatchObject({ code: 'LINK_CONFLICT' });

    expect((await listTicketLinks(prisma, TENANT, 'f-1')).length).toBe(1);
  });

  it('applies an inbound state once, and a replayed delivery is a no-op', async () => {
    const { link } = await createTicketLink(prisma, {
      tenantId: TENANT, findingId: 'f-2', provider: 'jira', externalKey: 'VMR-7',
    });
    const envelope = {
      deliveryId: 'delivery-1',
      externalKey: 'VMR-7',
      externalId: '1007',
      state: 'resolved' as const,
      comment: null,
    };
    const first = await applyInboundTicket(prisma, 'jira', envelope);
    expect(first.applied).toBe(true);
    expect(first.link.state).toBe('resolved');
    expect(first.link.externalId).toBe('1007');

    const replay = await applyInboundTicket(prisma, 'jira', envelope);
    expect(replay.duplicate).toBe(true);
    expect(replay.applied).toBe(false);
    expect(await prisma.ticketLinkEvent.count({ where: { linkId: link.id } })).toBe(1);

    await expect(applyInboundTicket(prisma, 'jira', { ...envelope, deliveryId: 'delivery-2', externalKey: 'VMR-404' }))
      .rejects.toMatchObject({ code: 'LINK_UNRESOLVED' });
  });
});
