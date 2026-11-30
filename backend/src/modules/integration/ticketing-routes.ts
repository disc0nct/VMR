import { Router } from 'express';
import { prisma } from '../../lib/prisma.js';
import { withDurableWrite } from '../../lib/db.js';
import { resolveTenantScope, unresolvedScopeResponse } from '../../lib/tenant.js';
import { asyncHandler } from '../../middleware/async-handler.js';
import { VmrError } from '../../lib/errors.js';
import { readIntegrationConfig } from '../../lib/integration-credentials.js';
import { createJiraTicket, createServiceNowTicket } from './dispatcher.js';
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

export const ticketingRouter = Router();

ticketingRouter.get('/test', asyncHandler(async (req, res) => {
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

ticketingRouter.post('/:provider/tickets', asyncHandler(async (req, res) => {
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

ticketingRouter.get('/tickets', asyncHandler(async (req, res) => {
  const scoped = await ticketLinkScope(req, res);
  if (!scoped) return;
  const findingId = typeof req.query.findingId === 'string' ? req.query.findingId : undefined;
  const links = await listTicketLinks(prisma, scoped.tenantId, findingId);
  return res.json({ tickets: links });
}));

ticketingRouter.post('/tickets/:id/comment', asyncHandler(async (req, res) => {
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

ticketingRouter.post('/tickets/:id/close', asyncHandler(async (req, res) => {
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
ticketingRouter.post('/webhook/:provider', asyncHandler(async (req, res) => {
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
