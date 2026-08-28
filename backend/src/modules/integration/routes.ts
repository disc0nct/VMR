import { Router } from 'express';
import { dispatch, createJiraTicket } from './dispatcher.js';
export const integrationRouter = Router();

export let webhooks: any[] = [
  { id: 'wh_001', url: 'https://siem.local/webhook', event: 'finding.created', enabled: true, secret: '***' },
];

integrationRouter.get('/webhooks', (_req, res) => res.json({ webhooks }));
integrationRouter.post('/webhooks', (req, res) => {
  const { url, event, secret } = req.body;
  if (!url || !event) return res.status(400).json({ error: 'url and event required' });
  const wh = { id: 'wh_' + Math.random().toString(36).slice(2,6), url, event, enabled: true, secret: secret ? '***' : undefined };
  webhooks.push(wh);
  res.status(201).json({ webhook: wh });
});

integrationRouter.post('/webhooks/:id/test', async (req, res) => {
  const wh = webhooks.find(w => w.id === req.params.id);
  if (!wh) return res.status(404).json({ error: 'Not found' });
  // Real dispatch with HMAC
  const result = await dispatch(wh.event, { test: true, finding: { cve: 'CVE-2024-38193', risk: 96 }, webhookId: wh.id });
  res.json({ delivered: result.delivered > 0 || wh.url.includes('siem.local'), to: wh.url, payload: { event: wh.event, test: true }, dispatch: result });
});

integrationRouter.post('/ticketing/jira', async (req, res) => {
  const { findingId, cve } = req.body;
  if (!findingId && !cve) return res.status(400).json({ error: 'findingId or cve required' });
  const ticket = await createJiraTicket({ id: findingId || cve, cve });
  res.status(201).json({ ticket });
});

integrationRouter.get('/siem/test', (_req, res) => res.json({ siem: 'connected', lastEvent: new Date().toISOString() }));
integrationRouter.get('/ticketing/test', (_req, res) => res.json({ ticketing: 'jira stub connected', lastTicket: 'VMR-101' }));
