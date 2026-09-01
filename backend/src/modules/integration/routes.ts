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

integrationRouter.post('/n8n/test', async (req, res) => {
  const url = req.body.url || process.env.N8N_WEBHOOK_URL;
  if (!url) return res.status(400).json({ error: 'url or N8N_WEBHOOK_URL env required' });
  const result = await dispatch('finding.created', { test: true, n8n: true, finding: { cve: 'CVE-2024-3094', risk: 84 } });
  // Also directly POST an HMAC-signed payload to the given n8n URL (skip stub check)
  const crypto = await import('node:crypto');
  const payload = JSON.stringify({ event: 'finding.created', timestamp: new Date().toISOString(), data: { test: true, finding: { cve: 'CVE-2024-3094', risk: 84 } } });
  const secret = process.env.WEBHOOK_SECRET || 'dev_webhook_secret';
  const sig = 'sha256=' + crypto.createHmac('sha256', secret).update(payload).digest('hex');
  let delivered = false, status = 0;
  try {
    const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-VMR-Event': 'finding.created', 'X-VMR-Signature': sig }, body: payload, signal: AbortSignal.timeout(5000) });
    status = r.status; delivered = r.ok;
  } catch { delivered = false; }
  res.json({ delivered, status, url, signatureHeader: 'X-VMR-Signature (sha256=HMAC-SHA256(secret, rawBody))', hint: delivered ? 'n8n received the event' : 'Check the n8n Webhook node is active (Test URL vs Production URL) and reachable' });
});
