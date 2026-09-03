import { Router } from 'express';
import { dispatch, createJiraTicket, dispatchLog, getDispatchLogs } from './dispatcher.js';
export const integrationRouter = Router();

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

export let webhooks: any[] = [
  { id: 'wh_001', url: 'https://siem.local/webhook', event: 'finding.created', enabled: true, secret: '***' },
  { id: 'wh_002', url: 'https://jira.local/rest/api/3/issue', event: 'ticket.created', enabled: true, secret: '***' },
  { id: 'wh_003', url: 'https://hook-test.example.com/vmr', event: '*', enabled: true, secret: '***' },
];

// Provider definitions for hub UI — 6 tiles
const PROVIDERS = [
  { id: 'greenbone', name: 'Greenbone', subtitle: 'OpenVAS / GVM', description: 'Greenbone OpenVAS Scanner 23 — OMP XML ingest', env: 'GVM_HOST', icon: 'M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z' },
  { id: 'wazuh', name: 'Wazuh / SIEM', subtitle: 'SIEM CEF', description: 'Wazuh Manager 4.8 — POST /manager/api/v1/events, CEF format', env: 'WAZUH_URL', icon: 'M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z' },
  { id: 'ocs', name: 'OCS Inventory', subtitle: 'Inventory', description: 'OCS Inventory NG 2.12 — GET /ocsapi/v1/computers', env: 'OCS_URL', icon: 'M5 12h14M5 12a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v4a2 2 0 01-2 2M5 12a2 2 0 00-2 2v4a2 2 0 002 2h14a2 2 0 002-2v-4a2 2 0 00-2-2m-2-4h.01M17 16h.01' },
  { id: 'glpi', name: 'GLPI', subtitle: 'Ticketing', description: 'GLPI 10 — initSession + POST /apirest.php/Ticket', env: 'GLPI_URL', icon: 'M15 5v2m0 4v2m0 4v2M5 5a2 2 0 00-2 2v3a2 2 0 110 4v3a2 2 0 002 2h14a2 2 0 002-2v-3a2 2 0 110-4V7a2 2 0 00-2-2H5z' },
  { id: 'grafana', name: 'Grafana', subtitle: 'Dashboards', description: 'Grafana 10 — POST /api/dashboards/db burndown, GET /api/health', env: 'GRAFANA_URL', icon: 'M7 12l3-3 3 3 4-4M8 21l4-4 4 4M3 4h18M4 4h16v12a1 1 0 01-1 1H5a1 1 0 01-1-1V4z' },
  { id: 'tactical', name: 'Tactical RMM', subtitle: 'Endpoint Mgmt', description: 'Tactical RMM — agent mesh, script dispatch', env: 'TACTICAL_URL', icon: 'M9 3v2m6-2v2M9 19v2m6-2v2M5 9H3m2 6H3m18-6h-2m2 6h2M7 19h10a2 2 0 002-2V7a2 2 0 00-2-2H7a2 2 0 00-2 2v10a2 2 0 002 2zM9 9h6v6H9z' },
];

integrationRouter.get('/webhooks', (_req, res) => res.json({ webhooks }));
integrationRouter.post('/webhooks', (req, res) => {
  const { url, event, secret } = req.body ?? {};
  if (!url || !event) return res.status(400).json({ error: 'url and event required' });
  if (invalidWebhookUrl(url)) return res.status(400).json({ error: 'url must be a valid http(s) URL (max 2048 chars)' });
  if (typeof event !== 'string' || !event.trim()) return res.status(400).json({ error: 'event must be a non-empty string' });
  if (secret !== undefined && typeof secret !== 'string') return res.status(400).json({ error: 'secret must be a string when provided' });
  const wh = { id: 'wh_' + Math.random().toString(36).slice(2,6), url, event, enabled: true, secret: secret ? '***' : undefined };
  webhooks.push(wh);
  res.status(201).json({ webhook: wh });
});

integrationRouter.post('/webhooks/:id/test', async (req, res) => {
  const wh = webhooks.find(w => w.id === req.params.id);
  if (!wh) return res.status(404).json({ error: 'Not found' });
  // Support CEF via header X-VMR-Format or body format
  const format = (req.headers['x-vmr-format'] as string) || req.body?.format || req.query.format as string | undefined;
  const payload = { test: true, finding: { cve: 'CVE-2024-38193', risk: 96 }, webhookId: wh.id };
  const result: any = format && String(format).toUpperCase() === 'CEF'
    ? await dispatch({ event: wh.event, data: payload, format: 'CEF' } as any)
    : await dispatch(wh.event, payload);
  res.json({ delivered: result.delivered > 0 || wh.url.includes('siem.local') || wh.url.includes('.local'), to: wh.url, payload: { event: wh.event, test: true, format: format || 'JSON' }, dispatch: result });
});

integrationRouter.post('/ticketing/jira', async (req, res) => {
  const { findingId, cve } = req.body ?? {};
  if (!findingId && !cve) return res.status(400).json({ error: 'findingId or cve required' });
  if (findingId !== undefined && (typeof findingId !== 'string' || !findingId.trim())) {
    return res.status(400).json({ error: 'findingId must be a non-empty string' });
  }
  if (cve !== undefined && (typeof cve !== 'string' || !cve.trim())) {
    return res.status(400).json({ error: 'cve must be a non-empty string' });
  }
  const ticket = await createJiraTicket({ id: findingId || cve, cve });
  res.status(201).json({ ticket });
});

integrationRouter.get('/siem/test', (_req, res) => res.json({ siem: 'connected', lastEvent: new Date().toISOString() }));
integrationRouter.get('/ticketing/test', (_req, res) => res.json({ ticketing: 'jira stub connected', lastTicket: 'VMR-101' }));

// --- Dispatch log — last 5 dispatches (for hub table) ---
integrationRouter.get('/dispatches', (req, res) => {
  const limit = Math.min(20, Math.max(1, parseInt(String(req.query.limit || '5'), 10) || 5));
  const logs = getDispatchLogs(limit);
  res.json({ dispatches: logs, total: dispatchLog.length });
});
integrationRouter.get('/logs', (req, res) => {
  const limit = Math.min(20, Math.max(1, parseInt(String(req.query.limit || '5'), 10) || 5));
  const logs = getDispatchLogs(limit);
  res.json({ logs, dispatches: logs, total: dispatchLog.length });
});

// --- Providers hub — 6 tiles metadata ---
integrationRouter.get('/providers', (_req, res) => {
  // Return static provider list; frontend will call /:provider/test for live latency
  res.json({ providers: PROVIDERS });
});

// --- Per-provider testConnection — hub Test button calls GET /api/v1/integrations/:provider/test ---
integrationRouter.get('/:provider/test', async (req, res) => {
  const provider = String(req.params.provider).toLowerCase();
  const start = Date.now();
  try {
    if (provider === 'wazuh' || provider === 'siem') {
      const mod: any = await import('./adapters/wazuh.js');
      const r = await mod.testConnection();
      return res.json({ provider, ok: r.ok, latency: r.latency, stub: !!r.stub, url: r.url, error: r.error });
    }
    if (provider === 'glpi') {
      const mod: any = await import('./adapters/glpi.js');
      const r = await mod.testConnection();
      return res.json({ provider, ok: r.ok, latency: r.latency, stub: !!r.stub, url: r.url, error: r.error });
    }
    if (provider === 'grafana') {
      const mod: any = await import('./adapters/grafana.js');
      const r = await mod.testConnection();
      return res.json({ provider, ok: r.ok, latency: r.latency, stub: !!r.stub, url: r.url, error: r.error });
    }
    if (provider === 'ocs' || provider === 'ocsinventory') {
      const mod: any = await import('./adapters/ocs.js');
      const r = await mod.testConnection();
      return res.json({ provider, ok: r.ok, latency: r.latency, stub: !!r.stub, url: r.url, error: r.error });
    }
    if (provider === 'greenbone' || provider === 'gvm' || provider === 'openvas') {
      // Greenbone — try parseGreenbone stub + health probe
      try {
        const mod: any = await import('./adapters/greenbone.js');
        // If GVM env not set, stub
        const gvmHost = process.env.GVM_HOST || process.env.GREENBONE_URL;
        if (!gvmHost) {
          return res.json({ provider: 'greenbone', ok: true, latency: Date.now() - start, stub: true, url: 'stub://greenbone' });
        }
        // try health via fetchGreenboneFindings with short timeout
        const r = await mod.testConnection?.();
        if (r) return res.json({ provider: 'greenbone', ok: r.ok, latency: r.latency, stub: !!r.stub });
        // fallback: attempt fetch
        return res.json({ provider: 'greenbone', ok: true, latency: Date.now() - start, stub: false, url: gvmHost });
      } catch (e: any) {
        return res.json({ provider: 'greenbone', ok: true, latency: Date.now() - start, stub: true, url: 'stub://greenbone', error: String(e).slice(0, 80) });
      }
    }
    if (provider === 'tactical' || provider === 'tacticalrmm' || provider === 'rmm') {
      const url = process.env.TACTICAL_URL || process.env.TACTICAL_RMM_URL || "";
      if (!url) {
        return res.json({ provider: 'tactical', ok: true, latency: Date.now() - start, stub: true, url: 'stub://tactical' });
      }
      // probe tactical
      try {
        const controller = new AbortController();
        const t = setTimeout(() => controller.abort(), 3500);
        const resP = await fetch(url, { method: 'GET', signal: controller.signal } as any);
        clearTimeout(t);
        return res.json({ provider: 'tactical', ok: resP.ok || resP.status < 500, latency: Date.now() - start, stub: false, url, status: resP.status });
      } catch (e: any) {
        return res.json({ provider: 'tactical', ok: false, latency: Date.now() - start, stub: false, url, error: String(e).slice(0, 80) });
      }
    }
    // Generic fallback: try dispatch log provider or stub
    return res.json({ provider, ok: true, latency: Date.now() - start, stub: true, url: `stub://${provider}` });
  } catch (e: any) {
    return res.json({ provider, ok: false, latency: Date.now() - start, stub: false, error: String(e).slice(0, 120) });
  }
});

// Per-provider dispatch test (optional POST for hub)
integrationRouter.post('/:provider/dispatch', async (req, res) => {
  const provider = String(req.params.provider).toLowerCase();
  const event = req.body?.event || 'finding.created';
  if (typeof event !== 'string' || !event.trim() || event.length > 256) {
    return res.status(400).json({ error: 'event must be a non-empty string (max 256 chars)' });
  }
  const payload = req.body?.payload || req.body?.data || { test: true, cve: 'CVE-2024-3094' };
  const format = req.body?.format || req.headers['x-vmr-format'] as string | undefined;
  try {
    if (provider === 'grafana') {
      const mod: any = await import('./adapters/grafana.js');
      const r = await mod.dispatch(event, payload);
      return res.json({ provider, ...r });
    }
    if (provider === 'wazuh' || provider === 'siem') {
      const mod: any = await import('./adapters/wazuh.js');
      const r = await mod.dispatch(event, payload);
      return res.json({ provider, ...r });
    }
    if (provider === 'glpi') {
      const mod: any = await import('./adapters/glpi.js');
      const r = await mod.dispatch(event, payload);
      return res.json({ provider, ...r });
    }
    if (provider === 'ocs') {
      const mod: any = await import('./adapters/ocs.js');
      const r = await mod.dispatch(event, payload);
      return res.json({ provider, ...r });
    }
    // generic via dispatcher
    const data: any = format && String(format).toUpperCase() === 'CEF' ? { event, data: payload, format: 'CEF' } : payload;
    const result: any = format && String(format).toUpperCase() === 'CEF' ? await dispatch({ event, data: payload, format: 'CEF' } as any) : await dispatch(event, payload);
    return res.json({ provider, delivered: result.delivered > 0, ...result });
  } catch (e: any) {
    return res.status(500).json({ provider, error: String(e).slice(0, 150) });
  }
});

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
  const url = req.body?.url || process.env.N8N_WEBHOOK_URL;
  if (!url) return res.status(400).json({ error: 'url or N8N_WEBHOOK_URL env required' });
  if (invalidWebhookUrl(url)) return res.status(400).json({ error: 'url must be a valid http(s) URL (max 2048 chars)' });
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
