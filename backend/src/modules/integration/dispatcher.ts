import crypto from 'node:crypto';
import pino from 'pino';

const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

// In-memory webhook store mirror (shared with routes)
export interface Webhook { id: string; url: string; event: string; enabled: boolean; secret?: string; }

let dispatchedCount = 0;

function hmacSign(payload: string, secret: string): string {
  return 'sha256=' + crypto.createHmac('sha256', secret).update(payload).digest('hex');
}

/**
 * Dispatch event to matching webhooks (HMAC signed).
 * Secret from env WEBHOOK_SECRET or per-webhook secret.
 */
export async function dispatch(event: string, data: any): Promise<{ delivered: number; results: any[] }> {
  // Lazy import to avoid cycle
  let webhooks: Webhook[] = [];
  try {
    const mod: any = await import('./routes.js');
    // routes exposes webhooks via exported variable (we’ll make it exported)
    webhooks = mod.webhooks || [];
  } catch {}

  const matching = webhooks.filter((w) => w.enabled && (w.event === event || w.event === '*' || event.startsWith(w.event.replace('*', ''))));
  if (!matching.length) {
    logger.debug({ event }, 'no webhooks for event');
    return { delivered: 0, results: [] };
  }

  const payload = JSON.stringify({ event, timestamp: new Date().toISOString(), data });
  const results: any[] = [];

  for (const wh of matching) {
    const secret = wh.secret && wh.secret !== '***' ? wh.secret : process.env.WEBHOOK_SECRET || 'dev_webhook_secret';
    const sig = hmacSign(payload, secret);
    // On-prem stub: siem.local / jira.local / hook-test-* are simulated without network (air-gapped)
    const isStubUrl = wh.url.includes('siem.local') || wh.url.includes('jira.local') || wh.url.includes('hook-test') || wh.url.includes('example.com');
    if (isStubUrl) {
      logger.info({ event, webhook: wh.id, url: wh.url }, 'webhook stub delivered (no network)');
      results.push({ webhookId: wh.id, status: 200, ok: true, body: 'stub delivered', stub: true });
      dispatchedCount++;
      continue;
    }
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 4000);
      const res = await fetch(wh.url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-VMR-Event': event,
          'X-VMR-Signature': sig,
          'User-Agent': 'VMR-Integration/0.1.0',
        },
        body: payload,
        signal: controller.signal,
      });
      clearTimeout(timeout);
      const text = await res.text().catch(() => '');
      logger.info({ event, webhook: wh.id, status: res.status }, 'webhook delivered');
      results.push({ webhookId: wh.id, status: res.status, ok: res.ok, body: text.slice(0, 500) });
      dispatchedCount++;
    } catch (e: any) {
      logger.warn({ event, webhook: wh.id, err: String(e).slice(0, 150) }, 'webhook failed');
      results.push({ webhookId: wh.id, error: String(e).slice(0, 200) });
    }
  }

  return { delivered: results.filter((r) => r.ok).length, results };
}

export function getDispatchedCount(): number { return dispatchedCount; }

// Jira/ServiceNow stub — in prod, use Jira REST + ServiceNow Table API
export async function createJiraTicket(finding: any): Promise<{ key: string; url: string }> {
  const key = `VMR-${Math.floor(Math.random() * 9000) + 1000}`;
  const url = `https://jira.local/browse/${key}`;
  logger.info({ finding: finding?.id || finding?.cve, key }, 'Jira ticket created (stub)');
  // Simulate webhook on ticket create
  await dispatch('ticket.created', { key, finding, url }).catch(() => {});
  return { key, url };
}

export async function updateJiraTicket(key: string, status: string): Promise<void> {
  logger.info({ key, status }, 'Jira ticket updated (stub)');
  await dispatch('ticket.updated', { key, status }).catch(() => {});
}
