import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { prisma } from '../lib/prisma.js';
import { requireDb } from '../../tests/require-db.js';
import { sweepScanWatchdog, SCAN_BUDGET_MS, OFFLINE_ALERT_AFTER_MS } from './scan-watchdog.js';

// fix26 behavioral pin. Schema truth (BOTH providers): Scan.startedAt and
// Agent.lastHeartbeat are NOT NULL with @default(now()). A null-equality arm
// on such columns is not "defensive" — Prisma rejects it at
// query-validation time, the sweep catch-all swallows the throw, and stuck /
// silent detection silently stops working (scansFailed permanently 0). So the
// contract is: plain age-based lt filters (grep-pinned in
// lib/hardening-campaign.test.ts) + this behavioral pin below.
// Blast-radius note: the sweep is global by design — it may also fail OTHER
// stale requested scans in the shared test.db (same as production behavior
// on a live fleet), so this test asserts on its OWN rows.
const uid = () => Math.random().toString(36).slice(2, 8);

describe('scan-watchdog stuck/silent detection (fix26)', () => {
  it('no equals:null arms (they would void the sweep at validation time)', () => {
    const t = fs.readFileSync(path.resolve(__dirname, './scan-watchdog.ts'), 'utf8');
    expect(t).not.toMatch(/equals:\s*null/);
  });

  it('aged requested scan is failed; silent host alerts', async () => {
    // BE-036: this returned early when the probe missed, which is the exact
    // failure this file exists to prevent — `scansFailed` staying 0 while a sweep
    // that stopped working reported a clean zero.
    await requireDb('worker/scan-watchdog.test.ts');
    expect(SCAN_BUDGET_MS).toBe(30 * 60 * 1000);
    expect(OFFLINE_ALERT_AFTER_MS).toBe(10 * 60 * 1000);
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    const tag = uid();
    const dev: any = await prisma.device.create({ data: { id: 'dev_wd_' + tag, tenantId: tenant.id, hostname: 'wd-' + tag, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any });
    try {
      const scan: any = await prisma.scan.create({ data: { deviceId: dev.id, status: 'requested' } as any });
      await prisma.scan.update({ where: { id: scan.id }, data: { startedAt: new Date(Date.now() - 2 * SCAN_BUDGET_MS) } as any });
      await prisma.agent.upsert({
        where: { deviceId: dev.id },
        update: { lastHeartbeat: new Date(Date.now() - 2 * OFFLINE_ALERT_AFTER_MS) } as any,
        create: { deviceId: dev.id, version: '0.0.0-test', status: 'active', lastHeartbeat: new Date(Date.now() - 2 * OFFLINE_ALERT_AFTER_MS) } as any,
      });
      const out = await sweepScanWatchdog();
      expect(out.scansFailed).toBeGreaterThanOrEqual(1);
      const after: any = await prisma.scan.findUnique({ where: { id: scan.id } });
      expect(after?.status).toBe('failed');
      expect(out.offlineAlerts).toBeGreaterThanOrEqual(1);
    } finally {
      await prisma.scan.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      await prisma.agent.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: dev.id } }).catch(() => {});
    }
  }, 30000);
});
