import { describe, it, expect } from 'vitest';
import crypto from 'node:crypto';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { appendAudit, verifyChain, verifyChainDetailed } from './routes.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { isSqliteUrl } from '../../lib/db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
function bearer(role: string) {
  return `Bearer ${jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
}

describe('audit full-chain verify endpoint', () => {
  const ACTION = 'chain.verify.probe.' + Math.random().toString(36).slice(2, 8);

  it('appends probe events (append-only, not cleaned)', async () => {
    for (let i = 1; i <= 2; i++) {
      const ev = await appendAudit({ action: ACTION, targetType: 'test', targetId: `chain-probe-${i}`, afterJson: { i } });
      expect((ev as any).id).toBeTruthy();
    }
  });

  it('GET /verify returns intact chain shape { chainValid, events, checkedAt }', async () => {
    // Read-only role (Auditor) must succeed: same RBAC as GET /api/v1/audit.
    const res = await request(app).get('/api/v1/audit/verify').set('Authorization', bearer('Auditor'));
    expect(res.status).toBe(200);
    expect(res.body.chainValid).toBe(true);
    expect(typeof res.body.events).toBe('number');
    expect(res.body.events).toBeGreaterThanOrEqual(2);
    expect(typeof res.body.checkedAt).toBe('string');
    expect(Number.isNaN(new Date(res.body.checkedAt).getTime())).toBe(false);
  });

  it('GET /verify exposes valid alias mirroring chainValid (field-UI compat)', async () => {
    const res = await request(app).get('/api/v1/audit/verify').set('Authorization', bearer('Auditor'));
    expect(res.status).toBe(200);
    expect(typeof res.body.chainValid).toBe('boolean');
    expect(res.body.valid).toBe(res.body.chainValid);
  });

  it('tolerates a pre-v2 undefined-dropped row (legacyTolerated), still catches tamper', async () => {
    // Pure unit test (no DB): legacy append hashed WITHOUT the targetId key
    // (undefined dropped by JSON.stringify); the row reads back with NULL.
    const createdAt = new Date().toISOString();
    const legacyPayload = JSON.stringify({ id: 'a_leg1', tenantId: 't_default', actorId: 'system', action: 'probe.legacy', targetType: 'test', beforeJson: null, afterJson: { i: 1 }, createdAt, prevHash: 'genesis' });
    const hashChain = crypto.createHash('sha256').update(legacyPayload).digest('hex');
    const row: any = { id: 'a_leg1', tenantId: 't_default', actorId: 'system', action: 'probe.legacy', targetType: 'test', targetId: null, beforeJson: null, afterJson: { i: 1 }, createdAt, prevHash: 'genesis', hashChain };
    const v = verifyChainDetailed([row]);
    expect(v.valid).toBe(true);
    expect(v.legacyTolerated).toBe(1);
    expect(verifyChain([row])).toBe(true);
    expect(verifyChainDetailed([{ ...row, afterJson: { i: 2 } }]).valid).toBe(false);
  });

  // Full recompute walks the ENTIRE chain (83k+ events on a live dev DB),
  // so this test gets a generous timeout — the default 5s is for unit-speed.
  it('full recompute detects a tampered event', { timeout: 180000 }, async () => {
    const dbOk = await isDbAvailable();
    if (dbOk) {
      // Tamper the newest probe event in place, verify the endpoint flips to
      // false, then restore the exact raw row so the shared chain stays valid.
      const target: any = await prisma.auditEvent.findFirst({ where: { action: ACTION }, orderBy: [{ createdAt: 'desc' }, { id: 'desc' }] });
      expect(target).toBeTruthy();
      const rawBefore = target.beforeJson;
      const rawAfter = target.afterJson;
      try {
        const tampered = isSqliteUrl() ? JSON.stringify({ tampered: true }) : { tampered: true };
        await prisma.auditEvent.update({ where: { id: target.id }, data: { afterJson: tampered as any } });
        const bad = await request(app).get('/api/v1/audit/verify').set('Authorization', bearer('Auditor'));
        expect(bad.status).toBe(200);
        expect(bad.body.chainValid).toBe(false);
        expect(bad.body.valid).toBe(false);
        expect(typeof bad.body.events).toBe('number');
      } finally {
        await prisma.auditEvent.update({ where: { id: target.id }, data: { beforeJson: rawBefore as any, afterJson: rawAfter as any } }).catch(() => {});
      }
      const restored = await request(app).get('/api/v1/audit/verify').set('Authorization', bearer('Auditor'));
      expect(restored.status).toBe(200);
      expect(restored.body.chainValid).toBe(true);
      return;
    }
    // Memory fallback: tamper a copy through the same full-recompute function.
    const { getAuditChain } = await import('./routes.js');
    const chainArr: any[] = await getAuditChain();
    expect(verifyChain(chainArr)).toBe(true);
    const tampered = chainArr.map((e: any) => ({ ...e }));
    tampered[tampered.length - 1] = { ...tampered[tampered.length - 1], afterJson: { tampered: true } };
    expect(verifyChain(tampered)).toBe(false);
  });
});
