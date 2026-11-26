/**
 * GET /audit/export — the WHOLE filtered ledger, not the visible page.
 *
 * LVM-039: the Audit page's footer told operators to "Export via /api/v1/audit
 * for SIEM" and offered no control. A client-side export of the 20 visible rows
 * would be a silent truncation of ~115k events, so the server streams the
 * scoped set with keyset pagination. These tests pin:
 *
 *  - every matching event is returned (not just the first page);
 *  - the stored chain fields survive, in ascending chain order, so an external
 *    verifier can recompute the links;
 *  - the count header is the count of the same pinned set;
 *  - CSV quotes embedded quotes and carries the documented header;
 *  - an unknown format is a 400, never a different format by accident.
 */
import { describe, expect, it } from 'vitest';
import request from 'supertest';
import { app } from '../../main.js';
import { appendAudit } from './routes.js';
import { testBearer } from '../../../tests/jwt-test-helper.js';

const ACTION = 'export.probe.' + Math.random().toString(36).slice(2, 8);
const bearer = (role: string) => testBearer(role);

/** Supertest may treat ndjson as binary; buffer it and decode ourselves. */
function bodyText(res: any): string {
  if (Buffer.isBuffer(res.body)) return res.body.toString('utf8');
  if (typeof res.text === 'string' && res.text.length) return res.text;
  return typeof res.body === 'string' ? res.body : '';
}

describe('GET /audit/export (whole filtered ledger)', () => {
  it('seeds three chained probe events', async () => {
    for (let i = 1; i <= 3; i++) {
      await appendAudit({
        action: ACTION,
        targetType: 'test',
        targetId: `export-probe-${i}`,
        afterJson: { i, note: 'a "quoted" value' },
      });
    }
  });

  it('streams every matching event as JSONL in ascending order, with the stored chain', async () => {
    const res = await request(app)
      .get(`/api/v1/audit/export?format=jsonl&action=${ACTION}`)
      .set('Authorization', bearer('Auditor'))
      .buffer(true);
    expect(res.status).toBe(200);
    expect(String(res.headers['content-type'])).toContain('ndjson');
    expect(res.headers['content-disposition']).toContain('.jsonl');
    expect(res.headers['x-vmr-audit-count']).toBe('3');
    const body = bodyText(res);
    expect(body.length, 'the response body was not buffered').toBeGreaterThan(0);
    const lines = body.trim().split('\n').map((l) => JSON.parse(l));
    expect(lines).toHaveLength(3);
    expect(lines.map((l) => l.targetId)).toEqual(['export-probe-1', 'export-probe-2', 'export-probe-3']);
    expect(lines[0].hashChain).toMatch(/^[0-9a-f]{64}$/);
    expect(lines[1].prevHash).toBe(lines[0].hashChain);
    expect(lines[0].afterJson).toEqual({ i: 1, note: 'a "quoted" value' });
    // The stored record, not the list's presentation enrichment.
    expect(lines[0]).toHaveProperty('beforeJson');
  });

  it('streams CSV with a documented header and escaped quotes', async () => {
    const res = await request(app)
      .get(`/api/v1/audit/export?format=csv&action=${ACTION}`)
      .set('Authorization', bearer('Auditor'));
    expect(res.status).toBe(200);
    expect(String(res.headers['content-type'])).toContain('text/csv');
    const lines = String(res.text).trim().split('\n');
    expect(lines[0]).toBe('id,createdAt,action,targetType,targetId,actorId,hashChain,prevHash,beforeJson,afterJson');
    expect(lines).toHaveLength(4);
    expect(lines[1]).toContain('export-probe-1');
    // The payload's embedded JSON quotes are doubled for CSV, not left to
    // break the row (`""note""` is the tell), and the payload survives whole.
    expect(lines[1]).toContain('""note""');
    expect(lines[1]).toContain('quoted');
  });

  it('rejects an unknown format with 400', async () => {
    const res = await request(app)
      .get(`/api/v1/audit/export?format=xml&action=${ACTION}`)
      .set('Authorization', bearer('Auditor'));
    expect(res.status).toBe(400);
    expect(res.body.code).toBe('VALIDATION');
  });
});
