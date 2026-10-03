/**
 * OP-032 — the breaker dial report REACHES an operator, not just a log line.
 *
 * WHY A SEPARATE FILE, when `tests/op032-env-dials.test.ts` already covers the
 * dials: that file is a pure unit test with no HTTP machinery, and adding
 * `supertest` plus the app to it would make every dial assertion depend on a
 * booted server and a provisioned database. The unit half proves the reader
 * reports; this half proves the report is somewhere an operator can actually
 * read. Both are needed, because a correct report on an unreachable surface is
 * the same defect as no report.
 *
 * The surface is `GET /api/v1/settings/auto-remediation` rather than
 * `auditDegradedState()`. That counter answers "did audit events land somewhere
 * other than the durable chain", so folding a breaker misconfiguration into it
 * would report `degraded: true` for an event trail that is entirely intact - a
 * false signal on the one surface whose whole job is to be trustworthy about the
 * ledger.
 */
import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../src/main.js';
import { requireDb } from './require-db.js';
import { breakerConfigSubstitutions } from '../src/modules/remediation/breaker-instance.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';

function bearer(role: string) {
  const s = 'test-' + role.toLowerCase();
  const token = jwt.sign(
    { sub: s, email: `${s}@test.local`, role, tenantId: 't_default', ver: 1 },
    JWT_SECRET,
    { expiresIn: '1h' },
  );
  return `Bearer ${token}`;
}

describe('OP-032 — the dial report is on a surface an operator reads', () => {
  it('GET /settings/auto-remediation carries the list, and it is the SAME list the module published', async () => {
    await requireDb('op032: the auto-remediation settings surface');

    // POSITIVE CONTROL, in the same request: a pre-existing field of the same
    // response must still be present. Without it, a 200 carrying ONLY the new
    // field would satisfy every assertion below, and so would a handler that
    // answered 200 with `{}` because the route was gutted.
    const res = await request(app)
      .get('/api/v1/settings/auto-remediation')
      .set('Authorization', bearer('Auditor'));

    expect(res.status, 'the auto-remediation settings read must still answer 200').toBe(200);
    expect(
      res.body,
      'POSITIVE CONTROL: this response carried a field before the dial report was added, ' +
        'so a handler that stopped returning anything cannot pass as a success here',
    ).toHaveProperty('auto_remediation_enabled');
    expect(
      typeof res.body.auto_remediation_enabled,
      'POSITIVE CONTROL: the pre-existing field must still be a boolean, not absent',
    ).toBe('boolean');

    expect(
      Array.isArray(res.body.breaker_config_substitutions),
      `the dial report must be a list so a caller can tell "none discarded" from "not wired"; got ${JSON.stringify(res.body.breaker_config_substitutions)}`,
    ).toBe(true);
    expect(
      res.body.breaker_config_substitutions.length,
      'the endpoint must report the SAME substitutions the module published at boot - ' +
        `endpoint ${res.body.breaker_config_substitutions?.length}, module ${breakerConfigSubstitutions().length}. ` +
        'Two answers to one question is the defect this repository keeps paying for.',
    ).toBe(breakerConfigSubstitutions().length);
  });

  it('each reported entry carries everything an operator needs to fix it', async () => {
    await requireDb('op032: the shape of a reported dial');

    const res = await request(app)
      .get('/api/v1/settings/auto-remediation')
      .set('Authorization', bearer('Auditor'));
    expect(res.status).toBe(200);

    // The list is empty in a correctly configured test run, so this asserts the
    // SHAPE contract rather than a count. A reporter that emitted `{}` per
    // substitution would fail it; a reporter that emitted nothing at all is
    // covered by the count assertion in the case above.
    const schema = res.body.breaker_config_substitutions;
    expect(Array.isArray(schema)).toBe(true);
    for (const s of schema as any[]) {
      for (const field of ['variable', 'field', 'configured', 'used', 'reason']) {
        expect(
          Object.prototype.hasOwnProperty.call(s, field),
          `a reported dial must carry ${field}; got ${JSON.stringify(s)}`,
        ).toBe(true);
      }
    }
  });
});
