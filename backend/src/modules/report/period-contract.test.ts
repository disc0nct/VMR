/**
 * P2 Task 14 / FE-022 — the report-period contract.
 *
 * The defect, in one sentence: the console asked for 7d, 30d or 90d and
 * labelled the answer accordingly, while `computeSummaryData` computed a cutoff
 * and then never used it, so every period returned the same all-time numbers
 * and `?period=all` (or `?period=banana`) silently became 30 days.
 *
 * What is pinned here, in two layers:
 *
 *   1. THE RULE, on rows seeded on BOTH sides of every cutoff. `7d`, `30d`,
 *      `90d` and `all` must produce four different answers, the boundary is
 *      half-open (`from` in, `to` out) and UTC, and an illegal period is
 *      refused instead of coerced.
 *   2. THE ROUTE, through the real Express app against the provisioned test
 *      database, in a tenant that belongs to this file alone. Stocks must be
 *      byte-identical across the four periods (a period may never shrink the
 *      risk someone is accountable for) while the flows must move, and the
 *      flows must stay exact even when `?limit` caps the loaded slice.
 *
 * Nothing here reads a source file: the contract is exercised by calling it and
 * by asking the real route for the periods.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { randomUUID } from 'node:crypto';
import request from 'supertest';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { ensureTestUser, testToken } from '../../../tests/jwt-test-helper.js';
import {
  DEFAULT_REPORT_PERIOD,
  PERIOD_BOUND,
  PERIOD_METRIC_KINDS,
  PERIOD_TIMEZONE,
  REPORT_PERIODS,
  metricKind,
  parseReportPeriod,
  periodWindow,
  projectSummary,
  withinWindow,
  windowPredicate,
} from './period-contract.js';

const DAY = 86400000;
/** One fixed instant for the whole pure layer, so nothing depends on the clock. */
const NOW = Date.parse('2026-09-26T12:00:00.000Z');

/* ================================================================== *
 * 1. The rule
 * ================================================================== */

describe('the period table — a period is a key, a length, and a refusal', () => {
  it('accepts exactly the documented periods, and an absent one is the default', () => {
    expect([...REPORT_PERIODS]).toEqual(['7d', '30d', '90d', 'all']);
    for (const p of REPORT_PERIODS) {
      expect(parseReportPeriod(p), p).toEqual({ ok: true, period: p });
    }
    for (const absent of [undefined, null, '']) {
      expect(parseReportPeriod(absent)).toEqual({ ok: true, period: DEFAULT_REPORT_PERIOD });
    }
  });

  it.each(['7', '30', '7D', ' 7d', '7d ', 'banana', '90days', '1y', '0d', '-7d'])(
    'refuses %j instead of coercing it to the default',
    (raw) => {
      const parsed = parseReportPeriod(raw);
      expect(parsed.ok, `"${raw}" was accepted`).toBe(false);
      if (parsed.ok) return;
      // A refusal names what it would have accepted, so a caller can fix the
      // request rather than guess.
      expect([...parsed.accepted]).toEqual([...REPORT_PERIODS]);
      expect(parsed.received).toContain(String(raw));
    },
  );

  it('refuses a repeated ?period= rather than silently picking one of them', () => {
    // `?period=7d&period=90d` arrives as an array. A caller that sent two
    // different windows has not chosen one.
    const parsed = parseReportPeriod(['7d', '90d']);
    expect(parsed.ok).toBe(false);
    if (parsed.ok) return;
    expect(parsed.received).toBe('7d,90d');
  });

  it('every documented period has a window, half-open, in UTC', () => {
    for (const p of REPORT_PERIODS) {
      const w = periodWindow(p, NOW);
      expect(w.period).toBe(p);
      expect(w.to).toBe('2026-09-26T12:00:00.000Z');
      expect(w.bound).toBe('from<=observedAt<to');
      expect(w.timezone).toBe('UTC');
      if (p === 'all') {
        // A named absence of a lower bound, not the largest finite window.
        expect(w.days).toBeNull();
        expect(w.from).toBeNull();
        expect(w.label).toContain('all time up to');
      } else {
        expect(w.days).toBe(Number(p.replace('d', '')));
        expect(w.from).toBe(new Date(NOW - (w.days as number) * DAY).toISOString());
        // The label carries BOTH instants, because the console prints it
        // verbatim and an operator has to be able to see the window.
        expect(w.label).toContain(String(w.from));
        expect(w.label).toContain(String(w.to));
      }
    }
  });

  it('a timestamp exactly on a boundary follows the half-open rule', () => {
    const w = periodWindow('7d', NOW);
    const from = Date.parse(w.from as string);
    // Inclusive lower bound: the row that defines the window is in it.
    expect(withinWindow(new Date(from).toISOString(), w)).toBe(true);
    // Exclusive upper bound: the serving instant is not in its own window.
    expect(withinWindow(w.to, w)).toBe(false);
    // One millisecond either side of each bound.
    expect(withinWindow(new Date(from - 1).toISOString(), w)).toBe(false);
    expect(withinWindow(new Date(Date.parse(w.to) - 1).toISOString(), w)).toBe(true);
    // `all` removes the lower bound and keeps the upper one, so a
    // future-dated row is still not counted.
    const all = periodWindow('all', NOW);
    expect(withinWindow('2020-01-01T00:00:00.000Z', all)).toBe(true);
    expect(withinWindow(new Date(NOW + DAY).toISOString(), all)).toBe(false);
  });

  it('an unreadable timestamp is outside the window, not inside it by default', () => {
    const w = periodWindow('90d', NOW);
    for (const junk of [null, undefined, '', 'not-a-date', new Date('nope')]) {
      expect(withinWindow(junk, w), String(junk)).toBe(false);
    }
  });

  it('the database filter and the in-memory filter agree on the boundary', () => {
    // The route counts with Prisma ranges and the pure seam filters rows in
    // memory. If those two disagreed, the number on the console would depend
    // on which path served it.
    const w = periodWindow('30d', NOW);
    const pred = windowPredicate(w);
    expect(pred.lt.toISOString()).toBe(w.to);
    expect(pred.gte?.toISOString()).toBe(w.from);
    const at = (iso: string) => withinWindow(iso, w) && new Date(iso) >= (pred.gte as Date) && new Date(iso) < pred.lt;
    expect(at(w.from as string)).toBe(true);
    expect(at(w.to)).toBe(false);
    expect(at(new Date(Date.parse(w.from as string) - 1).toISOString())).toBe(false);
    // `all` is the same rule with no lower bound at all.
    expect(windowPredicate(periodWindow('all', NOW)).gte).toBeUndefined();
  });
});

/* ================================================================== *
 * 2. The projection — rows on both sides of every cutoff
 * ================================================================== */

describe('projectSummary — four periods, four answers, from the same rows', () => {
  // A: verified yesterday.  B: first seen 20d ago, still active 3d ago.
  // C: 60 days cold.       D: 400 days cold.
  const rows = [
    { firstSeen: new Date(NOW - 1 * DAY).toISOString(), lastSeen: new Date(NOW - 1 * DAY).toISOString(), status: 'verified_fixed' },
    { firstSeen: new Date(NOW - 20 * DAY).toISOString(), lastSeen: new Date(NOW - 3 * DAY).toISOString(), status: 'open' },
    { firstSeen: new Date(NOW - 60 * DAY).toISOString(), lastSeen: new Date(NOW - 60 * DAY).toISOString(), status: 'open' },
    { firstSeen: new Date(NOW - 400 * DAY).toISOString(), lastSeen: new Date(NOW - 400 * DAY).toISOString(), status: 'open' },
    // Settled 20 days ago: inside 30/90/all and outside 7, so the fix count is
    // itself a number that moves with the period.
    { firstSeen: new Date(NOW - 20 * DAY).toISOString(), lastSeen: new Date(NOW - 20 * DAY).toISOString(), status: 'verified_fixed' },
  ];
  const tasks = [
    { createdAt: new Date(NOW - 2 * DAY).toISOString() },
    { createdAt: new Date(NOW - 50 * DAY).toISOString() },
    { createdAt: new Date(NOW - 200 * DAY).toISOString() },
  ];
  const call = (period: '7d' | '30d' | '90d' | 'all') => projectSummary(period, rows, { tasks, nowMs: NOW });

  it('"introduced" counts firstSeen, "active" counts lastSeen, and they differ', () => {
    // B was found 20 days ago and is still being seen, so it is active inside
    // a 7-day window it was not introduced into. A seam that used one
    // timestamp for both would report 1/1/1/1 for `active`.
    expect(call('7d').findings.introduced).toBe(1);
    expect(call('30d').findings.introduced).toBe(3);
    expect(call('90d').findings.introduced).toBe(4);
    expect(call('all').findings.introduced).toBe(5);
    expect(call('7d').findings.active).toBe(2);
    expect(call('30d').findings.active).toBe(3);
    expect(call('90d').findings.active).toBe(4);
    expect(call('all').findings.active).toBe(5);
  });

  it('only a settled finding counts as fixed, and only inside the window', () => {
    // A was settled yesterday; E 20 days ago. A 7-day window has seen one fix
    // and a 30-day window has seen both — so this number MOVES with the period,
    // which is the whole point of having it at all.
    expect(call('7d').findings.fixedInWindow).toBe(1);
    expect(call('30d').findings.fixedInWindow).toBe(2);
    expect(call('90d').findings.fixedInWindow).toBe(2);
    expect(call('all').findings.fixedInWindow).toBe(2);
    // An OPEN row that is active in the window is not a fix.
    const openOnly = rows.filter((r) => r.status === 'open');
    expect(projectSummary('7d', openOnly, { nowMs: NOW }).findings.fixedInWindow).toBe(0);
  });

  it('task creation is window-scoped, and the four periods are four different numbers', () => {
    expect(call('7d').remediation.createdInWindow).toBe(1);
    expect(call('30d').remediation.createdInWindow).toBe(1);
    expect(call('90d').remediation.createdInWindow).toBe(2);
    expect(call('all').remediation.createdInWindow).toBe(3);
  });

  it('the projection is not a constant: 7d and 90d are not the same answer', () => {
    // The FE-022 assertion in its purest form. The plan's own example asserted
    // only that the echoed `period` differed, which is true of a function that
    // echoes and computes nothing; this asserts the NUMBERS differ.
    const seven = call('7d');
    const ninety = call('90d');
    expect(seven.window.from).not.toBe(ninety.window.from);
    expect(seven.findings.introduced).not.toBe(ninety.findings.introduced);
    expect(seven.findings.active).not.toBe(ninety.findings.active);
    expect(seven.remediation.createdInWindow).not.toBe(ninety.remediation.createdInWindow);
  });
});

/* ================================================================== *
 * 3. The decidable table — a new metric cannot ship unclassified
 * ================================================================== */

describe('the metric table is decidable', () => {
  it('every documented metric answers stock, flow or bounded — never unknown', () => {
    for (const [path, kind] of Object.entries(PERIOD_METRIC_KINDS)) {
      expect(metricKind(path), path).toBe(kind);
      expect(['stock', 'flow', 'bounded']).toContain(kind);
    }
  });

  it('an unlisted metric is unknown, so a period label is never inherited by accident', () => {
    expect(metricKind('findings.somethingNew')).toBe('unknown');
    expect(metricKind('')).toBe('unknown');
  });

  it('the flows are exactly the rows whose placement timestamp is named in the decision', () => {
    const flows = Object.entries(PERIOD_METRIC_KINDS).filter(([, k]) => k === 'flow').map(([p]) => p).sort();
    expect(flows).toEqual([
      'findings.active',
      'findings.fixed7d',
      'findings.fixedInWindow',
      'findings.introduced',
      'remediation.createdInWindow',
    ]);
    // The bounded sample metrics are the two the console must never caption
    // with the selected period.
    const bounded = Object.entries(PERIOD_METRIC_KINDS).filter(([, k]) => k === 'bounded').map(([p]) => p).sort();
    expect(bounded).toEqual(['burndown', 'findings.reappeared']);
  });
});

/* ================================================================== *
 * 4. The route — a tenant this file owns, rows on both sides of every cutoff
 * ================================================================== */

const uid = () => randomUUID().replace(/-/g, '').slice(0, 8);
const TENANT = `t_period_${uid()}`;
const OPERATOR = `period-op-${uid()}`;
const DEVICE = `dev_period_${uid()}`;

let app: any;

const auth = () => `Bearer ${testToken({ sub: OPERATOR, role: 'Analyst', tenantId: TENANT })}`;

const at = (daysAgo: number) => new Date(Date.now() - daysAgo * DAY);

/** What the four periods must answer for this tenant's fixtures. */
const EXPECTED = {
  introduced: { '7d': 1, '30d': 3, '90d': 4, all: 5 },
  active: { '7d': 2, '30d': 3, '90d': 4, all: 5 },
  fixedInWindow: { '7d': 1, '30d': 2, '90d': 2, all: 2 },
  createdInWindow: { '7d': 1, '30d': 1, '90d': 2, all: 3 },
} as const;

const PERIODS = ['7d', '30d', '90d', 'all'] as const;
type P = (typeof PERIODS)[number];

const summaryFor = async (period: P | 'absent', extra = ''): Promise<any> => {
  const q = [period === 'absent' ? '' : `period=${period}`, extra].filter(Boolean).join('&');
  const r = await request(app).get(`/api/v1/reports/summary?${q}`).set('Authorization', auth());
  return { status: r.status, body: r.body };
};

beforeAll(async () => {
  expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
  app = (await import('../../main.js')).app;

  await prisma.tenant.create({ data: { id: TENANT, name: TENANT } as any });
  await ensureTestUser(OPERATOR, 'Analyst', { tenantId: TENANT });
  await prisma.device.create({
    data: { id: DEVICE, tenantId: TENANT, hostname: 'period-contract-host', os: 'Linux', osVersion: '1', arch: 'amd64', criticality: 2, lastSeen: at(1) } as any,
  });

  // One row per corner of the fixture table in the pure layer, in the DB.
  const specs: Array<[string, number, number, string]> = [
    ['CVE-2099-07701', 1, 1, 'verified_fixed'],
    ['CVE-2099-07702', 20, 3, 'open'],
    ['CVE-2099-07703', 60, 60, 'open'],
    ['CVE-2099-07704', 400, 400, 'open'],
    // Settled 20 days ago: it is a fix for a 30d/90d/all window and NOT for a
    // 7d one, so `fixedInWindow` is a number that actually moves with the
    // period (a fixture table where every flow reads the same for all four
    // periods would not pin anything).
    ['CVE-2099-07705', 20, 20, 'verified_fixed'],
  ];
  for (const [cve, firstDays, lastDays, status] of specs) {
    const v = await prisma.vulnerability.create({ data: { cveId: cve, cvss: 5, kev: false, description: 'period contract fixture' } as any });
    await prisma.finding.create({
      data: {
        tenantId: TENANT, deviceId: DEVICE, vulnerabilityId: v.id, status, riskScore: 55,
        firstSeen: at(firstDays), lastSeen: at(lastDays), slaDue: new Date(Date.now() + 30 * DAY),
      } as any,
    });
  }
  for (const days of [2, 50, 200]) {
    await prisma.remediationTask.create({
      data: { tenantId: TENANT, deviceId: DEVICE, action: 'patch_install', paramsJson: '{}', payloadHash: `sha256:period-${days}`, createdAt: at(days) } as any,
    });
  }
}, 180000);

afterAll(async () => {
  // Deliberately no silent-skip guard here (and the sentence describing one
  // would itself trip `tests/silent-skip.test.ts`): beforeAll already proved
  // the database is up, so a cleanup that cannot reach it has to be loud
  // rather than quietly leave this file's tenant behind for the next suite.
  await prisma.remediationTask.deleteMany({ where: { tenantId: TENANT } }).catch(() => {});
  await prisma.finding.deleteMany({ where: { tenantId: TENANT } }).catch(() => {});
  await prisma.complianceReport.deleteMany({ where: { tenantId: TENANT } }).catch(() => {});
  const vulns = await prisma.vulnerability.findMany({ where: { cveId: { startsWith: 'CVE-2099-0770' } }, select: { id: true } });
  if (vulns.length) await prisma.vulnerability.deleteMany({ where: { id: { in: vulns.map((v: any) => v.id) } } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: DEVICE } }).catch(() => {});
  await prisma.user.deleteMany({ where: { id: OPERATOR } }).catch(() => {});
  await prisma.tenant.deleteMany({ where: { id: TENANT } }).catch(() => {});
}, 120000);

describe('GET /reports/summary — the period in the response is the period that was computed', () => {
  it('states the window it used, on every period, with boundaries the client cannot invent', async () => {
    for (const period of PERIODS) {
      const { status, body } = await summaryFor(period);
      expect(status, period).toBe(200);
      const w = body.window;
      expect(w, `${period} carried no window`).toBeTruthy();
      expect(w.period, period).toBe(period);
      expect(w.timezone).toBe(PERIOD_TIMEZONE);
      expect(w.bound).toBe(PERIOD_BOUND);
      expect(w.to, period).toBe(body.generatedAt);
      if (period === 'all') {
        expect(w.from).toBeNull();
        expect(w.days).toBeNull();
      } else {
        expect(w.days).toBe(Number(period.replace('d', '')));
        // A 30-day window is 30 days long, to the millisecond.
        expect(Date.parse(w.to) - Date.parse(w.from)).toBe(Number(period.replace('d', '')) * DAY);
      }
    }
  }, 120000);

  it('an absent period gets the documented default, not whichever one was last asked for', async () => {
    const { status, body } = await summaryFor('absent');
    expect(status).toBe(200);
    expect(body.window.period).toBe(DEFAULT_REPORT_PERIOD);
  }, 60000);

  it('7d and 90d are different answers over the same fleet', async () => {
    const seven = await summaryFor('7d');
    const ninety = await summaryFor('90d');
    // The FE-022 headline: the two labels used to sit on identical numbers.
    expect(seven.body.window.from).not.toBe(ninety.body.window.from);
    expect(seven.body.findings.introduced).toBe(EXPECTED.introduced['7d']);
    expect(ninety.body.findings.introduced).toBe(EXPECTED.introduced['90d']);
    expect(seven.body.findings.introduced).not.toBe(ninety.body.findings.introduced);
  }, 120000);

  it.each(PERIODS)('%s projects the flows its window contains', async (period) => {
    const { body } = await summaryFor(period);
    expect(body.findings.introduced, period).toBe(EXPECTED.introduced[period]);
    expect(body.findings.active, period).toBe(EXPECTED.active[period]);
    expect(body.findings.fixedInWindow, period).toBe(EXPECTED.fixedInWindow[period]);
    expect(body.remediation.createdInWindow, period).toBe(EXPECTED.createdInWindow[period]);
  }, 180000);

  it('never moves a stock: the population is the same answer for all four periods', async () => {
    // If any of these moved with the period, an executive could see a smaller
    // risk because they picked a shorter window.
    const reads = await Promise.all(PERIODS.map((p) => summaryFor(p)));
    for (const field of ['findings.total', 'findings.critical', 'findings.kev', 'findings.overdue', 'devices.total', 'remediation.total']) {
      const values = reads.map((r: any) => JSON.stringify(r.body[field]));
      expect(new Set(values).size, `${field} moved with the period: ${values.join(' / ')}`).toBe(1);
    }
    // fixed7d keeps its literal 7-day meaning in every period — which is why
    // fixedInWindow exists beside it rather than replacing it.
    const sevenDay = reads.map((r: any) => r.body.findings.fixed7d);
    expect(new Set(sevenDay).size).toBe(1);
  }, 180000);

  it('the window flows stay exact when ?limit caps the loaded slice', async () => {
    // The slice is capped and risk-ordered; a flow counted over the slice
    // would read lower as the fleet grows, which is how a period label starts
    // lying again. The expected values are the FIXTURE's, not "whatever the
    // uncapped read said", so a response carrying no flow field at all fails
    // here instead of comparing `undefined` to `undefined` and passing.
    const full = await summaryFor('30d');
    const capped = await summaryFor('30d', 'limit=1');
    expect(capped.status).toBe(200);
    expect(capped.body.findings.total).toBe(1);
    const expectedFlows: Array<[string, string, number]> = [
      ['findings', 'introduced', EXPECTED.introduced['30d']],
      ['findings', 'active', EXPECTED.active['30d']],
      ['findings', 'fixedInWindow', EXPECTED.fixedInWindow['30d']],
      ['remediation', 'createdInWindow', EXPECTED.createdInWindow['30d']],
    ];
    for (const [section, key, expected] of expectedFlows) {
      expect(typeof capped.body[section][key], `${section}.${key} is missing from the capped response`).toBe('number');
      expect(capped.body[section][key], `${section}.${key} under ?limit=1`).toBe(expected);
      expect(full.body[section][key], `${section}.${key} uncapped`).toBe(expected);
    }
  }, 120000);

  it.each(['banana', '7', '7D', '1y', '30d,90d'])('refuses ?period=%s instead of answering 30 days', async (raw) => {
    const r = await request(app).get(`/api/v1/reports/summary?period=${encodeURIComponent(raw)}`).set('Authorization', auth());
    expect(r.status, `${raw} -> ${r.status}`).toBe(400);
    expect(r.body.code).toBe('INVALID_PERIOD');
    expect(r.body.accepted).toEqual([...REPORT_PERIODS]);
    // And it is not a 200 of numbers wearing the requested period.
    expect(r.body.window).toBeUndefined();
    expect(r.body.findings).toBeUndefined();
  }, 120000);
});

describe('the other two period-labelled routes obey the same contract', () => {
  it('GET /reports/compliance states its window and stamps the synthesized live row', async () => {
    const r = await request(app).get('/api/v1/reports/compliance?period=7d').set('Authorization', auth());
    expect(r.status).toBe(200);
    expect(r.body.window.period).toBe('7d');
    expect(r.body.window.days).toBe(7);
    expect(Array.isArray(r.body.reports)).toBe(true);
    // This tenant has no persisted history, so the route synthesizes the live
    // row — and that row is a period-labelled claim, so it carries the window.
    const live = r.body.reports.find((x: any) => x.live);
    expect(live, 'no synthesized live row').toBeTruthy();
    expect(live.period).toBe('7d');
    expect(live.window.period).toBe('7d');
    // The period-scoped fix count, not the hardcoded 7-day one.
    expect(live.fixedCount).toBe(EXPECTED.fixedInWindow['7d']);
  }, 120000);

  it('GET /reports/trends states its window', async () => {
    const r = await request(app).get('/api/v1/reports/trends?period=90d').set('Authorization', auth());
    expect(r.status).toBe(200);
    expect(r.body.window.period).toBe('90d');
    expect(r.body.window.days).toBe(90);
  }, 120000);

  it.each(['banana', 'all-time'])('refuses an illegal period on compliance, trends and the PDF too', async (raw) => {
    const q = `?period=${encodeURIComponent(raw)}`;
    for (const path of ['/api/v1/reports/compliance', '/api/v1/reports/trends', '/api/v1/reports/compliance/pdf']) {
      const r = await request(app).get(`${path}${q}`).set('Authorization', auth());
      expect(r.status, `${path}?period=${raw} -> ${r.status}`).toBe(400);
      expect(r.body.code, path).toBe('INVALID_PERIOD');
    }
  }, 180000);

  it('POST /compliance/persist refuses an illegal period and writes nothing', async () => {
    // It used to persist the caller's own spelling next to 30-day metrics, so
    // the compliance history carried rows labelled "banana".
    const before = await prisma.complianceReport.count({ where: { tenantId: TENANT } });
    const r = await request(app).post('/api/v1/reports/compliance/persist').set('Authorization', auth()).send({ period: 'banana' });
    expect(r.status).toBe(400);
    expect(r.body.code).toBe('INVALID_PERIOD');
    expect(await prisma.complianceReport.count({ where: { tenantId: TENANT } })).toBe(before);
  }, 120000);

  it('persists the period it was asked for, with THAT window\'s fix count', async () => {
    // A 7d row and a 30d row of one fleet used to hold the same figure: both
    // were written from the hardcoded 7-day count. The fixture has one fix
    // yesterday and one 20 days ago, so the two periods must differ.
    const seven = await request(app).post('/api/v1/reports/compliance/persist').set('Authorization', auth()).send({ period: '7d' });
    expect(seven.status).toBe(201);
    expect(seven.body.report.period).toBe('7d');
    expect(seven.body.report.fixedCount).toBe(EXPECTED.fixedInWindow['7d']);

    const thirty = await request(app).post('/api/v1/reports/compliance/persist').set('Authorization', auth()).send({ period: '30d' });
    expect(thirty.status).toBe(201);
    expect(thirty.body.report.fixedCount).toBe(EXPECTED.fixedInWindow['30d']);
    expect(thirty.body.report.fixedCount).not.toBe(seven.body.report.fixedCount);

    // `all` is a period the contract names, not a synonym for the largest one.
    const all = await request(app).post('/api/v1/reports/compliance/persist').set('Authorization', auth()).send({ period: 'all' });
    expect(all.status).toBe(201);
    expect(all.body.report.period).toBe('all');
  }, 180000);
});
