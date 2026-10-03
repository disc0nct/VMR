/**
 * P1 Task 32 — the KEV per-device aggregate, and what it refuses to claim.
 *
 * THE DEFECT. The EOL page's CSV export tallied KEV findings by fetching
 * `GET /findings` with no arguments and counting the rows it got back. That
 * route is paginated: `DEFAULT_LIMIT = 500`, `MAX_LIMIT = 1000` (vuln/routes.ts
 * GET /). So a device carrying 601 known-exploited findings was exported as
 * carrying whichever of them happened to be in the first page — the export
 * silently under-reported a host's exploit exposure, which is the one number on
 * the row that says "remediate this first". `j.findings || []` made the
 * failure mode worse: a body with no `findings` key counted as "no KEV
 * findings on any host", an exact-looking zero derived from a read that never
 * happened.
 *
 * The fix is a server-side aggregate (`GET /findings/vulns/kev-by-device`) that
 * counts in SQL and never pages, plus an export adapter that renders the
 * aggregate's answer honestly — including "I could not read it".
 *
 * THE CONTRACT BEING PINNED (docs/decisions/2026-09-25-report-period-contract.md):
 *
 *   1. KEV IS A STOCK, SO IT DOES NOT MOVE WITH A PERIOD. `findings.kev` is
 *      classified `stock` in PERIOD_METRIC_KINDS, which means identical for
 *      7d/30d/90d/all. Scoping a stock to a shorter window UNDERSTATES the
 *      risk an operator is accountable for. The route therefore takes no
 *      `?period=` and says `kind: "stock"`, `window: null` on every answer; a
 *      caller who sends one gets the same bytes, which is asserted here rather
 *      than reasoned about.
 *   2. EXACT, OR MARKED NOT EXACT. The server checks the grouped total against
 *      an independent `count()` and a capped device list is a truncation, not a
 *      shorter fleet. `exact` and `truncation` are one fact stated twice, so a
 *      caller that reads only one of them still cannot be misled.
 *   3. ZERO IS NOT UNKNOWN. An empty tenant is `devices: [], totalKev: 0,
 *      exact: true`; a failed read is a 503 with a code and no `devices` key at
 *      all. A fabricated `[]` is the answer this change exists to delete.
 *
 * Every assertion is made through the real Express app against the provisioned
 * throwaway test database, in tenants this file creates and deletes. No
 * table-wide counts are asserted, and no reserved (`cmt_testseed_*`) row is
 * touched.
 */
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { randomUUID } from 'node:crypto';
import request from 'supertest';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { invalidateTenantCache } from '../../lib/tenant.js';
import { ensureTestUser, testToken } from '../../../tests/jwt-test-helper.js';

const PATH = '/api/v1/findings/vulns/kev-by-device';
const uid = () => randomUUID().replace(/-/g, '').slice(0, 10);

const TENANT_A = `t_kev_a_${uid()}`;
const TENANT_B = `t_kev_b_${uid()}`;
const TENANT_C = `t_kev_c_${uid()}`;
const USER_A = `kev-op-${uid()}`;
const USER_B = `kev-op-${uid()}`;
const USER_C = `kev-op-${uid()}`;
const USER_GHOST = `kev-ghost-${uid()}`;
/** A tenant id nobody will ever create: the claim, not the user row. */
const GHOST_TENANT = `t_kev_ghost_absent_${uid()}`;

const DEV_A = `dev_kev_a_${uid()}`;
const DEV_A2 = `dev_kev_a2_${uid()}`;
const DEV_C_QUIET = `dev_kev_c_quiet_${uid()}`;
const DEV_C_ONE = `dev_kev_c_one_${uid()}`;
const DEV_B = `dev_kev_b_${uid()}`;

/**
 * DEV_A's fixture shape, as arithmetic the assertions restate. It is stated
 * once, here, and the expectations below are written out longhand so a change to
 * the fixture table cannot silently move a number to match.
 *
 *   650 findings on DEV_A:
 *     601  kev=true   status=open
 *      44  kev=false  status=open
 *       5  kev=true   status=dismissed   (operator-closed -> NOT counted)
 *   DEV_A2:  3  kev=true  status=open
 *   DEV_C_QUIET: 4 kev=false status=open   (real findings, none known-exploited)
 *   DEV_B (tenant B): 5 kev=true status=open
 */
const DEV_A_TOTAL = 650;
const DEV_A_KEV_OPEN = 601;
const DEV_A_NON_KEV = 44;
const DEV_A_KEV_DISMISSED = 5;
const DEV_A2_KEV = 3;
const DEV_C_QUIET_FINDINGS = 4;
const DEV_B_KEV = 5;

/** Tenant A's exact answer, stated once so each test can also restate it. */
const A_KEV = DEV_A_KEV_OPEN + DEV_A2_KEV;

let app: any;

const auth = (sub: string, tenantId: string, role = 'Analyst') =>
  `Bearer ${testToken({ sub, role, tenantId })}`;

const bearerA = () => auth(USER_A, TENANT_A);
const bearerB = () => auth(USER_B, TENANT_B);
const bearerC = () => auth(USER_C, TENANT_C);

type KevRow = { deviceId: string; kevCount: number };
type KevBody = {
  metric: string;
  kind: string;
  window: unknown;
  asOf: string;
  devices: KevRow[];
  deviceCount: number;
  totalKev: number;
  exact: boolean;
  truncation: unknown;
  source: string;
};

/** The route's answer, or the refusal it gave instead. */
async function read(path: string, bearer?: string): Promise<{ status: number; body: any; headers?: any }> {
  const req = request(app).get(path);
  if (bearer) req.set('Authorization', bearer);
  const res = await req;
  return { status: res.status, body: res.body, headers: res.headers };
}

const asBody = (r: { status: number; body: any }): KevBody => {
  if (r.status !== 200) throw new Error(`expected 200 from the aggregate, got ${r.status}: ${JSON.stringify(r.body)}`);
  return r.body as KevBody;
};

/** Seed `count` findings on one device, `kev` of them known-exploited. */
async function seedFindings(
  tenantId: string,
  deviceId: string,
  count: number,
  opts: { kev: number; status?: string; tag: string },
): Promise<void> {
  const vulns = Array.from({ length: count }, (_, i) => ({
    cveId: `CVE-2098-${opts.tag}-${String(i).padStart(4, '0')}`,
    cvss: 7.5,
    kev: i < opts.kev,
    description: 'kev aggregate fixture',
  }));
  await prisma.vulnerability.createMany({ data: vulns as any });
  const created = await prisma.vulnerability.findMany({
    where: { cveId: { startsWith: `CVE-2098-${opts.tag}-` } },
    select: { id: true },
  });
  // `kev` lives on the VULNERABILITY row, so which finding is known-exploited
  // is decided by the fixture above and needs no ordering here.
  await prisma.finding.createMany({
    data: created.map((v) => ({
      tenantId,
      deviceId,
      vulnerabilityId: v.id,
      status: opts.status ?? 'open',
      riskScore: 80,
      firstSeen: new Date(Date.now() - 5 * 86400000),
    })) as any,
  });
}

async function seedDevice(tenantId: string, deviceId: string, hostname: string): Promise<void> {
  await prisma.device.create({
    data: { id: deviceId, tenantId, hostname, os: 'Linux', osVersion: '1', arch: 'amd64', criticality: 2, group: 'default' } as any,
  });
}

beforeAll(async () => {
  expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
  app = (await import('../../main.js')).app;

  for (const t of [TENANT_A, TENANT_B, TENANT_C]) {
    await prisma.tenant.create({ data: { id: t, name: t } as any });
  }
  await ensureTestUser(USER_A, 'Analyst', { tenantId: TENANT_A });
  await ensureTestUser(USER_B, 'Analyst', { tenantId: TENANT_B });
  await ensureTestUser(USER_C, 'Analyst', { tenantId: TENANT_C });
  // A real principal in a real tenant, signed later with a claim naming a
  // tenant that does not exist — a token minted for a tenant that has since
  // been deleted. `lib/session.ts` authorizes the ROLE/ENABLED/VERSION from the
  // row but takes the tenant from the claim, so this token authenticates and is
  // then asked to scope itself. It must be refused, not answered for everyone.
  await ensureTestUser(USER_GHOST, 'Analyst', { tenantId: TENANT_C });
  invalidateTenantCache();

  await seedDevice(TENANT_A, DEV_A, 'kev-heavy-host');
  await seedDevice(TENANT_A, DEV_A2, 'kev-small-host');
  await seedDevice(TENANT_C, DEV_C_QUIET, 'kev-quiet-host');
  await seedDevice(TENANT_C, DEV_C_ONE, 'kev-later-host');
  await seedDevice(TENANT_B, DEV_B, 'kev-foreign-host');

  // DEV_A in three blocks so the KEV/non-KEV/status split is a real fixture
  // table rather than one uniform array.
  await seedFindings(TENANT_A, DEV_A, DEV_A_KEV_OPEN, { kev: DEV_A_KEV_OPEN, tag: `${uid()}-kev` });
  const tagNonKev = uid();
  await seedFindings(TENANT_A, DEV_A, DEV_A_NON_KEV, { kev: 0, tag: tagNonKev });
  const tagDismissed = uid();
  await seedFindings(TENANT_A, DEV_A, DEV_A_KEV_DISMISSED, { kev: DEV_A_KEV_DISMISSED, status: 'dismissed', tag: tagDismissed });
  await seedFindings(TENANT_A, DEV_A2, DEV_A2_KEV, { kev: DEV_A2_KEV, tag: `${uid()}-a2` });
  await seedFindings(TENANT_C, DEV_C_QUIET, DEV_C_QUIET_FINDINGS, { kev: 0, tag: `${uid()}-quiet` });
  await seedFindings(TENANT_B, DEV_B, DEV_B_KEV, { kev: DEV_B_KEV, tag: `${uid()}-b` });
}, 300000);

afterAll(async () => {
  const tenants = [TENANT_A, TENANT_B, TENANT_C];
  await prisma.finding.deleteMany({ where: { tenantId: { in: tenants } } }).catch(() => {});
  await prisma.device.deleteMany({ where: { tenantId: { in: tenants } } }).catch(() => {});
  const tag = await prisma.vulnerability.findMany({ where: { cveId: { startsWith: 'CVE-2098-' } }, select: { id: true } }).catch(() => [] as any[]);
  if (tag.length) await prisma.vulnerability.deleteMany({ where: { id: { in: tag.map((v: any) => v.id) } } }).catch(() => {});
  await prisma.user.deleteMany({ where: { id: { in: [USER_A, USER_B, USER_C, USER_GHOST] } } }).catch(() => {});
  await prisma.tenant.deleteMany({ where: { id: { in: tenants } } }).catch(() => {});
  invalidateTenantCache();
}, 180000);

afterEach(() => {
  vi.restoreAllMocks();
});

/* ================================================================== *
 * 1. Exactness — the whole point of the aggregate
 * ================================================================== */

describe('the KEV-per-device aggregate counts every row, not the first page', () => {
  it('reports all 601 known-exploited findings on a host that carries 650 findings', async () => {
    const body = asBody(await read(PATH, bearerA()));

    // POSITIVE CONTROL, before any absence is claimed: the route answered the
    // whole contract and the list is not empty, so a later "X is missing" is a
    // filter and not a route that returned nothing.
    expect(body.metric).toBe('kev-by-device');
    expect(body.kind).toBe('stock');
    expect(Array.isArray(body.devices)).toBe(true);
    expect(body.devices.length).toBeGreaterThan(0);

    const heavy = body.devices.find((d) => d.deviceId === DEV_A);
    expect(heavy, 'the 650-finding host is absent from the aggregate').toBeTruthy();
    // The three numbers a page could have produced instead, spelled out: the
    // export used to report one of these.
    expect(heavy!.kevCount).toBe(DEV_A_KEV_OPEN);
    expect(heavy!.kevCount).not.toBe(500);   // the default page size
    expect(heavy!.kevCount).not.toBe(1000);  // the max page size
    expect(heavy!.kevCount).not.toBe(DEV_A_TOTAL); // ...and it is not "every finding" either
    // Five operator-closed KEV rows exist on this host and are NOT live risk.
    expect(heavy!.kevCount).not.toBe(DEV_A_KEV_OPEN + DEV_A_KEV_DISMISSED);

    const small = body.devices.find((d) => d.deviceId === DEV_A2);
    expect(small, 'the second host is missing').toBeTruthy();
    expect(small!.kevCount).toBe(DEV_A2_KEV);
    expect(body.totalKev).toBe(A_KEV);
    expect(body.deviceCount).toBe(2);
  }, 120000);

  it('distinguishes known-exploited from ordinary findings on the same host', async () => {
    // The negative half of the claim above, with its own control: DEV_C_QUIET
    // really does have findings (four of them), so its absence from the list is
    // the KEV predicate working, not an empty database.
    const quiet = await prisma.finding.count({ where: { deviceId: DEV_C_QUIET } });
    expect(quiet, 'the quiet host fixture is missing — the control is gone').toBe(DEV_C_QUIET_FINDINGS);

    const body = asBody(await read(PATH, bearerC()));
    expect(body.devices.map((d) => d.deviceId)).not.toContain(DEV_C_QUIET);
    expect(body.totalKev).toBe(0);
  }, 120000);
});

/* ================================================================== *
 * 2. Tenant scope
 * ================================================================== */

describe('the aggregate is tenant-scoped', () => {
  it('never names another tenant\'s host or count', async () => {
    const asB = asBody(await read(PATH, bearerB()));
    // POSITIVE CONTROL: tenant B's own host IS in its answer, so the absence of
    // tenant A's host is a scope and not an empty fleet.
    const mine = asB.devices.find((d) => d.deviceId === DEV_B);
    expect(mine, 'the caller\'s own host is missing from its own aggregate').toBeTruthy();
    expect(mine!.kevCount).toBe(DEV_B_KEV);
    expect(asB.devices.map((d) => d.deviceId)).not.toContain(DEV_A);
    expect(asB.devices.map((d) => d.deviceId)).not.toContain(DEV_A2);
    expect(asB.totalKev).toBe(DEV_B_KEV);
  }, 120000);

  it('refuses a caller whose tenant claim does not resolve, instead of answering for everyone', async () => {
    const r = await read(PATH, auth(USER_GHOST, GHOST_TENANT));
    expect(r.status).toBe(503);
    expect(r.body.code).toBe('TENANT_SCOPE_UNRESOLVED');
    expect(r.body.devices).toBeUndefined();
  }, 60000);

  it('refuses an anonymous caller', async () => {
    // POSITIVE CONTROL: the route is real and reachable for an authenticated
    // caller in the same test. "401 for anonymous" also passes when the route
    // does not exist at all (the global auth gate answers before routing), so
    // this assertion is worthless without it.
    const ok = asBody(await read(PATH, bearerB()));
    expect(ok.devices.length).toBeGreaterThan(0);

    const r = await read(PATH);
    expect(r.status).toBe(401);
    expect(r.body.devices).toBeUndefined();
  }, 60000);
});

/* ================================================================== *
 * 3. Zero is a real zero
 * ================================================================== */

describe('a tenant with no known-exploited findings is a real zero', () => {
  it('answers an empty list, and the very same request changes when the fleet does', async () => {
    const quiet = asBody(await read(PATH, bearerC()));
    expect(quiet.deviceCount).toBe(0);
    expect(quiet.devices).toEqual([]);
    expect(quiet.totalKev).toBe(0);
    expect(quiet.exact).toBe(true);
    expect(quiet.truncation).toBeNull();
    // The response is an ANSWER, not an absent one: the contract's own keys are
    // present and the read is timestamped.
    expect(quiet.metric).toBe('kev-by-device');
    expect(quiet.kind).toBe('stock');
    expect(Number.isFinite(Date.parse(quiet.asOf))).toBe(true);

    // POSITIVE CONTROL, and the strongest kind available: the same request for
    // the same caller now reports one finding. An empty list that is a real
    // answer changes when the fleet changes; one that is a broken read does not.
    await seedFindings(TENANT_C, DEV_C_ONE, 1, { kev: 1, tag: `${uid()}-c1` });
    const after = asBody(await read(PATH, bearerC()));
    expect(after.devices).toEqual([{ deviceId: DEV_C_ONE, kevCount: 1 }]);
    expect(after.totalKev).toBe(1);
  }, 120000);
});

/* ================================================================== *
 * 4. A failed read is UNKNOWN, never a zero
 * ================================================================== */

describe('a failed read is unknown, not an empty fleet', () => {
  it('answers 503 with a code when the aggregate cannot be computed', async () => {
    // POSITIVE CONTROL FIRST: the un-injected request really does answer 200
    // with rows, so the 503 below is a consequence of the injected failure and
    // not of a route that never worked.
    const ok = asBody(await read(PATH, bearerA()));
    expect(ok.devices.length).toBeGreaterThan(0);

    const spy = vi.spyOn(prisma.finding, 'groupBy').mockRejectedValue(new Error('aggregate store unreachable'));
    try {
      const r = await read(PATH, bearerA());
      expect(r.status).toBe(503);
      expect(r.body.code).toBe('KEV_AGGREGATE_UNAVAILABLE');
      // The dangerous half: a 200 with `devices: []` here is the false clean
      // fleet this whole change exists to remove.
      expect(r.body.devices).toBeUndefined();
      expect(r.body.totalKev).toBeUndefined();
    } finally {
      spy.mockRestore();
    }

    // ...and it is a failure, not a permanent state: the same call succeeds.
    const after = asBody(await read(PATH, bearerA()));
    expect(after.totalKev).toBe(A_KEV);
  }, 120000);
});

/* ================================================================== *
 * 5. It is a STOCK: no period moves it
 * ================================================================== */

describe('a period does not move a stock', () => {
  it.each(['7d', '30d', '90d', 'all', 'banana', '30d&period=7d'])(
    'answers ?period=%s with exactly the all-time answer',
    async (period) => {
      const baseline = asBody(await read(PATH, bearerA()));
      // POSITIVE CONTROL: the baseline is a non-trivial answer, so "identical"
      // below cannot be an identity because everything is empty.
      expect(baseline.totalKev).toBe(A_KEV);
      expect(baseline.devices.length).toBe(2);

      const asked = asBody(await read(`${PATH}?period=${period}`, bearerA()));
      // `asOf` is the instant the request was served, so it is the one field
      // that is expected to differ; everything else must be byte-identical.
      expect({ ...asked, asOf: null }).toEqual({ ...baseline, asOf: null });
      // And the response says what it is, so a client cannot caption it with a
      // window it does not have.
      expect(asked.window).toBeNull();
      expect(asked.kind).toBe('stock');
    },
    180000,
  );
});

/* ================================================================== *
 * 6. Exact, or marked not exact
 * ================================================================== */

describe('the answer declares whether it is the whole picture', () => {
  it('claims exactness only while the grouped total matches an independent count', async () => {
    // POSITIVE CONTROL: un-injected, the two agree and the answer says so.
    const good = asBody(await read(PATH, bearerA()));
    expect(good.exact).toBe(true);
    expect(good.truncation).toBeNull();

    // Now make the independent count disagree with the grouped sum — the exact
    // condition a silently-truncated aggregate would produce.
    const spy = vi.spyOn(prisma.finding, 'count').mockImplementation((async () => good.totalKev + 7) as any);
    try {
      const body = asBody(await read(PATH, bearerA()));
      expect(body.exact).toBe(false);
      expect(body.truncation).toBeTruthy();
      expect(String((body.truncation as any).reason)).toMatch(/count|total/i);
      // `exact` and `truncation` are one fact stated twice, so a caller reading
      // only one of them still cannot be misled.
      expect((body.truncation as any) === null).toBe(body.exact);
    } finally {
      spy.mockRestore();
    }

    const again = asBody(await read(PATH, bearerA()));
    expect(again.exact).toBe(true);
  }, 120000);
});
