// GET /vulns/kev-by-device: exact per-host KEV aggregate (stock metric).
// Extracted from routes.ts; the route registration stays there.
import { FINDING_OPERATOR_CLOSED } from '../../lib/statuses.js';
import { resolveTenantScope, unresolvedScopeResponse } from '../../lib/tenant.js';
import { prisma } from '../../lib/prisma.js';

/* ------------------------------------------------------------------ *
 * GET /vulns/kev-by-device — the EXACT per-host KEV aggregate
 *
 * WHY THIS EXISTS. The EOL page's CSV export tallied KEV findings by calling
 * `GET /findings` with no arguments and counting the rows it got back. That
 * route is paginated — `DEFAULT_LIMIT = 500`, `MAX_LIMIT = 1000` (GET / below)
 * — so on any host carrying more than a page of findings the exported
 * `kevCount` was the count of the PAGE. It is the one column on the row that
 * says "fix this host first", and it under-reported precisely the hosts an
 * operator most needs to look at. The client also read `j.findings || []`, so a
 * body with no `findings` key became an exact-looking "0 KEV findings
 * everywhere" out of a read that never happened.
 *
 * This route counts in SQL with a `groupBy`, so it never pages. It also
 * refuses to answer 0 when it could not read, and it states whether its own
 * answer is the whole picture.
 *
 * IT IS A STOCK, SO IT TAKES NO PERIOD. Per
 * docs/decisions/2026-09-25-report-period-contract.md, `findings.kev` is
 * classified `stock` in PERIOD_METRIC_KINDS: it describes the population as of
 * the read, and scoping it to a shorter window would UNDERSTATE the risk an
 * operator is accountable for (the FE-022 defect, in its stock form). So there
 * is no `?period=` here, `window` is a named `null` rather than an absent
 * field, and a caller who sends one anyway gets the same bytes — the tests ask
 * for 7d/30d/90d/all/garbage and require the answers to be identical.
 *
 * WHAT COUNTS AS A KEV FINDING HERE. `vulnerability.kev === true` and a status
 * that is not operator-closed, which is the same live-work set `GET /findings`
 * returns by default — a dismissed / false-positive / risk-accepted row is a
 * decision somebody made, not live exposure. (The one visible difference from
 * `GET /findings` is the exclusion-policy filter, which is applied in JS on
 * that route from a policy walk; this aggregate is the raw fleet truth and
 * does not silently drop a CVE because a policy says so. The EOL export's own
 * column is captioned accordingly.)
 * ------------------------------------------------------------------ */

/** Device rows returned before the answer is marked a truncation. */
const KEV_DEVICE_CAP = 5000;

export async function kevByDevice(req: any, res: any): Promise<void> {
  // P1 Task 5: the typed gate, before the first query. An unidentifiable
  // caller is refused (503 TENANT_SCOPE_UNRESOLVED) rather than resolved into
  // "any tenant", which is what a raw `if (tenantId) where.tenantId = …`
  // could not distinguish.
  const scope = await resolveTenantScope(req, { allowPlatform: true });
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);

  const where: any = {
    status: { notIn: [...FINDING_OPERATOR_CLOSED] },
    vulnerability: { kev: true },
  };
  if (scope.kind === 'tenant') where.tenantId = scope.tenantId;

  const asOf = new Date().toISOString();
  try {
    // Two independent reads, deliberately. `groupBy` produces the per-device
    // picture; `count()` is the fleet-wide total. A silently-capped or
    // silently-filtered group list shows up as a disagreement between them,
    // which is reported as a truncation rather than shipped as a count.
    const groups: any[] = await (prisma.finding.groupBy as any)({
      by: ['deviceId'],
      where,
      _count: { _all: true },
      orderBy: { _count: { deviceId: 'desc' } },
      take: KEV_DEVICE_CAP + 1,
    });
    const exactTotal = await prisma.finding.count({ where });

    // More device groups than the cap: the list below is NOT the whole fleet.
    const capped = groups.length > KEV_DEVICE_CAP;
    const rows = groups.slice(0, KEV_DEVICE_CAP);
    const devices = rows
      .map((g: any) => ({ deviceId: String(g.deviceId), kevCount: Number(g._count?._all ?? 0) }))
      .filter((d: { deviceId: string; kevCount: number }) => d.deviceId !== '' && Number.isFinite(d.kevCount));
    const groupedTotal = devices.reduce((n: number, d: { kevCount: number }) => n + d.kevCount, 0);

    const truncation: { cap: number; reason: string } | null = capped
      ? { cap: KEV_DEVICE_CAP, reason: `more than ${KEV_DEVICE_CAP} devices carry known-exploited findings; this list is the ${KEV_DEVICE_CAP} with the most, and the fleet total of ${exactTotal} is exact` }
      : groupedTotal !== exactTotal
        ? { cap: KEV_DEVICE_CAP, reason: `the per-device counts sum to ${groupedTotal} but the fleet holds ${exactTotal} matching findings, so this list is not the whole picture` }
        : null;

    return res.json({
      metric: 'kev-by-device',
      kind: 'stock',
      // A NAMED absence of a window, not an unset field: this metric is not
      // scoped to one, and a client must not caption it with a period.
      window: null,
      asOf,
      devices,
      deviceCount: devices.length,
      totalKev: exactTotal,
      // One fact stated twice, so a caller reading only one of them still
      // cannot be misled into calling a truncation exact.
      exact: truncation === null,
      truncation,
      source: 'db',
    });
  } catch (e: any) {
    // A read that failed is UNKNOWN. Answering 200 with `devices: []` here is
    // the worst available outcome: a fabricated "no known-exploited findings
    // on this fleet", indistinguishable from a clean one. The contract for this
    // is the same one the report routes use — an honest 503 with a code, which
    // the console renders as unavailable rather than zero.
    console.warn('[vuln/kev-by-device] failed', String(e).slice(0, 120));
    // BE-025: the exception is logged, not returned. `groupBy`/`count` failures
    // are Prisma errors carrying the model and its column names, and 200
    // characters of that is a schema disclosure with no diagnostic value to the
    // operator — the code and this message already say what happened. The
    // `asOf` stays because it is the field that makes "this was unknown at
    // time T" checkable against a later successful read.
    return res.status(503).json({
      error: 'The per-host known-exploited aggregate could not be computed',
      code: 'KEV_AGGREGATE_UNAVAILABLE',
      asOf,
    });
  }
}
