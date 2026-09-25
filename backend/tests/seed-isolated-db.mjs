/**
 * Deterministic test seed for the throwaway isolated test database.
 *
 * WHY THIS EXISTS: the vitest suite used to inherit whatever rows happened to be
 * in a developer's local backend/prisma/dev.db. That made "green" depend on a
 * hand-maintained local snapshot — the P0 live E2E run failed 4 assertions
 * because dev.db had never been migrated and had no command-security tables,
 * while the unit suite stayed green because vitest provisions its own copy.
 * The provisioner (provision-isolated-db.mjs) now applies the SQLite migration
 * history to a throwaway file and calls this seed, so a clean checkout gets
 * every required input.
 *
 * RULES (all of them load-bearing):
 *  - NEVER writes dev.db, a live identity, trust material or a live service.
 *    The only database this module may touch is the throwaway one it is handed.
 *  - Deterministic: fixed primary keys, fixed timestamps, fixed JSON. Running
 *    it twice produces the same rows, and a parallel run in another VMR_TEST_DB
 *    lane produces the same rows in ITS file.
 *  - Behaviourally inert rows only. Suites assert on live policy/device/finding
 *    state (worker sweeps, KEV 2-approval governance, auto-remediation gates),
 *    so every seeded row is scoped to reserved ids and the seeded policy is
 *    DISABLED — policy reads are all `type + enabled: true` (lib/policy.ts), so
 *    a disabled row is invisible to the automation feed and changes nothing.
 *  - SQLite-only by construction: this seeds the throwaway file: database
 *    (JSON columns are String there, isSqliteUrl() dialect guard), and refuses
 *    any non-file: URL instead of writing a JSON-string into a pg Json column.
 *
 * The audit row carries a REAL chain hash (mirrors chainPayload in
 * src/modules/audit/routes.ts) rather than the 'temp' placeholder, so the
 * provisioned database verifies chain-valid on its own, before any app boot.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url)); // backend/tests
export const BACKEND_DIR = path.dirname(here);

/** Fixed instants: the seed must not depend on when it ran. */
const EPOCH = '2020-01-01T00:00:00.000Z';
const SLA_DUE = '2030-01-01T00:00:00.000Z';

/**
 * bcrypt hash of `VmrTestOnly1!` (cost 10).
 *
 * TEST-ONLY credential: it exists so a suite can exercise POST /auth/login
 * against the throwaway database. It is not, and never becomes, a live
 * identity — a real deployment's users come from src/seed.ts against the
 * operator's own database, and this row only ever lands in test.db. The hash
 * is a literal so the seed is byte-deterministic (bcrypt salts are not).
 */
export const TEST_ONLY_PASSWORD = 'VmrTestOnly1!';
export const TEST_ONLY_PASSWORD_HASH = '$2a$10$7IQoVoQVJfwukin8Xvh8.O53x/bRkFYFE5GsMpQI2wMdoEo3Iphzu';

export const SEED_IDS = Object.freeze({
  tenant: 'cmt_testseed_tenant_1',
  user: 'cmt_testseed_user_admin',
  policy: 'cmt_testseed_policy_group',
  vulnerability: 'cmt_testseed_vuln_1',
  device: 'cmt_testseed_device_1',
  software: 'cmt_testseed_software_1',
  finding: 'cmt_testseed_finding_1',
  audit: 'cmt_testseed_audit_1',
});

/** Rows a provisioned test database must contain before a suite may run. */
export const REQUIRED_ROWS = Object.freeze(['tenant', 'user', 'policy', 'finding', 'audit', 'releases']);

/**
 * The TRACKED lifecycle-date snapshot (backend/prisma/lifecycle-snapshot.json)
 * — the same file `npm run seed:lifecycle` (scripts/seed-lifecycle.ts) feeds
 * from, loaded here with the same field mapping so there is one source of
 * truth. It is offline and deterministic, unlike the lifecycle-feed worker
 * which reaches endoflife.date over the network.
 *
 * Without it a clean checkout has no LifecycleRelease rows at all and the
 * release-join suites fail on `ubuntu`/`22.04` ("expected null to be truthy") —
 * exactly the class of hand-maintained-local-data dependency this seed removes.
 */
export const LIFECYCLE_SNAPSHOT = path.join(BACKEND_DIR, 'prisma', 'lifecycle-snapshot.json');

function toDate(v) {
  if (!v) return null;
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? null : d;
}

async function seedLifecycleReleases(prisma, { log }) {
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(LIFECYCLE_SNAPSHOT, 'utf8'));
  } catch (e) {
    throw new Error(`seed-isolated-db: lifecycle snapshot missing/unreadable at ${LIFECYCLE_SNAPSHOT}: ${String(e?.message || e)}`);
  }
  const releases = Array.isArray(parsed) ? parsed : (parsed?.releases || []);
  if (!releases.length) throw new Error(`seed-isolated-db: no releases in ${LIFECYCLE_SNAPSHOT}`);
  let n = 0;
  for (const r of releases) {
    if (!r?.product || !r?.cycle) continue;
    const data = {
      eolDate: toDate(r.eolDate),
      extendedDate: toDate(r.extendedDate),
      extendedKind: r.extendedKind ?? null,
      estimated: r.estimated ?? false,
      source: r.source ?? 'endoflife.date',
    };
    await prisma.lifecycleRelease.upsert({
      where: { product_cycle: { product: r.product, cycle: r.cycle } },
      update: data,
      create: { product: r.product, cycle: r.cycle, ...data },
    });
    n++;
  }
  log(`[seed-isolated-db] lifecycle releases: ${n} from prisma/lifecycle-snapshot.json`);
  return n;
}

/**
 * Canonical audit chain payload — byte-for-byte the same shape
 * src/modules/audit/routes.ts hashes on BOTH append and verify. If that
 * canonical shape ever changes, seedIsolatedTestDb's own verification below
 * fails closed at provision time instead of leaving a broken chain behind for
 * a suite to trip over three files later.
 *
 * beforeJson/afterJson are hashed in their PARSED form: on sqlite the column
 * is a String and the chain readers run every row through
 * parseJsonField (lib/db.ts) before recomputing, while the append path hashes
 * the object it was handed. Hashing the raw JSON text here would store a hash
 * no verifier can reproduce — hence canonicalizeChainEvent below.
 */
export function auditChainHash(event, prev) {
  const payload = JSON.stringify({
    id: event.id,
    tenantId: event.tenantId,
    actorId: event.actorId,
    action: event.action,
    targetType: event.targetType,
    targetId: event.targetId,
    beforeJson: event.beforeJson ?? null,
    afterJson: event.afterJson ?? null,
    createdAt: event.createdAt,
    prevHash: prev,
  });
  return crypto.createHash('sha256').update(payload).digest('hex');
}

/** Mirror of parseJsonField (lib/db.ts) + the ISO createdAt the readers use. */
export function canonicalChainEvent(row) {
  const parse = (v) => {
    if (v == null) return v;
    if (typeof v === 'string') { try { return JSON.parse(v); } catch { return v; } }
    return v;
  };
  return {
    id: row.id,
    tenantId: row.tenantId,
    actorId: row.actorId,
    action: row.action,
    targetType: row.targetType,
    targetId: row.targetId,
    beforeJson: parse(row.beforeJson),
    afterJson: parse(row.afterJson),
    createdAt: row.createdAt instanceof Date ? row.createdAt.toISOString() : String(row.createdAt),
  };
}

function assertSqliteUrl(databaseUrl) {
  if (!String(databaseUrl || '').startsWith('file:')) {
    throw new Error(
      `seed-isolated-db: refusing to seed a non-sqlite URL (${databaseUrl}) — this seed writes JSON columns as strings for the throwaway file: database. Use prisma/schema.sqlite.prisma and a file: URL.`,
    );
  }
}

/**
 * Seed the throwaway database and return the ids it wrote.
 * Idempotent: re-running converges on the same rows.
 */
export async function seedIsolatedTestDb({ databaseUrl, log = (_m) => {} } = {}) {
  assertSqliteUrl(databaseUrl);
  // Imported lazily so importing this module never constructs a client.
  const { PrismaClient } = await import('@prisma/client');
  const prisma = new PrismaClient({ datasources: { db: { url: databaseUrl } } });
  try {
    // --- tenant ------------------------------------------------------------
    // Named 'default': every tenant resolver in the app (lib/tenant.ts,
    // lib/policy.ts defaultTenantId, est.ts) looks the default tenant up BY
    // NAME, and audit scope includes both this id and the 't_default' sentinel.
    // Look it up first: `name` is unique, so blindly creating ours would blow
    // up on any database that already has a default tenant (the only way in is
    // `npm run seed:test` against a non-fresh file).
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) {
      tenant = await prisma.tenant.upsert({
        where: { id: SEED_IDS.tenant },
        update: {},
        create: { id: SEED_IDS.tenant, name: 'default', createdAt: new Date(EPOCH) },
      });
    }
    const tenantId = tenant.id;

    // --- user --------------------------------------------------------------
    // admin@vmr.local: settings/reset.test.ts asserts the fleet wipe preserves
    // users and looks for exactly this address, and the login suites need one
    // SuperAdmin to exist at all.
    await prisma.user.upsert({
      where: { email: 'admin@vmr.local' },
      update: {},
      create: {
        id: SEED_IDS.user,
        tenantId,
        email: 'admin@vmr.local',
        passwordHash: TEST_ONLY_PASSWORD_HASH,
        role: 'SuperAdmin',
        createdAt: new Date(EPOCH),
      },
    });

    // --- policy ------------------------------------------------------------
    // DISABLED + type 'group': policy reads are all `type` + `enabled: true`
    // (lib/policy.ts policiesScoped/policiesByTenant/overridePoliciesByTenant),
    // so this row is a real Policy row that no automation feed can act on. It
    // must not be auto_remediate (the KEV 2-approval and auto-remediation
    // suites own those rows and delete/inspect them) and must not be
    // maintenance_window (a live window would gate scheduling).
    await prisma.policy.upsert({
      where: { id: SEED_IDS.policy },
      update: {},
      create: {
        id: SEED_IDS.policy,
        tenantId,
        type: 'group',
        name: 'test-seed group (disabled fixture)',
        configJson: JSON.stringify({ group: 'servers', criticality: 4, seededBy: 'tests/seed-isolated-db.mjs' }),
        enabled: false,
        createdAt: new Date(EPOCH),
      },
    });

    // --- vulnerability + device + software + finding -----------------------
    // Reserved CVE-2099-* band (the suites' own fixture convention), so no
    // scanner- or policy-owned row is shadowed and no `?cve=` filter collides.
    const vulnerability = await prisma.vulnerability.upsert({
      where: { cveId: 'CVE-2099-90001' },
      update: {},
      create: {
        id: SEED_IDS.vulnerability,
        cveId: 'CVE-2099-90001',
        cvss: 5.3,
        kev: false,
        description: 'Provisioned test fixture vulnerability (tests/seed-isolated-db.mjs) — not real intel.',
        fixedVersion: '3.0.14',
        aliases: 'vmr-test-seed-fixture',
      },
    });
    const device = await prisma.device.upsert({
      where: { id: SEED_IDS.device },
      update: {},
      create: {
        id: SEED_IDS.device,
        tenantId,
        hostname: 'vmr-test-seed-01',
        os: 'Linux',
        osVersion: '22.04',
        arch: 'x64',
        criticality: 2,
        group: 'test-seed',
        lastSeen: new Date(EPOCH),
        createdAt: new Date(EPOCH),
      },
    });
    await prisma.software.upsert({
      where: { id: SEED_IDS.software },
      update: {},
      create: {
        id: SEED_IDS.software,
        deviceId: device.id,
        name: 'vmr-test-seed-pkg',
        version: '1.0.0',
        vendor: 'VMR test seed',
      },
    });
    // Round-6 index columns are stamped here exactly as every production writer
    // does (lib/finding-index.ts): evidence is a correlation bag, so
    // evidenceKind='correlation' and evidencePkg is the derived package.
    const evidence = { software: { name: 'vmr-test-seed-pkg', version: '1.0.0' } };
    await prisma.finding.upsert({
      where: { id: SEED_IDS.finding },
      update: {},
      create: {
        id: SEED_IDS.finding,
        tenantId,
        deviceId: device.id,
        vulnerabilityId: vulnerability.id,
        status: 'open',
        riskScore: 55, // below every seeded/asserted auto-remediation threshold
        firstSeen: new Date(EPOCH),
        slaDue: new Date(SLA_DUE),
        evidenceJson: JSON.stringify(evidence),
        evidenceKind: 'correlation',
        evidencePkg: 'vmr-test-seed-pkg',
        evidenceKb: null,
      },
    });

    // --- audit (real chain hash, oldest row in the chain) ------------------
    // createdAt is the chain's oldest instant so verifyChain() walks
    // genesis -> this row -> every row a suite appends afterwards. The tenantId
    // is the REAL default-tenant id (never the 't_default' sentinel alone) so
    // audit scope keeps the slice tenant-consecutive and GET /api/v1/audit
    // keeps answering chainValid=true instead of null.
    const auditAfter = { seed: 'tests/seed-isolated-db.mjs', requiredRows: REQUIRED_ROWS.join(',') };
    const auditEvent = {
      id: SEED_IDS.audit,
      tenantId,
      actorId: null, // set below to the seeded user's id
      action: 'test.provisioned',
      targetType: 'test_seed',
      targetId: 'isolated-db-v1',
      beforeJson: null,
      afterJson: auditAfter,
      createdAt: EPOCH,
    };
    const admin = await prisma.user.findUnique({ where: { email: 'admin@vmr.local' }, select: { id: true } });
    if (admin) auditEvent.actorId = admin.id;
    await prisma.auditEvent.upsert({
      where: { id: auditEvent.id },
      update: {},
      create: {
        ...auditEvent,
        // Stored stringified (sqlite JSON column) but hashed in the PARSED form
        // the chain readers recompute from — see canonicalChainEvent.
        afterJson: JSON.stringify(auditAfter),
        prevHash: 'genesis',
        hashChain: auditChainHash(auditEvent, 'genesis'),
      },
    });

    const written = { tenantId, releases: await seedLifecycleReleases(prisma, { log }), ...SEED_IDS };
    log(`[seed-isolated-db] tenant=${tenantId} user=admin@vmr.local policy=${SEED_IDS.policy} finding=${SEED_IDS.finding} audit=${SEED_IDS.audit}`);
    return written;
  } finally {
    await prisma.$disconnect().catch(() => {});
  }
}

/**
 * Read the database back and report which of REQUIRED_ROWS are present.
 * Throws when anything is missing: a half-provisioned database that only fails
 * three test files later is exactly the environment-dependent flake this
 * module exists to remove.
 *
 * @param {{ databaseUrl: string, required?: readonly string[] }} opts
 * @returns {Promise<string[]>} the required row keys that are present
 */
export async function verifyRequiredRows({ databaseUrl, required = REQUIRED_ROWS } = {}) {
  assertSqliteUrl(databaseUrl);
  const { PrismaClient } = await import('@prisma/client');
  const prisma = new PrismaClient({ datasources: { db: { url: databaseUrl } } });
  const present = new Set();
  const missing = [];
  try {
    const checks = {
      tenant: () => prisma.tenant.count({ where: { name: 'default' } }).then((n) => n > 0),
      user: () => prisma.user.count({ where: { email: 'admin@vmr.local' } }).then((n) => n > 0),
      policy: () => prisma.policy.count({ where: { id: SEED_IDS.policy } }).then((n) => n > 0),
      finding: () => prisma.finding.count({ where: { id: SEED_IDS.finding } }).then((n) => n > 0),
      audit: () => prisma.auditEvent.count({ where: { id: SEED_IDS.audit } }).then((n) => n > 0),
      // The tracked lifecycle snapshot must be loaded: a clean checkout has no
      // LifecycleRelease rows and the release-join suites (releases.test.ts,
      // lifecycle-sync.test.ts) assert on the real ubuntu/22.04 vocabulary.
      releases: () => prisma.lifecycleRelease.findUnique({ where: { product_cycle: { product: 'ubuntu', cycle: '22.04' } } }).then((r) => !!r),
    };
    for (const key of required) {
      if (!checks[key]) { missing.push(key); continue; }
      // eslint-disable-next-line no-await-in-loop -- sequential by design (read-only)
      if (await checks[key]()) present.add(key);
      else missing.push(key);
    }
    if (missing.length) {
      throw new Error(`seed-isolated-db: required rows missing from the provisioned test database: ${missing.join(', ')}`);
    }
    // The seeded audit row must be self-consistent: recompute its canonical
    // chain hash and refuse to hand over a database whose chain is already
    // broken (a chainPayload drift fails here, at provision time).
    const row = await prisma.auditEvent.findUnique({ where: { id: SEED_IDS.audit } });
    if (row) {
      const expected = auditChainHash(canonicalChainEvent(row), row.prevHash || 'genesis');
      if (expected !== row.hashChain) {
        throw new Error(
          `seed-isolated-db: seeded audit row hash mismatch (stored ${row.hashChain}, recomputed ${expected}) — chainPayload in src/modules/audit/routes.ts drifted from tests/seed-isolated-db.mjs`,
        );
      }
    }
    return [...present];
  } finally {
    await prisma.$disconnect().catch(() => {});
  }
}

// CLI: `node tests/seed-isolated-db.mjs` (DATABASE_URL must be the throwaway file)
if (process.argv[1] && import.meta.url === new URL(`file://${path.resolve(process.argv[1])}`).href) {
  const databaseUrl = process.env.DATABASE_URL;
  if (!databaseUrl) {
    console.error('seed-isolated-db: DATABASE_URL is required (point it at a throwaway file: database)');
    process.exit(2);
  }
  seedIsolatedTestDb({ databaseUrl, log: (m) => console.log(m) })
    .then(async () => {
      const rows = await verifyRequiredRows({ databaseUrl });
      console.log(`[seed-isolated-db] verified rows: ${rows.join(', ')}`);
    })
    .catch((e) => {
      console.error(String(e?.stack || e));
      process.exit(1);
    });
}
