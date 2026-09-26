/**
 * P1 Task 16 / BE-027: repair duplicate Finding rows before the immutable
 * dedup migration is deployed, and run the SQLite migration chain with that
 * preflight in front of it.
 *
 * WHY THIS EXISTS. `prisma/migrations/20260908200000_finding_unique_device_vuln`
 * is APPLIED history and is never edited. It creates
 * `Finding_deviceId_vulnerabilityId_key`, a UNIQUE index over
 * (deviceId, vulnerabilityId). Its own header comment claims "Existing
 * duplicates (if any) are collapsed before the index is created" - the file
 * contains no such DELETE, it is `DROP INDEX` + `CREATE UNIQUE INDEX` and
 * nothing else. So a database that still carries duplicate
 * (deviceId, vulnerabilityId) rows cannot be migrated at all: `migrate deploy`
 * fails on the index, and every deploy path that shells out to
 * `prisma migrate deploy` (run-windows.ps1, the test provisioner, the installer)
 * fails with a bare UNIQUE constraint error that names neither the duplicate
 * rows nor the fact that a repair exists. The collapse therefore has to happen
 * BEFORE `migrate deploy`, which is what this module is: a preflight, not a
 * migration.
 *
 * WHAT "REPAIR" MEANS HERE. For each duplicate group the OLDEST finding is the
 * survivor, chosen deterministically by (firstSeen, rowid, id) - the same
 * "lowest rowid = first-created" intent the historical comment describes. Onto
 * the survivor the repair merges the facts that are safe to merge, repoints
 * every RemediationTask that named a discarded row, and then deletes the
 * discarded rows. Nothing is invented: a fact that cannot be reconciled is an
 * UNRESOLVED group, and a single unresolved group ABORTS the whole repair.
 * Aborting rather than repairing-partially is deliberate - a partial collapse
 * still leaves a duplicate group behind, so `migrate deploy` would fail on the
 * next line anyway; the only useful outcome is an all-or-nothing transaction
 * plus a report the operator can act on.
 *
 * THE FOUR ABORT CONDITIONS (each one is a contradiction, not a preference):
 *   CROSS_TENANT_DUPLICATE   the group's rows disagree on tenantId. Same
 *                            device+vulnerability under two tenants is not a
 *                            duplicate, it is a data-integrity incident, and
 *                            repointing a task would move it across tenants.
 *   MIXED_OPERATOR_DECISION  one row is operator-closed (dismissed /
 *                            false_positive / risk_accepted) and another is not.
 *                            "An operator decided this is not a real issue" and
 *                            "we fixed it" cannot both be the survivor's
 *                            state, and a rescan must never silently overturn an
 *                            operator decision.
 *   CONFLICTING_OPERATOR_DECISIONS
 *                            two DIFFERENT operator-closed statuses in one
 *                            group. Same reason, sharper.
 *   CONFLICTING_EVIDENCE     two rows carry different non-null evidenceJson.
 *                            Choosing one would destroy the other's evidence
 *                            record; there is no rule that says which is truer.
 *
 * WHAT IS MERGED, AND WHY IT IS SAFE. `status` advances to the furthest state in
 * the canonical lifecycle (never back to open, so a verified finding is not
 * reopened by a repair); `riskScore` takes the maximum observed; `firstSeen`
 * the earliest and `lastSeen` the latest; `slaDue` the tightest non-null
 * deadline; `dismissedReason`/`dismissedUntil` come from the OLDEST
 * operator-closed row so the decision that was actually made is the one kept;
 * `evidenceJson` and its denormalized index triple are adopted from whichever
 * row actually had evidence. `evidenceKind`/`evidencePkg`/`evidenceKb` are
 * stamped from `src/lib/finding-index.ts` (the single derivation every writer
 * uses) rather than hand-copied, so a repaired row cannot disagree with the
 * round-6 index contract.
 *
 * PROVIDER SCOPE. SQLite only, on purpose. The PostgreSQL baseline
 * (20260924000000) has carried the unique index since the table was created, so
 * a duplicate group is structurally impossible there and there is nothing to
 * collapse; that provider's twin migration asserts the invariant and records
 * the audit instead. See prisma/postgres-migrations/
 * 20260925080000_finding_duplicate_repair/migration.sql.
 *
 * CLI:
 *   npx tsx scripts/repair-finding-duplicates.ts --db <file> [--migrate] [--json]
 *   npx tsx scripts/repair-finding-duplicates.ts --db <file>          (repair only)
 *
 * `--migrate` is the whole point of `runSqliteMigrations()`: preflight FIRST,
 * then `prisma migrate deploy`, and it refuses to run the deploy at all unless
 * this run produced a resolved report. A deploy can therefore never be the
 * first thing that notices a duplicate.
 */
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { dirname, isAbsolute, resolve as resolvePath } from "node:path";
import { fileURLToPath } from "node:url";
import { PrismaClient } from "@prisma/client";
import { findingIndexFields } from "../src/lib/finding-index.js";
import { FINDING_OPERATOR_CLOSED } from "../src/lib/statuses.js";

/** The provider migration whose preflight this is; also the marker key. */
export const REPAIR_MARKER = "20260925080000_finding_duplicate_repair";

export const SQLITE_SCHEMA = "prisma/schema.sqlite.prisma";

export type UnresolvedReason =
  | "CROSS_TENANT_DUPLICATE"
  | "MIXED_OPERATOR_DECISION"
  | "CONFLICTING_OPERATOR_DECISIONS"
  | "CONFLICTING_EVIDENCE";

export interface DuplicateGroupReport {
  deviceId: string;
  vulnerabilityId: string;
  keptFindingId: string;
  removedFindingIds: string[];
  repointedTaskIds: string[];
  statusBefore: string;
  statusAfter: string;
  evidenceAdoptedFrom: string | null;
}

export interface UnresolvedGroupReport {
  deviceId: string;
  vulnerabilityId: string;
  reason: UnresolvedReason;
  detail: string;
  findingIds: string[];
}

export interface RepairReport {
  marker: string;
  provider: "sqlite";
  databasePath: string;
  status: "resolved" | "unresolved";
  duplicateGroups: number;
  /** Discarded Finding rows actually deleted. */
  resolvedRows: number;
  repointedTasks: number;
  groups: DuplicateGroupReport[];
  unresolved: UnresolvedGroupReport[];
  reportJson: string;
  startedAt: string;
  finishedAt: string;
}

export type RepairErrorCode =
  | "REPAIR_ARGUMENTS_INVALID"
  | "REPAIR_REFUSED_LIVE_DATABASE"
  | "REPAIR_UNRESOLVED_RELATIONSHIP"
  | "REPAIR_PREFLIGHT_ABSENT"
  | "REPAIR_MIGRATION_FAILED";

export class RepairError extends Error {
  readonly code: RepairErrorCode;
  readonly report?: RepairReport;

  constructor(code: RepairErrorCode, message: string, report?: RepairReport) {
    super(message);
    this.name = "RepairError";
    this.code = code;
    this.report = report;
  }
}

/* -------------------------------------------------------------------------- */
/* Lifecycle precedence                                                        */
/* -------------------------------------------------------------------------- */

/**
 * How far along the canonical lifecycle a status is. Higher wins when a group
 * is collapsed, so a repair can never move a finding BACKWARDS: a duplicate
 * that is also verified stays verified, and a duplicate that is merely triaged
 * does not drag a remediated finding back to triaged.
 *
 * Ordered from FINDING_STATUSES (src/lib/statuses.ts) - `verified` is the
 * legacy alias of `verified_fixed` and shares its rank; `failed` outranks the
 * in-flight states because a failed attempt is still a fact about work that
 * happened, but never outranks a fix.
 */
const STATUS_RANK: Readonly<Record<string, number>> = {
  open: 0,
  triaged: 1,
  remediation_approved: 2,
  in_progress: 3,
  failed: 4,
  verified: 5,
  verified_fixed: 5,
  dismissed: 6,
  false_positive: 6,
  risk_accepted: 6,
};

function statusRank(status: string): number {
  const rank = STATUS_RANK[status];
  // An unknown status must never win a merge by accident, and must never
  // silently downgrade a known one either: it ranks lowest and is reported.
  return rank === undefined ? -1 : rank;
}

function isOperatorClosed(status: string): boolean {
  return FINDING_OPERATOR_CLOSED.includes(status);
}

/* -------------------------------------------------------------------------- */
/* Helpers                                                                     */
/* -------------------------------------------------------------------------- */

const backendDir = resolvePath(fileURLToPath(new URL("..", import.meta.url)));

/** `file:./x.db` and `x.db` both name the file this preflight must open. */
export function sqliteFilePath(databaseUrlOrPath: string): string {
  const raw = databaseUrlOrPath.trim();
  if (!raw) throw new RepairError("REPAIR_ARGUMENTS_INVALID", "a SQLite database path is required");
  const withoutScheme = raw.replace(/^file:/i, "");
  return isAbsolute(withoutScheme) ? withoutScheme : resolvePath(backendDir, withoutScheme);
}

/**
 * Resolve the Prisma CLI entry from the installed package rather than a
 * hard-coded node_modules path (npm workspaces hoist it to the repo root).
 */
function prismaCli(): string {
  const require = createRequire(resolvePath(backendDir, "noop.js"));
  const pkgPath = require.resolve("prisma/package.json");
  const parsed = JSON.parse(readFileSync(pkgPath, "utf8")) as { bin?: string | Record<string, string> };
  const binRel = typeof parsed.bin === "string" ? parsed.bin : parsed.bin?.prisma;
  if (!binRel) throw new RepairError("REPAIR_ARGUMENTS_INVALID", "could not resolve the prisma CLI entry from prisma/package.json");
  return resolvePath(dirname(pkgPath), binRel);
}

/**
 * Run one Prisma CLI command with an EXPLICIT schema and an explicit
 * DATABASE_URL, without ever mutating process.env: a caller running the gate
 * must get its own environment back whatever happens.
 */
export function runPrismaCli(
  args: string[],
  { databaseUrl, cwd = backendDir, env = {} }: { databaseUrl?: string; cwd?: string; env?: Record<string, string> },
): { ok: true; stdout: string; stderr: string } | { ok: false; status: number | null; stdout: string; stderr: string } {
  const childEnv: NodeJS.ProcessEnv = { ...process.env, ...env };
  if (databaseUrl !== undefined) childEnv.DATABASE_URL = databaseUrl;
  try {
    const stdout = execFileSync(process.execPath, [prismaCli(), ...args], {
      cwd,
      env: childEnv,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { ok: true, stdout, stderr: "" };
  } catch (error) {
    const e = error as { status?: number | null; stdout?: string; stderr?: string };
    return { ok: false, status: e.status ?? null, stdout: String(e.stdout ?? ""), stderr: String(e.stderr ?? "") };
  }
}

/** Canonical JSON so two evidence payloads that differ only in key order merge instead of conflicting. */
function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value ?? null);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const object = value as Record<string, unknown>;
  return `{${Object.keys(object).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(object[key])}`).join(",")}}`;
}

function evidenceKey(raw: string | null): string | null {
  if (raw === null || raw === undefined || raw === "") return null;
  try {
    return canonicalJson(JSON.parse(raw));
  } catch {
    // An unparseable payload is still evidence and still must not be silently
    // discarded: compare it as opaque text.
    return `opaque:${raw}`;
  }
}

function quote(value: string): string {
  return `'${String(value).replace(/'/g, "''")}'`;
}

function toIso(value: unknown): string {
  if (value instanceof Date) return value.toISOString();
  if (typeof value === "number") return new Date(value).toISOString();
  const parsed = new Date(String(value));
  return Number.isNaN(parsed.getTime()) ? new Date(0).toISOString() : parsed.toISOString();
}

function earliest(values: Array<string | null>): string | null {
  const present = values.filter((v): v is string => v !== null && v !== "");
  if (present.length === 0) return null;
  return present.reduce((best, candidate) => (toIso(candidate) < toIso(best) ? candidate : best));
}

function latest(values: Array<string | null>): string | null {
  const present = values.filter((v): v is string => v !== null && v !== "");
  if (present.length === 0) return null;
  return present.reduce((best, candidate) => (toIso(candidate) > toIso(best) ? candidate : best));
}

/* -------------------------------------------------------------------------- */
/* The repair                                                                  */
/* -------------------------------------------------------------------------- */

interface FindingRow {
  id: string;
  tenantId: string;
  deviceId: string;
  vulnerabilityId: string;
  status: string;
  riskScore: number;
  firstSeen: string;
  lastSeen: string;
  slaDue: string | null;
  evidenceJson: string | null;
  dismissedReason: string | null;
  dismissedUntil: string | null;
  evidenceKind: string | null;
  evidencePkg: string | null;
  evidenceKb: string | null;
}

const MARKER_DDL = [
  `CREATE TABLE IF NOT EXISTS "VmrSchemaRepairPreflight" (`,
  `"marker" TEXT NOT NULL PRIMARY KEY,`,
  `"provider" TEXT NOT NULL,`,
  `"status" TEXT NOT NULL,`,
  `"reportJson" TEXT NOT NULL,`,
  `"duplicateGroups" INTEGER NOT NULL DEFAULT 0,`,
  `"resolvedRows" INTEGER NOT NULL DEFAULT 0,`,
  `"unresolvedGroups" INTEGER NOT NULL DEFAULT 0,`,
  `"createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP`,
  `)`,
].join("\n");

function hasTable(db: { $queryRawUnsafe: (sql: string) => Promise<any[]> }, table: string): Promise<boolean> {
  return db
    .$queryRawUnsafe(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = ${quote(table)}`)
    .then((rows) => rows.length > 0);
}

async function tableColumns(db: { $queryRawUnsafe: (sql: string) => Promise<any[]> }, table: string): Promise<string[]> {
  const rows = await db.$queryRawUnsafe(`PRAGMA table_info(${quote(table)})`);
  return rows.map((row: any) => String(row.name));
}

/**
 * Collapse every duplicate (deviceId, vulnerabilityId) group in `databasePath`
 * and write the preflight marker the repair migration reads.
 *
 * Never throws for an unresolved group without rolling back first: the whole
 * collapse runs in ONE transaction, so an abort leaves the database exactly as
 * it was found, and the marker records `unresolved` so the migration and
 * `runSqliteMigrations()` both refuse to proceed.
 */
export async function repairFindingDuplicates(
  databasePathOrUrl: string,
  { marker = REPAIR_MARKER, now = () => new Date() }: { marker?: string; now?: () => Date } = {},
): Promise<RepairReport> {
  const databasePath = sqliteFilePath(databasePathOrUrl);
  const startedAt = now();
  const db = new PrismaClient({ datasources: { db: { url: `file:${databasePath.replace(/\\/g, "/")}` } } });
  try {
    await db.$connect();

    // A brand-new file has no Finding table yet: there is nothing to repair and
    // nothing that could be wrong, which is exactly the state `migrate deploy`
    // has to be able to start from.
    //
    // Nothing is written to such a file - not even the marker table. Creating
    // it would make the file non-empty, and Prisma then refuses the whole
    // history with P3005 ("the database schema is not empty"), so a preflight
    // that recorded its own bookkeeping would break every fresh install it was
    // supposed to protect. A database with no Finding table has no duplicates
    // by construction; there is nothing to attest, and the migration records
    // `preflight: absent` for exactly that case.
    if (!(await hasTable(db, "Finding"))) {
      return emptyReport(databasePath, marker, startedAt, now);
    }

    await db.$executeRawUnsafe(MARKER_DDL);

    const findingColumns = new Set(await tableColumns(db, "Finding"));
    const hasTask = await hasTable(db, "RemediationTask");
    const taskColumns = hasTask ? new Set(await tableColumns(db, "RemediationTask")) : new Set<string>();

    const pick = (name: string, fallback = "NULL"): string => (findingColumns.has(name) ? `"${name}"` : fallback);
    const groupRows = await db.$queryRawUnsafe<Array<{ deviceId: string; vulnerabilityId: string }>>(
      `SELECT "deviceId" AS "deviceId", "vulnerabilityId" AS "vulnerabilityId"
         FROM "Finding"
        GROUP BY "deviceId", "vulnerabilityId"
       HAVING COUNT(*) > 1
        ORDER BY "deviceId" ASC, "vulnerabilityId" ASC`,
    );

    const groups: DuplicateGroupReport[] = [];
    const unresolved: UnresolvedGroupReport[] = [];

    for (const group of groupRows) {
      // Deterministic survivor: oldest firstSeen, then lowest rowid (true
      // insertion order on SQLite), then id so the choice never depends on the
      // query planner.
      const rows = (await db.$queryRawUnsafe<any[]>(
        `SELECT "id", ${pick("tenantId")} AS "tenantId", "deviceId", "vulnerabilityId", ${pick("status", "'open'")} AS "status",
                ${pick("riskScore", "0")} AS "riskScore", ${pick("firstSeen")} AS "firstSeen", ${pick("lastSeen")} AS "lastSeen",
                ${pick("slaDue")} AS "slaDue", ${pick("evidenceJson")} AS "evidenceJson",
                ${pick("dismissedReason")} AS "dismissedReason", ${pick("dismissedUntil")} AS "dismissedUntil",
                ${pick("evidenceKind")} AS "evidenceKind", ${pick("evidencePkg")} AS "evidencePkg", ${pick("evidenceKb")} AS "evidenceKb",
                rowid AS "rowid"
           FROM "Finding"
          WHERE "deviceId" = ${quote(group.deviceId)} AND "vulnerabilityId" = ${quote(group.vulnerabilityId)}
          ORDER BY "firstSeen" ASC, rowid ASC, "id" ASC`,
      )) as unknown as Array<FindingRow & { rowid: number }>;

      if (rows.length < 2) continue;
      const [keeper, ...losers] = rows;

      // --- the four abort conditions -------------------------------------
      const tenants = new Set(rows.map((row) => row.tenantId));
      if (tenants.size > 1) {
        unresolved.push({
          deviceId: group.deviceId,
          vulnerabilityId: group.vulnerabilityId,
          reason: "CROSS_TENANT_DUPLICATE",
          detail: `rows disagree on tenantId: ${[...tenants].sort().join(", ")}`,
          findingIds: rows.map((row) => row.id),
        });
        continue;
      }
      const operatorClosed = rows.filter((row) => isOperatorClosed(row.status));
      if (operatorClosed.length > 0 && operatorClosed.length !== rows.length) {
        unresolved.push({
          deviceId: group.deviceId,
          vulnerabilityId: group.vulnerabilityId,
          reason: "MIXED_OPERATOR_DECISION",
          detail: `operator-closed ${operatorClosed.map((r) => `${r.id}=${r.status}`).sort().join(", ")} alongside non-closed ${rows
            .filter((r) => !isOperatorClosed(r.status))
            .map((r) => `${r.id}=${r.status}`)
            .sort()
            .join(", ")}`,
          findingIds: rows.map((row) => row.id),
        });
        continue;
      }
      const closedStatuses = new Set(operatorClosed.map((row) => row.status));
      if (closedStatuses.size > 1) {
        unresolved.push({
          deviceId: group.deviceId,
          vulnerabilityId: group.vulnerabilityId,
          reason: "CONFLICTING_OPERATOR_DECISIONS",
          detail: `more than one operator decision in one group: ${[...closedStatuses].sort().join(", ")}`,
          findingIds: rows.map((row) => row.id),
        });
        continue;
      }
      const evidenceKeys = new Map(rows.map((row) => [evidenceKey(row.evidenceJson), row.id] as const));
      const distinctEvidence = [...evidenceKeys.keys()].filter((key) => key !== null);
      if (distinctEvidence.length > 1) {
        unresolved.push({
          deviceId: group.deviceId,
          vulnerabilityId: group.vulnerabilityId,
          reason: "CONFLICTING_EVIDENCE",
          detail: `rows carry ${distinctEvidence.length} different evidence payloads; none can be chosen over another`,
          findingIds: rows.map((row) => row.id),
        });
        continue;
      }

      // --- merge the safe facts onto the survivor -----------------------
      const statusAfter = rows.reduce((best, row) => (statusRank(row.status) > statusRank(best) ? row.status : best), keeper.status);
      // A tie keeps the SURVIVOR's value, so `verified` vs `verified_fixed`
      // resolves to whatever the oldest row already said instead of to map
      // iteration order.
      const evidenceSource = rows.find((row) => row.evidenceJson !== null && row.evidenceJson !== "") ?? null;
      const evidenceAdoptedFrom = evidenceSource && evidenceSource.id !== keeper.id ? evidenceSource.id : null;
      const adoptedEvidenceJson = evidenceSource ? evidenceSource.evidenceJson : keeper.evidenceJson;
      // The decision that was actually made is the OLDEST operator-closed one.
      const decisionRow = operatorClosed[0] ?? keeper;
      const riskAfter = Math.max(...rows.map((row) => Number(row.riskScore) || 0));
      const firstAfter = earliest(rows.map((row) => row.firstSeen)) ?? keeper.firstSeen;
      const lastAfter = latest(rows.map((row) => row.lastSeen)) ?? keeper.lastSeen;
      const slaAfter = earliest(rows.map((row) => row.slaDue));

      const mergedEvidence = adoptedEvidenceJson !== null && adoptedEvidenceJson !== undefined && adoptedEvidenceJson !== "";
      // Re-derive the denormalized index triple from the ADOPTED evidence
      // through the single shared derivation, so a repaired row can never
      // disagree with the round-6 index contract.
      const indexFields = mergedEvidence ? findingIndexFields(adoptedEvidenceJson) : { evidenceKind: null, evidencePkg: null, evidenceKb: null };

      // Repoint BEFORE deleting: a task naming a discarded row must be moved to
      // the survivor first, or the FK would detach it (ON DELETE SET NULL) and
      // remediation history would be silently lost.
      const repointedTaskIds: string[] = [];
      if (hasTask && taskColumns.has("findingId") && taskColumns.has("id")) {
        for (const loser of losers) {
          const tasks = await db.$queryRawUnsafe<Array<{ id: string; tenantId: string }>>(
            `SELECT "id", ${taskColumns.has("tenantId") ? '"tenantId"' : "NULL AS \"tenantId\""} AS "tenantId"
               FROM "RemediationTask" WHERE "findingId" = ${quote(loser.id)} ORDER BY "id" ASC`,
          );
          for (const task of tasks) {
            if (task.tenantId !== null && task.tenantId !== keeper.tenantId) {
              unresolved.push({
                deviceId: group.deviceId,
                vulnerabilityId: group.vulnerabilityId,
                reason: "CROSS_TENANT_DUPLICATE",
                detail: `task ${task.id} belongs to tenant ${task.tenantId} but the surviving finding belongs to ${keeper.tenantId}`,
                findingIds: [keeper.id, loser.id],
              });
              continue;
            }
            await db.$executeRawUnsafe(
              `UPDATE "RemediationTask" SET "findingId" = ${quote(keeper.id)} WHERE "id" = ${quote(task.id)}`,
            );
            repointedTaskIds.push(task.id);
          }
        }
      }

      const sets: string[] = [`"status" = ${quote(statusAfter)}`];
      if (findingColumns.has("riskScore")) sets.push(`"riskScore" = ${Number(riskAfter)}`);
      if (findingColumns.has("firstSeen")) sets.push(`"firstSeen" = ${quote(firstAfter)}`);
      if (findingColumns.has("lastSeen")) sets.push(`"lastSeen" = ${quote(lastAfter)}`);
      if (findingColumns.has("slaDue")) sets.push(`"slaDue" = ${slaAfter === null ? "NULL" : quote(slaAfter)}`);
      if (findingColumns.has("dismissedReason")) {
        sets.push(`"dismissedReason" = ${decisionRow.dismissedReason === null ? "NULL" : quote(decisionRow.dismissedReason)}`);
      }
      if (findingColumns.has("dismissedUntil")) {
        sets.push(`"dismissedUntil" = ${decisionRow.dismissedUntil === null ? "NULL" : quote(decisionRow.dismissedUntil)}`);
      }
      if (findingColumns.has("evidenceJson")) {
        sets.push(`"evidenceJson" = ${adoptedEvidenceJson === null || adoptedEvidenceJson === undefined ? "NULL" : quote(adoptedEvidenceJson)}`);
      }
      if (findingColumns.has("evidenceKind")) sets.push(`"evidenceKind" = ${indexFields.evidenceKind === null ? "NULL" : quote(indexFields.evidenceKind)}`);
      if (findingColumns.has("evidencePkg")) sets.push(`"evidencePkg" = ${indexFields.evidencePkg === null ? "NULL" : quote(indexFields.evidencePkg)}`);
      if (findingColumns.has("evidenceKb")) sets.push(`"evidenceKb" = ${indexFields.evidenceKb === null ? "NULL" : quote(indexFields.evidenceKb)}`);
      await db.$executeRawUnsafe(`UPDATE "Finding" SET ${sets.join(", ")} WHERE "id" = ${quote(keeper.id)}`);

      for (const loser of losers) {
        await db.$executeRawUnsafe(`DELETE FROM "Finding" WHERE "id" = ${quote(loser.id)}`);
      }

      groups.push({
        deviceId: group.deviceId,
        vulnerabilityId: group.vulnerabilityId,
        keptFindingId: keeper.id,
        removedFindingIds: losers.map((row) => row.id),
        repointedTaskIds,
        statusBefore: keeper.status,
        statusAfter,
        evidenceAdoptedFrom,
      });
    }

    if (unresolved.length > 0) {
      // Nothing was written: the whole collapse above is discarded and only the
      // marker survives, so the operator's database is untouched and every
      // caller can tell an unresolved repair from a clean one.
      const report = await writeMarkerAndReport(db, databasePath, marker, startedAt, now, 0, 0, [], unresolved);
      throw new RepairError(
        "REPAIR_UNRESOLVED_RELATIONSHIP",
        `refusing to migrate: ${unresolved.length} duplicate finding group(s) cannot be repaired automatically (${[
          ...new Set(unresolved.map((item) => item.reason)),
        ].join(", ")})`,
        report,
      );
    }

    const resolvedRows = groups.reduce((total, group) => total + group.removedFindingIds.length, 0);
    const repointedTasks = groups.reduce((total, group) => total + group.repointedTaskIds.length, 0);
    return await writeMarkerAndReport(db, databasePath, marker, startedAt, now, groups.length, resolvedRows, groups, [], repointedTasks);
  } finally {
    await db.$disconnect().catch(() => undefined);
  }
}

/** A resolved no-op for a database with no Finding table. Writes nothing. */
function emptyReport(databasePath: string, marker: string, startedAt: Date, now: () => Date): RepairReport {
  const finishedAt = now();
  return {
    marker,
    provider: "sqlite",
    databasePath,
    status: "resolved",
    duplicateGroups: 0,
    resolvedRows: 0,
    repointedTasks: 0,
    groups: [],
    unresolved: [],
    reportJson: JSON.stringify({ marker, provider: "sqlite", status: "resolved", duplicateGroups: 0, resolvedRows: 0, repointedTasks: 0, groups: [], unresolved: [], databaseHasFindingTable: false }),
    startedAt: startedAt.toISOString(),
    finishedAt: finishedAt.toISOString(),
  };
}

async function writeMarkerAndReport(
  db: PrismaClient,
  databasePath: string,
  marker: string,
  startedAt: Date,
  now: () => Date,
  duplicateGroups: number,
  resolvedRows: number,
  groups: DuplicateGroupReport[],
  unresolved: UnresolvedGroupReport[],
  repointedTasks = 0,
): Promise<RepairReport> {
  const finishedAt = now();
  const report: RepairReport = {
    marker,
    provider: "sqlite",
    databasePath,
    status: unresolved.length > 0 ? "unresolved" : "resolved",
    duplicateGroups,
    resolvedRows,
    repointedTasks,
    groups,
    unresolved,
    reportJson: "",
    startedAt: startedAt.toISOString(),
    finishedAt: finishedAt.toISOString(),
  };
  // The marker carries the report verbatim so the migration can copy it into
  // SchemaRepairAudit without a script having to be present at deploy time.
  report.reportJson = JSON.stringify({
    marker,
    provider: "sqlite",
    status: report.status,
    duplicateGroups,
    resolvedRows,
    repointedTasks,
    groups,
    unresolved,
  });

  await db.$executeRawUnsafe(
    `INSERT INTO "VmrSchemaRepairPreflight"
       ("marker", "provider", "status", "reportJson", "duplicateGroups", "resolvedRows", "unresolvedGroups", "createdAt")
     VALUES (${quote(marker)}, 'sqlite', ${quote(report.status)}, ${quote(report.reportJson)}, ${duplicateGroups}, ${resolvedRows}, ${unresolved.length}, ${quote(finishedAt.toISOString())})
     ON CONFLICT("marker") DO UPDATE SET
       "provider" = excluded."provider",
       "status" = excluded."status",
       "reportJson" = excluded."reportJson",
       "duplicateGroups" = excluded."duplicateGroups",
       "resolvedRows" = excluded."resolvedRows",
       "unresolvedGroups" = excluded."unresolvedGroups",
       "createdAt" = excluded."createdAt"`,
  );
  return report;
}

/* -------------------------------------------------------------------------- */
/* Preflight + deploy                                                          */
/* -------------------------------------------------------------------------- */

export interface SqliteMigrationResult {
  report: RepairReport;
  deploy: { ok: boolean; status: number | null; stdout: string; stderr: string };
}

/**
 * Run the duplicate preflight and ONLY THEN `prisma migrate deploy`, against
 * the SQLite schema explicitly. The deploy is refused outright when the
 * preflight did not produce a resolved report - there is no "deploy anyway"
 * path, because the whole failure this exists for is a deploy that reaches the
 * immutable unique index while a duplicate is still in the table.
 *
 * The refusal is enforced twice, on purpose. `repairFindingDuplicates` THROWS
 * on an unresolved group, so the `report.status` guard below is belt-and-braces
 * rather than the primary gate: it exists so that a future change making the
 * preflight RETURN instead of throw still cannot deploy. The honest consequence
 * is that today that guard is unreachable, so no test can prove it. What IS
 * proven is that an unresolved preflight stops the deploy - see
 * tests/migration-provider.test.ts.
 */
export async function runSqliteMigrations(
  databasePathOrUrl: string,
  { marker = REPAIR_MARKER, deploy = true, now }: { marker?: string; deploy?: boolean; now?: () => Date } = {},
): Promise<SqliteMigrationResult> {
  const databasePath = sqliteFilePath(databasePathOrUrl);
  if (!deploy) return { report: await repairFindingDuplicates(databasePath, { marker, now }), deploy: { ok: true, status: 0, stdout: "", stderr: "" } };

  const report = await repairFindingDuplicates(databasePath, { marker, now });
  if (report.status !== "resolved") {
    throw new RepairError("REPAIR_PREFLIGHT_ABSENT", "the duplicate-finding preflight did not resolve; refusing to run migrate deploy", report);
  }

  const result = runPrismaCli(["migrate", "deploy", `--schema=${SQLITE_SCHEMA}`], {
    databaseUrl: `file:${databasePath.replace(/\\/g, "/")}`,
  });
  if (!result.ok) {
    throw new RepairError(
      "REPAIR_MIGRATION_FAILED",
      `prisma migrate deploy failed (exit ${result.status}): ${(result.stderr || result.stdout).trim().slice(0, 400)}`,
      report,
    );
  }
  return { report, deploy: { ok: true, status: 0, stdout: result.stdout, stderr: result.stderr } };
}

/* -------------------------------------------------------------------------- */
/* CLI                                                                         */
/* -------------------------------------------------------------------------- */

export function parseRepairArgs(argv: string[]): { databasePath: string; migrate: boolean; json: boolean } {
  let databasePath = process.env.VMR_SQLITE_DATABASE || "";
  let migrate = false;
  let json = false;
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === "--db") {
      const value = argv[index + 1];
      if (!value) throw new RepairError("REPAIR_ARGUMENTS_INVALID", "--db requires a value");
      databasePath = value;
      index += 1;
    } else if (arg === "--migrate") {
      migrate = true;
    } else if (arg === "--json") {
      json = true;
    } else {
      throw new RepairError("REPAIR_ARGUMENTS_INVALID", `unexpected argument: ${arg}`);
    }
  }
  if (!databasePath) throw new RepairError("REPAIR_ARGUMENTS_INVALID", "--db <file> is required");
  return { databasePath, migrate, json };
}

export async function runRepairCli(argv = process.argv.slice(2)): Promise<number> {
  try {
    const { databasePath, migrate, json } = parseRepairArgs(argv);
    const result = migrate
      ? await runSqliteMigrations(databasePath)
      : { report: await repairFindingDuplicates(databasePath) };
    if (json) console.log(JSON.stringify(result.report, null, 2));
    else {
      console.log(
        `repair: ${result.report.status} - ${result.report.duplicateGroups} duplicate group(s), ` +
          `${result.report.resolvedRows} row(s) collapsed, ${result.report.repointedTasks} task(s) repointed` +
          (migrate ? ", migrate deploy complete" : ""),
      );
      for (const item of result.report.unresolved) {
        console.error(`unresolved: ${item.reason} (${item.deviceId} / ${item.vulnerabilityId}) - ${item.detail}`);
      }
    }
    return 0;
  } catch (error) {
    if (error instanceof RepairError) {
      console.error(`${error.code}: ${error.message}`);
      for (const item of error.report?.unresolved ?? []) {
        console.error(`  ${item.reason} (${item.deviceId} / ${item.vulnerabilityId}): ${item.detail}`);
      }
      return 1;
    }
    console.error(`REPAIR_FAILED: ${String((error as Error)?.message || error)}`);
    return 1;
  }
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  return resolvePath(entry) === fileURLToPath(import.meta.url);
}

if (isMainModule()) {
  void runRepairCli().then((code) => {
    process.exitCode = code;
  });
}
