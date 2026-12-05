/**
 * Read-only risk-model dry run (`risk:diff`).
 *
 *   cd backend
 *   npx tsx scripts/risk-model-diff.ts          # deterministic JSON
 *   npx tsx scripts/risk-model-diff.ts --text
 *
 * The command only calls Finding.findMany. It never updates a finding, device,
 * audit row or migration, and it refuses a missing SQLite file before Prisma
 * can create one. Review SLA transitions before enabling RISK_MODEL_V2.
 */
import { PrismaClient } from '@prisma/client';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { deriveAssetExposure, type AssetExposure } from '../src/lib/asset-exposure.js';
import { findingRiskFor, nextSlaDue, isDetectorVuln, RISK_PROTECTED_STATUSES, RISK_RECOMPUTABLE_STATUSES } from '../src/lib/finding-risk.js';
import { slaDaysFor } from '../src/lib/risk.js';

export interface RiskModelDiffRow {
  id: string;
  status?: string;
  slaDue?: Date | string | null;
  device?: {
    id?: string;
    hostname?: string;
    criticality?: number;
    lifecycleState?: string;
    internetFacing?: boolean | null;
    portsAt?: Date | string | null;
    portsJson?: unknown;
    servicesJson?: unknown;
  } | null;
  vulnerability?: {
    cveId?: string;
    cvss?: number | null;
    kev?: boolean;
    epss?: number | null;
    aliases?: string | null;
  } | null;
}

export interface RiskModelDiffSample {
  findingId: string;
  deviceId: string;
  hostname: string;
  cveId: string;
  status: string;
  v1: { riskScore: number; slaBucket: string };
  v2: { riskScore: number; slaBucket: string } & AssetExposure;
  deadline: 'tightened' | 'preserved' | 'new';
}

export interface RiskModelDiffReport {
  total: number;
  eligibleTotal: number;
  ignoredProtected: number;
  ignoredDetectors: number;
  ignoredOther: number;
  changed: number;
  unchanged: number;
  slaBucketTransitions: Array<{ from: string; to: string; count: number }>;
  deadlineTransitions: { tightened: number; preserved: number; new: number };
  samples: RiskModelDiffSample[];
}

const SAMPLE_LIMIT = 25;

function bucket(riskScore: number, vuln: NonNullable<RiskModelDiffRow['vulnerability']>, device: NonNullable<RiskModelDiffRow['device']>): string {
  return `${slaDaysFor(riskScore, vuln?.kev === true, vuln?.cvss ?? null, String(device?.lifecycleState || ''))}d`;
}

function deadlineAction(existing: Date | string | null | undefined, effective: Date): RiskModelDiffSample['deadline'] {
  if (existing == null) return 'new';
  const at = existing instanceof Date ? existing.getTime() : new Date(existing).getTime();
  if (!Number.isFinite(at)) return 'new';
  return effective.getTime() < at ? 'tightened' : 'preserved';
}

/** Pure report builder. One injected clock drives both models, freshness and
 * deadline comparison. Input order cannot affect output; rows are not mutated. */
export function buildRiskModelDiff(rows: readonly RiskModelDiffRow[], options: { now?: Date } = {}): RiskModelDiffReport {
  const now = options.now ?? new Date();
  const ordered = [...rows].sort((a, b) => String(a.id).localeCompare(String(b.id)));
  const transitions = new Map<string, { from: string; to: string; count: number }>();
  const deadlineTransitions = { tightened: 0, preserved: 0, new: 0 };
  const samples: RiskModelDiffSample[] = [];
  let eligibleTotal = 0;
  let ignoredProtected = 0;
  let ignoredDetectors = 0;
  let ignoredOther = 0;
  let changed = 0;

  for (const row of ordered) {
    const status = String(row.status || '');
    const vuln = row.vulnerability || {};
    if (RISK_PROTECTED_STATUSES.includes(status)) { ignoredProtected++; continue; }
    if (isDetectorVuln(vuln)) { ignoredDetectors++; continue; }
    if (!RISK_RECOMPUTABLE_STATUSES.includes(status)) { ignoredOther++; continue; }
    eligibleTotal++;
    const device = row.device || {};
    const v1 = findingRiskFor(vuln, device, { riskModelV2: false, now });
    const v2 = findingRiskFor(vuln, device, { riskModelV2: true, now });
    const v1Bucket = bucket(v1.riskScore, vuln, device);
    const v2Bucket = bucket(v2.riskScore, vuln, device);
    const deadline = deadlineAction(row.slaDue, nextSlaDue(row.slaDue, v2.slaDue));
    deadlineTransitions[deadline]++;
    if (v1.riskScore === v2.riskScore && v1Bucket === v2Bucket) continue;

    changed++;
    if (v1Bucket !== v2Bucket) {
      const key = `${v1Bucket}\u0000${v2Bucket}`;
      const current = transitions.get(key) || { from: v1Bucket, to: v2Bucket, count: 0 };
      current.count++;
      transitions.set(key, current);
    }
    if (samples.length < SAMPLE_LIMIT) {
      samples.push({
        findingId: String(row.id),
        deviceId: String(device.id || ''),
        hostname: String(device.hostname || ''),
        cveId: String(vuln.cveId || ''),
        status: String(row.status || ''),
        v1: { riskScore: v1.riskScore, slaBucket: v1Bucket },
        v2: { riskScore: v2.riskScore, slaBucket: v2Bucket, ...deriveAssetExposure(device, now) },
        deadline,
      });
    }
  }

  return {
    total: rows.length,
    eligibleTotal,
    ignoredProtected,
    ignoredDetectors,
    ignoredOther,
    changed,
    unchanged: eligibleTotal - changed,
    slaBucketTransitions: [...transitions.values()].sort((a, b) => `${a.from}\u0000${a.to}`.localeCompare(`${b.from}\u0000${b.to}`)),
    deadlineTransitions,
    samples,
  };
}

export function formatRiskModelDiff(report: RiskModelDiffReport): string {
  const lines = [
    'Risk model v1 → forced v2 (read-only)',
    `Total: ${report.total}`,
    `Eligible: ${report.eligibleTotal}`,
    `Ignored: protected=${report.ignoredProtected} detectors=${report.ignoredDetectors} other=${report.ignoredOther}`,
    `Changed: ${report.changed}`,
    `Unchanged: ${report.unchanged}`,
    `Deadline transitions: tightened=${report.deadlineTransitions.tightened} preserved=${report.deadlineTransitions.preserved} new=${report.deadlineTransitions.new}`,
    `Samples: ${report.samples.length} (maximum ${SAMPLE_LIMIT})`,
    '',
    'SLA bucket transitions:',
  ];
  if (report.slaBucketTransitions.length === 0) lines.push('  none');
  else for (const transition of report.slaBucketTransitions) lines.push(`  ${transition.from} -> ${transition.to}: ${transition.count}`);
  lines.push('', 'Changed samples:');
  if (report.samples.length === 0) lines.push('  none');
  else for (const sample of report.samples) {
    lines.push(`  ${sample.findingId} | ${sample.hostname || sample.deviceId} | ${sample.cveId} | ${sample.v1.riskScore} (${sample.v1.slaBucket}) -> ${sample.v2.riskScore} (${sample.v2.slaBucket}) | deadline ${sample.deadline} | exposure ${sample.v2.exposure}/10 via ${sample.v2.source}; ${sample.v2.listeningPorts} listeners, ${sample.v2.runningServices} running services`);
  }
  return lines.join('\n');
}

function configuredDatabase(): string {
  const url = String(process.env.DATABASE_URL || '').trim();
  if (!url) throw new Error('DATABASE_URL is required; risk:diff never chooses or creates a database');
  if (url.startsWith('file:')) {
    const raw = url.slice('file:'.length);
    const file = path.isAbsolute(raw) ? raw : path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../prisma', raw);
    if (!existsSync(file)) throw new Error(`SQLite database does not exist: ${file}`);
  }
  return url;
}

async function runDiff(): Promise<void> {
  if (!process.env.DATABASE_URL) await import('dotenv/config');
  configuredDatabase();
  const prisma = new PrismaClient();
  try {
    const now = new Date();
    const rows = await prisma.finding.findMany({
      select: {
        id: true,
        status: true,
        slaDue: true,
        device: {
          select: {
            id: true,
            hostname: true,
            criticality: true,
            lifecycleState: true,
            internetFacing: true,
            portsAt: true,
            portsJson: true,
            servicesJson: true,
          },
        },
        vulnerability: {
          select: { cveId: true, cvss: true, kev: true, epss: true, aliases: true },
        },
      },
      orderBy: { id: 'asc' },
    });
    const report = buildRiskModelDiff(rows as unknown as RiskModelDiffRow[], { now });
    process.stdout.write(`${process.argv.includes('--text') ? formatRiskModelDiff(report) : JSON.stringify(report, null, 2)}\n`);
  } finally {
    await prisma.$disconnect();
  }
}

const invokedDirectly = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (invokedDirectly) {
  runDiff().catch((error) => {
    process.stderr.write(`risk:diff failed: ${String((error as Error)?.message || error)}\n`);
    process.exitCode = 1;
  });
}
