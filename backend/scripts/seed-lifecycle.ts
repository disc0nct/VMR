import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { prisma, isDbAvailable } from '../src/lib/prisma.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const snapshotPath = path.resolve(here, '..', 'prisma', 'lifecycle-snapshot.json');

interface SnapshotRelease {
  product: string;
  cycle: string;
  eolDate: string | null;
  extendedDate?: string | null;
  extendedKind?: string | null;
  estimated?: boolean;
  source?: string;
}

function toDate(v: string | null | undefined): Date | null {
  if (!v) return null;
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? null : d;
}

async function main() {
  if (!(await isDbAvailable())) {
    console.warn('[seed:lifecycle] DATABASE_URL not reachable — skipping lifecycle seed (in-memory demo mode)');
    process.exit(0);
  }
  const parsed = JSON.parse(fs.readFileSync(snapshotPath, 'utf8')) as
    | { releases?: SnapshotRelease[] }
    | SnapshotRelease[];
  const releases: SnapshotRelease[] = Array.isArray(parsed) ? parsed : (parsed.releases || []);
  if (!releases.length) {
    throw new Error(`no releases found in ${snapshotPath}`);
  }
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
  console.log(`[seed:lifecycle] upserted ${n} LifecycleRelease rows from prisma/lifecycle-snapshot.json`);
}

main()
  .then(() => prisma.$disconnect())
  .catch(async (e) => {
    console.error('[seed:lifecycle] failed:', e);
    await prisma.$disconnect();
    process.exit(1);
  });
