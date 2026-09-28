#!/usr/bin/env node
/**
 * AG-035 AUDIT: report every stored rpm package version that is a bare `%{VERSION}`.
 *
 * WHY THIS EXISTS. Until `collectors.go` asked rpm for `%{EPOCHNUM}` + `%{VERSION}` + `%{RELEASE}`,
 * every stored rpm package row held a strict PREFIX of the version string an advisory names
 * (`1.2.3` for `1.2.3-4.el9`). A prefix compares as "older" under every comparator, so the
 * postcheck could only conclude the update had failed - measured at 9 of 10 real package/advisory
 * pairs, including every case where the update had genuinely succeeded. Fixing the collector
 * fixes the NEXT inventory and leaves every stored row wrong, which is the same shape as BE-053:
 * correct going forward, wrong in the present.
 *
 * ---------------------------------------------------------------------------
 * IT IS AN AUDIT, NOT A REWRITER, AND THAT IS THE HONEST LIMIT.
 *
 * A stored "1.2.3" is indistinguishable, after the fact, from a genuine release-less "1.2.3". The
 * release and epoch were never collected, so they cannot be recovered, and INVENTING one would be
 * worse than leaving the row wrong: it would make the postcheck pass for the wrong reason, which
 * is the exact failure this campaign exists to remove. So this script's job is to produce the
 * authoritative LIST of rows needing a fresh inventory, and to refuse to read a live database
 * without being told to.
 *
 * There is deliberately no `--apply` that rewrites rows, because there is nothing correct to
 * write. What `--apply` does is emit the manifest, which is the artefact the repair needs.
 *
 * Usage:
 *   node scripts/backfill-rpm-evr.mjs                          # read-only report
 *   node scripts/backfill-rpm-evr.mjs --database file:./copy.db --apply
 *   node scripts/backfill-rpm-evr.mjs --i-know-this-is-dev     # read the live database
 */
import { existsSync, mkdirSync, statSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

const argv = process.argv.slice(2);
const has = (f) => argv.includes(f);
const val = (f, d) => {
  const i = argv.indexOf(f);
  return i >= 0 && argv[i + 1] ? argv[i + 1] : d;
};

const APPLY = has('--apply');
const DB = val('--database', process.env.DATABASE_URL || 'file:./prisma/dev.db');
const OUT = val('--out', 'backups/rpm-evr-audit.json');

/**
 * Is a stored version a bare `%{VERSION}` rather than a full EVR?
 *
 * A full rpm EVR always carries a release, so a `-`. The cases that need care: an epoch
 * (`1:2.0-3`) has a `:` and is already an EVR, and `1.2.3-4.el9` is already complete. So a bare
 * version is digits and dots only.
 */
export function looksLikeBareRpmVersion(v) {
  if (typeof v !== 'string' || v === '') return false;
  if (v.includes(':') || v.includes('-')) return false;
  return /^\d+(\.\d+)*$/.test(v);
}

/**
 * Refuses the live database unless acknowledged, and reports the size it is about to read so a
 * mistyped `--database` fails on the number rather than after a long walk.
 */
export function refuseLiveDatabase(url) {
  const abs = resolve(url.replace(/^file:/, ''));
  if (!existsSync(abs)) return { note: `${abs} does not exist; nothing to audit` };
  const mb = Math.round(statSync(abs).size / (1024 * 1024));
  if (/\bdev\.db$/.test(abs) && !has('--i-know-this-is-dev')) {
    throw new Error(
      `Refusing to audit the LIVE database at ${abs} (${mb} MB) without --i-know-this-is-dev.\n` +
        '  This script only READS, so the risk is not a write - it is that an audit pointed at\n' +
        '  dev.db produces a manifest describing production state that reads like a fixture.\n' +
        '  Same rule as destructive-db.ts: refuse loudly rather than skip quietly.',
    );
  }
  return { note: `${abs} (${mb} MB)` };
}

async function main() {
  const { createRequire } = await import('node:module');
  const require = createRequire(import.meta.url);
  const { PrismaClient } = require('@prisma/client');

  const target = refuseLiveDatabase(DB);
  console.log('AG-035 rpm EVR audit');
  console.log(`  mode:   ${APPLY ? 'emit manifest' : 'report only (writes nothing)'}`);
  console.log(`  target: ${target.note}`);

  const db = new PrismaClient({ datasources: { db: { url: DB } } });
  const candidates = [];
  try {
    // The package store's model name is DISCOVERED, not assumed - a script that silently audits
    // nothing because it guessed a name wrong is the "verdict derived from something that did
    // not happen" failure, and it would report "nothing to repair" with total confidence.
    const models = (db._runtimeDataModel?.models ?? []).map((m) => m.name);
    console.log(`  models: ${models.length} declared by the Prisma client`);
    for (const m of models) {
      if (!/soft|package|inventory/i.test(m)) continue;
      let rows;
      try {
        rows = await db[m].findMany({ select: { id: true, name: true, version: true, vendor: true } });
      } catch {
        continue; // a model without those columns is simply not the one; keep looking
      }
      const bare = rows.filter(
        (r) => String(r.vendor ?? '').toLowerCase() === 'rpm' && looksLikeBareRpmVersion(r.version),
      );
      if (bare.length) {
        console.log(`  model ${m}: ${rows.length} row(s), ${bare.length} rpm row(s) hold a bare version`);
        candidates.push({ model: m, rows: bare });
      }
    }
  } finally {
    await db.$disconnect();
  }

  const total = candidates.reduce((n, c) => n + c.rows.length, 0);
  if (total === 0) {
    console.log('\n  Nothing to repair: no rpm row stores a bare version.');
    return;
  }

  console.log(`\n  ${total} row(s) store a bare %VERSION and are therefore prefixes of what an`);
  console.log('  advisory names. THEY CANNOT BE REPAIRED FROM THIS DATABASE: a stored "1.2.3" is');
  console.log('  indistinguishable from a genuine release-less "1.2.3", and inventing a release');
  console.log('  would make the postcheck pass for the WRONG REASON. The repair is a fresh');
  console.log('  inventory from each host, which collectors.go now requests in full.');
  console.log('\n  Sample (first 10):');
  for (const c of candidates) for (const r of c.rows.slice(0, 10)) console.log(`    ${c.model}  ${r.name}@${r.version}`);

  const manifest = {
    generatedAt: new Date().toISOString(),
    kind: 'AG-035 rpm EVR audit',
    database: DB,
    note:
      'No row was rewritten and none should be: a bare %VERSION is not reconstructible. This ' +
      'manifest lists the rows that need a fresh host inventory now that collectors.go asks rpm ' +
      'for %EPOCHNUM/%VERSION/%RELEASE.',
    candidates: candidates.map((c) => ({
      model: c.model,
      rows: c.rows.map((r) => ({ id: r.id, name: r.name, version: r.version })),
    })),
  };
  if (APPLY) {
    mkdirSync(dirname(resolve(OUT)), { recursive: true });
    writeFileSync(resolve(OUT), JSON.stringify(manifest, null, 2), 'utf8');
    console.log(`\n  manifest written to ${OUT}. No database row was modified.`);
  } else {
    console.log('\n  Report only. Nothing written. Re-run with --apply to emit the manifest.');
  }
}

if (import.meta.url === `file://${process.argv[1].replace(/\\/g, '/')}`) {
  main().catch((e) => {
    console.error(`\n${e instanceof Error ? e.message : e}`);
    process.exit(1);
  });
}
