/**
 * `openapi:generate` / `openapi:check`.
 *
 * The backend app is imported under NODE_ENV=test: main.ts does not call
 * listen() in that mode, and the Trivy release watcher is skipped. Workers are
 * side-effect imports, so this process shuts them down before exiting — the
 * generator must not leave timers (or a Prisma engine) behind. No database is
 * required: the route tree is built at import time and nothing here queries it.
 */
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  applyRouteCountBlock,
  generateFromApp,
  README_PATH,
  renderRouteCountBlock,
  ROUTE_COUNT_END,
  ROUTE_COUNT_START,
  serializeSpec,
  SPEC_PATH,
} from './openapi/generate.js';

process.env.NODE_ENV = 'test';
process.env.LOG_LEVEL ||= 'silent';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..', '..');
const specFile = path.join(repoRoot, SPEC_PATH);
const readmeFile = path.join(repoRoot, README_PATH);

function sha256(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

function readmeBlock(readme: string): string | null {
  const start = readme.indexOf(ROUTE_COUNT_START);
  const end = readme.indexOf(ROUTE_COUNT_END);
  if (start === -1 || end === -1 || end < start) return null;
  return readme.slice(start, end + ROUTE_COUNT_END.length);
}

async function main(): Promise<number> {
  const args = process.argv.slice(2);
  const write = args.includes('--write');
  const check = args.includes('--check');
  if (write === check) {
    console.error('usage: tsx scripts/openapi.ts --write | --check');
    return 2;
  }

  try {
    const { app } = await import('../src/main.js');
    const built = generateFromApp(app);
    const specText = serializeSpec(built.spec);
    const block = renderRouteCountBlock(built.discovery);
    const hash = sha256(specText);

    console.log(`operations: ${built.counts.total}`);
    for (const row of built.counts.byMount) console.log(`  ${row.mount}: ${row.operations}`);
    console.log(`sha256: ${hash}`);
    if (built.unsummarised.length) {
      console.log(`unsummarised (${built.unsummarised.length}): ${built.unsummarised.join(', ')}`);
    }

    if (write) {
      fs.mkdirSync(path.dirname(specFile), { recursive: true });
      fs.writeFileSync(specFile, specText, 'utf8');
      const readme = fs.readFileSync(readmeFile, 'utf8');
      const next = applyRouteCountBlock(readme, block);
      if (next !== readme) fs.writeFileSync(readmeFile, next, 'utf8');
      console.log(`wrote ${SPEC_PATH}`);
      console.log(`updated ${README_PATH} route-count block`);
      return 0;
    }

    let failures = 0;
    if (!fs.existsSync(specFile)) {
      console.error(`MISSING ${SPEC_PATH} — run: npm --prefix backend run openapi:generate`);
      failures++;
    } else {
      const committed = fs.readFileSync(specFile, 'utf8');
      if (committed !== specText) {
        failures++;
        const committedLines = committed.split('\n');
        const expectedLines = specText.split('\n');
        let line = 0;
        while (line < committedLines.length && line < expectedLines.length && committedLines[line] === expectedLines[line]) line++;
        console.error(`DRIFT ${SPEC_PATH} (generated sha256=${hash}, committed sha256=${sha256(committed)})`);
        console.error(`  first differing line: ${line + 1}`);
        console.error(`  committed: ${JSON.stringify(committedLines[line] ?? '<eof>').slice(0, 200)}`);
        console.error(`  generated: ${JSON.stringify(expectedLines[line] ?? '<eof>').slice(0, 200)}`);
        console.error('  run: npm --prefix backend run openapi:generate');
      } else {
        console.log(`OK ${SPEC_PATH} is up to date`);
      }
    }

    const readme = fs.readFileSync(readmeFile, 'utf8');
    const actualBlock = readmeBlock(readme);
    if (actualBlock === null) {
      failures++;
      console.error(`DRIFT ${README_PATH}: generated block markers are missing`);
    } else if (actualBlock !== block) {
      failures++;
      console.error(`DRIFT ${README_PATH}: route-count block does not match the live app`);
      console.error('  run: npm --prefix backend run openapi:generate');
    } else {
      console.log(`OK ${README_PATH} route-count block is up to date`);
    }

    return failures ? 1 : 0;
  } finally {
    try {
      const { shutdownWorkers } = await import('../src/worker/worker-registry.js');
      const report = await shutdownWorkers({ timeoutMs: 1500 });
      if (report.undrained.length || report.errors.length) {
        console.error(`workers: undrained=${report.undrained.join(',') || '-'} errors=${report.errors.join('; ') || '-'}`);
      }
    } catch (error) {
      console.error(`worker shutdown failed: ${String((error as Error)?.message || error)}`);
    }
    try {
      const { prisma } = await import('../src/lib/prisma.js');
      await prisma.$disconnect();
    } catch { /* no database configured is the normal generator case */ }
  }
}

main()
  .then((code) => process.exit(code))
  .catch((error) => {
    console.error(error?.stack || String(error));
    process.exit(1);
  });
