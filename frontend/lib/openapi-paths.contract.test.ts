/**
 * STATIC PATH TRIPWIRE for the console client — explicitly not a UI behaviour
 * test. It proves the paths the client asks for are mounted; it does not prove
 * a page renders, and it cannot see a path assembled from a variable.
 *
 * The one variable-assembled route (`useRemediationsActions().act`) is declared
 * below with its candidate operations and its verb call sites, so the exception
 * is a checked claim rather than a hole.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

import {
  clientPathMatchesSpecPath,
  extractClientPaths,
  findSpecPath,
  normalizeClientPath,
} from './openapi-path-extract';

const here = path.dirname(fileURLToPath(import.meta.url));
const frontendRoot = path.resolve(here, '..');
const repoRoot = path.resolve(frontendRoot, '..');
const spec = JSON.parse(fs.readFileSync(path.join(repoRoot, 'docs/api/openapi.json'), 'utf8'));

/** Client paths are relative to the API base; spec paths carry /api/v1. */
function clientSpecPaths(): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>();
  for (const [specPath, item] of Object.entries(spec.paths as Record<string, any>)) {
    const clientPath = specPath.replace(/^\/api\/v1/, '') || '/';
    const methods = new Set(Object.keys(item).map((m) => m.toUpperCase()));
    out.set(clientPath, methods);
  }
  return out;
}

function sourceFiles(dir: string, out: string[] = []): string[] {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (['node_modules', '.next', 'coverage', 'tests'].includes(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      sourceFiles(full, out);
      continue;
    }
    if (!/\.(ts|tsx)$/.test(entry.name)) continue;
    if (/\.test\.(ts|tsx)$/.test(entry.name)) continue;
    // The client implementation and this extractor contain no route calls.
    if (entry.name === 'api.ts' || entry.name === 'openapi-path-extract.ts') continue;
    out.push(full);
  }
  return out;
}

const extracted = sourceFiles(frontendRoot).flatMap((file) =>
  extractClientPaths(fs.readFileSync(file, 'utf8'), path.relative(frontendRoot, file)),
);

describe('openapi: frontend static path extractor (self-tests)', () => {
  it('extracts literal and template paths and their methods', () => {
    const source = [
      'await fetchApi("/devices");',
      'await fetchApi(`/devices/${id}`, { method: "DELETE" });',
      'await fetchRaw("/reports/export/csv", { method: "GET" });',
      'await fetch(`${API}/auth/me`, { headers });',
    ].join('\n');
    const paths = extractClientPaths(source, 'synthetic.tsx');
    expect(paths.map((p) => `${p.method} ${p.path}`)).toEqual([
      'GET /devices',
      'DELETE /devices/{param}',
      'GET /reports/export/csv',
      'GET /auth/me',
    ]);
  });

  it('ignores non-literal arguments and unserialisable templates', () => {
    expect(extractClientPaths('fetchApi(path);', 'x.ts')).toEqual([]);
    expect(extractClientPaths('fetchApi(`/devices/${', 'x.ts')).toEqual([]);
    expect(extractClientPaths('fetchApi(`/${expr}`, {})', 'x.ts')).toEqual([]);
  });

  it('matches a synthetic unknown path to nothing (positive control)', () => {
    expect(findSpecPath('/synthetic/not-mounted', clientSpecPaths().keys())).toBeNull();
    expect(findSpecPath('/devices/{param}', clientSpecPaths().keys())).toBe('/devices/{id}');
  });

  it('normalises query strings, trailing slashes and full API prefixes', () => {
    expect(normalizeClientPath('/findings?kev=true')).toBe('/findings');
    expect(normalizeClientPath('/devices/')).toBe('/devices');
    expect(normalizeClientPath('/api/v1/devices')).toBe('/devices');
    expect(clientPathMatchesSpecPath('/devices/abc', '/devices/{id}')).toBe(true);
  });
});

describe('openapi: every console client path is mounted', () => {
  it('extracted a non-vacuous set', () => {
    expect(extracted.length).toBeGreaterThan(40);
    expect(new Set(extracted.map((p) => p.path)).size).toBeGreaterThan(30);
  });

  it('resolves every client path to a mounted operation', () => {
    const specPaths = clientSpecPaths();
    const unmatched: string[] = [];
    const methodMismatch: string[] = [];
    for (const item of extracted) {
      if (item.path === '/remediations/{param}/{param}') continue; // declared below
      const matched = findSpecPath(item.path, specPaths.keys());
      if (!matched) {
        unmatched.push(`${item.file}: ${item.method} ${item.path}`);
        continue;
      }
      const methods = specPaths.get(matched)!;
      if (!methods.has(item.method)) methodMismatch.push(`${item.file}: ${item.method} ${item.path} (mounted: ${[...methods].join(',')})`);
    }
    expect(unmatched, `client paths with no mounted route:\n${unmatched.join('\n')}`).toEqual([]);
    expect(methodMismatch, `client methods disagree with the mounted operation:\n${methodMismatch.join('\n')}`).toEqual([]);
  });

  it('declares the one variable action segment with every real verb', () => {
    const dynamicPath = '/remediations/{param}/{param}';
    const present = extracted.filter((item) => item.path === dynamicPath);
    expect(present.length).toBeGreaterThan(0);
    for (const item of present) expect(item.method).toBe('POST');

    const source = sourceFiles(frontendRoot)
      .map((file) => fs.readFileSync(file, 'utf8'))
      .join('\n');
    const verbs = [...source.matchAll(/\.act\([^,]+,\s*["']([a-z-]+)["']/g)].map((m) => m[1]);
    expect(verbs.length).toBeGreaterThan(4);
    for (const verb of new Set(verbs)) {
      const key = `/api/v1/remediations/{id}/${verb}`;
      const item = spec.paths[key];
      expect(item, `act(id, "${verb}") has no mounted POST ${key}`).toBeTruthy();
      expect(item.post, `act(id, "${verb}") has no mounted POST ${key}`).toBeTruthy();
    }
  });
});
