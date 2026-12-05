/**
 * STATIC PATH TRIPWIRE for `vmrctl.js` — not a CLI behaviour test.
 * Every path the CLI names must be a mounted operation; the synthetic probes
 * prove the extractor can report an unknown path instead of only agreeing.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

import { extractVmrctlPaths } from '../scripts/openapi/vmrctl-paths.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..', '..');
const spec = JSON.parse(fs.readFileSync(path.join(repoRoot, 'docs/api/openapi.json'), 'utf8'));

function clientPathMatchesSpecPath(clientPath: string, specPath: string): boolean {
  const client = clientPath.split('/').filter(Boolean);
  const specSegments = specPath.split('/').filter(Boolean);
  if (client.length !== specSegments.length) return false;
  return specSegments.every((segment, index) => segment.startsWith('{') && segment.endsWith('}') ? true : segment === client[index]);
}

function findSpecPath(clientPath: string, specPaths: Iterable<string>): string | null {
  for (const specPath of specPaths) if (clientPathMatchesSpecPath(clientPath, specPath)) return specPath;
  return null;
}

function clientSpecPaths(): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>();
  for (const [specPath, item] of Object.entries(spec.paths as Record<string, any>)) {
    out.set(specPath.replace(/^\/api\/v1/, '') || '/', new Set(Object.keys(item).map((m) => m.toUpperCase())));
  }
  return out;
}

describe('openapi: vmrctl path extractor (self-tests)', () => {
  it('extracts req() calls and raw fetch calls', () => {
    const source = [
      "const d = await req('GET', '/devices');",
      "await req('POST', '/scans/trigger', { deviceId });",
      'await fetch(`${API}/auth/login`, { method: \'POST\' });',
    ].join('\n');
    expect(extractVmrctlPaths(source)).toEqual([
      { method: 'GET', path: '/devices', raw: '/devices' },
      { method: 'POST', path: '/scans/trigger', raw: '/scans/trigger' },
      { method: 'POST', path: '/auth/login', raw: '${API}/auth/login' },
    ]);
  });

  it('reports a synthetic unknown path rather than swallowing it', () => {
    const paths = extractVmrctlPaths("await req('GET', '/synthetic/not-mounted');");
    expect(paths).toHaveLength(1);
    expect(findSpecPath(paths[0].path, clientSpecPaths().keys())).toBeNull();
    expect(clientPathMatchesSpecPath('/devices/abc', '/devices/{id}')).toBe(true);
  });

  it('ignores the helper definition and non-literal paths', () => {
    expect(extractVmrctlPaths('async function req(method, p, body) {}')).toEqual([]);
    expect(extractVmrctlPaths('await req(method, path);')).toEqual([]);
  });
});

describe('openapi: every vmrctl path is mounted', () => {
  it('extracts a non-vacuous set', () => {
    const paths = extractVmrctlPaths(fs.readFileSync(path.join(repoRoot, 'vmrctl.js'), 'utf8'));
    expect(paths.length).toBeGreaterThan(10);
    expect(new Set(paths.map((p) => p.method + ' ' + p.path)).size).toBeGreaterThan(8);
  });

  it('resolves every CLI path and method', () => {
    const paths = extractVmrctlPaths(fs.readFileSync(path.join(repoRoot, 'vmrctl.js'), 'utf8'));
    const specPaths = clientSpecPaths();
    const unmatched: string[] = [];
    const methodMismatch: string[] = [];
    for (const item of paths) {
      const matched = findSpecPath(item.path, specPaths.keys());
      if (!matched) {
        unmatched.push(`${item.method} ${item.path}`);
        continue;
      }
      if (!specPaths.get(matched)!.has(item.method)) {
        methodMismatch.push(`${item.method} ${item.path} (mounted: ${[...specPaths.get(matched)!].join(',')})`);
      }
    }
    expect(unmatched, `vmrctl paths with no mounted route:\n${unmatched.join('\n')}`).toEqual([]);
    expect(methodMismatch, `vmrctl methods disagree with the mounted operation:\n${methodMismatch.join('\n')}`).toEqual([]);
  });
});
