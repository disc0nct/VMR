/**
 * THE OPENAPI CONTRACT.
 *
 * The document under docs/api/openapi.json is generated from the mounted
 * Express tree, so the two most important assertions here are set equality in
 * BOTH directions (a mounted route missing from the document, and a documented
 * route that is not mounted) and identity of the mounts themselves. A one-way
 * check would pass while a route silently disappeared from the contract.
 *
 * This file intentionally imports `src/main.ts`; that is the only way to see
 * the real tree rather than a fixture. It does not listen, and it shuts the
 * workers down in afterAll.
 */
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';

import { app } from '../src/main.js';
import { shutdownWorkers } from '../src/worker/worker-registry.js';
import { createSchema } from '../src/modules/remediation/task-helpers.js';
import { discoverOperations, pathParameters, routePathToOpenApi } from '../scripts/openapi/discover.js';
import {
  applyRouteCountBlock,
  buildSpec,
  README_PATH,
  renderRouteCountBlock,
  ROUTE_COUNT_END,
  ROUTE_COUNT_START,
  serializeSpec,
  SPEC_PATH,
} from '../scripts/openapi/generate.js';
import { ALL_ROLES, HMAC_OPERATIONS, PRE_AUTH_OPERATIONS, PUBLIC_OPERATIONS, REQUIRED_ROLE_OVERRIDES, ROUTE_ENFORCED_DEVICE_OPERATIONS, WRITE_ROLES } from '../scripts/openapi/policy.js';
import { NESTED_MOUNTS, TOP_LEVEL_MOUNTS } from '../scripts/openapi/mounts.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..', '..');
const specFile = path.join(repoRoot, SPEC_PATH);
const readmeFile = path.join(repoRoot, README_PATH);

function readSpec(): any {
  return JSON.parse(fs.readFileSync(specFile, 'utf8'));
}

function specOperations(spec: any): Map<string, any> {
  const out = new Map<string, any>();
  for (const [p, item] of Object.entries(spec.paths as Record<string, any>)) {
    for (const [method, op] of Object.entries(item as Record<string, any>)) {
      out.set(`${method.toUpperCase()} ${p}`, op);
    }
  }
  return out;
}

function refsIn(value: unknown, out: string[] = []): string[] {
  if (Array.isArray(value)) {
    for (const item of value) refsIn(item, out);
  } else if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    if (typeof record.$ref === 'string') out.push(record.$ref);
    for (const item of Object.values(record)) refsIn(item, out);
  }
  return out;
}

function resolveRef(spec: any, ref: string): unknown {
  if (!ref.startsWith('#/')) return undefined;
  let current: any = spec;
  for (const part of ref.slice(2).split('/')) {
    const key = part.replace(/~1/g, '/').replace(/~0/g, '~');
    if (!current || typeof current !== 'object' || !(key in current)) return undefined;
    current = current[key];
  }
  return current;
}

let cachedDiscovery: ReturnType<typeof discoverOperations> | null = null;
let cachedSpec: any = null;
function discovery() {
  if (!cachedDiscovery) cachedDiscovery = discoverOperations(app);
  return cachedDiscovery;
}
function generated() {
  if (!cachedSpec) cachedSpec = buildSpec(discovery());
  return cachedSpec;
}

afterAll(async () => {
  await shutdownWorkers({ timeoutMs: 1500 });
});

describe('openapi: mounted tree discovery', () => {
  it('discovers a non-vacuous operation set', () => {
    const result = discovery();
    expect(result.operations.length).toBeGreaterThan(150);
    expect(result.operations.length).toBeGreaterThanOrEqual(190);
    expect(new Set(result.operations.map((op) => `${op.method} ${op.path}`)).size).toBe(result.operations.length);
  });

  it('identity-checks every top-level and nested mount', () => {
    const result = discovery();
    expect(result.topLevelMounts).toHaveLength(TOP_LEVEL_MOUNTS.length);
    expect(result.nestedMounts).toHaveLength(NESTED_MOUNTS.length);
    expect(result.excluded).toHaveLength(1);
    expect(result.excluded[0].method).toBe('options');
    expect(result.excluded[0].path).toBe('*');
  });

  it('refuses a router mount that is not in the manifest (positive control)', () => {
    const fake = express();
    const rogue = express.Router();
    rogue.get('/probe', (_req, res) => res.json({ ok: true }));
    fake.use('/api/v1/rogue', rogue);
    expect(() => discoverOperations(fake)).toThrow(/not in TOP_LEVEL_MOUNTS/);
  });

  it('converts route templates and refuses ambiguous ones', () => {
    expect(routePathToOpenApi('/api/v1/devices/:id').path).toBe('/api/v1/devices/{id}');
    expect(() => routePathToOpenApi('/api/v1/devices/:id/:id')).toThrow(/duplicate parameter/);
    expect(() => routePathToOpenApi('/api/v1/files/*')).toThrow(/wildcard/);
  });

  it('emits every path parameter the template declares', () => {
    const paths = (generated().spec as any).paths;
    for (const op of discovery().operations) {
      const item = paths[op.path][op.method] as any;
      const names = pathParameters(op.path);
      const params = (item.parameters || []).filter((p: any) => p.in === 'path').map((p: any) => p.name);
      expect(params, `${op.method.toUpperCase()} ${op.path}`).toEqual(names);
    }
  });
});

describe('openapi: committed document matches the mounted tree', () => {
  it('is byte-for-byte what the generator produces', () => {
    const committed = fs.readFileSync(specFile, 'utf8');
    expect(serializeSpec(generated().spec)).toBe(committed);
  });

  it('has exactly the mounted paths and methods, in BOTH directions', () => {
    const spec = readSpec();
    const documented = specOperations(spec);
    const live = new Map(discovery().operations.map((op) => [`${op.method.toUpperCase()} ${op.path}`, op]));

    expect(live.size).toBeGreaterThan(150);
    const missingFromSpec = [...live.keys()].filter((key) => !documented.has(key)).sort();
    const documentedButNotMounted = [...documented.keys()].filter((key) => !live.has(key)).sort();
    expect(missingFromSpec, `mounted but undocumented: ${missingFromSpec.join(', ')}`).toEqual([]);
    expect(documentedButNotMounted, `documented but not mounted: ${documentedButNotMounted.join(', ')}`).toEqual([]);
    expect(documented.size).toBe(live.size);
    expect(documented.size).toBeGreaterThan(150);
  });

  it('serializes deterministically across two builds', () => {
    const first = serializeSpec(buildSpec(discoverOperations(app)).spec);
    const second = serializeSpec(buildSpec(discoverOperations(app)).spec);
    expect(createHash('sha256').update(second).digest('hex')).toBe(createHash('sha256').update(first).digest('hex'));
  });
});

describe('openapi: document integrity', () => {
  it('has unique, well-formed operationIds', () => {
    const spec = readSpec();
    const ids = [...specOperations(spec).values()].map((op) => op.operationId);
    expect(ids.length).toBeGreaterThan(150);
    expect(new Set(ids).size).toBe(ids.length);
    for (const id of ids) expect(id, id).toMatch(/^[A-Za-z][A-Za-z0-9_]*$/);
  });

  it('resolves every $ref', () => {
    const spec = readSpec();
    const refs = refsIn(spec);
    expect(refs.length).toBeGreaterThan(10);
    for (const ref of new Set(refs)) {
      expect(resolveRef(spec, ref), `unresolved ${ref}`).toBeDefined();
    }
  });

  it('gives every operation auth and error metadata', () => {
    const spec = readSpec();
    const allowed = new Set(['public', 'pre-auth', 'hmac', 'metrics-token', 'device', 'device-or-user', 'user-read', 'user-write']);
    for (const [key, op] of specOperations(spec)) {
      expect(op.summary, key).toBeTruthy();
      expect(op.tags?.length, key).toBeGreaterThan(0);
      expect(Array.isArray(op.security), key).toBe(true);
      const auth = op['x-vmr-auth'];
      expect(auth, key).toBeTruthy();
      expect(allowed.has(auth.class), `${key}: ${auth.class}`).toBe(true);
      expect(['gate', 'route'], key).toContain(auth.enforcedAt);
      expect(op['x-vmr-mount'], key).toBeTruthy();
      expect(op['x-vmr-router'], key).toBeTruthy();
      expect(op.responses?.['4XX']?.$ref, key).toBe('#/components/responses/Error');
      expect(op.responses?.['5XX']?.$ref, key).toBe('#/components/responses/Error');
      expect(resolveRef(spec, op.responses['4XX'].$ref), key).toBeDefined();
    }
  });

  it('matches main.ts WRITE_ROLES exactly', () => {
    const source = fs.readFileSync(path.join(repoRoot, 'backend/src/main.ts'), 'utf8');
    const match = /const WRITE_ROLES = \[([^\]]*)\];/.exec(source);
    expect(match, 'WRITE_ROLES declaration not found in main.ts — the extractor would otherwise pass vacuously').not.toBeNull();
    const extracted = [...match![1].matchAll(/['"]([^'"]+)['"]/g)].map((m) => m[1]);
    expect(extracted.length).toBeGreaterThan(0);
    expect(extracted).toEqual([...WRITE_ROLES]);

    const spec = readSpec();
    for (const [key, op] of specOperations(spec)) {
      const auth = op['x-vmr-auth'];
      if (auth.class === 'user-write') {
        expect(auth.writeRoles, key).toEqual([...WRITE_ROLES]);
      } else {
        expect(auth.writeRoles, key).toBeUndefined();
      }
      if (auth.requiredRoles) {
        const allowed = auth.class === 'user-write' ? WRITE_ROLES : ALL_ROLES;
        for (const role of auth.requiredRoles) expect(allowed, `${key}: ${role}`).toContain(role);
      }
    }
  });

  it('keeps every policy entry anchored to a mounted operation', () => {
    const documented = specOperations(readSpec());
    const toSpecKey = (key: string) => key.replace(/:([A-Za-z_][A-Za-z0-9_]*)/g, '{$1}');
    const check = (label: string, keys: Iterable<string>) => {
      for (const key of keys) {
        expect(documented.has(toSpecKey(key)), `${label} names ${key}, which is not mounted`).toBe(true);
      }
    };
    check('PUBLIC_OPERATIONS', PUBLIC_OPERATIONS);
    check('PRE_AUTH_OPERATIONS', PRE_AUTH_OPERATIONS);
    check('HMAC_OPERATIONS', HMAC_OPERATIONS);
    check('ROUTE_ENFORCED_DEVICE_OPERATIONS', ROUTE_ENFORCED_DEVICE_OPERATIONS);
    check('REQUIRED_ROLE_OVERRIDES', Object.keys(REQUIRED_ROLE_OVERRIDES));
    for (const [key, roles] of Object.entries(REQUIRED_ROLE_OVERRIDES)) {
      const op = documented.get(toSpecKey(key));
      expect(op['x-vmr-auth'].requiredRoles, key).toEqual([...roles]);
    }
  });

  it('classifies every main.ts PRE_AUTH_ROUTES entry as pre-auth', () => {
    const source = fs.readFileSync(path.join(repoRoot, 'backend/src/main.ts'), 'utf8');
    const block = /const PRE_AUTH_ROUTES: Record<string, true> = \{([\s\S]*?)\n\};/.exec(source);
    expect(block, 'PRE_AUTH_ROUTES declaration not found in main.ts').not.toBeNull();
    const keys = [...block![1].matchAll(/'([A-Z]+ [^']+)': true/g)].map((m) => m[1]);
    expect(keys.length).toBeGreaterThan(5);
    const spec = readSpec();
    const documented = specOperations(spec);
    const find = (key: string) => {
      const exact = documented.get(key);
      if (exact) return { key, op: exact };
      const [method, pathname] = key.split(' ');
      const segments = pathname.split('/');
      for (const [candidateKey, op] of documented) {
        const [candidateMethod, candidatePath] = candidateKey.split(' ');
        if (candidateMethod !== method) continue;
        const candidateSegments = candidatePath.split('/');
        if (candidateSegments.length !== segments.length) continue;
        const matches = segments.every((segment, index) => {
          const documentedSegment = candidateSegments[index];
          return documentedSegment.startsWith('{') || documentedSegment === segment;
        });
        if (matches) return { key: candidateKey, op };
      }
      return null;
    };

    let plainPreAuth = 0;
    for (const key of keys) {
      const match = find(key);
      expect(match, `${key} is in main.ts PRE_AUTH_ROUTES but no mounted operation matches it`).toBeTruthy();
      const authClass = match!.op['x-vmr-auth'].class;
      if (key.includes('/webhook/')) {
        // main.ts's allow-list names the concrete providers; the mounted route is
        // parameterised and its credential is the HMAC over the raw body.
        expect(authClass, key).toBe('hmac');
      } else {
        expect(authClass, key).toBe('pre-auth');
        plainPreAuth++;
        expect(PRE_AUTH_OPERATIONS.has(key), `${key} missing from the policy's PRE_AUTH_OPERATIONS`).toBe(true);
      }
    }
    expect(plainPreAuth).toBeGreaterThan(4);
  });

  it('uses the curated schemas where the handler shape is named', () => {
    const spec = readSpec();
    expect(spec.components.schemas.ErrorEnvelope.required).toEqual(['error']);
    expect(spec.components.schemas.Device.required).toContain('hostname');
    expect(spec.components.schemas.Finding.required).toContain('status');
    expect(spec.components.schemas.RemediationTask.required).toContain('paramsJson');
    expect(spec.components.schemas.AuditEvent.required).toContain('hashChain');
    expect(spec.components.schemas.StatusSnapshot.required).toContain('workers');
    expect(spec.components.schemas.MetricsText.type).toBe('string');
    expect(spec.paths['/api/v1/devices'].get.responses['200'].content['application/json'].schema.$ref)
      .toBe('#/components/schemas/DeviceList');
    expect(spec.paths['/health'].get.responses['200'].content['application/json'].schema.$ref)
      .toBe('#/components/schemas/Health');
  });

  it('keeps generic bodies honest for hand-validated routes', () => {
    const spec = readSpec();
    const create = spec.paths['/api/v1/remediations'].post;
    expect(create.requestBody.content['application/json'].schema.$ref).toBe('#/components/schemas/RemediationTaskCreate');
    expect(create['x-vmr-validation']).toBe('zod');

    const policy = spec.paths['/api/v1/policies'].post;
    expect(policy.requestBody.content['application/json'].schema.$ref).toBe('#/components/schemas/JsonObject');
    expect(policy['x-vmr-validation']).toBe('hand');

    const intel = spec.paths['/api/v1/intel/import'].post;
    expect(Object.keys(intel.requestBody.content)).toEqual(['multipart/form-data']);
  });
});

describe('openapi: exported Zod schema key parity', () => {
  it('matches RemediationTaskCreate against createSchema', () => {
    const spec = readSpec();
    const authored = spec.components.schemas.RemediationTaskCreate;
    // createSchema is `z.object(...).superRefine(...)`, i.e. ZodEffects; the
    // object lives one level down. Assert the level exists rather than letting
    // `Object.keys(undefined)` throw somewhere less legible.
    const effects = createSchema as any;
    const objectSchema = effects?._def?.schema ?? effects;
    const shape = objectSchema?.shape;
    expect(shape, 'createSchema no longer exposes an object shape; update the parity test').toBeTruthy();
    const zodKeys = Object.keys(shape).sort();
    const authoredKeys = Object.keys(authored.properties).sort();
    expect(zodKeys.length).toBeGreaterThan(0);
    expect(authoredKeys).toEqual(zodKeys);
    expect(authored.additionalProperties).toBe(false);

    const required = zodKeys.filter((key) => !(shape as any)[key].isOptional()).sort();
    expect([...authored.required].sort()).toEqual(required);

    const enumValues = ((shape as any).action._def as any).values as string[];
    expect(enumValues.length).toBeGreaterThan(15);
    expect([...authored.properties.action.enum].sort()).toEqual([...enumValues].sort());

    // The route must actually reference the schema the parity test guards.
    expect(spec.paths['/api/v1/remediations'].post.requestBody.content['application/json'].schema.$ref)
      .toBe('#/components/schemas/RemediationTaskCreate');
  });

  it('declares the one Zod route in the registry', () => {
    const spec = readSpec();
    const zodRoutes = [...specOperations(spec).entries()].filter(([, op]) => op['x-vmr-validation'] === 'zod');
    expect(zodRoutes.map(([key]) => key)).toEqual(['POST /api/v1/remediations']);
  });
});

describe('openapi: generated README route-count block', () => {
  it('matches the document per mount and in total', () => {
    const spec = readSpec();
    const readme = fs.readFileSync(readmeFile, 'utf8');
    const start = readme.indexOf(ROUTE_COUNT_START);
    const end = readme.indexOf(ROUTE_COUNT_END);
    expect(start).toBeGreaterThanOrEqual(0);
    expect(end).toBeGreaterThan(start);
    const block = readme.slice(start, end + ROUTE_COUNT_END.length);
    expect(block).toBe(renderRouteCountBlock(discovery()));
    expect(applyRouteCountBlock(readme, block)).toBe(readme);

    const rows = [...block.matchAll(/^\| `([^`]+)` \| (\d+) \|$/gm)].map((m) => ({ mount: m[1], count: Number(m[2]) }));
    expect(rows.length).toBeGreaterThan(15);
    const specCounts = new Map<string, number>();
    for (const [key, op] of specOperations(spec)) {
      const mount = op['x-vmr-mount'];
      specCounts.set(mount, (specCounts.get(mount) || 0) + 1);
      void key;
    }
    expect(rows).toHaveLength(specCounts.size);
    let sum = 0;
    for (const row of rows) {
      expect(row.count, row.mount).toBe(specCounts.get(row.mount));
      sum += row.count;
    }
    const total = Number(/^\| \*\*Total\*\* \| \*\*(\d+)\*\* \|$/m.exec(block)?.[1]);
    expect(total).toBe(sum);
    expect(total).toBe(specOperations(spec).size);
    expect(total).toBeGreaterThan(150);
  });
});

describe('openapi: generated paths are valid templates', () => {
  it('leaves no Express parameter spelling in the document', () => {
    const spec = readSpec();
    for (const p of Object.keys(spec.paths)) {
      expect(p, p).not.toContain(':');
      expect(p, p).not.toContain('*');
      if (p !== '/') expect(p.endsWith('/'), p).toBe(false);
      // Every `{param}` in a key has a matching path parameter declaration.
      for (const op of Object.values(spec.paths[p]) as any[]) {
        const names = pathParameters(p);
        const declared = (op.parameters || []).filter((param: any) => param.in === 'path').map((param: any) => param.name);
        expect(declared, p).toEqual(names);
      }
    }
  });
});
