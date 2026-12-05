/**
 * Walk the LIVE Express application tree. There is no source scanning here:
 * the operations below come from `app._router.stack`, the same structure
 * Express itself dispatches through.
 *
 * Two things the tree does not give us for free, and how they are handled:
 *
 *  - A mounted router's mount string is gone after registration. Express keeps
 *    a compiled RegExp (`layer.regexp`), and for the literal mounts this app
 *    uses it is invertible. Non-literal mounts (params, alternation, wildcards)
 *    are REFUSED rather than guessed: they must be added to the manifest with a
 *    deliberate spelling. The identity check then proves the recovered mount is
 *    the router we think it is.
 *  - Nested routers have the same problem at each level, so the recursion
 *    carries the parent router and verifies (parent, path, child) identity.
 */
import {
  APP_LEVEL_ROUTES,
  EXCLUDED_APP_ROUTES,
  NESTED_MOUNTS,
  TOP_LEVEL_MOUNTS,
  type NestedMount,
  type TopLevelMount,
} from './mounts.js';

export interface DiscoveredOperation {
  /** Lowercase HTTP method, matching `layer.route.methods` keys. */
  method: string;
  /** OpenAPI path: literal segments plus `{param}` placeholders. */
  path: string;
  /** The same route in Express spelling (`:param`), which the metadata maps are keyed by. */
  expressPath: string;
  /** Top-level mount, or `app` for a route registered directly on the app. */
  topMount: string;
  /** Repository-relative module that registered the final route. */
  routerModule: string;
}

export interface DiscoveryResult {
  operations: DiscoveredOperation[];
  topLevelMounts: Array<{ path: string; module: string }>;
  nestedMounts: Array<{ parentModule: string; path: string; module: string }>;
  excluded: Array<{ method: string; path: string; reason: string }>;
}

/** `^\/prefix\/?(?=\/|$)` is what Express 4 compiles a mount to. */
const MOUNT_SUFFIX = '\\/?(?=\\/|$)';

function mountPathFromLayer(layer: any): string {
  const source = String(layer?.regexp?.source || '');
  if (!source.startsWith('^')) {
    throw new Error(`mount discovery: layer regexp has no '^' anchor (${source || '<empty>'})`);
  }
  let body = source.slice(1);
  if (!body.endsWith(MOUNT_SUFFIX)) {
    throw new Error(
      `mount discovery: layer regexp is not an Express 4 mount pattern (${source}). ` +
      `Refusing to guess a prefix; register the exact mount in scripts/openapi/mounts.ts and teach mountPathFromLayer its shape.`,
    );
  }
  body = body.slice(0, -MOUNT_SUFFIX.length);
  let decoded = '';
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (ch !== '\\') {
      decoded += ch;
      continue;
    }
    const next = body[++i];
    if (next === '/' || next === '.' || next === '-' || next === '_' || next === '~' || next === '\\') {
      decoded += next;
      continue;
    }
    throw new Error(
      `mount discovery: non-literal mount escape \\${next ?? ''} in ${source}. ` +
      `A parameterised/regexp mount is not inferred; add it to the manifest with an explicit rule.`,
    );
  }
  if (decoded === '') decoded = '/';
  if (/[()[\]{}*+?|^$:]/.test(decoded)) {
    throw new Error(
      `mount discovery: non-literal mount "${decoded}" from ${source}. ` +
      `Only literal mount paths are recovered; declare the mount in scripts/openapi/mounts.ts.`,
    );
  }
  return decoded;
}

function isRouterHandle(handle: unknown): handle is { stack: any[] } {
  return typeof handle === 'function' && Array.isArray((handle as any).stack);
}

function normalizePath(path: string): string {
  let out = path.replace(/\/{2,}/g, '/');
  if (out.length > 1) out = out.replace(/\/+$/, '');
  return out || '/';
}

/**
 * Convert an Express 4 route path to an OpenAPI path template. Only the
 * shapes this app uses are accepted; anything else throws so it is a deliberate
 * decision rather than a silently mis-documented path.
 */
export function routePathToOpenApi(expressPath: string): { path: string; params: string[] } {
  const params: string[] = [];
  let out = '';
  let i = 0;
  while (i < expressPath.length) {
    const ch = expressPath[i];
    if (ch === ':') {
      const m = /^:([A-Za-z_][A-Za-z0-9_]*)(?:\((?:\\.|[^)])*\))?\??/.exec(expressPath.slice(i));
      if (!m) throw new Error(`route path ${expressPath}: unsupported parameter syntax at offset ${i}`);
      if (params.includes(m[1])) throw new Error(`route path ${expressPath}: duplicate parameter ":${m[1]}"`);
      params.push(m[1]);
      out += `{${m[1]}}`;
      i += m[0].length;
      continue;
    }
    if (ch === '*') throw new Error(`route path ${expressPath}: wildcard '*' is not supported in the OpenAPI path map`);
    out += ch;
    i++;
  }
  return { path: normalizePath(out), params };
}

interface WalkContext {
  topMount: string;
  routerModule: string;
  /** Absolute path prefix of the router currently being walked. */
  prefix: string;
  chain: string[];
}

function sameOperationKey(op: { method: string; path: string }): string {
  return `${op.method.toUpperCase()} ${op.path}`;
}

export function discoverOperations(app: any): DiscoveryResult {
  const root = app?._router;
  if (!root || !Array.isArray(root.stack)) {
    throw new Error('discovery: app._router.stack is missing — is this an Express 4 application?');
  }

  const operations: DiscoveredOperation[] = [];
  const seen = new Map<string, DiscoveredOperation>();
  const foundTop = new Set<TopLevelMount>();
  const foundNested = new Set<NestedMount>();
  const foundAppRoutes = new Set<string>();
  const foundExcluded = new Set<string>();
  const topLevelMounts: Array<{ path: string; module: string }> = [];
  const nestedMounts: Array<{ parentModule: string; path: string; module: string }> = [];

  function addOperation(op: DiscoveredOperation) {
    const key = sameOperationKey(op);
    const previous = seen.get(key);
    if (previous) {
      throw new Error(
        `discovery: two mounted registrations produce the same operation ${key}: ` +
        `${previous.routerModule} and ${op.routerModule}. Express would run the first only; ` +
        `the document cannot name both.`,
      );
    }
    seen.set(key, op);
    operations.push(op);
  }

  function walkRouter(router: { stack: any[] }, ctx: WalkContext) {
    for (const layer of router.stack) {
      if (layer.route) {
        addRouteLayer(layer, ctx);
        continue;
      }
      if (!isRouterHandle(layer.handle)) continue; // middleware: not an operation

      const mountPath = mountPathFromLayer(layer);
      const entry = NESTED_MOUNTS.find(
        (candidate) => candidate.parent === router && candidate.path === mountPath && candidate.child === (layer.handle as any),
      );
      if (!entry) {
        throw new Error(
          `discovery: nested router mounted at "${ctx.chain.join('')}${mountPath === '/' ? '' : mountPath}" is not in NESTED_MOUNTS. ` +
          `Add { parent: <the parent router>, path: "${mountPath}", child: <the imported router>, module } to scripts/openapi/mounts.ts.`,
        );
      }
      foundNested.add(entry);
      if (!nestedMounts.some((m) => m.parentModule === ctx.routerModule && m.path === mountPath && m.module === entry.module)) {
        nestedMounts.push({ parentModule: ctx.routerModule, path: mountPath, module: entry.module });
      }
      walkRouter(layer.handle as { stack: any[] }, {
        ...ctx,
        routerModule: entry.module,
        prefix: mountPath === '/' ? ctx.prefix : `${ctx.prefix}${mountPath.startsWith('/') ? '' : '/'}${mountPath}`,
        chain: [...ctx.chain, mountPath === '/' ? '/' : mountPath],
      });
    }
  }

  function addRouteLayer(layer: any, ctx: WalkContext) {
    const route = layer.route;
    const rawPath = route.path;
    const paths = Array.isArray(rawPath) ? rawPath : [rawPath];
    if (paths.some((p: unknown) => typeof p !== 'string')) {
      throw new Error(`discovery: route path is not a string (${String(rawPath)}) in ${ctx.topMount}`);
    }
    const methods = Object.keys(route.methods || {}).filter((m) => (route.methods as any)[m]);
    if (methods.includes('_all')) {
      throw new Error(`discovery: router.all(...) at ${ctx.topMount}${rawPath} cannot be expanded into OpenAPI methods without guessing`);
    }
    for (const raw of paths as string[]) {
      const full = normalizePath(
        raw === '/'
          ? ctx.prefix
          : `${ctx.prefix}${raw.startsWith('/') ? '' : '/'}${raw}`,
      );
      const converted = routePathToOpenApi(full);
      for (const method of methods) {
        addOperation({
          method: method.toLowerCase(),
          path: converted.path,
          expressPath: full,
          topMount: ctx.topMount,
          routerModule: ctx.routerModule,
        });
      }
    }
  }

  for (const layer of root.stack) {
    if (layer.route) {
      const route = layer.route;
      const paths = Array.isArray(route.path) ? route.path : [route.path];
      const methods = Object.keys(route.methods || {}).filter((m) => (route.methods as any)[m]);
      for (const raw of paths) {
        for (const method of methods) {
          const declared = APP_LEVEL_ROUTES.find((r) => r.method === method && r.path === raw);
          const excluded = EXCLUDED_APP_ROUTES.find((r) => r.method === method && r.path === raw);
          if (excluded) {
            foundExcluded.add(`${method} ${raw}`);
            continue;
          }
          if (!declared) {
            throw new Error(
              `discovery: app-level route ${method.toUpperCase()} ${raw} is not in APP_LEVEL_ROUTES. ` +
              `Every route registered directly on the app must be declared in scripts/openapi/mounts.ts.`,
            );
          }
          foundAppRoutes.add(`${method} ${raw}`);
          addOperation({
            method: method.toLowerCase(),
            path: normalizePath(raw),
            expressPath: normalizePath(raw),
            topMount: 'app',
            routerModule: 'src/main.ts',
          });
        }
      }
      continue;
    }
    if (!isRouterHandle(layer.handle)) continue;

    const mountPath = mountPathFromLayer(layer);
    const entry = TOP_LEVEL_MOUNTS.find((candidate) => candidate.path === mountPath && candidate.router === (layer.handle as any));
    if (!entry) {
      const sameRouter = TOP_LEVEL_MOUNTS.filter((candidate) => candidate.router === (layer.handle as any));
      const hint = sameRouter.length
        ? `That router is declared at ${sameRouter.map((c) => `"${c.path}"`).join(', ')}; the live mount is "${mountPath}".`
        : `No manifest entry owns this router.`;
      throw new Error(
        `discovery: top-level router mounted at "${mountPath}" is not in TOP_LEVEL_MOUNTS. ${hint} ` +
        `Add { path: "${mountPath}", router: <the imported router>, module } to scripts/openapi/mounts.ts.`,
      );
    }
    if (foundTop.has(entry)) {
      throw new Error(`discovery: manifest mount ${entry.path} (${entry.module}) matched more than one live layer`);
    }
    foundTop.add(entry);
    topLevelMounts.push({ path: entry.path, module: entry.module });
    walkRouter(layer.handle as { stack: any[] }, {
      topMount: entry.path,
      routerModule: entry.module,
      prefix: entry.path,
      chain: [entry.path],
    });
  }

  const missingTop = TOP_LEVEL_MOUNTS.filter((entry) => !foundTop.has(entry));
  if (missingTop.length) {
    throw new Error(
      `discovery: manifest declares mounts the live app does not have: ${missingTop.map((m) => `${m.path} (${m.module})`).join(', ')}`,
    );
  }
  const missingNested = NESTED_MOUNTS.filter((entry) => !foundNested.has(entry));
  if (missingNested.length) {
    throw new Error(
      `discovery: NESTED_MOUNTS declares mounts the live app does not have: ` +
      missingNested.map((m) => `${m.path} -> ${m.module}`).join(', '),
    );
  }
  for (const declared of APP_LEVEL_ROUTES) {
    if (!foundAppRoutes.has(`${declared.method} ${declared.path}`)) {
      throw new Error(`discovery: APP_LEVEL_ROUTES declares ${declared.method.toUpperCase()} ${declared.path}, but the live app does not register it`);
    }
  }
  for (const excluded of EXCLUDED_APP_ROUTES) {
    if (!foundExcluded.has(`${excluded.method} ${excluded.path}`)) {
      throw new Error(`discovery: EXCLUDED_APP_ROUTES names ${excluded.method.toUpperCase()} ${excluded.path}, but the live app does not register it`);
    }
  }

  operations.sort((a, b) => (a.path === b.path ? a.method.localeCompare(b.method) : a.path.localeCompare(b.path)));
  return { operations, topLevelMounts, nestedMounts, excluded: EXCLUDED_APP_ROUTES.map((e) => ({ ...e })) };
}

/** Path template parameters, in order of appearance, with duplicates refused. */
export function pathParameters(path: string): string[] {
  const names: string[] = [];
  const re = /\{([A-Za-z_][A-Za-z0-9_]*)\}/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(path))) {
    if (names.includes(m[1])) throw new Error(`path ${path}: parameter {${m[1]}} appears twice`);
    names.push(m[1]);
  }
  if (/\{[^}]*$/.test(path)) throw new Error(`path ${path}: unclosed parameter template`);
  return names;
}
