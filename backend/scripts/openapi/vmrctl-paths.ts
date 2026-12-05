/**
 * STATIC PATH EXTRACTOR for `vmrctl.js`.
 *
 * Same status as the console extractor: a tripwire that proves the CLI names
 * mounted operations. It reads the two request idioms the CLI actually uses —
 * `req(METHOD, path)` and the two raw `fetch(`${API}/...`)` calls.
 */

export interface VmrctlPath {
  method: string;
  /** Path relative to the API base (`/devices`, not `/api/v1/devices`). */
  path: string;
  raw: string;
}

const METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);

function normalize(raw: string): string {
  let out = raw.trim();
  if (out.startsWith('${API}')) out = out.slice('${API}'.length);
  const cut = out.search(/[?#]/);
  if (cut >= 0) out = out.slice(0, cut);
  out = out.replace(/\$\{[^}]*\}/g, '{param}');
  if (out.startsWith('/api/v1/')) out = out.slice('/api/v1'.length);
  if (!out.startsWith('/')) out = `/${out}`;
  out = out.replace(/\/{2,}/g, '/');
  if (out.length > 1) out = out.replace(/\/+$/, '');
  return out || '/';
}

export function extractVmrctlPaths(source: string): VmrctlPath[] {
  const out: VmrctlPath[] = [];
  const reqRe = /\breq\(\s*(['"])([A-Za-z]+)\1\s*,\s*(['"])([^'"]+)\3/g;
  let match: RegExpExecArray | null;
  while ((match = reqRe.exec(source))) {
    const method = match[2].toUpperCase();
    if (!METHODS.has(method)) continue;
    const path = normalize(match[4]);
    const hasLiteral = path.split('/').some((segment) => segment.length > 0 && !/^\{.*\}$/.test(segment) && /[A-Za-z]/.test(segment));
    if (!hasLiteral) continue;
    out.push({ method, path, raw: match[4] });
  }

  const fetchRe = /\bfetch\(\s*`([^`]+)`/g;
  while ((match = fetchRe.exec(source))) {
    const raw = match[1];
    if (!raw.startsWith('${API}')) continue;
    const path = normalize(raw);
    const hasLiteral = path.split('/').some((segment) => segment.length > 0 && !/^\{.*\}$/.test(segment) && /[A-Za-z]/.test(segment));
    if (!hasLiteral) continue;
    const method = /\bmethod\s*:\s*['"]([A-Za-z]+)['"]/.exec(source.slice(match.index, match.index + 400))?.[1]?.toUpperCase() || 'GET';
    out.push({ method, path, raw });
  }
  return out;
}
