/**
 * STATIC PATH EXTRACTOR for the console client.
 *
 * This is a tripwire, not a behavioural test: it finds the literal/template
 * first argument of the client's `fetchApi` / `fetchRaw` / `fetchNoContent`
 * calls (and the few `fetch(`${API}/...`)` sites), normalises it to an OpenAPI
 * path template, and lets a contract test prove every one of them names a
 * mounted operation. It cannot execute a page, and it deliberately does not
 * try to resolve variables: a template whose action segment is a variable is
 * declared in that test with its candidate operations, rather than guessed
 * here.
 *
 * It lives outside `components/` because nothing in the UI imports it.
 */

export interface ExtractedClientPath {
  /** Normalised, client-relative path with `{param}` placeholders. */
  path: string;
  /** Upper-case HTTP method when the call text states one; GET otherwise. */
  method: string;
  /** Repository-relative file the call was found in. */
  file: string;
  /** The raw first argument, for diagnostics. */
  raw: string;
}

const CALL_NAMES = ['fetchApi', 'fetchRaw', 'fetchNoContent', 'fetch'] as const;

const BASE_EXPRESSIONS = new Set(['API', 'api', 'getApiBase()']);

/** Replace `${...}` with `{param}`, dropping a leading API-base expression. */
function templateToPath(content: string): string {
  let out = '';
  let i = 0;
  let firstExpression = true;
  while (i < content.length) {
    const ch = content[i];
    if (ch !== '$' || content[i + 1] !== '{') {
      out += ch;
      i++;
      continue;
    }
    let depth = 1;
    let j = i + 2;
    while (j < content.length && depth > 0) {
      if (content[j] === '{') depth++;
      else if (content[j] === '}') depth--;
      j++;
    }
    const expression = content.slice(i + 2, j - 1).trim();
    if (firstExpression && BASE_EXPRESSIONS.has(expression)) {
      // `${API}/auth/me` -> `/auth/me`: the base is not part of the route.
    } else {
      out += '{param}';
    }
    firstExpression = false;
    i = j;
  }
  return out;
}

/** Strip query/hash, ensure a single leading slash, and remove a `/api/v1` prefix. */
export function normalizeClientPath(raw: string): string {
  let out = raw.trim();
  const cut = out.search(/[?#]/);
  if (cut >= 0) out = out.slice(0, cut);
  out = out.replace(/\$\{[^}]*\}/g, '{param}');
  if (out.startsWith('/api/v1/')) out = out.slice('/api/v1'.length);
  if (out === '/api/v1') out = '/';
  if (!out.startsWith('/')) out = `/${out}`;
  out = out.replace(/\/{2,}/g, '/');
  if (out.length > 1) out = out.replace(/\/+$/, '');
  return out || '/';
}

function readQuoted(source: string, start: number): { value: string; end: number } | null {
  const quote = source[start];
  if (quote !== '"' && quote !== "'" && quote !== '`') return null;
  let value = '';
  let i = start + 1;
  while (i < source.length) {
    const ch = source[i];
    if (ch === '\\') {
      value += source[i + 1] ?? '';
      i += 2;
      continue;
    }
    if (ch === quote) return { value, end: i + 1 };
    value += ch;
    i++;
  }
  return null; // unterminated: caller skips rather than inventing a path
}

/** Find the matching `)` for the `(` at `open`, respecting quotes and templates. */
function callEnd(source: string, open: number): number {
  let depth = 0;
  let i = open;
  while (i < source.length) {
    const ch = source[i];
    if (ch === '"' || ch === "'" || ch === '`') {
      const quoted = readQuoted(source, i);
      if (!quoted) return -1;
      i = quoted.end;
      continue;
    }
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) return i;
    }
    i++;
  }
  return -1;
}

function methodIn(text: string): string {
  const m = /\bmethod\s*:\s*['"]([A-Za-z]+)['"]/.exec(text);
  return (m?.[1] || 'GET').toUpperCase();
}

/**
 * Extract every call whose first argument is a string or template literal.
 * A variable first argument yields nothing; that is why the contract test also
 * has a declared exception for the one dynamic action segment.
 */
export function extractClientPaths(source: string, file: string): ExtractedClientPath[] {
  const out: ExtractedClientPath[] = [];
  for (const name of CALL_NAMES) {
    const re = new RegExp(`\\b${name}\\s*\\(`, 'g');
    let match: RegExpExecArray | null;
    while ((match = re.exec(source))) {
      const open = match.index + match[0].length - 1;
      const close = callEnd(source, open);
      if (close < 0) continue;
      let argStart = open + 1;
      while (argStart < close && /\s/.test(source[argStart])) argStart++;
      const quoted = readQuoted(source, argStart);
      if (!quoted) continue;
      const raw = quoted.value;
      const template = source[argStart] === '`';
      const path = normalizeClientPath(template ? templateToPath(raw) : raw);
      // A bare helper implementation (`fetch(`${getApiBase()}${path}`)`) has no
      // literal route segment; require one that is not a placeholder.
      const hasLiteral = path.split('/').some((segment) => segment.length > 0 && !/^\{.*\}$/.test(segment) && /[A-Za-z]/.test(segment));
      if (!hasLiteral) continue;
      out.push({ path, method: methodIn(source.slice(open, close + 1)), file, raw });
    }
  }
  return out;
}

/** True when a client path names a spec path, treating every `{...}` as one wildcard segment. */
export function clientPathMatchesSpecPath(clientPath: string, specPath: string): boolean {
  const client = normalizeClientPath(clientPath).split('/').filter(Boolean);
  const spec = specPath.split('/').filter(Boolean);
  if (client.length !== spec.length) return false;
  return spec.every((segment, index) => segment.startsWith('{') && segment.endsWith('}') ? true : segment === client[index]);
}

/** Find the first spec path a client path names, or null. */
export function findSpecPath(clientPath: string, specPaths: Iterable<string>): string | null {
  for (const specPath of specPaths) {
    if (clientPathMatchesSpecPath(clientPath, specPath)) return specPath;
  }
  return null;
}
