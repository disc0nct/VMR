/**
 * P1 Task 33 — the DEPLOYMENT contract: Compose, the on-prem installer, the
 * shipped env examples and the docs must all agree on ONE public URL / TLS
 * contract, and a deployment that does not satisfy it must be refused BEFORE
 * the backend opens a socket.
 *
 * Run:  node --test scripts/production-deployment-contract.test.mjs
 *
 * These are behavioural tests. Nothing asserts on the text of a source file:
 *
 *   - docker-compose.yml is PARSED and its variables resolved with Compose's own
 *     interpolation rules (`${VAR}`, `${VAR:-default}`, `${VAR-default}`) for a
 *     given operator environment. The result is the effective deployment an
 *     operator actually gets.
 *   - that effective deployment is handed to the REAL backend preflight in a
 *     child process (tsx) — the same module `node dist/main.js` runs before it
 *     listens — and the test asserts on the problems it reports.
 *   - setup-onprem.sh is EXECUTED for real (bash + openssl) in a throwaway
 *     sandbox with the privileged commands (apt-get/docker/ufw/curl) stubbed and
 *     logged. The generated env files are fed to the same preflight, the
 *     generated certificate is parsed with Node's X.509 parser, and the health
 *     checks are read back from the recorded process invocations.
 *
 * The disposable-TLS runtime half (real HTTPS handshake with hostname
 * validation, and a real production `node dist/main.js` boot) lives in
 * scripts/tls-deployment-smoke.ps1.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { execFileSync, spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createRequire } from 'node:module';
import { X509Certificate, randomBytes } from 'node:crypto';

const require = createRequire(import.meta.url);
const repo = join(dirname(fileURLToPath(import.meta.url)), '..');
const read = (path) => readFileSync(join(repo, path), 'utf8');
const yaml = require('js-yaml');

// ---------------------------------------------------------------------------
// Compose interpolation (${VAR}, ${VAR:-default}, ${VAR-default})
// ---------------------------------------------------------------------------
const INTERP = /\$\{([A-Za-z_][A-Za-z0-9_]*)(:?[-=])?([^}]*)\}/g;

function interpolate(value, env) {
  if (typeof value !== 'string') return value;
  return value.replace(INTERP, (_m, name, op, fallback) => {
    const present = Object.prototype.hasOwnProperty.call(env, name);
    if (op === ':-') return present && env[name] !== '' ? env[name] : fallback;
    if (op === '-') return present ? env[name] : fallback;
    return present && env[name] !== '' ? env[name] : '';
  });
}

function resolveNode(node, env) {
  if (Array.isArray(node)) return node.map((n) => resolveNode(n, env));
  if (node && typeof node === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(node)) out[k] = resolveNode(v, env);
    return out;
  }
  return interpolate(node, env);
}

const loadCompose = () => yaml.load(read('docker-compose.yml'));

/** Effective environment of one compose service, interpolation applied. */
function serviceEnv(compose, service, operatorEnv) {
  const resolved = resolveNode(compose.services?.[service]?.environment ?? {}, operatorEnv);
  return typeof resolved === 'object' && !Array.isArray(resolved) ? resolved : Object.fromEntries(resolved);
}

const frontendBuildArgs = (compose, operatorEnv) =>
  resolveNode(compose.services?.frontend?.build?.args ?? {}, operatorEnv);

/** Parse a KEY=value env file (or a shipped .env.example) into a record. */
function parseEnv(text) {
  const out = {};
  for (const line of text.split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith('#')) continue;
    const eq = t.indexOf('=');
    if (eq < 0) continue;
    out[t.slice(0, eq).trim()] = t.slice(eq + 1).trim();
  }
  return out;
}

const parseEnvFile = (path) => parseEnv(readFileSync(path, 'utf8'));

// ---------------------------------------------------------------------------
// The real preflight, in a child process, exactly as the backend runs it.
// ---------------------------------------------------------------------------
const CONTRACT_KEYS = [
  'NODE_ENV',
  'VMR_DEPLOY_MODE',
  'VMR_PUBLIC_URL',
  'VMR_CONSOLE_URL',
  'VMR_PUBLIC_API_URL',
  'SERVER_URL',
  'CORS_ORIGIN',
  'JWT_SECRET',
  'ENROLL_TOKEN_SECRET',
  'VAULT_MASTER_KEY',
  'VAULT_KEYS',
  'VAULT_ACTIVE_KEY_ID',
  'WEBHOOK_SECRET',
  'N8N_WEBHOOK_URL',
  'TLS_CERT_PATH',
  'TLS_KEY_PATH',
];

function childEnv(overrides) {
  const env = { ...process.env };
  for (const key of CONTRACT_KEYS) delete env[key];
  return { ...env, ...overrides };
}

// tsx is resolved from the installed tree (not npx, which is a .cmd shim) and
// run with plain node, so the harness needs no shell and no network.
const TSX_CLI = [
  join(repo, 'backend', 'node_modules', 'tsx', 'dist', 'cli.mjs'),
  join(repo, 'node_modules', 'tsx', 'dist', 'cli.mjs'),
].find((p) => existsSync(p));

// The harness is a REAL module (not `tsx -e`, whose relative specifiers resolve
// against the eval context): it imports the shipped TypeScript by absolute file
// URL, so the child runs exactly the code `node dist/main.js` runs.
const PREFLIGHT_HARNESS = join(tmpdir(), `vmr-t33-preflight-${process.pid}.ts`);
if (TSX_CLI) {
  writeFileSync(
    PREFLIGHT_HARNESS,
    [
      `import { resolveDeploymentContract, formatPreflightReport } from ${JSON.stringify(
        pathToFileURL(join(repo, 'backend', 'src', 'lib', 'deploy-contract.ts')).href,
      )};`,
      'const c = resolveDeploymentContract(process.env);',
      'process.stdout.write(JSON.stringify({',
      '  problems: c.problems.map((p) => ({ code: p.code, message: p.message })),',
      '  warnings: c.warnings.map((p) => p.code),',
      '  production: c.production,',
      '  publicUrl: c.publicUrl,',
      '  consoleUrl: c.consoleUrl,',
      '  apiBase: c.apiBase,',
      '  agentServerUrl: c.agentServerUrl,',
      '  tls: c.tls,',
      '  report: formatPreflightReport(c),',
      '}));',
      '',
    ].join('\n'),
  );
}
process.on('exit', () => rmSync(PREFLIGHT_HARNESS, { force: true }));

function preflight(env) {
  if (!TSX_CLI) return { failed: true, stdout: '', stderr: 'tsx is not installed (run npm ci at the repo root)' };
  const res = spawnSync(process.execPath, [TSX_CLI, PREFLIGHT_HARNESS], {
    cwd: join(repo, 'backend'),
    env: childEnv(env),
    encoding: 'utf8',
    timeout: 180_000,
  });
  if (res.status !== 0) {
    return { failed: true, stdout: res.stdout || '', stderr: (res.stderr || '').slice(0, 2000), status: res.status };
  }
  try {
    return { failed: false, ...JSON.parse(res.stdout) };
  } catch (e) {
    return { failed: true, stdout: res.stdout || '', stderr: `unparseable preflight output: ${e.message}` };
  }
}

const hasTsx = Boolean(TSX_CLI);

/** Skip a preflight assertion when the toolchain cannot run it, but say so. */
function needTsx(t) {
  if (!hasTsx) t.skip('tsx unavailable — cannot run the real preflight in a child process');
  return hasTsx;
}

// ---------------------------------------------------------------------------
// A real operator's production inputs: one public origin, its console, the
// baked frontend API URL, generated secrets, and TLS inside the container
// (the repo's ./tls directory is bind-mounted read-only at /tls).
// ---------------------------------------------------------------------------
const OPERATOR_PRODUCTION = {
  VMR_DEPLOY_MODE: 'production',
  VMR_PUBLIC_URL: 'https://vmr.example.com:3001',
  VMR_CONSOLE_URL: 'https://vmr.example.com',
  VMR_PUBLIC_API_URL: 'https://vmr.example.com:3001/api/v1',
  JWT_SECRET: '2f4c1d9a8b7e6f5a3c2d1e0b9a8f7e6d5c4b3a2918f7e6d5c4b3a29183746f5e',
  ENROLL_TOKEN_SECRET: '9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c',
  VAULT_MASTER_KEY: randomBytes(32).toString('hex'),
  WEBHOOK_SECRET: '3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d',
  TLS_CERT_PATH: '/tls/vmr.crt',
  TLS_KEY_PATH: '/tls/vmr.key',
};

/** The compose values that make up the public deployment contract. */
const PUBLIC_CONTRACT_KEYS = [
  'VMR_PUBLIC_URL',
  'SERVER_URL',
  'VMR_CONSOLE_URL',
  'CORS_ORIGIN',
  'VMR_PUBLIC_API_URL',
  'NEXT_PUBLIC_API_URL',
];

// Optional deployment-managed AI settings. They are forwarded to the API only:
// none is a production precondition, a browser flag, or a model-server service.
const OPTIONAL_AI_ENV = {
  VMR_AI_DISABLED: '1',
  VMR_AI_PROVIDER: 'nvidia',
  VMR_AI_BASE_URL: 'https://models.example.test/v1',
  VMR_AI_NETWORK_MODE: 'cloud',
  VMR_AI_MODEL: 'meta/example',
  VMR_AI_API_KEY: 'ai-deployment-fallback-key',
  VMR_AI_ALLOW_LOCAL_EGRESS: '1',
  VMR_AI_LOCAL_ORIGINS: 'http://127.0.0.1:11434,http://host.docker.internal:1234',
  VMR_AI_EGRESS_ALLOWLIST: 'models.example.test',
  VMR_AI_TIMEOUT_MS: '4321',
  VMR_AI_MAX_RESPONSE_BYTES: '654321',
  VMR_AI_MAX_OUTPUT_TOKENS: '2048',
  VMR_AI_USER_REQUESTS_PER_MIN: '7',
  VMR_AI_TENANT_MAX_CONCURRENT: '3',
};

/**
 * A disposable self-signed certificate for the host under test, so the preflight
 * runs its REAL X.509 checks (readable, matching key, unexpired, covering the
 * public host) instead of being handed container paths that only exist inside
 * the image. Compose passes /tls/vmr.crt because the repo's ./tls is bind-mounted
 * at /tls; on this host the same files live in a temp directory.
 */
let forge = null;
try {
  forge = (await import('node-forge')).default;
} catch {
  forge = null;
}

function writeDisposableCert(dir, host) {
  const keys = forge.pki.rsa.generateKeyPair(2048);
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = '01';
  cert.validity.notBefore = new Date(Date.now() - 60_000);
  cert.validity.notAfter = new Date(Date.now() + 86_400_000);
  const subject = [{ name: 'commonName', value: host }];
  cert.setSubject(subject);
  cert.setIssuer(subject);
  cert.setExtensions([
    { name: 'basicConstraints', cA: true },
    { name: 'subjectAltName', altNames: [{ type: 2, value: host }] },
  ]);
  cert.sign(keys.privateKey, forge.md.sha256.create());
  const certPath = join(dir, 'vmr.crt');
  const keyPath = join(dir, 'vmr.key');
  writeFileSync(certPath, forge.pki.certificateToPem(cert), 'utf8');
  writeFileSync(keyPath, forge.pki.privateKeyToPem(keys.privateKey), 'utf8');
  return { TLS_CERT_PATH: certPath, TLS_KEY_PATH: keyPath };
}

// ===========================================================================
// 1. Compose + backend + baked frontend share ONE public origin
// ===========================================================================
test('the production stack takes ONE public origin: compose, backend CORS and the baked frontend agree', (t) => {
  const compose = loadCompose();
  const env = serviceEnv(compose, 'backend', OPERATOR_PRODUCTION);
  const buildArgs = frontendBuildArgs(compose, OPERATOR_PRODUCTION);

  assert.equal(env.VMR_PUBLIC_URL, 'https://vmr.example.com:3001');
  assert.equal(env.SERVER_URL, env.VMR_PUBLIC_URL, 'the legacy alias must carry the same value, not a second origin');
  assert.equal(env.VMR_CONSOLE_URL, 'https://vmr.example.com');
  assert.equal(env.CORS_ORIGIN, 'https://vmr.example.com');
  assert.equal(
    buildArgs.NEXT_PUBLIC_API_URL,
    'https://vmr.example.com:3001/api/v1',
    'the frontend API URL must be baked from the public origin, not from a second hard-coded scheme',
  );
  assert.equal(env.TLS_CERT_PATH, '/tls/vmr.crt');
  assert.equal(env.TLS_KEY_PATH, '/tls/vmr.key');
  assert.equal(env.NODE_ENV, 'production', 'production must be an explicit, deliberate mode');

  if (!needTsx(t)) return;
  if (!forge) {
    t.skip('node-forge unavailable — cannot mint the disposable certificate the TLS checks need');
    return;
  }
  // The container sees ./tls at /tls; this host needs the same files at real paths.
  const scratch = mkdtempSync(join(tmpdir(), 'vmr-t33-tls-'));
  try {
    const result = preflight({ ...env, ...writeDisposableCert(scratch, 'vmr.example.com') });
    assert.equal(result.failed, false, `preflight child failed: ${result.stderr}`);
    assert.deepEqual(result.problems, [], `a complete production deployment must be accepted: ${result.report}`);
    assert.equal(result.production, true);
    assert.equal(result.agentServerUrl, 'https://vmr.example.com:3001');
    assert.equal(result.tls.coversPublicHost, true);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});

test('compose production defaults are refused before a container can claim a production boundary', (t) => {
  const compose = loadCompose();
  // What an operator gets from the shipped file with no .env at all: production
  // mode, no generated secrets, no public origin, no TLS. The backend must
  // refuse this instead of starting an http deployment labelled production.
  const env = serviceEnv(compose, 'backend', { VMR_DEPLOY_MODE: 'production' });
  assert.equal(env.NODE_ENV, 'production');

  if (!needTsx(t)) return;
  const result = preflight(env);
  assert.equal(result.failed, false, `preflight child failed: ${result.stderr}`);
  const found = result.problems.map((p) => p.code);
  for (const code of ['PUBLIC_URL_NOT_HTTPS', 'CONSOLE_URL_NOT_HTTPS', 'SECRET_MISSING', 'TLS_NOT_CONFIGURED']) {
    assert.ok(found.includes(code), `expected ${code} among ${found.join(', ')}`);
  }
});

// OP-009 (the reachable half). The installer writes VAULT_MASTER_KEY and
// WEBHOOK_SECRET into .env, and the test above proves it. What NOTHING proved
// is that docker-compose.yml PASSES THEM to the backend container - the original
// compose file forwarded JWT_SECRET and ENROLL_TOKEN_SECRET and not the other
// two, so the documented `docker compose --profile full --profile tls up` booted
// an otherwise-correct production stack and then died on the first vault-backed
// setting with `VAULT_MASTER_KEY is required in production`, long after the
// operator believed the install had succeeded.
//
// The environment is not a hand-written fixture: it is compose's OWN backend
// service, with the operator's generated secrets substituted into it. So a
// variable compose stops forwarding disappears here exactly as it would in the
// container.
test('the compose backend service forwards every secret the production preflight requires', (t) => {
  const compose = loadCompose();

  // Named explicitly so a regression names the variable instead of a preflight
  // message. The preflight owns WHICH secrets matter; this list owns only the
  // claim under test, which is that compose forwards all of them.
  const MUST_FORWARD = ['JWT_SECRET', 'ENROLL_TOKEN_SECRET', 'VAULT_MASTER_KEY', 'WEBHOOK_SECRET'];
  const declared = compose.services?.backend?.environment ?? {};
  const notForwarded = MUST_FORWARD.filter((k) => !(k in declared));
  assert.deepEqual(
    notForwarded,
    [],
    `docker-compose.yml does not pass ${notForwarded.join(', ')} to the backend service, so a compose ` +
      `deployment boots without it and the production preflight refuses the stack at the first ` +
      `vault-backed setting - after the operator has been told the install worked.`,
  );

  // A real production deployment: the operator's https origins, generated
  // secrets, and the container TLS paths (the repo's ./tls is bind-mounted
  // read-only at /tls).
  const env = serviceEnv(compose, 'backend', {
    ...OPERATOR_PRODUCTION,
    TLS_CERT_PATH: '/tls/vmr.crt',
    TLS_KEY_PATH: '/tls/vmr.key',
  });
  for (const key of MUST_FORWARD) {
    assert.ok(
      String(env[key] ?? '').length >= 16,
      `compose resolves ${key} to an empty/short value, so it forwards a name and not a secret`,
    );
  }

  if (!needTsx(t)) return;
  const result = preflight(env);
  assert.equal(result.failed, false, `preflight child failed: ${result.stderr}`);
  // Scoped to SECRETS on purpose. The preflight also checks that the TLS files
  // exist ON THE HOST, and this suite runs on a host where /tls does not exist -
  // the repository's ./tls is bind-mounted read-only at /tls INSIDE the
  // container, so those two findings are the host/container split, not a defect
  // in what compose forwards. Asserting an empty problem list here would be
  // asserting a thing that is only true inside a running container.
  const secretProblems = result.problems.filter((p) => MUST_FORWARD.some((k) => p.message.includes(k)));
  assert.deepEqual(
    secretProblems,
    [],
    `compose forwards every secret by name, but the preflight still cannot find one: ${JSON.stringify(secretProblems)}`,
  );
  const nonTls = result.problems.filter((p) => !/TLS_(FILE|CERT)_MISSING/.test(p.code));
  assert.deepEqual(
    nonTls,
    [],
    `a fully-configured production deployment is refused for a reason other than the host's missing ` +
      `/tls mount: ${JSON.stringify(nonTls)}`,
  );
  assert.equal(result.production, true, 'this environment must be judged as production, or the check above proved nothing');

  // POSITIVE CONTROL, IN THE SAME TEST. The preflight must be capable of
  // reporting the refusal, or "no problems" is silence rather than agreement.
  // Each secret is removed from the environment that just PASSED, one at a time,
  // and each removal must produce a problem naming it.
  //
  // WEBHOOK_SECRET is required CONDITIONALLY - only while an automation webhook
  // is configured (deploy-contract.ts: the message carries "(N8N_WEBHOOK_URL is
  // configured)"). The control therefore turns the feature ON first. Without
  // that, the control fails for a reason that has nothing to do with compose,
  // and the honest conclusion - that this secret is required for an ENABLED
  // feature, which is exactly what the ledger asked for - would be lost.
  const NEEDS_FEATURE_ON = { WEBHOOK_SECRET: { N8N_WEBHOOK_URL: 'https://automation.example/hook' } };
  for (const key of ['VAULT_MASTER_KEY', 'WEBHOOK_SECRET', 'JWT_SECRET', 'ENROLL_TOKEN_SECRET']) {
    const without = preflight({ ...env, ...(NEEDS_FEATURE_ON[key] ?? {}), [key]: '' });
    assert.equal(without.failed, false, `preflight child failed: ${without.stderr}`);
    assert.ok(
      without.problems.some((p) => p.message.includes(key)),
      `removing ${key} from a production environment produced no complaint ` +
        `(${JSON.stringify(without.problems)}), so the preflight does not actually require it and the ` +
        `assertion above is vacuous`,
    );
  }
});

test('compose forwards optional AI deployment fallbacks only to the backend', (t) => {
  const compose = loadCompose();
  const operatorEnv = { ...OPERATOR_PRODUCTION, ...OPTIONAL_AI_ENV };
  const backend = serviceEnv(compose, 'backend', operatorEnv);
  const frontend = serviceEnv(compose, 'frontend', operatorEnv);
  const buildArgs = frontendBuildArgs(compose, operatorEnv);

  // POSITIVE CONTROLS: the parsed service environments are live, not empty
  // objects that would make every forwarding/absence assertion below vacuous.
  assert.equal(backend.JWT_SECRET, OPERATOR_PRODUCTION.JWT_SECRET);
  assert.equal(frontend.NEXT_PUBLIC_API_URL, OPERATOR_PRODUCTION.VMR_PUBLIC_API_URL);
  assert.equal(buildArgs.NEXT_PUBLIC_API_URL, OPERATOR_PRODUCTION.VMR_PUBLIC_API_URL);

  for (const [name, value] of Object.entries(OPTIONAL_AI_ENV)) {
    assert.equal(backend[name], value, `compose did not forward optional ${name} to the backend`);
    assert.equal(Object.hasOwn(frontend, name), false, `${name} must not become a console runtime setting`);
    assert.equal(Object.hasOwn(buildArgs, name), false, `${name} must not become a console build setting`);
  }

  // Unset means empty/off, never a repository-provided credential or a new
  // production requirement. The existing real-preflight tests above prove a
  // complete production environment without any VMR_AI_* value is accepted.
  const emptyBackend = serviceEnv(compose, 'backend', {});
  for (const name of Object.keys(OPTIONAL_AI_ENV)) {
    assert.equal(emptyBackend[name], '', `unset ${name} must remain optional and empty`);
  }
  t.diagnostic(`forwarded ${Object.keys(OPTIONAL_AI_ENV).length} optional AI settings to backend only`);
});

test('compose forwards the optional vault key ring without making it a production precondition', (t) => {
  const compose = loadCompose();
  const ring = {
    VAULT_KEYS: `1:${randomBytes(32).toString('hex')},2:${randomBytes(32).toString('hex')}`,
    VAULT_ACTIVE_KEY_ID: '2',
  };
  const backend = serviceEnv(compose, 'backend', { ...OPERATOR_PRODUCTION, ...ring });
  const frontend = serviceEnv(compose, 'frontend', { ...OPERATOR_PRODUCTION, ...ring });

  assert.equal(backend.JWT_SECRET, OPERATOR_PRODUCTION.JWT_SECRET, 'positive control: backend env resolution is live');
  assert.equal(frontend.NEXT_PUBLIC_API_URL, OPERATOR_PRODUCTION.VMR_PUBLIC_API_URL,
    'positive control: frontend env resolution is live');
  for (const [name, value] of Object.entries(ring)) {
    assert.equal(backend[name], value, `compose did not forward optional ${name} to the backend`);
    assert.equal(Object.hasOwn(frontend, name), false, `${name} must not reach the console`);
  }
  const emptyBackend = serviceEnv(compose, 'backend', {});
  for (const name of Object.keys(ring)) {
    assert.equal(emptyBackend[name], '', `unset ${name} must remain optional and empty`);
  }
});

test('the development quick start is explicit, loopback-only and never production', (t) => {
  const compose = loadCompose();
  const env = serviceEnv(compose, 'backend', { VMR_DEPLOY_MODE: 'development' });
  const buildArgs = frontendBuildArgs(compose, { VMR_DEPLOY_MODE: 'development' });

  assert.equal(env.NODE_ENV, 'development', 'a default deployment must not claim production');
  // Only the PUBLIC contract values are loopback-constrained: service-internal
  // URLs (postgres, minio, redis) are Docker network names, not public schemes.
  for (const key of PUBLIC_CONTRACT_KEYS) {
    const value = env[key] ?? buildArgs[key];
    if (typeof value !== 'string' || !/^https?:\/\//.test(value)) continue;
    assert.match(
      value,
      /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?/,
      `${key} must not ship a non-loopback plain-HTTP default (got ${value})`,
    );
  }
  assert.equal(buildArgs.NEXT_PUBLIC_API_URL, 'http://localhost:3001/api/v1');

  if (!needTsx(t)) return;
  const result = preflight(env);
  assert.equal(result.failed, false, `preflight child failed: ${result.stderr}`);
  assert.deepEqual(result.problems, [], 'a development deployment is never blocked');
  assert.equal(result.production, false);
  assert.ok(result.warnings.length > 0, 'development must announce that it is not a security boundary');
});

// ===========================================================================
// 2. The shipped env examples must not contradict the contract
// ===========================================================================
test('the shipped backend env example is a production-shaped, https-only contract', (t) => {
  const example = parseEnvFile(join(repo, 'backend/.env.example'));
  assert.equal(example.NODE_ENV, 'production');
  assert.match(example.VMR_PUBLIC_URL, /^https:\/\//, 'a production example must not ship a plain-http public origin');
  assert.match(example.VMR_CONSOLE_URL, /^https:\/\//, 'a production example must not ship a plain-http console');
  assert.equal(
    new URL(example.VMR_CONSOLE_URL).host.split(':')[0],
    new URL(example.VMR_PUBLIC_URL).host.split(':')[0],
    'the example console and API must be on the same host',
  );
  // The example's secrets are obviously unfilled, and the preflight must say so
  // rather than accepting them.
  for (const key of ['JWT_SECRET', 'ENROLL_TOKEN_SECRET']) {
    assert.match(example[key], /change_me|REPLACE/i, `${key} in the example must be an obvious placeholder`);
  }

  if (!needTsx(t)) return;
  const result = preflight(example);
  assert.equal(result.failed, false, `preflight child failed: ${result.stderr}`);
  const found = result.problems.map((p) => p.code);
  // A template is expected to be refused for "not filled in yet" only. Anything
  // else means the example itself contradicts the contract it documents.
  const notFilledInYet = new Set(['SECRET_PLACEHOLDER', 'SECRET_MISSING', 'TLS_NOT_CONFIGURED', 'VAULT_KEY_MISSING']);
  for (const code of found) {
    assert.ok(notFilledInYet.has(code), `the example must not violate the contract (${code}): ${result.report}`);
  }
  assert.ok(found.includes('SECRET_PLACEHOLDER'), `the example's placeholders must be refused: ${result.report}`);
  assert.ok(found.includes('TLS_NOT_CONFIGURED'), `the example must show that TLS is required: ${result.report}`);
});

test('the shipped frontend env example points at the same API as the backend example', () => {
  const frontend = parseEnvFile(join(repo, 'frontend/.env.example'));
  const backend = parseEnvFile(join(repo, 'backend/.env.example'));
  const apiBase = frontend.NEXT_PUBLIC_API_URL;
  assert.ok(apiBase, 'the frontend example must define NEXT_PUBLIC_API_URL (it is baked at build time)');
  const expected = `${backend.VMR_PUBLIC_URL.replace(/\/+$/, '')}/api/v1`;
  assert.equal(
    apiBase.replace(/^http:/, 'https:'),
    expected,
    'the frontend and backend examples must describe the same API on the same scheme',
  );
});

// ===========================================================================
// 3. The on-prem installer, executed for real
// ===========================================================================
function posixPath(winPath) {
  const abs = resolve(winPath).replace(/\\/g, '/');
  return /^[A-Za-z]:/.test(abs) ? `/${abs[0].toLowerCase()}${abs.slice(2)}` : abs;
}

// A POSIX shell. On Windows `bash` on PATH is the WSL stub (exits non-zero), so
// the shell is resolved through sh — which is also what the installer needs for
// its stubbed PATH — and `bash` is then resolved by that shell, not by Node
// (a /usr/bin/... path is not resolvable by a Windows process).
const POSIX_SH = ['sh', '/bin/sh'].find((sh) => spawnSync(sh, ['-c', 'command -v bash'], { encoding: 'utf8' }).status === 0);
const SHELL = (() => {
  if (POSIX_SH) return POSIX_SH;
  for (const bash of ['bash', 'C:\\Program Files\\Git\\bin\\bash.exe']) {
    if (spawnSync(bash, ['-c', 'echo $BASH_VERSION'], { encoding: 'utf8' }).status === 0) return bash;
  }
  return null;
})();

function writeStub(dir, name, body) {
  const file = join(dir, name);
  writeFileSync(file, `#!/bin/sh\n${body}\n`, { mode: 0o755 });
  return file;
}

/**
 * A throwaway copy of the installer with every privileged command stubbed and
 * every stubbed invocation logged, so the test can read back what the installer
 * actually DID (which URLs it health-checked, whether it verified the
 * certificate) instead of what it says it does.
 */
function makeSandbox() {
  const dir = mkdtempSync(join(tmpdir(), 'vmr-t33-installer-'));
  const stubs = join(dir, 'stubs');
  mkdirSync(stubs);
  mkdirSync(join(dir, 'backend'));
  mkdirSync(join(dir, 'frontend'));
  cpSync(join(repo, 'setup-onprem.sh'), join(dir, 'setup-onprem.sh'));
  cpSync(join(repo, 'docker-compose.yml'), join(dir, 'docker-compose.yml'));
  const log = join(dir, 'calls.log');

  writeStub(stubs, 'id', 'echo 0'); // the installer re-execs under sudo when not root
  for (const cmd of ['apt-get', 'systemctl', 'usermod', 'ufw', 'ansible-galaxy']) {
    writeStub(stubs, cmd, `echo "$0 $*" >> "$CALL_LOG"\nexit 0`);
  }
  writeStub(
    stubs,
    'docker',
    [
      'echo "$0 $*" >> "$CALL_LOG"',
      'if [ "$1" = "compose" ] && [ "$2" = "version" ]; then echo "Docker Compose version v2.29.0"; fi',
      'exit 0',
    ].join('\n'),
  );
  writeStub(
    stubs,
    'curl',
    ['echo "curl $*" >> "$CALL_LOG"', 'if [ -n "$CURL_EXIT" ]; then exit "$CURL_EXIT"; fi', 'exit 0'].join('\n'),
  );
  writeStub(stubs, 'sudo', 'shift; exec "$@"');
  // Windows-harness shim. When the sandbox shell is Git-for-Windows (MSYS2) the
  // real openssl.exe is a native Windows binary that cannot read MSYS paths, so
  // arguments that look like paths (two or more slashes) are translated with
  // cygpath. openssl's "/CN=..." subject has ONE slash and is left alone — that
  // is the whole point: the installer must see exactly the arguments it would on
  // Linux. On a Linux host this shim is simply not used.
  const OPENSSL_SHIM = `out=""
for a in "$@"; do
  case "$a" in
    /?*/*) w=$(cygpath -w "$a" 2>/dev/null || true); if [ -n "$w" ]; then a="$w"; fi ;;
  esac
  out="$out
$a"
done
set -f
old=$IFS
IFS="
"
set -- $out
IFS=$old
exec openssl.exe "$@"`;
  // The shim exists only for Git-for-Windows (MSYS2), where the real openssl is
  // a native binary that cannot read MSYS paths. On Linux the real openssl is
  // already on PATH and must be used directly.
  if (process.platform === 'win32') writeStub(stubs, 'openssl', OPENSSL_SHIM);

  writeFileSync(
    join(dir, 'run.sh'),
    [
      '#!/bin/sh',
      `export PATH="${posixPath(stubs)}:$PATH"`,
      `export CALL_LOG="${posixPath(log)}"`,
      // This sandbox may be a Git-for-Windows (MSYS2) shell, which rewrites
      // arguments that look like POSIX paths — including openssl's
      // `-subj /CN=host`, a Windows-only artefact. Disable that rewriting here
      // so the installer sees exactly the arguments it would on Linux; the
      // openssl shim above does the (correct) path translation instead.
      'export MSYS2_ARG_CONV_EXCL="*"',
      'export MSYS_NO_PATHCONV=1',
      `exec bash "${posixPath(join(dir, 'setup-onprem.sh'))}" "$@"`,
      '',
    ].join('\n'),
    { mode: 0o755 },
  );
  return {
    dir,
    log,
    envFile: join(dir, '.env'),
    backendEnvFile: join(dir, 'backend', '.env'),
    frontendEnvFile: join(dir, 'frontend', '.env'),
    calls: () => (existsSync(log) ? readFileSync(log, 'utf8').split(/\r?\n/).filter(Boolean) : []),
    curlCalls: () =>
      readFileSync(log, 'utf8')
        .split(/\r?\n/)
        .filter((l) => l.startsWith('curl ')),
  };
}

function runInstaller(sandbox, { args = [], env = {}, timeout = 240_000 } = {}) {
  const res = spawnSync(SHELL, [posixPath(join(sandbox.dir, 'run.sh')), ...args], {
    encoding: 'utf8',
    timeout,
    env: { ...process.env, ...env },
  });
  return { status: res.status, stdout: res.stdout || '', stderr: res.stderr || '' };
}

/**
 * The effective production environment of an installed stack: compose reads the
 * top-level .env, the backend also gets backend/.env (compose wins). TLS paths
 * are CONTAINER paths (/tls/...), which the preflight child — a host process —
 * cannot open, so they are remapped to the same files where the installer
 * actually wrote them (the repo's ./tls bind-mounted at /tls).
 */
function installedEnv(sandbox) {
  const root = existsSync(sandbox.envFile) ? parseEnvFile(sandbox.envFile) : {};
  const backend = existsSync(sandbox.backendEnvFile) ? parseEnvFile(sandbox.backendEnvFile) : {};
  const merged = { ...backend, ...root };
  for (const key of ['TLS_CERT_PATH', 'TLS_KEY_PATH']) {
    if (typeof merged[key] === 'string' && merged[key].startsWith('/tls/')) {
      merged[key] = join(sandbox.dir, 'tls', basename(merged[key]));
    }
  }
  return merged;
}

test(
  'a production installer run produces ONE https contract the backend preflight accepts',
  (t) => {
    if (!SHELL) {
      t.skip('no bash available — the installer runtime gate needs a POSIX shell');
      return;
    }
    const sandbox = makeSandbox();
    try {
      const run = runInstaller(sandbox, {
        args: ['--no-docker'],
        env: { VMR_PUBLIC_HOST: 'vmr.corp.example' },
      });
      assert.equal(run.status, 0, `installer failed:\n${run.stdout}\n${run.stderr}`);

      const env = installedEnv(sandbox);
      assert.equal(env.VMR_DEPLOY_MODE, 'production');
      assert.equal(env.VMR_PUBLIC_URL, 'https://vmr.corp.example:3001');
      assert.equal(env.VMR_CONSOLE_URL, 'https://vmr.corp.example');
      assert.equal(env.VMR_PUBLIC_API_URL, 'https://vmr.corp.example:3001/api/v1');
      assert.equal(env.NODE_ENV, 'production');
      for (const key of [
        'JWT_SECRET',
        'ENROLL_TOKEN_SECRET',
        'VAULT_MASTER_KEY',
        'WEBHOOK_SECRET',
        'POSTGRES_PASSWORD',
        'MINIO_ROOT_PASSWORD',
      ]) {
        assert.ok(env[key]?.length >= 32, `${key} must be generated, not a default`);
        assert.doesNotMatch(env[key], /change[_ -]?me|dev_only/i, `${key} must not be a shipped default`);
      }
      const frontend = parseEnvFile(sandbox.frontendEnvFile);
      assert.equal(
        frontend.NEXT_PUBLIC_API_URL,
        'https://vmr.corp.example:3001/api/v1',
        'the console must be built against the https API, or it is mixed content',
      );

      // The generated certificate must cover the host the operator browses to.
      const certPath = join(sandbox.dir, 'tls', 'vmr.crt');
      assert.ok(existsSync(certPath), 'a production install must provision TLS');
      const cert = new X509Certificate(readFileSync(certPath, 'utf8'));
      assert.match(
        `${cert.subjectAltName}`,
        /DNS:vmr\.corp\.example/,
        `the certificate must cover the operator host (SANs: ${cert.subjectAltName})`,
      );

      // The installer's own health check must be certificate-validating against
      // the public origin it just published.
      const curls = sandbox.curlCalls().join('\n');
      assert.match(curls, /https:\/\/vmr\.corp\.example:3001\/health/, `health check must use the public origin:\n${curls}`);
      assert.doesNotMatch(curls, /(^| )(-k|--insecure)( |$)/m, 'a production health check must not skip verification');
      assert.match(curls, /--cacert/, 'a self-signed deployment must be verified against the CA it was given');

      if (!needTsx(t)) return;
      const result = preflight(env);
      assert.equal(result.failed, false, `preflight child failed: ${result.stderr}`);
      assert.deepEqual(result.problems, [], `the installed deployment must boot: ${result.report}`);
      assert.equal(result.production, true);
      assert.equal(result.publicUrl, 'https://vmr.corp.example:3001');
      assert.equal(result.tls.coversPublicHost, true);
      assert.equal(result.tls.coversConsoleHost, true);

      // The summary an operator reads must point at the https console.
      assert.match(run.stdout, /https:\/\/vmr\.corp\.example/);
      // …and the production stack must actually publish the console over TLS.
      const startedCalls = sandbox.calls().filter((l) => l.includes(' up ')).join('\n');
      assert.match(startedCalls, /--profile tls/, `a production install must start the console TLS terminator: ${startedCalls}`);
      const composeTls = loadCompose().services?.['console-tls'];
      assert.ok(composeTls, 'compose must define the console TLS terminator (profile tls)');
      assert.deepEqual(composeTls.profiles, ['tls'], 'the console terminator must not start in a development deployment');
      assert.ok(
        composeTls.volumes.some((v) => String(v).includes('nginx-console.conf.template')),
        'the console terminator must be configured from the tracked template',
      );
    } finally {
      rmSync(sandbox.dir, { recursive: true, force: true });
    }
  },
);

test(
  'a production installer run refuses to install plain HTTP',
  (t) => {
    if (!SHELL) {
      t.skip('no bash available — the installer runtime gate needs a POSIX shell');
      return;
    }
    const sandbox = makeSandbox();
    try {
      // An operator (or a stale runbook) asking for no TLS in a production
      // install must be refused, not silently given an http deployment.
      const run = runInstaller(sandbox, {
        args: ['--no-docker'],
        env: { VMR_PUBLIC_HOST: 'vmr.corp.example', VMR_TLS: '0' },
      });
      assert.notEqual(run.status, 0, 'plain HTTP must never be a production install');
      assert.match(`${run.stdout}${run.stderr}`, /TLS/i);
      assert.ok(!existsSync(sandbox.envFile), 'nothing may be written before the refusal');
    } finally {
      rmSync(sandbox.dir, { recursive: true, force: true });
    }
  },
);

test(
  'a production installer run refuses without an explicit public host',
  (t) => {
    if (!SHELL) {
      t.skip('no bash available — the installer runtime gate needs a POSIX shell');
      return;
    }
    const sandbox = makeSandbox();
    try {
      // Without the host the operator's browsers use, the certificate cannot
      // cover it and the console URL is a guess. Both must be refused up front.
      const run = runInstaller(sandbox, { args: ['--no-docker'], env: { VMR_PUBLIC_HOST: '' } });
      assert.notEqual(run.status, 0, 'production must require the public host');
      assert.match(`${run.stdout}${run.stderr}`, /VMR_PUBLIC_HOST/);
    } finally {
      rmSync(sandbox.dir, { recursive: true, force: true });
    }
  },
);

test(
  'the installer development mode is explicit, loopback and never a security boundary',
  (t) => {
    if (!SHELL) {
      t.skip('no bash available — the installer runtime gate needs a POSIX shell');
      return;
    }
    const sandbox = makeSandbox();
    try {
      const run = runInstaller(sandbox, { args: ['--no-docker', '--dev'] });
      assert.equal(run.status, 0, `dev installer failed:\n${run.stdout}\n${run.stderr}`);

      const env = installedEnv(sandbox);
      assert.equal(env.VMR_DEPLOY_MODE, 'development');
      assert.equal(env.VMR_PUBLIC_URL, 'http://localhost:3001');
      assert.equal(env.VMR_CONSOLE_URL, 'http://localhost:3000');
      assert.match(`${run.stdout}`, /NOT A PRODUCTION SECURITY BOUNDARY/);
      assert.ok(!existsSync(join(sandbox.dir, 'tls', 'vmr.crt')), 'development must not pretend to provision TLS');

      if (!needTsx(t)) return;
      const result = preflight({ ...env, NODE_ENV: 'development' });
      assert.equal(result.failed, false, `preflight child failed: ${result.stderr}`);
      assert.deepEqual(result.problems, []);
      assert.equal(result.production, false);
    } finally {
      rmSync(sandbox.dir, { recursive: true, force: true });
    }
  },
);

// ===========================================================================
// 4. Documentation contract (the runbook must not describe a broken deployment)
// ===========================================================================
test('the documented quick starts name the mode they run in', () => {
  const readme = read('README.md');
  const install = read('docs/install.md');
  let checked = 0;
  for (const [name, text] of [
    ['README.md', readme],
    ['docs/install.md', install],
  ]) {
    // Join shell line continuations first: a documented production command is
    // one logical line spread over several env-prefixed lines.
    for (const raw of text.replace(/\\\r?\n/g, ' ').split(/\r?\n/)) {
      // Only real commands count: prose that merely mentions "docker compose up"
      // (an HA note, a troubleshooting line) is not a documented quick start.
      const line = raw
        .trim()
        .replace(/^[-*+]\s+/, '')
        .replace(/^#+\s*/, '')
        .replace(/^REM\s+/, '')
        .replace(/^[`>]\s*/, '')
        .trim();
      if (!/^(docker compose|VMR_DEPLOY_MODE|sudo )/.test(line)) continue;
      if (!/\bup\b/.test(line)) continue;
      checked++;
      assert.match(
        line,
        /VMR_DEPLOY_MODE|setup-onprem\.sh/,
        `${name}: a documented start command must name its deployment mode: ${line}`,
      );
    }
  }
  assert.ok(checked >= 2, `expected the runbooks to document at least two start commands, found ${checked}`);
  assert.ok(
    readme.includes('VMR_CONSOLE_URL') && install.includes('VMR_CONSOLE_URL'),
    'the runbooks must document the console origin the deployment contract requires',
  );
});

// ===========================================================================
// 5. CI browser lane: the origin in the build and the origin in the CSP
// ===========================================================================
test('the CI e2e browser build and its CSP use the same API origin', (t) => {
  const apiOrigin = 'http://localhost:3001';
  const apiBase = `${apiOrigin}/api/v1`;
  const ci = yaml.load(read('.github/workflows/ci.yml'));
  const e2e = ci?.jobs?.e2e;
  assert.ok(e2e, 'ci.yml has no e2e job');
  assert.equal(
    e2e.env?.NEXT_PUBLIC_API_URL,
    apiBase,
    'the e2e job must inherit one API base in both next build and Playwright',
  );

  const frontendBuilds = (e2e.steps || []).filter(
    (step) => step['working-directory'] === 'frontend' && step.run === 'npx next build',
  );
  assert.equal(frontendBuilds.length, 1, 'the e2e job must run exactly one frontend next build');
  const effectiveBuildEnv = { ...(e2e.env || {}), ...(frontendBuilds[0].env || {}) };
  assert.equal(effectiveBuildEnv.NEXT_PUBLIC_API_URL, apiBase);
  assert.equal(
    ci.jobs.frontend?.env?.NEXT_PUBLIC_API_URL,
    undefined,
    'the production frontend job environment must not be widened for the e2e lane',
  );

  const cspPath = require.resolve('../frontend/csp.js');
  const previous = process.env.NEXT_PUBLIC_API_URL;
  process.env.NEXT_PUBLIC_API_URL = apiBase;
  try {
    delete require.cache[cspPath];
    const { CSP_DIRECTIVES } = require(cspPath);
    const connect = String(CSP_DIRECTIVES).match(/connect-src[^;]*/)?.[0] || '';
    assert.match(connect, /'self'/, 'positive control: the CSP must always keep self');
    assert.ok(
      connect.split(/\s+/).includes(apiOrigin),
      `the built CSP must allow ${apiOrigin}; got ${connect}`,
    );
  } finally {
    if (previous === undefined) delete process.env.NEXT_PUBLIC_API_URL;
    else process.env.NEXT_PUBLIC_API_URL = previous;
    delete require.cache[cspPath];
    t.diagnostic(`CI e2e API base ${apiBase} is present in connect-src`);
  }
});
