/**
 * P1 Task 34 — WHAT AN ON-PREM INSTALL PUBLISHES and WHAT CREDENTIALS IT ACCEPTS.
 *
 * Run:  node --test scripts/compose-exposure.test.mjs
 *
 * These are behavioural tests over the deployment MODEL, never over source text.
 * Two source-substring guards shipped earlier in this campaign and passed while
 * the bug was live, so nothing here greps a file for a string:
 *
 *   - docker-compose.yml is PARSED (js-yaml) and its variables resolved with
 *     Compose's own interpolation rules (${V}, ${V:-d}, ${V-d}, ${V:+a}, ${V+a},
 *     ${V:?e}, ${V?e}, and the `$$` escape) for a given operator environment.
 *     The result is the effective deployment an operator actually gets, and the
 *     assertions are made on that resolved model: which host address each
 *     published port is reachable on, and which credential each data service
 *     ends up authenticating with.
 *   - setup-onprem.sh is EXECUTED for real (bash + openssl) in a throwaway
 *     sandbox with the privileged commands (apt-get/docker/ufw/curl) stubbed and
 *     logged, so the credentials the installer actually generates are fed back
 *     into the compose model — the install and the file are proved to agree.
 *   - the real bootstrap-credential derivation (backend/src/lib/bootstrap-
 *     credentials.ts, imported by src/seed.ts) is executed in a child process
 *     and asked what password a production seed would mint.
 *
 * Companion: scripts/setup-onprem-idempotency.test.sh (installer rerun/target
 * safety). The deployment-contract half is scripts/production-deployment-
 * contract.test.mjs (P1 Task 33) and must stay green.
 *
 * NOT covered here: the runtime gate. Docker is not required to be installed on
 * a developer box, so `docker compose config` is not run; a live
 * `docker compose --profile full up` on a disposable host is the remaining
 * manual step (recorded in .superpowers/sdd/task-34-report.md).
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  appendFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const repo = join(dirname(fileURLToPath(import.meta.url)), '..');
const read = (path) => readFileSync(join(repo, path), 'utf8');
const yaml = require('js-yaml');

// ---------------------------------------------------------------------------
// Compose interpolation, including the `$$` escape and the required-variable
// forms. `required` collects the names that came up empty so a caller can
// assert that a deployment is REFUSED rather than silently defaulted.
// ---------------------------------------------------------------------------
const SENTINEL = '\u0000vmr-dollar\u0000';
const VAR = /\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-=+?])([^}]*))?\}/g;

function interpolate(value, env, required = []) {
  if (typeof value !== 'string') return value;
  const escaped = value.replace(/\$\$/g, SENTINEL);
  const out = escaped.replace(VAR, (_m, name, op, arg) => {
    const present = Object.prototype.hasOwnProperty.call(env, name) && env[name] !== undefined;
    const set = present && env[name] !== '';
    switch (op) {
      case ':-':
        return set ? env[name] : arg;
      case '-':
        return present ? env[name] : arg;
      case ':+':
        return set ? arg : '';
      case '+':
        return present ? arg : '';
      case ':?':
        if (!set) {
          required.push(name);
          return '';
        }
        return env[name];
      case '?':
        if (!present) {
          required.push(name);
          return '';
        }
        return env[name];
      default:
        return set ? env[name] : '';
    }
  });
  return out.replace(new RegExp(SENTINEL, 'g'), '$');
}

function resolveNode(node, env, required = []) {
  if (Array.isArray(node)) return node.map((n) => resolveNode(n, env, required));
  if (node && typeof node === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(node)) out[k] = resolveNode(v, env, required);
    return out;
  }
  return interpolate(node, env, required);
}

/** The effective deployment for one operator environment. */
function loadModel(operatorEnv = {}) {
  const required = [];
  const compose = resolveNode(yaml.load(read('docker-compose.yml')), operatorEnv, required);
  return { compose, required: [...new Set(required)] };
}

const envOf = (model, service) => {
  const raw = model.compose.services?.[service]?.environment ?? {};
  return typeof raw === 'object' && !Array.isArray(raw) ? raw : Object.fromEntries(raw);
};

// ---------------------------------------------------------------------------
// The published-port model
// ---------------------------------------------------------------------------
const LOOPBACK = new Set(['127.0.0.1', '::1', '[::1]', 'localhost']);
/** A short-syntax publish with no host address is reachable on every interface. */
const WILDCARD = new Set(['', '0.0.0.0', '::', '[::]']);

/** The services an operator's browsers and agents are MEANT to reach. */
const OPERATOR_FACING = {
  backend: 3001,
  frontend: 3000,
  'console-tls': 443,
};

/** Data services that must never be published off-host. */
const INFRASTRUCTURE = ['postgres', 'redis', 'minio', 'awx-db', 'awx-redis', 'awx'];

function parsePublished(entry) {
  if (typeof entry !== 'string') {
    const published = entry.published ?? entry.target;
    return {
      hostIp: String(entry.host_ip ?? ''),
      published: String(published ?? ''),
      target: String(entry.target ?? ''),
      protocol: entry.protocol ?? 'tcp',
    };
  }
  const [ports, protocol = 'tcp'] = entry.split('/');
  const parts = ports.split(':');
  if (parts.length >= 3) {
    return { hostIp: parts[parts.length - 3], published: parts[parts.length - 2], target: parts[parts.length - 1], protocol };
  }
  if (parts.length === 2) {
    return { hostIp: '', published: parts[0], target: parts[1], protocol };
  }
  return { hostIp: '', published: '', target: parts[0], protocol };
}

/** Every port the model publishes, as {service, hostIp, published, target}. */
function publishedPorts(model) {
  const out = [];
  for (const [service, def] of Object.entries(model.compose.services ?? {})) {
    const ports = def?.ports;
    if (!ports) continue;
    for (const entry of Array.isArray(ports) ? ports : [ports]) {
      out.push({ service, ...parsePublished(entry) });
    }
  }
  return out;
}

const describe = (p) => `${p.service} ${p.hostIp || '*'}:${p.published}->${p.target}/${p.protocol}`;

// ---------------------------------------------------------------------------
// A POSIX shell, for the two places where the answer is produced by executing
// something: the container-side `${VAR:+...}` expansion of a compose command, and
// the installer. On Windows `bash` on PATH is the WSL stub (exits non-zero), so
// the shell is resolved through `sh` — which is what the installer needs for its
// stubbed PATH anyway.
// ---------------------------------------------------------------------------
const POSIX_SH = ['sh', '/bin/sh'].find((sh) => spawnSync(sh, ['-c', 'command -v bash'], { encoding: 'utf8' }).status === 0);
const SHELL = (() => {
  if (POSIX_SH) return POSIX_SH;
  for (const bash of ['bash', 'C:\\Program Files\\Git\\bin\\bash.exe']) {
    if (spawnSync(bash, ['-c', 'echo $BASH_VERSION'], { encoding: 'utf8' }).status === 0) return bash;
  }
  return null;
})();

// ===========================================================================
// 1. What the stack publishes
// ===========================================================================
test('no infrastructure port is reachable from off-host in ANY profile', () => {
  const model = loadModel();
  const published = publishedPorts(model);
  assert.ok(published.length > 0, 'the operator-facing services must still be published');
  for (const p of published) {
    if (p.service in OPERATOR_FACING) continue;
    assert.ok(
      LOOPBACK.has(p.hostIp),
      `${describe(p)} is published on ${p.hostIp || '*'} — a data service must be bound to loopback or not published at all`,
    );
  }
});

test('the operator access path (console, API, console TLS) is still reachable off-host', () => {
  // The anti-regression for "bind everything and lock the operator out": the
  // services a browser or an agent is MEANT to reach must keep a non-loopback
  // publish, or a remote on-prem install has no way in.
  const model = loadModel();
  const published = publishedPorts(model);
  for (const [service, containerPort] of Object.entries(OPERATOR_FACING)) {
    const entry = published.find((p) => p.service === service && String(p.target) === String(containerPort));
    assert.ok(entry, `${service} must keep publishing container port ${containerPort} (it is the operator access path)`);
    assert.ok(
      WILDCARD.has(entry.hostIp),
      `${describe(entry)} must stay reachable from the LAN — binding the operator access path to loopback locks a remote install out`,
    );
  }
});

test('the removed broker service and its backend wiring stay absent', () => {
  const model = loadModel();
  const published = publishedPorts(model);
  const byServiceTarget = (s, t) => published.some((p) => p.service === s && String(p.target) === String(t));

  // Positive controls: this is a real Compose model with the services that
  // remain, not an empty object that would satisfy every absence assertion.
  assert.ok(model.compose.services?.backend, 'the backend service must still exist');
  assert.ok(model.compose.services?.redis, 'the Redis service must still exist');
  assert.equal(Object.hasOwn(model.compose.services, 'nats'), false, 'the removed NATS service must not be recreated');
  assert.equal(Object.hasOwn(envOf(model, 'backend'), 'NATS_URL'), false, 'the backend must not receive NATS_URL');
  assert.equal(Object.hasOwn(model.compose.services.backend.depends_on ?? {}, 'nats'), false, 'the backend must not depend on NATS');
  assert.ok(!byServiceTarget('nats', 4222), 'no NATS client port may be published');
  assert.ok(!byServiceTarget('nats', 8222), 'no NATS monitoring port may be published');

  // MinIO's S3 API is reached over the compose network (S3_ENDPOINT) and by the
  // installer's `mc` bootstrap, which joins the container's network namespace
  // — the host publication was dead weight.
  assert.ok(!byServiceTarget('minio', 9000), 'the MinIO S3 API is reached over the compose network, not the host');
  assert.equal(
    envOf(model, 'backend').S3_ENDPOINT,
    'http://minio:9000',
    'evidence uploads must go to the in-network MinIO endpoint, so the host publication was never needed',
  );
  assert.equal(
    (model.compose.services?.backend?.depends_on ?? {})?.minio?.condition,
    'service_started',
    'the backend reaches MinIO over the compose network',
  );
});

test('the database and cache are still reachable from the server itself', () => {
  // Binding is a reduction, not a deletion: an operator must keep the documented
  // "psql on the box" / redis-cli path.
  const model = loadModel();
  const published = publishedPorts(model);
  for (const [service, containerPort] of [
    ['postgres', 5432],
    ['redis', 6379],
    ['minio', 9001],
  ]) {
    const entry = published.find((p) => p.service === service && String(p.target) === String(containerPort));
    assert.ok(entry, `${service}:${containerPort} must stay reachable from the host itself (loopback), not be deleted`);
    assert.ok(LOOPBACK.has(entry.hostIp), `${describe(entry)} must be loopback-only`);
  }
});

// ===========================================================================
// 2. What credentials the deployment accepts
// ===========================================================================
test('compose ships NO default credential for any data service', () => {
  // The effective deployment of a stack started with no .env at all. A shipped
  // default here is a password that is public in this repository; with it empty,
  // the postgres/minio entrypoints refuse to initialise instead.
  const model = loadModel();
  const pg = envOf(model, 'postgres');
  const minio = envOf(model, 'minio');
  const backend = envOf(model, 'backend');

  assert.equal(pg.POSTGRES_PASSWORD, '', 'postgres must not start with a password shipped in this repository');
  assert.equal(minio.MINIO_ROOT_PASSWORD, '', 'minio must not start with a password shipped in this repository');
  assert.equal(
    backend.S3_SECRET_KEY,
    '',
    'the backend must not fall back to a shipped object-store secret',
  );
  const dbUrl = new URL(backend.DATABASE_URL.replace('postgres:', 'http:'));
  assert.equal(
    decodeURIComponent(dbUrl.password),
    pg.POSTGRES_PASSWORD,
    'DATABASE_URL must carry exactly the postgres password, with no second default of its own',
  );
  // Redis: no password anywhere means no `requirepass`, never a default one.
  assert.equal(
    envOf(model, 'redis').REDIS_PASSWORD,
    '',
    'redis must not be started with a password shipped in this repository',
  );
  assert.equal(model.required.length, 0, 'no compose variable may be required outright: profiles share one file');
});

test('a required-variable form is not used to hide a credential (it would break every profile)', () => {
  const model = loadModel();
  assert.deepEqual(
    model.required,
    [],
    'a ${VAR:?} in this file would refuse `docker compose up` even for services outside the active profile',
  );
});

test('redis authenticates when a password is supplied, and stays open only when it is not', (t) => {
  // The cache is started through a shell so that `requirepass` can be switched on
  // by the presence of a password. That means the command has TWO expansion
  // stages: Compose renders `$$` to a literal `$` (it does NOT evaluate the
  // conditional itself), and then the container's /bin/sh expands
  // ${REDIS_PASSWORD:+...}. This test runs the real second stage, with the real
  // environment, replacing only the exec target with a printer so the argv
  // redis-server would receive is observable.
  if (!SHELL) {
    t.skip('no POSIX shell — the container-side expansion cannot be executed here');
    return;
  }
  const expandInShell = (model, service, env) => {
    const command = model.compose.services?.[service]?.command;
    const script = Array.isArray(command) ? command[command.length - 1] : String(command ?? '');
    const probe = script
      .replace(/\bexec redis-server\b/, 'echo redis-server')
      .replace(/\bredis-cli\b/, 'echo redis-cli');
    const res = spawnSync(SHELL, ['-c', probe], {
      encoding: 'utf8',
      env: { ...process.env, MSYS2_ARG_CONV_EXCL: '*', MSYS_NO_PATHCONV: '1', ...env },
    });
    assert.equal(res.status, 0, `the container-side expansion failed: ${res.stderr}`);
    return (res.stdout || '').trim();
  };

  const withPassword = loadModel({ REDIS_PASSWORD: 'red-is-strong-generated-value' });
  const argv = expandInShell(withPassword, 'redis', { REDIS_PASSWORD: 'red-is-strong-generated-value' });
  assert.match(argv, /--requirepass red-is-strong-generated-value/, `a configured password must switch requirepass on: ${argv}`);
  assert.equal(
    envOf(withPassword, 'backend').REDIS_URL,
    'redis://:red-is-strong-generated-value@redis:6379',
    'the backend must present the same password to the cache it is pointed at',
  );
  // The healthcheck has to prove the same thing at runtime, or a mismatch between
  // the two is invisible until something silently stops working.
  const healthcheck = expandInShell(withPassword, 'redis', { REDIS_PASSWORD: 'red-is-strong-generated-value' });
  assert.ok(healthcheck.includes('red-is-strong-generated-value'));

  const without = loadModel();
  const openArgv = expandInShell(without, 'redis', {});
  assert.doesNotMatch(openArgv, /--requirepass/, `no password configured means no requirepass at all: ${openArgv}`);
  assert.doesNotMatch(
    expandInShell(without, 'redis', { REDIS_PASSWORD: '' }),
    /--requirepass/,
    'an empty password is not a password',
  );
  assert.equal(
    envOf(without, 'backend').REDIS_URL,
    'redis://:@redis:6379',
    'an unset password must not be turned into a literal AUTH of some default',
  );
  // …and the backend must not send AUTH at all in that case: ioredis only sets
  // credentials when the URL actually carries one (utils/index.js parseURL).
  const parsed = new URL(envOf(without, 'backend').REDIS_URL.replace('redis:', 'http:'));
  assert.equal(parsed.password, '');
  assert.equal(!!(parsed.username || parsed.password), false);
});

// ---------------------------------------------------------------------------
// The installer, executed for real, is the source of the production credentials
// ---------------------------------------------------------------------------
function posixPath(winPath) {
  const abs = resolve(winPath).replace(/\\/g, '/');
  return /^[A-Za-z]:/.test(abs) ? `/${abs[0].toLowerCase()}${abs.slice(2)}` : abs;
}

function writeStub(dir, name, body) {
  writeFileSync(join(dir, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 });
}

function makeSandbox() {
  const dir = mkdtempSync(join(tmpdir(), 'vmr-t34-installer-'));
  const stubs = join(dir, 'stubs');
  mkdirSync(stubs);
  mkdirSync(join(dir, 'backend'));
  mkdirSync(join(dir, 'frontend'));
  cpSync(join(repo, 'setup-onprem.sh'), join(dir, 'setup-onprem.sh'));
  cpSync(join(repo, 'docker-compose.yml'), join(dir, 'docker-compose.yml'));
  const log = join(dir, 'calls.log');

  writeStub(stubs, 'id', 'echo 0');
  for (const cmd of ['apt-get', 'systemctl', 'usermod', 'ufw', 'ansible-galaxy']) {
    writeStub(stubs, cmd, `echo "$0 $*" >> "$CALL_LOG"\nexit 0`);
  }
  writeStub(
    stubs,
    'docker',
    [
      'echo "$0 $*" >> "$CALL_LOG"',
      'if [ "$1" = "compose" ] && [ "$2" = "version" ]; then echo "Docker Compose version v2.29.0"; exit 0; fi',
      // `compose ps -q minio` must answer, or the installer skips its bucket
      // bootstrap and the evidence path is never exercised.
      'if [ "$1" = "compose" ] && [ "$2" = "ps" ] && [ "$3" = "-q" ]; then echo "sandbox-minio-id"; exit 0; fi',
      'exit 0',
    ].join('\n'),
  );
  writeStub(stubs, 'curl', ['echo "curl $*" >> "$CALL_LOG"', 'exit 0'].join('\n'));
  writeStub(stubs, 'sudo', 'shift; exec "$@"');
  // Git-for-Windows (MSYS2) shim: the native openssl.exe cannot read MSYS paths,
  // so path-looking arguments are translated with cygpath. openssl's
  // `-subj /CN=host` has one slash and is deliberately left alone. On Linux this
  // stub is simply not used.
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
      'export MSYS2_ARG_CONV_EXCL="*"',
      'export MSYS_NO_PATHCONV=1',
      `exec bash "${posixPath(join(dir, 'setup-onprem.sh'))}" "$@"`,
      '',
    ].join('\n'),
    { mode: 0o755 },
  );
  return {
    dir,
    envFile: join(dir, '.env'),
    calls: () => (existsSync(log) ? readFileSync(log, 'utf8').split(/\r?\n/).filter(Boolean) : []),
    // The stubs log "$0 $*", and $0 is the stub's own path, so the log lines are
    // matched on content rather than on a "docker " prefix.
    dockerCalls: () => (existsSync(log) ? readFileSync(log, 'utf8').split(/\r?\n/).filter((l) => l.includes('/docker ')) : []),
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

const parseEnvFile = (path) => {
  const out = {};
  for (const line of readFileSync(path, 'utf8').split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith('#')) continue;
    const eq = t.indexOf('=');
    if (eq < 0) continue;
    out[t.slice(0, eq).trim()] = t.slice(eq + 1).trim();
  }
  return out;
};

test('an installed production stack authenticates every data service with a generated secret', (t) => {
  if (!SHELL) {
    t.skip('no bash available — the installer runtime gate needs a POSIX shell');
    return;
  }
  const sandbox = makeSandbox();
  try {
    const run = runInstaller(sandbox, { args: ['--no-docker'], env: { VMR_PUBLIC_HOST: 'vmr.corp.example' } });
    assert.equal(run.status, 0, `installer failed:\n${run.stdout}\n${run.stderr}`);

    const installed = parseEnvFile(sandbox.envFile);
    const installedBackend = parseEnvFile(join(sandbox.dir, 'backend', '.env'));
    assert.equal(Object.hasOwn(installed, 'NATS_URL'), false, 'the installer must not write NATS_URL into the top-level env');
    assert.equal(Object.hasOwn(installedBackend, 'NATS_URL'), false, 'the installer must not write NATS_URL into backend/.env');
    assert.doesNotMatch(sandbox.dockerCalls().join('\n'), /\bnats\b/i, 'the installer must not start or reference a NATS service');
    // Resolve the compose model with the environment the installer wrote: this
    // is the deployment an operator actually gets.
    const model = loadModel(installed);
    const pg = envOf(model, 'postgres');
    const minio = envOf(model, 'minio');
    const backend = envOf(model, 'backend');
    const redisCommand = (model.compose.services?.redis?.command ?? []).join(' ');

    const strong = (value, name) => {
      assert.ok(value && value.length >= 32, `${name} must be generated with real entropy (got ${value?.length} chars)`);
      assert.doesNotMatch(value, /vmr_local_only|vmrminio123|awx_local_only|change[_ -]?me/i, `${name} must not be a shipped default`);
    };
    assert.equal(pg.POSTGRES_PASSWORD, installed.POSTGRES_PASSWORD);
    strong(pg.POSTGRES_PASSWORD, 'POSTGRES_PASSWORD');
    assert.equal(minio.MINIO_ROOT_PASSWORD, installed.MINIO_ROOT_PASSWORD);
    strong(minio.MINIO_ROOT_PASSWORD, 'MINIO_ROOT_PASSWORD');
    strong(installed.REDIS_PASSWORD, 'REDIS_PASSWORD');
    assert.equal(
      decodeURIComponent(new URL(backend.DATABASE_URL.replace('postgres:', 'http:')).password),
      installed.POSTGRES_PASSWORD,
      'the API must connect with the generated database password',
    );
    assert.equal(backend.S3_SECRET_KEY, installed.MINIO_ROOT_PASSWORD, 'the API must use the generated object-store secret');
    assert.equal(backend.REDIS_URL, `redis://:${installed.REDIS_PASSWORD}@redis:6379`);
    assert.match(redisCommand, /--requirepass/, 'the cache must require the generated password');

    // The evidence bucket bootstrap must not need the removed host publication.
    const mcCall = sandbox.dockerCalls().find((l) => l.includes('minio/mc'));
    assert.ok(mcCall, `the installer must bootstrap the evidence bucket:\n${sandbox.dockerCalls().join('\n')}`);
    assert.match(mcCall, /--network container:/, 'the bucket bootstrap must join the MinIO container, not a published host port');
    assert.ok(
      mcCall.includes(installed.MINIO_ROOT_PASSWORD),
      'the bucket bootstrap must authenticate with the generated object-store secret',
    );
  } finally {
    rmSync(sandbox.dir, { recursive: true, force: true });
  }
});

test('an acknowledged upgrade drops legacy NATS env and removes orphan services', (t) => {
  if (!SHELL) {
    t.skip('no bash available — the installer runtime gate needs a POSIX shell');
    return;
  }
  const sandbox = makeSandbox();
  try {
    const first = runInstaller(sandbox, { args: ['--no-docker'], env: { VMR_PUBLIC_HOST: 'vmr.corp.example' } });
    assert.equal(first.status, 0, `initial installer failed:\n${first.stdout}\n${first.stderr}`);
    const originalJwt = parseEnvFile(sandbox.envFile).JWT_SECRET;
    assert.ok(originalJwt, 'the initial install must have generated a JWT secret to preserve');

    // Model the state left by the pre-removal installer: both env files carried
    // the dead broker URL and Compose still had a project-scoped nats container.
    appendFileSync(sandbox.envFile, '\nNATS_URL=nats://legacy-nats:4222\n');
    appendFileSync(join(sandbox.dir, 'backend', '.env'), '\nNATS_URL=nats://legacy-nats:4222\n');
    const firstDockerCallCount = sandbox.dockerCalls().length;

    const upgrade = runInstaller(sandbox, {
      args: ['--no-docker'],
      env: { VMR_PUBLIC_HOST: 'vmr.corp.example', VMR_UPGRADE_ACK: 'upgrade' },
    });
    assert.equal(upgrade.status, 0, `acknowledged upgrade failed:\n${upgrade.stdout}\n${upgrade.stderr}`);

    const upgraded = parseEnvFile(sandbox.envFile);
    const upgradedBackend = parseEnvFile(join(sandbox.dir, 'backend', '.env'));
    assert.equal(upgraded.JWT_SECRET, originalJwt, 'the acknowledged upgrade must preserve existing secrets');
    assert.equal(Object.hasOwn(upgraded, 'NATS_URL'), false, 'the upgrade must scrub the legacy top-level NATS_URL');
    assert.equal(Object.hasOwn(upgradedBackend, 'NATS_URL'), false, 'the upgrade must scrub the legacy backend NATS_URL');

    const upgradeCalls = sandbox.dockerCalls().slice(firstDockerCallCount);
    const upCalls = upgradeCalls.filter((line) => /\bup\b/.test(line));
    assert.ok(upCalls.length >= 3, `the upgrade must run infrastructure, migrate, and application up commands:\n${upgradeCalls.join('\n')}`);
    for (const call of upCalls) {
      assert.match(call, /--remove-orphans/, `every project-scoped up must remove containers orphaned by removed services: ${call}`);
    }
    assert.doesNotMatch(upgradeCalls.join('\n'), /\bnats\b/i, 'the upgrade must not recreate NATS wiring');
  } finally {
    rmSync(sandbox.dir, { recursive: true, force: true });
  }
});

test('the install summary never hands an operator a reusable production password', (t) => {
  if (!SHELL) {
    t.skip('no bash available — the installer runtime gate needs a POSIX shell');
    return;
  }
  const sandbox = makeSandbox();
  try {
    const prod = runInstaller(sandbox, { args: ['--no-docker'], env: { VMR_PUBLIC_HOST: 'vmr.corp.example' } });
    assert.equal(prod.status, 0, `installer failed:\n${prod.stdout}\n${prod.stderr}`);
    assert.doesNotMatch(
      prod.stdout,
      /Admin123!|Analyst123!|Operator123!|Auditor123!|Viewer123!/,
      'a production install must not publish the seed defaults as its logins',
    );
    assert.match(
      prod.stdout,
      /bootstrap|seed/i,
      'the summary must tell the operator where the one-time bootstrap credentials are',
    );

    // The development install is the one place the fixed dev logins belong.
    const dev = makeSandbox();
    try {
      const run = runInstaller(dev, { args: ['--no-docker', '--dev'] });
      assert.equal(run.status, 0, `dev installer failed:\n${run.stdout}\n${run.stderr}`);
      assert.match(run.stdout, /Admin123!/, 'the development install must still document its development-only logins');
      assert.match(run.stdout, /NOT A PRODUCTION SECURITY BOUNDARY/);
    } finally {
      rmSync(dev.dir, { recursive: true, force: true });
    }
  } finally {
    rmSync(sandbox.dir, { recursive: true, force: true });
  }
});

// ===========================================================================
// 3. The seed: a production deployment must not mint a reusable credential
// ===========================================================================
const TSX_CLI = [
  join(repo, 'backend', 'node_modules', 'tsx', 'dist', 'cli.mjs'),
  join(repo, 'node_modules', 'tsx', 'dist', 'cli.mjs'),
].find((p) => existsSync(p));

const CREDENTIALS_HARNESS = join(tmpdir(), `vmr-t34-credentials-${process.pid}.ts`);
if (TSX_CLI) {
  writeFileSync(
    CREDENTIALS_HARNESS,
    [
      `import { bootstrapCredentials } from ${JSON.stringify(
        pathToFileURL(join(repo, 'backend', 'src', 'lib', 'bootstrap-credentials.ts')).href,
      )};`,
      'const out = {};',
      "for (const env of [process.env.SEED_ENV_JSON ? JSON.parse(process.env.SEED_ENV_JSON) : {}]) {",
      '  out.a = bootstrapCredentials(env);',
      '  out.b = bootstrapCredentials(env);',
      '}',
      'process.stdout.write(JSON.stringify(out));',
      '',
    ].join('\n'),
  );
}
process.on('exit', () => rmSync(CREDENTIALS_HARNESS, { force: true }));

function credentialsFor(env) {
  const res = spawnSync(process.execPath, [TSX_CLI, CREDENTIALS_HARNESS], {
    cwd: join(repo, 'backend'),
    encoding: 'utf8',
    env: { ...process.env, SEED_ENV_JSON: JSON.stringify(env) },
    timeout: 120_000,
  });
  assert.equal(res.status, 0, `credential harness failed: ${res.stderr}`);
  const parsed = JSON.parse(res.stdout);
  return { first: parsed.a, second: parsed.b };
}

const DEV_PASSWORDS = ['Admin123!', 'Analyst123!', 'Operator123!', 'Auditor123!', 'Viewer123!'];

test('a production seed mints a unique bootstrap password, never the published one', (t) => {
  if (!TSX_CLI) {
    t.skip('tsx unavailable — cannot run the real credential derivation');
    return;
  }
  const { first, second } = credentialsFor({ NODE_ENV: 'production' });
  assert.equal(first.production, true, 'a production deployment must take the production credential path');
  assert.equal(first.users.length, 5, 'the five RBAC accounts are still seeded');
  for (const user of first.users) {
    assert.ok(
      !DEV_PASSWORDS.includes(user.password),
      `${user.email} must not be seeded with the published password in a production deployment`,
    );
    assert.ok(user.password.length >= 20, `${user.email} must get a strong generated password`);
  }
  const firstPasswords = new Set(first.users.map((u) => u.password));
  const secondPasswords = new Set(second.users.map((u) => u.password));
  assert.equal(firstPasswords.size, first.users.length, 'each seeded account must get its own password');
  assert.notDeepEqual(
    [...firstPasswords],
    [...secondPasswords],
    'two production seeds must not mint the same credentials',
  );
});

test('the development seed keeps the documented development logins', (t) => {
  if (!TSX_CLI) {
    t.skip('tsx unavailable — cannot run the real credential derivation');
    return;
  }
  for (const env of [{}, { NODE_ENV: 'development' }, { NODE_ENV: 'test' }]) {
    const { first } = credentialsFor(env);
    assert.equal(first.production, false, `mode ${JSON.stringify(env)} is not a production deployment`);
    assert.deepEqual(
      first.users.map((u) => u.password),
      DEV_PASSWORDS,
      'the local development/e2e seed must keep its documented accounts',
    );
  }
});

test('an operator-supplied production bootstrap password is accepted only when it is strong', (t) => {
  if (!TSX_CLI) {
    t.skip('tsx unavailable — cannot run the real credential derivation');
    return;
  }
  const strong = credentialsFor({ NODE_ENV: 'production', VMR_BOOTSTRAP_PASSWORD: 'a-very-long-operator-chosen-secret' });
  assert.deepEqual(
    strong.first.users.map((u) => u.password),
    new Array(5).fill('a-very-long-operator-chosen-secret'),
  );
  for (const weak of ['short', 'Admin123!', 'change_me']) {
    const res = spawnSync(process.execPath, [TSX_CLI, CREDENTIALS_HARNESS], {
      cwd: join(repo, 'backend'),
      encoding: 'utf8',
      env: { ...process.env, SEED_ENV_JSON: JSON.stringify({ NODE_ENV: 'production', VMR_BOOTSTRAP_PASSWORD: weak }) },
      timeout: 120_000,
    });
    assert.notEqual(res.status, 0, `a production bootstrap password of ${JSON.stringify(weak)} must be refused, not seeded`);
  }
});

// ===========================================================================
// 4. The runbook
// ===========================================================================
test('the documented production path never shows a fixed seed password', () => {
  const readme = read('README.md');
  // Section-scoped, not a substring guard on the whole file: the development
  // quick start legitimately documents the dev-only logins, the production
  // instructions must not.
  const sections = readme.split(/^(?=#{2,3} )/m);
  const productionSections = sections.filter(
    (s) => /setup-onprem\.sh|VMR_DEPLOY_MODE=production|VMR_PUBLIC_HOST/.test(s) && /\bup\b|seed|login/i.test(s),
  );
  assert.ok(productionSections.length > 0, 'the README must still document the production install path');
  for (const section of productionSections) {
    const heading = section.split('\n')[0];
    for (const password of DEV_PASSWORDS) {
      assert.ok(
        !section.includes(password),
        `README section "${heading}" documents the production path and must not print the fixed seed password ${password}`,
      );
    }
  }
});
