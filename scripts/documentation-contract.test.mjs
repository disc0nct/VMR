/**
 * P2 Task 31 — the DOCUMENTATION contract.
 *
 * Run:  node --test scripts/documentation-contract.test.mjs
 *
 * A doc that is wrong is worse than no doc, because it is trusted. This gate
 * holds the load-bearing claims in README.md / docs/install.md / AGENTS.md to
 * the same standard the rest of this campaign holds code to: the thing the
 * documentation tells a reader to USE really exists, and the thing it says is
 * REFUSED really is refused.
 *
 * THE STANDARD FOR EVERY CHECK IN THIS FILE
 *
 *   A check here either EXECUTES something (git's own ignore resolver, the
 *   shipped PowerShell launcher, the shipped CLI, the real CI workflow file) or
 *   it inspects a real artifact on disk. Nothing here asserts that a string a
 *   commit added is present in a document — that shape passes forever, passes
 *   for the wrong reason, and gets reported as evidence. Where a claim is
 *   about a script, the script runs; about a flag, the flag is parsed out of the
 *   real script; about a refusal, the refusal is provoked and its exit code and
 *   side effects are inspected.
 *
 *   Every negative claim carries a positive control IN THE SAME TEST: the
 *   resolver is shown to discriminate (`backend/src/main.ts` must NOT be
 *   ignored), the unknown CLI command must NOT reach dispatch, the encoding
 *   predicate must REJECT a deliberately corrupted copy of the ignore file. A
 *   check that can only pass is not in this file.
 *
 * WHAT IS DELIBERATELY NOT HERE: anything that would need a booted server or a
 * seeded database. The read gate the docs describe is already executed by
 * backend/tests/public-read-gate.test.ts (anon GET /api/v1/findings => 401
 * AUTH_REQUIRED; VMR_PUBLIC_READ=true => the route answers), and a live boot is
 * backend/e2e-test.ps1's job. This file pins the DOCUMENTED side of the
 * executable contracts below, and points at the executable suite that pins the
 * other side.
 *
 * Windows-only tests are DECLARED skips (never silent), and both CI jobs run
 * this file: the ubuntu job runs the cross-platform half, the windows job runs
 * all of it and fails on any skip.
 */
import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { spawn, spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const yaml = require('js-yaml');

const repo = join(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => readFileSync(join(repo, p), 'utf8');
const onWindows = process.platform === 'win32';
const notWindows =
  "Windows-only: it executes the shipped run-windows.ps1, or reads a PowerShell script's real parameter block";

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/** git, always against this checkout. `check-ignore` needs the real worktree. */
function git(args) {
  const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8' });
  return { status: r.status, out: (r.stdout || '').trim(), err: (r.stderr || '').trim() };
}

/** The matching ignore rule for `name`, or null when git does not ignore it. */
function ignoreRule(name) {
  const r = git(['check-ignore', '-v', '--no-index', '--', name]);
  return r.status === 0 ? r.out : null;
}

/** PowerShell 7 where available, else Windows PowerShell 5.1. */
function findPowerShell() {
  for (const exe of ['pwsh', 'powershell']) {
    const probe = spawnSync(exe, ['-NoProfile', '-Command', '$PSVersionTable.PSVersion.Major'], {
      encoding: 'latin1',
    });
    if (probe.status === 0) return exe;
  }
  return null;
}

/**
 * Run PowerShell and capture its output BYTE-PRESERVING (latin1). Windows
 * PowerShell 5.1 writes the console codepage when stdout is redirected; every
 * assertion below is on ASCII, and decoding as utf8 would replace the odd byte
 * with U+FFFD and turn a clean message into a mystery.
 */
function ps(exe, args, opts = {}) {
  const r = spawnSync(exe, ['-NoProfile', '-ExecutionPolicy', 'Bypass', ...args], {
    encoding: 'latin1',
    timeout: opts.timeout ?? 180000,
    cwd: opts.cwd ?? repo,
    env: opts.env ?? process.env,
  });
  return {
    status: r.status,
    signal: r.signal,
    out: `${r.stdout || ''}${r.stderr || ''}`,
  };
}

/** Every setting the production contract is allowed to read from the environment. */
const MANAGED_SETTINGS = [
  'VMR_PUBLIC_URL',
  'SERVER_URL',
  'VMR_CONSOLE_URL',
  'VMR_PUBLIC_API_URL',
  'VMR_DEPLOY_MODE',
  'VMR_CA_DIR',
  'VMR_PUBLIC_READ',
  'CORS_ORIGIN',
  'JWT_SECRET',
  'ENROLL_TOKEN_SECRET',
  'TLS_CERT_PATH',
  'TLS_KEY_PATH',
  'NODE_ENV',
  'DATABASE_URL',
];

/** Windows env keys are case-insensitive; set the one that is really there. */
function withEnv(base, overrides) {
  const out = { ...base };
  for (const [k, v] of Object.entries(overrides)) {
    if (v === undefined) {
      for (const key of Object.keys(out)) {
        if (key.toLowerCase() === k.toLowerCase()) delete out[key];
      }
      continue;
    }
    const existing = Object.keys(out).find((key) => key.toLowerCase() === k.toLowerCase());
    out[existing ?? k] = v;
  }
  return out;
}

function walk(root, skip = new Set()) {
  const found = [];
  const stack = [''];
  while (stack.length) {
    const rel = stack.pop();
    let entries;
    try {
      entries = readdirSync(join(root, rel), { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      const child = rel ? `${rel}/${e.name}` : e.name;
      if (skip.has(e.name)) continue;
      found.push(child);
      if (e.isDirectory()) stack.push(child);
    }
  }
  return found.sort();
}

// ---------------------------------------------------------------------------
// 1-3. The ignore file (OP-019). git's own resolver decides, not this file.
// ---------------------------------------------------------------------------

const VISUAL_ARTIFACTS = [
  'enroll-visual.spec.ts',
  'enroll-wizard-after.png',
  'evidence.png',
  'test-visual-out/report.png',
  'playwright.edge.config.ts',
];

test('the intended visual artifacts are ignored by git\'s own resolver', (t) => {
  // POSITIVE CONTROL FIRST. If check-ignore answered "ignored" for everything
  // (a `*` rule, a broken invocation, a git that cannot parse the file at all
  // in a way that still exits 0) every assertion below would pass for the wrong
  // reason. A tracked source file must NOT be ignored.
  assert.equal(
    ignoreRule('backend/src/main.ts'),
    null,
    'backend/src/main.ts is tracked source and must not be ignored — if this fails, the ignore resolver is not discriminating and the checks below prove nothing',
  );

  const unresolved = VISUAL_ARTIFACTS.filter((name) => ignoreRule(name) === null);
  assert.deepEqual(
    unresolved,
    [],
    `git does not ignore ${unresolved.join(', ')}. git check-ignore is the real consumer of .gitignore: an artifact that is not ignored lands in a commit or a review by accident.`,
  );

  for (const name of VISUAL_ARTIFACTS) t.diagnostic(`${name} <- ${ignoreRule(name)}`);
});

test('repairing the ignore tail kept the rules that hold generated data out of git', (t) => {
  // The encoding repair rewrote the tail of the file. A rewrite that dropped a
  // rule would be a silent regression: dev.db, the throwaway test databases and
  // the trust material must stay out of every commit.
  const MUST_BE_IGNORED = [
    'node_modules/x',
    '.env',
    'backend/prisma/dev.db',
    'backend/prisma/test.db',
    'backend/prisma/e2e.db',
    'backend/data/pki/ca.key',
    'backend/backups/vmr-backup-1.zip',
    'agent/dist/vmr-agent-linux-amd64',
    'frontend/.next/BUILD_ID',
    'backend/package-lock.json',
    'frontend/package-lock.json',
  ];
  const unresolved = MUST_BE_IGNORED.filter((name) => ignoreRule(name) === null);
  assert.deepEqual(unresolved, [], `these are no longer ignored: ${unresolved.join(', ')}`);

  // The workspace lockfiles are gitignored on purpose, so they must also be
  // UNTRACKED — a tracked file is not "ignored" in any sense that protects it.
  for (const lock of ['backend/package-lock.json', 'frontend/package-lock.json']) {
    const listed = git(['ls-files', '--error-unmatch', '--', lock]);
    assert.notEqual(listed.status, 0, `${lock} is tracked; the docs say the root lockfile is the only tracked one`);
  }
  // POSITIVE CONTROL: `git ls-files` must actually find tracked files, or the two
  // assertions above are vacuous.
  assert.equal(
    git(['ls-files', '--error-unmatch', '--', 'backend/src/main.ts']).status,
    0,
    'git ls-files found no tracked source file — the untracked assertions above proved nothing',
  );
  for (const name of MUST_BE_IGNORED) t.diagnostic(`${name} <- ${ignoreRule(name)}`);
});

test('.gitignore is UTF-8 text, not NUL-interleaved UTF-16', () => {
  const raw = readFileSync(join(repo, '.gitignore'));
  const ok = (bytes) => {
    if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) return 'carries a UTF-8 BOM';
    if (bytes.includes(0x00)) return 'contains NUL bytes';
    try {
      new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    } catch {
      return 'is not valid UTF-8';
    }
    return '';
  };
  assert.equal(ok(raw), '', `.gitignore ${ok(raw)}`);

  // POSITIVE CONTROL: the predicate must REJECT the shape this file used to
  // have. A guard that accepts a deliberately corrupted copy is not a guard.
  const corrupted = Buffer.concat([Buffer.from('# head\n'), Buffer.from('a\0b\0c\0', 'latin1')]);
  assert.notEqual(ok(corrupted), '', 'the encoding predicate accepted a NUL-interleaved file');
  assert.match(
    ok(corrupted),
    /NUL/,
    'the encoding predicate rejected the corrupted copy for the wrong reason',
  );
});

// ---------------------------------------------------------------------------
// 4-6. The production launcher: run it, and read the refusal off its output.
// ---------------------------------------------------------------------------

let launcher = null;
let launcherPromise = null;

/**
 * Run a PowerShell script ASYNCHRONOUSLY and, if it overruns, kill its whole
 * process tree. A launcher that had lost its gate would sit in a 240s readiness
 * wait holding two console windows; the tree kill is what keeps "the test is
 * safe to run" true even when the thing it tests is broken.
 */
async function runPowerShellTree(exe, args, opts) {
  const child = spawn(exe, args, { cwd: opts.cwd, env: opts.env, windowsHide: true });
  let out = '';
  child.stdout.setEncoding('latin1');
  child.stderr.setEncoding('latin1');
  child.stdout.on('data', (d) => { out += d; });
  child.stderr.on('data', (d) => { out += d; });
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    spawnSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore' });
  }, opts.timeoutMs);
  try {
    const { status, signal } = await new Promise((resolve) => child.on('close', (code, sig) => resolve({ status: code, signal: sig })));
    return { status, signal, out, timedOut };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Execute the SHIPPED run-windows.ps1 -Production in a disposable fake repo root
 * with an empty configuration, and keep the result.
 *
 * The copy is byte-identical (copyFileSync) and the only thing that differs is
 * where it runs, plus three tools it cannot really call.
 *
 * Containment AND observation. npm / npx / go are shadowed by PowerShell
 * FUNCTIONS in a wrapper that then invokes the shipped script unmodified — a
 * function beats any external command regardless of PATH order, so the launcher
 * cannot install a dependency, run a build or download a toolchain here, and it
 * cannot touch prisma\dev.db (that only exists under the real repo root). Each
 * shadow RECORDS that it ran: without that record "the gate runs before the
 * install" would be unfailable, because a no-op stub creates nothing to look
 * at. `cmd` is additionally stubbed on PATH, because Start-Process resolves it
 * with the Windows search rather than PowerShell command resolution.
 */
async function productionLauncherRefusal() {
  if (!launcherPromise) launcherPromise = runProductionLauncher();
  return launcherPromise;
}

async function runProductionLauncher() {
  const exe = findPowerShell();
  assert.ok(exe, 'no PowerShell on PATH');
  const root = mkdtempSync(join(tmpdir(), 'vmr-doc-contract-'));
  const log = join(root, 'stub-tools-ran.log');
  const harness = join(root, 'harness.ps1');
  try {
    copyFileSync(join(repo, 'run-windows.ps1'), join(root, 'run-windows.ps1'));
    // The launcher dot-sources scripts\lib\vmr-console-env.ps1 near its top, so
    // that file travels with it. Without this the launcher aborts on a missing
    // path - and because this case asserts a NONZERO exit, it would still pass,
    // while proving nothing: the refusal under test is the production gate's,
    // not a CommandNotFoundException. A test that cannot fail for the right
    // reason is worse than no test, because it is reported as evidence.
    mkdirSync(join(root, 'scripts', 'lib'), { recursive: true });
    copyFileSync(
      join(repo, 'scripts', 'lib', 'vmr-console-env.ps1'),
      join(root, 'scripts', 'lib', 'vmr-console-env.ps1'),
    );
    copyFileSync(
      join(repo, 'scripts', 'lib', 'vmr-build-cache.ps1'),
      join(root, 'scripts', 'lib', 'vmr-build-cache.ps1'),
    );
    const stub = join(root, 'stubbin');
    mkdirSync(stub);
    for (const tool of ['npm', 'npx', 'go']) {
      writeFileSync(
        join(stub, `${tool}.cmd`),
        `@echo off\r\necho ${tool}>>"%VMR_DOC_CONTRACT_STUBLOG%"\r\nexit /b 0\r\n`,
      );
    }
    writeFileSync(join(stub, 'cmd.cmd'), '@echo off\r\nexit /b 0\r\n');
    const record = (tool) =>
      `function global:${tool} { Add-Content -LiteralPath $env:VMR_DOC_CONTRACT_STUBLOG -Value "${tool} $($args -join ' ')" }`;
    writeFileSync(
      harness,
      [
        record('npm'),
        record('npx'),
        record('go'),
        // The shipped script, unmodified. `exit N` inside an &-invoked script
        // sets $LASTEXITCODE, so the launcher's refusal exit code reaches us.
        "& (Join-Path $PSScriptRoot 'run-windows.ps1') -Production",
        'exit $LASTEXITCODE',
      ].join('\n'),
      'utf8',
    );
    const env = withEnv(process.env, {
      PATH: `${stub}${sep}${process.env.PATH ?? ''}`,
      VMR_DOC_CONTRACT_STUBLOG: log,
    });
    for (const key of MANAGED_SETTINGS) withEnvDelete(env, key);
    const run = await runPowerShellTree(exe, ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', harness], {
      cwd: root,
      env,
      timeoutMs: 90000,
    });
    const tree = walk(root, new Set(['stubbin', 'harness.ps1']));
    const toolsRan = existsSync(log) ? readFileSync(log, 'utf8').trim().split(/\r?\n/).filter(Boolean) : [];
    launcher = { root, run, tree, toolsRan };
    return launcher;
  } catch (err) {
    rmSync(root, { recursive: true, force: true });
    throw err;
  }
}

function withEnvDelete(env, key) {
  for (const k of Object.keys(env)) {
    if (k.toLowerCase() === key.toLowerCase()) delete env[k];
  }
  return env;
}

// The fake root is a scratch directory: it goes away with the run, whatever the
// result. Two tests share one launcher execution (the refusal, and the contract
// read off that refusal), so the cleanup is a hook rather than a tail path.
after(() => {
  if (launcher) rmSync(launcher.root, { recursive: true, force: true });
});

test(
  'run-windows.ps1 -Production refuses a misconfigured host',
  { skip: onWindows ? false : notWindows },
  async (t) => {
    const { run } = await productionLauncherRefusal();
    t.diagnostic(run.out.trim());

    assert.equal(
      run.status,
      1,
      `expected a nonzero exit from a refused production boot (got status=${run.status} signal=${run.signal} timedOut=${run.timedOut}). A launcher that exits 0 without a bootable configuration is a launcher that reports a refusal it did not perform.`,
    );
    assert.match(run.out, /REFUSING TO START/, 'the refusal banner was never printed');
  },
);

test(
  'the refusal happens before the launcher installs, builds or launches anything',
  { skip: onWindows ? false : notWindows },
  async (t) => {
    const { tree, toolsRan } = await productionLauncherRefusal();
    t.diagnostic(`tools the launcher ran: ${toolsRan.length === 0 ? '(none)' : toolsRan.join(', ')}`);
    t.diagnostic(`working directory afterwards: ${tree.join(', ')}`);

    // "before npm install, before any build, before launching any process" is
    // the claim. The witness is the stub log: npm / npx / go / cmd are no-ops
    // that record that they ran, so a launcher that walked past the gate leaves
    // a trace even though it created nothing.
    assert.deepEqual(
      toolsRan,
      [],
      `a refused production boot still ran ${[...new Set(toolsRan)].join(', ')} — the configuration gate does not run before the install/build`,
    );
    // Everything the HARNESS placed, and nothing else. The launcher dot-sources
    // scripts\lib\vmr-console-env.ps1, so the harness copies it in beside
    // run-windows.ps1; listing it here keeps the assertion about what the refused
    // boot CREATED rather than about what the harness provided.
    assert.deepEqual(
      tree,
      ['run-windows.ps1', 'scripts', 'scripts/lib', 'scripts/lib/vmr-build-cache.ps1', 'scripts/lib/vmr-console-env.ps1'],
      'a refused production boot touched something else in the working directory',
    );
  },
);

/**
 * The part of a document that states the -Production preconditions — and ONLY
 * that part. A whole-document `includes()` would be satisfied by a passing
 * mention in a comment or a changelog line, which is not what a reader follows;
 * the comparison has to be against the list the reader is actually given.
 */
function productionPreconditions(doc) {
  const lines = read(doc).split(/\r?\n/);
  if (doc === 'README.md') {
    const at = lines.findIndex((l) => /^#{1,4} .*boot modes/i.test(l));
    assert.notEqual(at, -1, 'README.md no longer has a "boot modes" section to state the -Production preconditions in');
    const rest = lines.slice(at + 1);
    const end = rest.findIndex((l) => /^#{1,4} /.test(l));
    return rest.slice(0, end < 0 ? rest.length : end).join('\n');
  }
  // AGENTS.md states them in one bullet under "## Run".
  const bullet = lines.find((l) => /^\s*-\s*\*\*`?-Production`?.*= real production/.test(l));
  assert.ok(bullet, 'AGENTS.md no longer states the -Production preconditions in one bullet under "## Run"');
  return bullet;
}

test(
  'the settings the launcher refuses without are the settings the docs tell you to set',
  { skip: onWindows ? false : notWindows },
  async (t) => {
    const { run } = await productionLauncherRefusal();
    // Read the contract off the REFUSAL the launcher itself printed, so this
    // cannot drift from the implementation: a precondition dropped from the
    // script drops out of this set and the doc comparison notices.
    const bullets = run.out.split(/\r?\n/).filter((l) => /^\s*\*\s+\S/.test(l));
    assert.ok(bullets.length > 0, 'the refusal printed no bullet list — nothing to derive a contract from');

    const settings = [
      ...new Set(
        bullets
          .map((l) => l.trim().replace(/^\*\s+/, '').match(/^([A-Z][A-Z0-9_]{2,})\b/)?.[1])
          .filter(Boolean),
      ),
    ];
    const trustFiles = [
      ...new Set(
        bullets
          .flatMap((l) => [...l.matchAll(/'([^']+)'/g)].map((m) => m[1]))
          .filter((v) => !v.includes('\\') && !v.includes('/') && /\.[A-Za-z0-9]+$/.test(v)),
      ),
    ];

    // POSITIVE CONTROL: an empty derivation would make every comparison below pass.
    assert.ok(settings.length >= 4, `derived only ${settings.length} setting(s) from the refusal: ${JSON.stringify(settings)}`);
    assert.ok(trustFiles.length >= 3, `derived only ${trustFiles.length} trust file(s): ${JSON.stringify(trustFiles)}`);
    t.diagnostic(`refused without: ${settings.join(', ')} / ${trustFiles.join(', ')}`);

    for (const doc of ['README.md', 'AGENTS.md']) {
      const section = productionPreconditions(doc);
      // POSITIVE CONTROL: the section must be the real thing, not an empty slice.
      assert.ok(section.includes('VMR_PUBLIC_URL'), `${doc}: the extracted -Production section does not mention VMR_PUBLIC_URL, so it is not the preconditions list`);
      const missing = [...settings, ...trustFiles].filter((name) => !section.includes(name));
      assert.deepEqual(
        missing,
        [],
        `${doc} does not name ${missing.join(', ')} in its -Production preconditions — the launcher refuses a production boot without them, so a reader following ${doc} cannot produce a bootable configuration`,
      );
    }
  },
);

test(
  'the launcher contract gate the docs name exists, runs, and proves the gate in both directions',
  { skip: onWindows ? false : notWindows },
  (t) => {
    const exe = findPowerShell();
    const r = ps(exe, ['-File', join(repo, 'scripts', 'check-run-windows-contract.ps1')], { timeout: 300000 });
    t.diagnostic(r.out.trim().split(/\r?\n/).slice(-6).join('\n'));
    assert.equal(r.status, 0, `scripts/check-run-windows-contract.ps1 exited ${r.status} — AGENTS.md says the launcher's gate logic is checked there`);
    assert.match(r.out, /CONTRACT_RESULT=PASS/, 'the gate did not report CONTRACT_RESULT=PASS');

    // POSITIVE CONTROL, both directions in one run: a script that refused
    // everything, or allowed everything, would still print CONTRACT_RESULT=PASS.
    // The gate is only evidence if it proves a refusal AND an allow.
    assert.match(r.out, /PASS {2}empty configuration is refused/, 'the gate no longer proves that an empty configuration is refused');
    assert.match(r.out, /PASS {2}complete https configuration is allowed/, 'the gate no longer proves that a complete configuration is allowed');
  },
);

// ---------------------------------------------------------------------------
// 7. Documented PowerShell flags are real parameters of the real scripts.
// ---------------------------------------------------------------------------

// (script, flag) pairs the documentation tells an operator to pass. This is a
// PIN on the documented interface: if a flag disappears from the script, or
// stops being documented, the entry has to be deleted consciously.
const DOCUMENTED_FLAGS = [
  ['run-windows.ps1', ['Production']],
  ['scripts/rebuild.ps1', ['Backend', 'Frontend', 'BuildOnly']],
  ['backend/scripts/backup-windows.ps1', ['WhatIf']],
  ['backend/scripts/restore-windows.ps1', ['BackupZip', 'DryRun', 'Force']],
  ['backend/e2e-test.ps1', ['InjectFailure', 'InjectUncounted', 'ContractToken']],
];

test(
  'every PowerShell flag the documentation tells an operator to pass is a declared parameter',
  { skip: onWindows ? false : notWindows },
  (t) => {
    const exe = findPowerShell();
    const docs = ['README.md', 'docs/install.md', 'AGENTS.md'].map(read).join('\n');
    const paramsOf = (script) => {
      const r = ps(exe, [
        '-Command',
        `$ErrorActionPreference='Stop'; (Get-Command -Name ${psQuote(join(repo, script))} -CommandType ExternalScript).Parameters.Keys -join ','`,
      ]);
      assert.equal(r.status, 0, `PowerShell could not read the parameters of ${script}: ${r.out.trim()}`);
      return new Set(r.out.split(',').map((s) => s.trim()).filter(Boolean));
    };

    for (const [script, flags] of DOCUMENTED_FLAGS) {
      assert.ok(existsSync(join(repo, script)), `${script} does not exist`);
      const declared = paramsOf(script);
      // POSITIVE CONTROL: a parser that answered with the whole universe would
      // make the containment check below meaningless. A flag that cannot exist
      // must be reported absent.
      assert.equal(declared.has('NoSuchDocumentedFlag'), false, `${script}: the parameter probe reported a parameter that does not exist`);
      assert.ok(declared.size > 0, `${script}: the parameter probe returned nothing`);
      for (const flag of flags) {
        assert.ok(declared.has(flag), `${script} no longer accepts -${flag}, which the documentation tells an operator to pass`);
        assert.ok(docs.includes(`-${flag}`), `${script} -${flag} is no longer mentioned in README.md, docs/install.md or AGENTS.md — delete the pin instead of keeping a claim no document makes`);
      }
      t.diagnostic(`${script}: ${flags.map((f) => `-${f}`).join(' ')} declared`);
    }
  },
);

function psQuote(s) {
  return `'${String(s).replace(/'/g, "''")}'`;
}

// ---------------------------------------------------------------------------
// 8. Every repository path the docs tell a reader to invoke exists.
// ---------------------------------------------------------------------------

const PATH_DOCS = ['README.md', 'docs/install.md'];

// Tokens that name a file in THIS repository. Command positions only — the
// first segment must be a real top-level directory of the checkout (or a known
// root file), so a container path (`/tls/vmr.crt`) or a URL is never collected.
// A `:` is NOT part of a path here: it is how these documents cite a symbol
// inside a file (`greenbone.ts:parseGreenboneXml`, `package.json:test:e2e`).
// Directory-relative references (`tsconfig.json`, `package.json`) are excluded:
// they name a file in whatever directory the reader is standing in, which is
// not a claim this gate can decide.
const REPO_PATH_RE = new RegExp(
  [
    String.raw`(^|[\s"'` + '`' + String.raw`(=,(\[])`,
    String.raw`((?:backend|frontend|docs|scripts|agent|lab|ansible|shared|\.github|tests)[\\/][^\s"'` + '`' + String.raw`,;):\]]+`,
    String.raw`|(?:vmrctl\.js|docker-compose\.yml|setup-onprem\.sh|run-windows\.(?:ps1|bat)|stop-windows\.(?:ps1|bat)|playwright\.config\.ts))`,
  ].join(''),
  'g',
);

// The documentation uses BOTH the repo root and `backend/` as a working
// directory (`npx tsx scripts/chain-check.ts` is a backend-relative path), so a
// documented path is real if it resolves from either. A path that resolves from
// neither is a broken reference, which is the defect this catches.
const PATH_ROOTS = ['', 'backend/', 'frontend/'];

// A path a reader is told to invoke must be a tracked source file. Anything the
// tooling GENERATES is not a documented path: it does not exist in a clean
// checkout and its absence proves nothing.
const GENERATED = /(^|\/)(dev\.db|test\.db|e2e\.db|node_modules|dist|dist-scripts|\.next|coverage|out|data|backups|tls|test-results|test-visual-out|pgdata|redisdata|miniodata)(\/|$)|\.(db|db-wal|db-shm|db-journal|log|png|jpg|jpeg|zip|exe|key|crt)$|(^|\/)\.env(\.local)?$/;

test('every repository path the docs tell a reader to invoke exists', (t) => {
  const missing = [];
  const checked = [];
  const seen = new Set();
  const skipped = [];
  for (const doc of PATH_DOCS) {
    for (const m of read(doc).matchAll(REPO_PATH_RE)) {
      const raw = m[2];
      if (/[{}*?]/.test(raw)) {
        skipped.push(`${doc}: ${raw} (glob or brace expansion — not a single path)`);
        continue;
      }
      const norm = raw.replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '');
      if (GENERATED.test(norm) || norm.includes('<')) {
        skipped.push(`${doc}: ${raw} (generated at install/build time)`);
        continue;
      }
      if (seen.has(norm)) continue;
      seen.add(norm);
      const root = PATH_ROOTS.find((r) => existsSync(join(repo, ...(r ? [r] : []).concat(norm.split('/')))));
      if (root === undefined) missing.push(`${doc}: ${raw}`);
      checked.push(`${root === '' ? '(root) ' : root}${norm}`);
    }
  }
  t.diagnostic(`checked ${checked.length} path(s): ${checked.join(', ')}`);
  for (const s of skipped) t.diagnostic(`skipped ${s}`);
  // POSITIVE CONTROL: an extractor that found nothing proves nothing.
  assert.ok(checked.length >= 15, `only ${checked.length} documented path(s) were checked — the extractor is not finding the documentation's paths any more`);
  assert.deepEqual(missing, [], `the documentation points at files that do not exist: ${missing.join('; ')}`);
});

// ---------------------------------------------------------------------------
// 9. The documented CLI: the commands are wired, not just printed.
// ---------------------------------------------------------------------------

const CLI_DOCS = ['README.md', 'AGENTS.md'];

/**
 * The subcommands the documentation tells a reader to run, read the way the
 * documentation writes them: a line is a set of `|`-separated alternatives
 * (`node vmrctl.js status | devices | findings --kev | audit 20 | users`), and
 * one line continues into the next with an arrow.
 */
function documentedCliCommands() {
  const found = new Set();
  for (const doc of CLI_DOCS) {
    for (const line of read(doc).split(/\r?\n/).map((l) => l.replace(/`/g, ''))) {
      const at = line.indexOf('vmrctl.js');
      if (at < 0) continue;
      for (const alternative of line.slice(at + 'vmrctl.js'.length).split(/[|→]/)) {
        const word = alternative.trim().split(/\s+/)[0] ?? '';
        if (/^[a-z][a-z-]*$/.test(word)) found.add(word);
      }
    }
  }
  return found;
}

// The arguments a command needs before it will reach dispatch. A command that
// validates its arguments first is still a wired command, but the probe has to
// get past the argument check to prove that.
const CLI_ARGS = {
  login: ['admin@vmr.local', 'Admin123!'],
  scan: ['probe-device'],
  remediate: ['probe-device', 'probe-finding'],
  approve: ['probe-task'],
  dispatch: ['probe-task'],
  cancel: ['probe-task', 'probe reason long enough'],
  audit: ['5'],
  'intel-import': ['probe-bundle.json'],
};

// What a DISPATCHED command looks like: it got past argument handling and died
// talking to the API. An unknown command prints the usage banner and exits 0
// with none of this in its output.
const DISPATCHED = /fetch failed|ECONNREFUSED|ENOTFOUND|✗/;

test('the vmrctl commands the documentation names are wired, not just printed in a usage banner', (t) => {
  const sandbox = mkdtempSync(join(tmpdir(), 'vmr-doc-contract-cli-'));
  // A closed loopback port (discard) plus a sandbox cwd and token file: the CLI
  // can only fail to reach a server, and can never write into the checkout.
  const env = withEnv(process.env, {
    VMR_API_URL: 'http://127.0.0.1:9/api/v1',
    VMR_TOKEN_FILE: join(sandbox, '.vmr-token'),
  });
  writeFileSync(join(sandbox, 'probe-bundle.json'), '{}');
  const runCli = (args) => {
    const r = spawnSync(process.execPath, [join(repo, 'vmrctl.js'), ...args], {
      cwd: sandbox,
      env,
      encoding: 'utf8',
      timeout: 60000,
    });
    return { status: r.status, out: `${r.stdout || ''}${r.stderr || ''}` };
  };
  try {
    const usage = runCli([]);
    assert.ok(/node vmrctl\.js \w+/.test(usage.out), 'vmrctl printed no usage banner');
    t.diagnostic(`usage exit=${usage.status}`);

    const documented = documentedCliCommands();
    // POSITIVE CONTROL: the extraction must find the documented commands, or the
    // containment check below runs on an empty set.
    assert.ok(documented.size >= 6, `only ${documented.size} documented vmrctl command(s) found: ${[...documented].join(', ')}`);
    t.diagnostic(`documented commands: ${[...documented].sort().join(', ')}`);

    for (const cmd of [...documented].sort()) {
      assert.match(usage.out, new RegExp(`node vmrctl\\.js ${cmd}\\b`), `vmrctl's own usage banner no longer lists the documented '${cmd}' command`);

      // A command that is only PRINTED is not a command. Drive it: a wired one
      // reaches dispatch and dies trying to reach the API, an unknown one prints
      // the banner and exits 0.
      const r = runCli([cmd, ...(CLI_ARGS[cmd] ?? [])]);
      assert.notEqual(r.status, 0, `vmrctl ${cmd} exited 0 against an unreachable API — it printed the usage banner instead of dispatching, so the documented command does not exist`);
      assert.match(r.out, DISPATCHED, `vmrctl ${cmd} did not attempt an API call: ${r.out.trim().slice(0, 200)}`);
    }

    // POSITIVE CONTROL for the check above: an unknown command must NOT look
    // like a dispatched one, or "exited nonzero" proves nothing.
    const unknown = runCli(['vmrctl-no-such-command']);
    assert.equal(unknown.status, 0, 'the unknown-command control did not exit 0 — the dispatch probe cannot be trusted');
    assert.doesNotMatch(unknown.out, DISPATCHED, 'the unknown-command control looked like a dispatched command');
  } finally {
    rmSync(sandbox, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 10-11. The CI workflows run the gates the documentation says they run.
// ---------------------------------------------------------------------------

function workflow(name) {
  return yaml.load(read(join('.github', 'workflows', name)));
}

const runSteps = (job) => (job?.steps ?? []).map((s) => String(s.run ?? ''));

test('the CI workflow runs every contract suite AGENTS.md says runs there, with the guards it claims', (t) => {
  const ci = workflow('ci.yml');
  const job = ci?.jobs?.['e2e-contract'];
  assert.ok(job, 'ci.yml has no e2e-contract job — AGENTS.md documents the PowerShell contract suites in it');
  assert.equal(job['runs-on'], 'windows-latest', 'the e2e-contract job no longer runs on windows-latest');

  const steps = runSteps(job);
  assert.ok(steps.length >= 5, `the e2e-contract job has ${steps.length} step(s); the documented suites cannot all be there`);
  const all = steps.join('\n');

  for (const suite of [
    'backend\\e2e-test.contract.test.ps1',
    'backend\\scripts\\backup-restore.contract.test.ps1',
    'scripts\\build-agents.contract.test.ps1',
    'scripts\\sync-trivy.contract.test.ps1',
    'scripts\\windows-lifecycle.contract.test.ps1',
  ]) {
    const step = steps.find((s) => s.includes(suite));
    assert.ok(step, `${suite} is not run by any step of the e2e-contract job — AGENTS.md says it runs in CI`);
    // A Pester suite that discovers no tests, or skips itself, reports success
    // while proving nothing. AGENTS.md says every one of those steps guards both.
    assert.match(step, /TotalCount -eq 0|TotalCount -gt 0/, `${suite}: the step no longer fails when Pester discovers no tests`);
    assert.match(step, /SkippedCount -gt 0|Skipped -eq 0/, `${suite}: the step no longer fails when the suite skips itself`);
  }
  assert.match(all, /RequiredVersion 4\.10\.1/, 'Pester is no longer pinned to 4.10.1 — AGENTS.md says the suites are written against it');

  // The lifecycle suite needs :3000/:3001 exclusively, so AGENTS.md requires it
  // to be last. This is an ORDER claim, which is exactly what a text search for
  // the file name cannot check.
  const lastStep = steps[steps.length - 1];
  assert.match(lastStep, /windows-lifecycle\.contract\.test\.ps1/, 'the Windows lifecycle suite is no longer the last step of its job, so it no longer runs exclusively');
  t.diagnostic(`e2e-contract: ${steps.length} steps, last = ${lastStep.split('\n')[0].trim()}`);
});

test('the deployment workflow still runs every gate it advertises', (t) => {
  const wf = workflow('deployment-contract.yml');
  const steps = Object.values(wf?.jobs ?? {}).flatMap((j) => runSteps(j));
  assert.ok(steps.length >= 2, `the deployment-contract workflow runs ${steps.length} step(s)`);
  // FIVE of these, not two. The list used to hold only the two gates the workflow was written
  // for, which is precisely how `compose-exposure.test.mjs` (13 assertions that no port is
  // off-host reachable and no data service ships a default credential),
  // `compose-bootstrap.contract.test.mjs` and `setup-onprem-idempotency.test.sh` sat in the
  // repository executed by NOTHING: this check, whose whole job is keeping the workflows
  // honest, enumerated the two it knew about and was silent about the rest. A gate that is
  // not enumerated is not gated, so the list IS the assertion and growing it is deliberate.
  for (const gate of [
    'production-deployment-contract.test.mjs',
    'tls-deployment-smoke.ps1',
    'compose-exposure.test.mjs',
    'compose-bootstrap.contract.test.mjs',
    'setup-onprem-idempotency.test.sh',
  ]) {
    const step = steps.find((s) => s.includes(gate));
    assert.ok(step, `${gate} is not run by any step of the deployment contract workflow`);
    assert.ok(existsSync(join(repo, 'scripts', gate)), `scripts/${gate} does not exist but a CI step runs it`);
  }
  // The converse, which is the direction that actually bites: a step naming a script that is
  // not there is a gate that CANNOT run, and on a green dashboard it looks identical to a pass.
  const named = [...steps.join('\n').matchAll(/scripts\/([\w.-]+)/g)].map((m) => m[1]);
  for (const s of new Set(named)) {
    assert.ok(existsSync(join(repo, 'scripts', s)), `a CI step names scripts/${s}, which does not exist`);
  }
  t.diagnostic(`deployment-contract: ${steps.length} run step(s), ${named.length} script reference(s)`);
});

// ---------------------------------------------------------------------------
// 12. Decision records point at tests that exist (AGENTS.md, docs/decisions).
// ---------------------------------------------------------------------------

test('every decision record points at code and at a test that exist', (t) => {
  const dir = join(repo, 'docs', 'decisions');
  const records = readdirSync(dir).filter((f) => f.endsWith('.md') && f !== 'README.md');
  // POSITIVE CONTROL: an empty directory must not make this pass.
  assert.ok(records.length >= 1, 'no decision record found — the extraction proved nothing');

  // A Pester contract suite IS an executable pin - the three existing Windows
  // suites in docs/decisions' own README are named this way - but it is a .ps1,
  // and the pattern below only recognised vitest/spec files, so a decision
  // pinned by one could not be recorded at all.
  //
  // GO TESTS ARE EXECUTABLE PINS TOO, and the omission was not cosmetic. Go spells
  // its test files `<name>_test.go` - an UNDERSCORE before "test" - where every
  // other convention here uses a dot, so the original alternation matched no Go
  // file at all. `agent/supervisor/redaction_contract_test.go` and
  // `rpm_dialect_contract_test.go` were therefore both unnameable as a pin, which
  // contradicts this repository's own rule that a cross-language agreement "can
  // only be caught in Go, because a vitest process cannot execute Go". A decision
  // whose only honest enforcement is a Go test - which is exactly what a decision
  // about a TypeScript/Go contract is - could not be written without lying about
  // where it is pinned.
  //
  // Widening an acceptance pattern is the dangerous direction, so the shape is kept
  // as narrow as the Go convention allows: `*_test.go` and nothing else. A
  // non-test Go file (`main.go`) and a Go file that merely mentions "test" are
  // still rejected, and every path is still additionally required to exist.
  const PIN = /(^|\/)[^/]*(\.(test|spec)\.[cm]?[jt]sx?|\.contract\.test\.ps1|_[a-z0-9]+_test\.go)$/;

  for (const file of records) {
    const text = readFileSync(join(dir, file), 'utf8');
    // docs/decisions/README.md item 3: the decision is ALSO held as data, so
    // tooling can read it without interpreting prose. These records are written
    // on Windows, so the fence is CRLF-terminated.
    const json = text.match(/```json[ \t]*\r?\n([\s\S]*?)\r?\n```/);
    assert.ok(json, `docs/decisions/${file} has no fenced json block — the required shape puts the decision AS DATA near the top`);
    assert.doesNotThrow(() => JSON.parse(json[1]), `docs/decisions/${file}: the json block is not parseable, so nothing can read the decision as data`);

    // Item 6: a pointer to the code that implements it AND to the test that
    // fails when the implementation drifts. A pointer at a renamed test is the
    // drift this whole directory exists to prevent. Read line-wise: these
    // records wrap their pointers onto an unindented continuation line, so a
    // regex over the raw text would run past the field into the json block.
    const lines = text.split(/\r?\n/);
    const fieldPaths = (field) => {
      const at = lines.findIndex((l) => l.startsWith(`${field}:`));
      assert.notEqual(at, -1, `docs/decisions/${file} has no "${field}:" pointer — docs/decisions/README.md requires one`);
      const taken = [lines[at]];
      for (let i = at + 1; i < lines.length; i++) {
        const l = lines[i].trim();
        if (l === '' || l.startsWith('#') || l.startsWith('```')) break;
        if (!/^`/.test(l) && !/,$/.test(lines[i - 1].trim())) break;
        taken.push(lines[i]);
      }
      return [...taken.join('\n').matchAll(/`([^`]+)`/g)].map((m) => m[1]);
    };

    for (const field of ['Implemented by', 'Pinned by']) {
      const paths = fieldPaths(field);
      assert.ok(paths.length > 0, `docs/decisions/${file}: "${field}:" names no path`);
      for (const p of paths) {
        assert.ok(existsSync(join(repo, ...p.split('/'))), `docs/decisions/${file} points "${field}" at ${p}, which does not exist`);
        if (field === 'Pinned by') {
          assert.ok(PIN.test(p), `docs/decisions/${file}: "${field}" names ${p}, which is not a test file — a decision with no executable pin is exactly the drift this directory exists to prevent`);
        }
      }
      t.diagnostic(`${file} ${field}: ${paths.join(', ')}`);
    }
  }
});

// ---------------------------------------------------------------------------
// 12b. The CONTAINER BUILD contract (OP-010, OP-011).
//
// Two production claims live in files nothing else in this repository executes:
//   * the images install the SAME dependency graph CI tested, and
//   * the images run on a runtime that graph actually supports.
// Both were false and nothing noticed. docker-compose.yml built from ./backend
// and ./frontend, whose contexts cannot see the root package-lock.json - the one
// lockfile this repository tracks - so both Dockerfiles ran a bare
// `npm install`, which EXITS 0 with no lockfile and floats to whatever the
// registry serves that day. And every image was `node:20-alpine` while a DIRECT
// dependency (undici 8.10.2) declares engines.node ">=22.19.0" and is imported
// at module load, so a Node 20 image could not load the backend at all.
//
// The floor below is DERIVED from package-lock.json, not typed here, so it cannot
// drift from the graph it describes. The lockfile form is EXECUTED, not asserted:
// `npm ci` and `npm install` are each run against a directory with no lockfile
// and their exit codes compared, which is the observable that separates them.
// ---------------------------------------------------------------------------

/** The service definitions compose actually declares, or {} when it is unreadable. */
function composeServices() {
  return yaml.load(read('docker-compose.yml'))?.services ?? {};
}

/**
 * Numeric three-part version compare.
 *
 * Written out rather than using `>` on the arrays: JS relational operators
 * coerce an array to a STRING, so `[22,19,0] > [8,6,0]` evaluates "22,19,0" >
 * "8,6,0", which is FALSE. That bug shipped in the first version of this check
 * and it silently derived a floor of 8.6.0 from a graph that demands 22.19.0 —
 * the check would have accepted a `node:8` image. The positive control below
 * would not have caught it, because it compared the same way.
 */
function vCmp(a, b) {
  for (let i = 0; i < 3; i += 1) {
    if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return 0;
}

/**
 * The LOWEST node version that satisfies an `engines.node` range, or null when
 * the range is not a shape this understands.
 *
 * null is NOT treated as "no floor" - an unparsed range is reported and fails the
 * caller. A silently skipped range is the absence defect: the check would
 * compute a floor from the packages it happened to understand and report the
 * result as if it covered the whole graph.
 */
function minSatisfying(range) {
  if (typeof range !== 'string' || range.trim() === '') return [0, 0, 0];
  const toTriple = (raw) => {
    const head = raw.trim().replace(/^v/, '').split('-')[0];
    return head
      .split('.')
      .map((part) => {
        const digits = part.replace(/[^0-9]/g, '');
        return digits === '' ? 0 : Number.parseInt(digits, 10);
      })
      .concat([0, 0])
      .slice(0, 3);
  };
  let best = null;
  for (const alternative of range.split('||')) {
    const tokens = alternative.trim().split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;
    let low = [0, 0, 0];
    for (const token of tokens) {
      const m = /^(\^|~|>=|<=|>|<|=)?\s*(.+)$/.exec(token);
      if (!m) return null; // e.g. a hyphen range or an exotic operator
      const candidate = toTriple(m[2]);
      // An `||` alternative needs ALL of its comparators satisfied, so that
      // alternative's floor is the HIGHEST of their lower bounds.
      if (vCmp(candidate, low) > 0) low = candidate;
    }
    if (best === null || vCmp(low, best) < 0) best = low;
  }
  return best;
}

test('every image builds from a context that CONTAINS the one tracked lockfile, and installs from it', (t) => {
  const services = composeServices();
  const built = Object.entries(services).filter(([, s]) => s && s.build);
  assert.ok(built.length >= 2, `only ${built.length} built service(s) parsed from docker-compose.yml - the extraction proved nothing`);

  /** Everything the context must be able to reach, resolved the way docker does. */
  const contextProblems = (ctxDir) => {
    const problems = [];
    if (!existsSync(ctxDir)) return [`build context ${ctxDir} does not exist`];
    if (!existsSync(join(ctxDir, 'package-lock.json'))) {
      problems.push('the context does not contain package-lock.json, so no image built from it can install the tracked graph');
    }
    for (const ws of ['backend', 'frontend', 'shared']) {
      if (!existsSync(join(ctxDir, ws, 'package.json'))) problems.push(`the context cannot see ${ws}/package.json`);
    }
    return problems;
  };

  for (const [name, svc] of built) {
    const ctx = String(svc.build.context ?? '.');
    // The Docker daemon resolves a relative context against the compose file's
    // directory, which is the repository root.
    const ctxDir = resolve(repo, ctx);
    assert.deepEqual(
      contextProblems(ctxDir),
      [],
      `${name} builds from context "${ctx}" (${ctxDir}). The one tracked lockfile is the root ` +
        `package-lock.json, so a context narrowed to a child directory cannot install the graph CI tested.`,
    );
    // It must be the ROOT lockfile, not some other file that happens to be there.
    assert.equal(
      join(ctxDir, 'package-lock.json'),
      join(repo, 'package-lock.json'),
      `${name} resolves a package-lock.json that is not the tracked root one`,
    );

    const dfPath = join(ctxDir, String(svc.build.dockerfile ?? 'Dockerfile'));
    assert.ok(existsSync(dfPath), `${name}: its dockerfile (${dfPath}) does not exist`);
    const dockerfile = readFileSync(dfPath, 'utf8');
    assert.match(
      dockerfile,
      /COPY\s+[^\n]*package-lock\.json/,
      `${name}: ${dfPath} never COPYs package-lock.json, so its dependency install is not lockfile-bound whatever it says`,
    );

    // Every dependency-install instruction must be the lockfile-bound form. This
    // is the one place a Dockerfile is inspected as text, and it is justified:
    // there is no runtime here to drive, and the claim being made is about the
    // recipe. The claim that the two forms really do differ is EXECUTED in the
    // test below rather than asserted from a manual.
    const installs = [...dockerfile.matchAll(/^\s*RUN\s+(.*)$/gm)]
      .map((m) => m[1])
      .filter((line) => /\bnpm\s+(ci|install)\b/.test(line));
    assert.ok(installs.length > 0, `${name}: ${dfPath} runs no npm dependency install at all`);
    for (const line of installs) {
      assert.doesNotMatch(
        line,
        /\bnpm\s+install\b/,
        `${name}: ${dfPath} installs with \`npm install\`, which exits 0 with NO lockfile and floats to ` +
          `whatever the registry serves that day. Use \`npm ci\`, which fails closed without one.`,
      );
    }
    t.diagnostic(`${name}: context=${ctx} dockerfile=${svc.build.dockerfile ?? 'Dockerfile'} install=lockfile-bound`);
  }

  // POSITIVE CONTROL, IN THIS TEST. The context predicate above must REJECT the
  // shape these services used to have, or "the context contains the lockfile"
  // is a check that cannot fail. ./backend is a real directory in this checkout
  // that genuinely lacks the lockfile, so this is a live discrimination and not
  // a fabricated fixture.
  const childCtx = join(repo, 'backend');
  assert.ok(existsSync(childCtx), 'the positive control needs the real ./backend directory');
  assert.ok(
    contextProblems(childCtx).length > 0,
    `a ./backend build context PASSED the check - it does not contain package-lock.json, so the ` +
      `predicate cannot distinguish a lockfile-bound context from a floating one and the assertions above prove nothing`,
  );
});

test('`npm ci` is lockfile-bound and `npm install` is not - EXECUTED, not asserted from a manual', (t) => {
  // The claim the Dockerfile check rests on is an OBSERVABLE, so it is observed.
  // Two throwaway directories, each with a manifest and no lockfile, each
  // installed with one of the two forms. Neither touches this checkout.
  const probe = (installer) => {
    const dir = mkdtempSync(join(tmpdir(), 'vmr-doc-contract-lockprobe-'));
    try {
      writeFileSync(join(dir, 'package.json'), '{"name":"vmr-lock-probe","version":"1.0.0","private":true}\n');
      const r = spawnSync('npm', [installer, '--no-audit', '--no-fund', '--loglevel=error'], {
        cwd: dir,
        encoding: 'utf8',
        timeout: 120000,
        // On Windows `npm` is npm.cmd, which spawnSync cannot exec without a
        // shell; without this the probe reports status null (ENOENT) for BOTH
        // installers and the "npm ci fails closed" claim is proved by nothing.
        shell: process.platform === 'win32',
      });
      return { status: r.status, out: `${r.stdout || ''}${r.stderr || ''}` };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };

  const install = probe('install');
  const ci = probe('ci');
  t.diagnostic(`npm install (no lockfile) exit=${install.status}; npm ci (no lockfile) exit=${ci.status}`);
  assert.equal(ci.status !== 0, true, `\`npm ci\` exited 0 with no package-lock.json - if it had succeeded it ` +
    `would not be the lockfile-bound form, and the Dockerfile check above would be enforcing nothing. Output: ${ci.out.trim().slice(0, 300)}`);
  assert.equal(install.status, 0, `the \`npm install\` control did not exit 0 with no lockfile - the probe ` +
    `cannot demonstrate that the install form floats. Output: ${install.out.trim().slice(0, 300)}`);
});

// ---------------------------------------------------------------------------
// 12b-bis. Every path a Dockerfile COPYs must EXIST inside the build context
// that service declares (OP-010, the half nobody checked).
//
// OP-010 moved every image to `context: .` so it could see the one tracked
// lockfile, and its check proved exactly that: the context contains
// package-lock.json, the recipe COPYs a lockfile, and no instruction says
// `npm install`. It said NOTHING about the other nine COPY instructions - and the
// backend half was never updated for the move. `COPY prisma`, `COPY src`,
// `COPY tsconfig.json`, `COPY tsconfig.scripts.json`, `COPY certs` and
// `COPY docker-entrypoint.sh` were still ./backend-relative, so under a ROOT
// context they named paths that DO NOT EXIST and `docker compose build backend`
// died at the first of them with "file not found in build context".
//
// `COPY scripts` was the worse one, and the reason a check over the same file
// said nothing was wrong: the repository-root `scripts/` really does exist, so it
// RESOLVED, copied the operator PowerShell tooling into /app/scripts, and the
// build failed on the following line instead. A predicate that only asks "is this
// path there" would still have said yes.
//
// Nothing here needs a Docker daemon, which is the point: the campaign has none,
// the images are built on a developer's machine, and the assertion that a recipe
// is satisfiable by its context is decidable from two real files on disk.
// ---------------------------------------------------------------------------

/** The source arguments of every COPY instruction, in file order. */
function copySources(dockerfile) {
  const sources = [];
  for (const m of dockerfile.matchAll(/^[ \t]*COPY[ \t]+(.*)$/gm)) {
    let words = m[1].trim().split(/\s+/).filter(Boolean);
    // The JSON-array form: COPY ["a", "b", "dest"]
    if (words[0]?.startsWith('[')) {
      try {
        words = JSON.parse(words.join(' '));
      } catch {
        return null;
      }
    }
    words = words.filter((w) => !w.startsWith('--'));
    if (words.length === 0) return null;
    // The LAST token is the destination; everything before it is a source.
    sources.push(...(words.length === 1 ? words : words.slice(0, -1)));
  }
  return sources;
}

test('every path a Dockerfile COPYs is reachable from the context that service declares', (t) => {
  const services = composeServices();
  const built = Object.entries(services).filter(([, s]) => s && s.build);
  assert.ok(built.length >= 2, `only ${built.length} built service(s) parsed from docker-compose.yml - the extraction proved nothing`);

  const unreached = [];
  let checked = 0;
  for (const [name, svc] of built) {
    const ctxDir = resolve(repo, String(svc.build.context ?? '.'));
    const dfPath = join(ctxDir, String(svc.build.dockerfile ?? 'Dockerfile'));
    assert.ok(existsSync(dfPath), `${name}: its dockerfile (${dfPath}) does not exist`);
    const sources = copySources(readFileSync(dfPath, 'utf8'));
    assert.ok(sources, `${name}: ${dfPath} has a COPY instruction this check cannot parse`);
    assert.ok(sources.length >= 3, `${name}: only ${sources.length} COPY source(s) found in ${dfPath} - the extraction proved nothing`);
    for (const src of sources) {
      // docker resolves a COPY source against the BUILD CONTEXT, never against
      // WORKDIR. That distinction is the whole defect: a source can be a real
      // directory of the image recipe and still be unreachable.
      const abs = resolve(ctxDir, src);
      checked += 1;
      if (!existsSync(abs)) {
        unreached.push(`${name}: ${dfPath} COPYs "${src}", which does not exist under its declared context ${String(svc.build.context)} (resolved ${abs})`);
      }
    }
    t.diagnostic(`${name}: ${sources.length} COPY source(s) from context "${svc.build.context ?? '.'}"`);
  }
  assert.ok(checked >= 8, `only ${checked} COPY source(s) checked - the sweep proved nothing`);
  assert.deepEqual(
    unreached,
    [],
    `${unreached.length} COPY source(s) are unreachable from the declared build context. docker resolves COPY against the CONTEXT, not WORKDIR, so these fail the build with "file not found in build context" and the image never gets built:\n  ${unreached.join('\n  ')}`,
  );

  // POSITIVE CONTROL, IN THIS TEST, against a real directory in this checkout.
  // The backend recipe with a ./backend context is the shape OP-010 moved away
  // from, and ./backend genuinely cannot see `frontend/` or the root manifests,
  // so this is a live discrimination rather than a fabricated fixture. A
  // predicate that always returned [] would fail here.
  const childCtx = join(repo, 'backend');
  assert.ok(existsSync(childCtx), 'the positive control needs the real ./backend directory');
  const backendSources = copySources(readFileSync(join(childCtx, 'Dockerfile'), 'utf8'));
  const missedUnderChild = backendSources.filter((src) => !existsSync(resolve(childCtx, src)));
  assert.ok(
    missedUnderChild.length > 0,
    `the same predicate found every COPY source under ./backend (${JSON.stringify(backendSources)}). It cannot tell a reachable ` +
      `source from an unreachable one, so the assertion above is vacuous.`,
  );
  t.diagnostic(`positive control: ./backend context misses ${missedUnderChild.join(', ')}`);
});

// ---------------------------------------------------------------------------
// 12b-ter. The BUILD CONTEXT is filtered, and the filter is checked.
//
// Moving to a root context (OP-010) means the daemon receives the whole
// repository unless something says otherwise, and NOTHING said otherwise: there
// was no .dockerignore anywhere in this tree. Measured on a developer checkout,
// the unfiltered context carried a 4.74 GB node_modules that is a JUNCTION to a
// shared checkout, the entire .git history, every per-run test database, and -
// worst, silently - this deployment's own .env and tls/vmr.key.
//
// Two directions, because a filter that is too loose and a filter that is too
// greedy fail the same way (a broken build, or a secret in a layer) and a
// one-directional check catches only one of them:
//   * REQUIRED: the paths that must never reach the daemon must be excluded.
//   * FORBIDDEN: nothing a Dockerfile actually COPYs may be excluded, because
//     docker fails that COPY with "excluded by .dockerignore".
//
// HONEST SCOPE: the matcher below is a reimplementation of docker's
// .dockerignore semantics, so it is weaker evidence than the reachability check
// above, which needs no matcher. It is here because the consequence of being
// wrong is a private key in an image layer. Its ability to FAIL is demonstrated
// live in this test, twice, against a `*` catch-all and against a
// node_modules-only file.
// ---------------------------------------------------------------------------

/** One .dockerignore pattern, as a matcher over context-relative path prefixes. */
function dockerignoreGlob(pattern) {
  let body = '';
  for (let i = 0; i < pattern.length; i += 1) {
    const c = pattern[i];
    if (c === '*') {
      if (pattern[i + 1] === '*') {
        if (pattern[i + 2] === '/') {
          body += '(?:.*/)?';
          i += 2;
        } else {
          body += '.*';
          i += 1;
        }
      } else body += '[^/]*';
    } else if (c === '?') body += '[^/]';
    else body += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  // A pattern containing `/` is anchored at the context root; one without a
  // separator matches at any depth (this is why a bare `.env` also swallows
  // frontend/.env, and why the shipped file re-includes that path explicitly).
  return pattern.includes('/') ? `^${body}$` : `^(?:.*/)?${body}$`;
}

/** Does this .dockerignore exclude `filePath` (context-relative, forward slashes)? */
function excludedBy(text, filePath) {
  const rules = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line === '' || line.startsWith('#')) continue;
    const negated = line.startsWith('!');
    let pattern = (negated ? line.slice(1) : line).replace(/^\/+/, '');
    const dirOnly = pattern.endsWith('/');
    if (dirOnly) pattern = pattern.replace(/\/+$/, '');
    if (pattern === '') continue;
    rules.push({ regex: new RegExp(dockerignoreGlob(pattern)), negated, dirOnly });
  }
  const segments = filePath.split('/').filter(Boolean);
  // Every path component is tested, because excluding a DIRECTORY excludes
  // everything under it, and the LAST matching rule wins so a `!` re-include
  // is honoured.
  let ignored = false;
  for (let i = 0; i < segments.length; i += 1) {
    const prefix = segments.slice(0, i + 1).join('/');
    const isDir = i < segments.length - 1;
    for (const rule of rules) {
      if (rule.dirOnly && !isDir) continue;
      if (rule.regex.test(prefix)) ignored = !rule.negated;
    }
  }
  return ignored;
}

// What must never reach the daemon. Each one is a real cost, not a style rule.
const MUST_NOT_REACH_DAEMON = [
  ['node_modules/react', 'the 4.74 GB dependency tree, and on a dev box a JUNCTION to a shared checkout'],
  ['backend/node_modules/express', 'the same, per workspace'],
  ['.git/config', 'the entire repository history'],
  ['.worktrees/w3-ops/package.json', 'a nested checkout - the same recursion that made a root vitest unrunnable'],
  ['backend/prisma/dev.db', 'the live development database'],
  ['backend/prisma/test.db', 'a throwaway test database'],
  ['backend/prisma/dev.db-wal', 'a SQLite sidecar'],
  ['backend/data/pki/ca.key', 'the CA PRIVATE KEY the trust material is derived from'],
  ['backend/backups/vmr-backup-1.zip', 'a backup archive, and therefore a database'],
  ['tls/vmr.key', "the deployment's TLS PRIVATE KEY, provisioned by setup-onprem.sh"],
  ['.env', 'every generated credential for this deployment'],
  ['backend/.env', 'the same, second copy'],
  ['backend/dist/main.js', 'compiled output the image builds itself'],
  ['frontend/.next/BUILD_ID', 'a previous console build'],
  ['agent/dist/vmr-agent-linux-amd64', 'prebuilt agent binaries the image must not inherit'],
  ['coverage/lcov.info', 'a coverage report'],
];

test('the build context is filtered, and the filter excludes the secrets without breaking a COPY', (t) => {
  const file = join(repo, '.dockerignore');
  assert.ok(
    existsSync(file),
    'there is no .dockerignore at the repository root. Both images build with `context: .` ' +
      '(OP-010), so with no filter the daemon receives the whole repository - measured at 4.74 GB of ' +
      'node_modules on a developer checkout, plus .git, every test database, and this deployment\'s own ' +
      '.env and tls/vmr.key. Nothing reports it; the build is merely slow and the secret is in a layer.',
  );
  const raw = readFileSync(file);
  assert.equal(
    raw[0] === 0xef && raw[1] === 0xbb && raw[2] === 0xbf,
    false,
    '.dockerignore carries a UTF-8 BOM, which docker treats as part of the first pattern',
  );
  const text = raw.toString('utf8');
  assert.ok(text.includes('\n'), '.dockerignore has no newlines - it cannot be excluding anything');

  // POSITIVE CONTROL FIRST: the matcher must discriminate. A `*` catch-all must
  // be reported as excluding a build input, because otherwise the FORBIDDEN loop
  // below would be satisfied by a matcher that excludes nothing at all.
  assert.equal(
    excludedBy('*\n', 'package-lock.json'),
    true,
    'the matcher did not treat `*` as excluding package-lock.json, so it cannot detect an over-greedy filter',
  );
  assert.equal(
    excludedBy('node_modules\n', 'backend/src/main.ts'),
    false,
    'the matcher excluded a source file it was not told to exclude, so every FORBIDDEN assertion below is unreliable',
  );

  // Direction 1: REQUIRED exclusions.
  const leaked = MUST_NOT_REACH_DAEMON.filter(([p]) => !excludedBy(text, p)).map(([p, why]) => `${p} (${why})`);
  assert.deepEqual(
    leaked,
    [],
    `these paths are still inside the build context: ${leaked.join('; ')}. With \`context: .\` each one is ` +
      `sent to the docker daemon and baked into an image layer.`,
  );

  // Direction 2: FORBIDDEN exclusions - derived from the real Dockerfiles.
  const services = composeServices();
  const built = Object.entries(services).filter(([, s]) => s && s.build);
  const starved = [];
  let kept = 0;
  for (const [name, svc] of built) {
    const ctxDir = resolve(repo, String(svc.build.context ?? '.'));
    const sources = copySources(readFileSync(join(ctxDir, String(svc.build.dockerfile ?? 'Dockerfile')), 'utf8'));
    for (const src of sources) {
      const rel = String(svc.build.context ?? '.') === '.'
        ? src.replace(/\/+$/, '')
        : `${String(svc.build.context).replace(/\/+$/, '')}/${src.replace(/\/+$/, '')}`;
      kept += 1;
      if (excludedBy(text, rel)) {
        starved.push(`${name}: ${rel} is COPYed by the recipe but excluded by .dockerignore - the build fails with "excluded by .dockerignore"`);
      }
    }
  }
  assert.ok(kept >= 8, `only ${kept} COPY source(s) checked against the filter - the sweep proved nothing`);
  assert.deepEqual(starved, [], `${starved.length} build input(s) are excluded by .dockerignore:\n  ${starved.join('\n  ')}`);

  // The one build input that is NOT a COPY source and still must survive: the
  // console's build-time API base. This repository's previous per-workspace
  // .dockerignore said "keep .env (needed for NEXT_PUBLIC_API_URL at build)", and
  // a bare `.env` pattern would swallow it, because a pattern with no `/` matches
  // at any depth. Asserted directly so that rule cannot be tightened by accident.
  assert.equal(
    excludedBy(text, 'frontend/.env'),
    false,
    '.dockerignore excludes frontend/.env. A bare `.env` rule matches at ANY depth, so this needs an explicit ' +
      '`!frontend/.env` re-include - the file the previous per-workspace .dockerignore deliberately kept.',
  );

  for (const [p] of MUST_NOT_REACH_DAEMON) t.diagnostic(`excluded: ${p}`);
});

test('the declared Node floor and every image base tag cover the floor the lockfile demands', (t) => {
  const lock = JSON.parse(read('package-lock.json'));
  assert.ok(lock.packages && typeof lock.packages === 'object', 'package-lock.json has no packages map');

  // DERIVE the floor from the real graph rather than typing a number that can
  // drift. Reported, never silently skipped.
  let floor = [0, 0, 0];
  let driver = 'none';
  const unparsed = [];
  for (const [path, pkg] of Object.entries(lock.packages)) {
    const range = pkg?.engines?.node;
    if (!range) continue;
    const low = minSatisfying(range);
    if (low === null) {
      unparsed.push(`${path || '<root>'}@${pkg.version}: ${range}`);
      continue;
    }
    if (vCmp(low, floor) > 0) {
      floor = low;
      driver = `${path}@${pkg.version} (${range})`;
    }
  }
  // An unparsed range would mean the derived floor covers only the ranges this
  // parser happened to understand, and the verdict below would be reported as if
  // it covered the whole graph.
  assert.deepEqual(unparsed, [], `these engines.node ranges are not shapes the floor derivation understands, so ` +
    `the derived floor is not a floor for the whole graph: ${unparsed.join('; ')}`);
  t.diagnostic(`derived node floor ${floor.join('.')} — demanded by ${driver}`);

  // POSITIVE CONTROL: the derivation must actually bite. If it always returned
  // [0,0,0] every comparison below would pass for the wrong reason.
  assert.ok(
    floor[0] >= 22,
    `the derived floor is ${floor.join('.')} - a Node 20 claim cannot be checked by a derivation that never rises`,
  );
  assert.equal(
    vCmp(minSatisfying('>=20'), floor) < 0,
    true,
    'the comparator does not reject a Node 20 floor, so the acceptance checks below cannot fail',
  );
  assert.deepEqual(
    minSatisfying('>=22.19.0'),
    floor,
    'the comparator does not read the range the lockfile actually contains',
  );

  const declared = JSON.parse(read('package.json')).engines?.node;
  assert.ok(declared, 'the root package.json declares no engines.node');
  const declaredFloor = minSatisfying(declared);
  assert.ok(
    declaredFloor && vCmp(declaredFloor, floor) >= 0,
    `package.json engines.node is "${declared}" (floor ${declaredFloor?.join('.')}) but the locked graph needs ` +
      `${floor.join('.')} - the declared floor is below a dependency's own declared requirement.`,
  );
  t.diagnostic(`package.json engines.node = ${declared} (floor ${declaredFloor.join('.')})`);

  // Every image. A `node:` tag is parsed as a version, so `node:20-alpine` is
  // 20.0.0 and is rejected, and so is `node:22-alpine` (22.0.0 < 22.19.0) - the
  // floor has to be pinned to a minor, not gestured at with a major.
  const images = [];
  for (const df of ['backend/Dockerfile', 'frontend/Dockerfile']) {
    const text = read(df);
    for (const m of text.matchAll(/^\s*FROM\s+(\S+)/gm)) {
      const ref = m[1];
      const nodeTag = /^node:(.+)$/.exec(ref);
      if (!nodeTag) {
        images.push(`${df}: ${ref} (not a node: image - checked by nothing here)`);
        continue;
      }
      const tagFloor = minSatisfying(`>=${nodeTag[1]}`);
      assert.ok(
        tagFloor && vCmp(tagFloor, floor) >= 0,
        `${df} is FROM ${ref}, i.e. node ${tagFloor?.join('.')}, but the locked graph needs ${floor.join('.')} ` +
          `(undici@8.10.2 declares engines.node ">=22.19.0" and src/lib/msu-egress.ts imports it at module load).`,
      );
      images.push(`${df}: ${ref} -> node ${tagFloor.join('.')}`);
    }
  }
  // POSITIVE CONTROL: the extraction must have found the FROM lines, or the
  // loop above examined nothing.
  assert.ok(images.length >= 2, `only ${images.length} FROM line(s) parsed - no image was checked`);
  assert.equal(
    images.filter((i) => i.includes('-> node')).length,
    images.length,
    `at least one image is not a node: image and this check does not cover it: ${images.join('; ')}`,
  );
  for (const line of images) t.diagnostic(line);
});

// ---------------------------------------------------------------------------
// 12c. The .bat is a SHIM, and its verdict survives the hop (OP-017).
//
// The specific drift this catches is not hypothetical in this repository: a
// duplicated `stop-windows` in a .bat was a real drift bug here, and the
// original run-windows.bat was a SECOND, independent copy of the launcher that
// printed "Starting VMR in PRODUCTION mode" while never setting NODE_ENV — two
// copies, two security postures. It is now a shim that forwards to
// run-windows.ps1.
//
// Nothing executed the shim, so nothing could tell whether the forwarding still
// holds. The shim's job is exactly one thing — carry the launcher's verdict to
// whoever double-clicked it — and that is EXECUTED here against a stub launcher
// with a known exit code, in a disposable fake root. A reintroduced second
// implementation, a dropped `%ERRORLEVEL%`, or a success banner printed
// unconditionally all fail this.
// ---------------------------------------------------------------------------
test('run-windows.bat forwards the launcher verdict instead of announcing its own', { skip: onWindows ? false : notWindows }, (t) => {
  const sandbox = mkdtempSync(join(tmpdir(), 'vmr-doc-contract-bat-'));
  // Drive the shim against a launcher with a KNOWN verdict. The real
  // run-windows.ps1 is deliberately not used: this is about whether the verdict
  // survives the hop, and the real launcher's verdict is covered by the tests
  // above. Nothing in this sandbox can install, build or start anything.
  const runShim = (launcherExit, extraArgs = []) => {
    const dir = mkdtempSync(join(tmpdir(), 'vmr-doc-contract-batrun-'));
    try {
      copyFileSync(join(repo, 'run-windows.bat'), join(dir, 'run-windows.bat'));
      writeFileSync(
        join(dir, 'run-windows.ps1'),
        [
          'Write-Host "STUB-LAUNCHER-BEGAN"',
          `exit ${launcherExit}`,
          '',
        ].join('\r\n'),
      );
      const r = spawnSync('cmd.exe', ['/c', join(dir, 'run-windows.bat'), ...extraArgs], {
        cwd: dir,
        encoding: 'latin1',
        timeout: 120000,
        // The shim's `pause` is interactive-only and would hang the suite; it
        // already honours this, and honouring it is part of what is under test.
        env: { ...process.env, VMR_NONINTERACTIVE: '1' },
      });
      return { status: r.status, out: `${r.stdout || ''}${r.stderr || ''}` };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };

  try {
    // POSITIVE CONTROL FIRST: prove the stub launcher is really being executed.
    // If the shim did not reach it, every assertion below would pass for the
    // wrong reason.
    const ok = runShim(0);
    assert.match(ok.out, /STUB-LAUNCHER-BEGAN/, `the shim did not execute run-windows.ps1:\n${ok.out.trim().slice(0, 400)}`);
    assert.equal(ok.status, 0, `the shim did not return the launcher's exit 0 (got ${ok.status}):\n${ok.out.trim().slice(0, 400)}`);
    assert.doesNotMatch(ok.out, /DID NOT START/i, 'a successful run printed the failure banner');

    const failed = runShim(1);
    assert.match(failed.out, /STUB-LAUNCHER-BEGAN/, 'the failing run never reached the launcher either');
    assert.equal(
      failed.status,
      1,
      `the shim returned ${failed.status} when the launcher returned 1. This is the exact drift: a ` +
        `launcher that refuses to start - or comes up without passing its readiness gate - was reported ` +
        `as a successful start to whoever double-clicked the .bat.\n${failed.out.trim().slice(0, 400)}`,
    );
    assert.match(
      failed.out,
      /DID NOT START/i,
      `the shim exited nonzero but printed no failure banner, so a double-clicked window still shows ` +
        `nothing actionable:\n${failed.out.trim().slice(0, 400)}`,
    );
    assert.doesNotMatch(
      failed.out,
      /VMR is up/i,
      'the shim announced a running stack while the launcher had failed',
    );
    t.diagnostic(`shim exit 0 -> ${ok.status}, shim exit 1 -> ${failed.status}`);
  } finally {
    rmSync(sandbox, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 12d. The toolchain contract is CHECKED, not just restated (OP-021).
//
// OP-021's root cause is that several operational documents were updated
// independently and no check compares any of them to the manifests. This closes
// it for the three documents that state a toolchain FLOOR: run-windows.ps1, the
// one file the operator reads before installing anything; AGENTS.md, which every
// contributor and every agent reads first; and docs/install.md, which is the
// prerequisites section an on-prem operator installs from.
//
// SCOPE IS STATED, because a silently narrow check is worse than none. A
// version FLOOR is what is checked here, and a floor is what a reader acts on:
// install this runtime or the agent will not compile and the backend will not
// load. Prose that merely mentions a version - "the seed prints this", "this
// route returns that" - gets no gate here, because the honest gate for it would
// be a substring search, and a substring search on prose passes for the wrong
// reason. Those claims are reported in the row instead.
//
// The comparison is DERIVED (package-lock.json for Node, go.mod for Go) and a
// stated floor below the manifests fails, naming the consequence. A stated floor
// ABOVE them is allowed: that is a conservative choice, not a defect.
// ---------------------------------------------------------------------------

/** The floor the two manifests actually impose, derived - never typed here. */
function toolchainFloors() {
  const goFloor = /^go\s+(\d+)\.(\d+)/m.exec(read('agent/supervisor/go.mod'));
  assert.ok(goFloor, 'agent/supervisor/go.mod declares no `go` directive, so there is no Go floor to check the prose against');
  const go = [Number(goFloor[1]), Number(goFloor[2]), 0];

  // Node: the same derivation the image check above uses, so the two cannot
  // disagree about what "the floor" is.
  const lock = JSON.parse(read('package-lock.json'));
  let node = [0, 0, 0];
  let driver = 'none';
  const unparsed = [];
  for (const [path, pkg] of Object.entries(lock.packages)) {
    const range = pkg?.engines?.node;
    if (!range) continue;
    const low = minSatisfying(range);
    if (low === null) unparsed.push(`${path || '<root>'}@${pkg.version}: ${range}`);
    else if (vCmp(low, node) > 0) {
      node = low;
      driver = `${path}@${pkg.version} (${range})`;
    }
  }
  assert.deepEqual(unparsed, [], `these engines.node ranges are not shapes the floor derivation understands, so the derived floor is not a floor for the whole graph: ${unparsed.join('; ')}`);
  assert.ok(node[0] >= 22, `the derived Node floor is ${node.join('.')} - a Node 20 claim cannot be checked by a derivation that never rises`);
  return { node, go, driver };
}

const BT = String.raw`[ \t` + '`' + String.raw`]*`;
// A version that CARRIES a floor marker: a comparator, or a trailing `+`. This is
// the only form accepted where a document is not self-declared as a floor list,
// and the distinction is load bearing. `run-windows.ps1`'s Requires line reads
//   Requires: Node 22.19+, Go 1.27+ (only if building agent; Go 1.20.14 at
//   C:\tools\go-1.20.14 for the Win7 legacy artifact)
// - "Go 1.20.14 at C:\tools\..." is the pinned LEGACY toolchain for a Windows 7
// artifact that must be old, and it is not this project's floor. An earlier
// version of this check collected it, plus a "a Node 20 host ... will fail to
// LOAD the backend" aside elsewhere in the same file, and failed on all three:
// a check that answers on prose it does not understand is a check that is wrong
// before it is right.
const MARKED_RE = new RegExp(
  String.raw`\b(Node|Go)\b${BT}(?:[>=≥]+${BT})?v?(\d+)(?:\.(\d+))?(?:\.(\d+))?` + String.raw`(?:\+|${BT}[>=≥]+)`,
  'gi',
);
// A bare `Go 1.27` IS a floor inside a slot the document itself labels as a list
// of floors (a stack map, a "Version floors:" line, a prerequisites section). A
// major-only claim reads as x.0.0, which is how it reads to npm and to the
// operator: 20.x contains versions below 22.19.
const BARE_RE = new RegExp(
  String.raw`\b(Node|Go)\b${BT}(?:[>=≥]+${BT})?v?(\d+)(?:\.(\d+))?(?:\.(\d+))?`,
  'gi',
);

function claimsIn(text, marked) {
  const out = [];
  for (const m of text.matchAll(marked ? MARKED_RE : BARE_RE)) {
    out.push({
      tool: m[1].toLowerCase(),
      at: [Number(m[2]), m[3] === undefined ? 0 : Number(m[3]), m[4] === undefined ? 0 : Number(m[4])],
      text: m[0].trim(),
    });
  }
  return out;
}

/**
 * The places in each document where a reader is told what to install.
 *
 * A SLOT, not the whole file, and that is the correction the first version of
 * this check needed: scanning a document for `Node`/`Go` and a number collects
 * diagnostic prose and pinned legacy toolchains along with the floors. Each slot
 * is located by structure, and a slot that has DISAPPEARED fails the check by
 * name - which is itself the drift signal, because a document that no longer
 * says what to install is a document with no floor.
 */
function toolchainSlots() {
  const slots = [];
  const push = (doc, label, text, marked) => {
    assert.ok(text && text.trim(), `${doc} has no ${label} any more, so its toolchain floor can no longer be checked`);
    slots.push({ doc, label, text: text.trim(), marked });
  };

  const requires = /^#\s*Requires:\s*(.+)$/m.exec(read('run-windows.ps1'));
  push('run-windows.ps1', '`Requires:` toolchain line', requires?.[1], true);

  const agentsLines = read('AGENTS.md').split(/\r?\n/);
  const agentBullet = agentsLines.find((l) => /^\s*-\s*`agent\/supervisor\/`/.test(l));
  push('AGENTS.md', '`agent/supervisor/` stack-map bullet', agentBullet, false);
  const wsBullet = agentsLines.find((l) => /^\s*-\s*Root `package\.json` workspaces/.test(l));
  push('AGENTS.md', '`package.json` workspaces stack-map bullet', wsBullet, false);

  const install = read('docs/install.md').split(/\r?\n/);
  const floorsLine = install.find((l) => /^>.*\bVersion floors:/.test(l));
  push('docs/install.md', '"Version floors:" line', floorsLine, false);
  const headingAt = install.findIndex((l) => /^#{1,4}\s/.test(l) && /version floors/i.test(l));
  assert.ok(headingAt >= 0, 'docs/install.md no longer has a prerequisites heading that declares version floors');
  const prereqBullet = install.slice(headingAt + 1).find((l) => /^\s*-\s+\*\*Node/.test(l));
  push('docs/install.md', 'prerequisites bullet under its version-floors heading', prereqBullet, false);

  return slots;
}

function slotClaims(slots) {
  return slots.flatMap((s) => claimsIn(s.text, s.marked).map((c) => ({ ...c, doc: s.doc, label: s.label })));
}

const TOOLCHAIN_DOCS = ['run-windows.ps1', 'AGENTS.md', 'docs/install.md'];

test('the toolchain floor every document states is the one the manifests require', (t) => {
  const floors = toolchainFloors();
  const node = `${floors.node[0]}.${floors.node[1]}`;
  const go = `${floors.go[0]}.${floors.go[1]}`;
  t.diagnostic(`manifests: node ${node} (demanded by ${floors.driver}), go ${go}`);

  const slots = toolchainSlots();
  const claims = slotClaims(slots);
  for (const s of slots) {
    const mine = claims.filter((c) => c.label === s.label);
    assert.ok(mine.length > 0, `${s.doc}: ${s.label} states no toolchain version at all - the floor was removed, not corrected`);
    t.diagnostic(`${s.doc} / ${s.label}: ${mine.map((c) => `${c.tool} ${c.at.join('.')}`).join(', ')}`);
  }

  // POSITIVE CONTROL: every document must state BOTH floors across its slots.
  // A document that stops naming the agent toolchain tells nobody Go exists.
  for (const doc of TOOLCHAIN_DOCS) {
    const tools = new Set(claims.filter((c) => c.doc === doc).map((c) => c.tool));
    for (const required of ['node', 'go']) {
      assert.ok(tools.has(required), `${doc} no longer states a ${required} floor (it states: ${[...tools].join(', ') || 'none'})`);
    }
  }

  // POSITIVE CONTROL on the comparator itself: it must reject below-floor claims.
  assert.equal(vCmp([20, 0, 0], floors.node) < 0, true, 'the comparator does not reject a Node 20 floor, so the Node assertion below cannot fail');
  assert.equal(vCmp([1, 25, 0], floors.go) < 0, true, 'the comparator does not reject a Go 1.25 claim, so the Go assertion below cannot fail');

  const stale = claims
    .filter((c) => (c.tool === 'node' ? vCmp(c.at, floors.node) : vCmp(c.at, floors.go)) < 0)
    .map((c) => `${c.doc} (${c.label}): "${c.text}"`);
  assert.deepEqual(
    stale,
    [],
    `${stale.length} slot(s) state a toolchain floor BELOW the manifests: ${stale.join('; ')}. An operator who follows ` +
      `the documentation verbatim installs a runtime that cannot load the backend (undici@8.10.2 declares ` +
      `engines.node ">=${node}" and backend/src/lib/msu-egress.ts imports it at module load) or a Go toolchain ` +
      `that cannot build the agent (go.mod declares \`go ${go}\`).`,
  );
});

test('the toolchain-floor check REJECTS a slot aged below the manifests', (t) => {
  // A predicate that only ever runs over the CURRENT text cannot be shown to
  // fail. This ages every claim the extractor actually found and requires the
  // same comparison to report the drift, so the check above is evidence about a
  // predicate rather than a snapshot of prose that happens to be true.
  const floors = toolchainFloors();
  const claims = slotClaims(toolchainSlots());
  const aged = claims.map((c) => ({
    ...c,
    aged: [c.at[0] - 3, c.at[1], c.at[2]],
    floor: c.tool === 'node' ? floors.node : floors.go,
  }));
  const detected = aged.filter((c) => vCmp(c.aged, c.floor) < 0);

  // At least one per document. NOT "every claim": a document is allowed to state
  // a floor ABOVE the manifests (that is a conservative choice, and the check
  // above permits it), and ageing such a claim by three majors need not land
  // below the floor - so demanding equality would fail on a legitimate bump.
  for (const doc of TOOLCHAIN_DOCS) {
    assert.ok(
      detected.some((c) => c.doc === doc),
      `ageing every ${doc} claim by three majors produced nothing below its manifest floor, so this check ` +
        `cannot detect drift in that document`,
    );
  }
  for (const c of detected) t.diagnostic(`${c.doc} (${c.label}): "${c.text}" -> ${c.aged.join('.')} is below ${c.floor.join('.')}`);
});

// ---------------------------------------------------------------------------
// 13. The ledger's summary is DERIVED from its rows, never typed (BE-053).
// ---------------------------------------------------------------------------
// The ledger states its own rule at the top: the per-row Status column is
// authoritative and the summary table above it "has been wrong while the rows were
// right". This check makes that rule executable, because a rule nobody runs is a
// comment - the same defect class as a comment standing in for a control.
//
// It exists because the drift happened: after BE-053 was recorded, the prose read
// "111 open, 61 fixed" while the rows said 110 open, 62 fixed.
//
// THE PARSE IS BOUNDED DELIBERATELY. Nine ledger cells contain a literal `|` (a
// `||` in prose, or a `A||B` in an expression), so an unbounded split mis-slices
// those rows and can read a cell from the wrong column. Only the first five
// pipe-delimited fields are taken, and the Status cell is the fourth - which no
// amount of trailing `|` can shift. A naive `-split '|'` index would have made this
// check itself the next instance of the defect it exists to catch.
test('the findings ledger summary is derived from its per-row Status column', () => {
  const file = join(repo, 'docs', 'audits', '2026-09-24-production-readiness-findings.md');
  const text = readFileSync(file, 'utf8');

  // POSITIVE CONTROL: a regex that matched nothing would make every assertion
  // below vacuously true, so the extraction has to prove it found rows first.
  const rows = [];
  for (const line of text.split(/\r?\n/)) {
    const m = /^\|\s*`((?:FE|BE|WK|AG|OP)-\d{3})`\s*\|\s*(P[0-3])\s*\|\s*([^|]*?)\s*\|\s*([^|]*?)\s*\|/.exec(line);
    if (m) rows.push({ id: m[1], sev: m[2], area: m[3], status: m[4] });
  }
  assert.ok(rows.length >= 100, `only ${rows.length} canonical rows parsed - the extraction proved nothing`);
  // A CANONICAL row whose ID the extraction above cannot match is a row that exists in the file
  // and is invisible to every count, so the summary would be confidently wrong while the file
  // looks complete. Not hypothetical: a row filed as `AG-028b` parsed as NOTHING (the pattern is
  // `\d{3}`), and the derived totals came out one row short with no error raised anywhere - the
  // only reason it surfaced is that the prose count and the row count disagreed.
  //
  // SCOPE, because a first attempt at this check was itself wrong: it flagged 189 ids, and every
  // one was legitimate. This ledger has TWO further namespaces that are deliberately NOT canonical
  // and must never be counted as findings - `XX-Rnnn` (rejected candidates, e.g. `AG-R001` records
  // a bypass that was considered and REJECTED with its reasoning) and `XX-Cnnn` (candidates /
  // deferred, e.g. `FE-C001` is a candidate row that maps onto a real one). Counting rejected
  // candidates as open findings would be a different lie. So the check asks a narrower question:
  // of the ids that LOOK canonical - two letters, a hyphen, a digit - is any of them malformed?
  const numeric = [...text.matchAll(/^\|\s*`([A-Z]{2}-\d[^`]*)`\s*\|/gm)].map((m) => m[1]);
  const malformed = numeric.filter((id) => !/^(?:FE|BE|WK|AG|OP)-\d{3}$/.test(id));
  assert.equal(
    malformed.length,
    0,
    `these row ids look canonical but the summary's regex cannot parse them, so they are never ` +
    `counted: ${malformed.join(', ')}. Use the next free XX-NNN id (see the reservation table).`,
  );
  assert.ok(numeric.length >= 100, `only ${numeric.length} canonical-looking row ids found - the id check proved nothing`);

  // NO ROW MAY BE WIDER THAN THE HEADER. A markdown table row is delimited by `|`, so a LITERAL
  // `|` inside a cell SPLITS that cell into extra columns - and the row still parses, still shows
  // its id, severity, subsystem and status, and still counts correctly. Everything above in this
  // check reads cells 1-4, so a split row passes every one of them.
  //
  // This is not hypothetical. Writing a ledger cell that contained `cursor|ack|lastCommand` turned
  // an 11-cell row into a 13-cell one and left a 3-character column reading `ack` sitting in the
  // middle of the findings table, with this check reporting 14/14 over it. Five rows had already
  // been broken the same way by earlier sessions - their cells show fragments like `vault\`,
  // `pki\`, `CRL\` and `j?.number`, which are pieces of prose that used to be one cell.
  //
  // Rows with FEWER cells than the header are a different and legitimate shape (cross-reference
  // rows such as `| BE-002 | OP-C006 | Same finding |`), so only the over-wide direction is
  // forbidden. The known-broken ids are listed rather than tolerated silently, so removing one
  // from this list is a deliberate act and a new one cannot join them by accident.
  // ESCAPED PIPES ARE NOT DELIMITERS, and measuring width without accounting for that is a bug this
  // check SHIPPED with. Markdown reads `\|` as a literal pipe inside a cell; a naive `split('|')`
  // counts it as a column boundary. The first version of this guard used the naive split and
  // reported twelve broken rows - of which **seven were false positives**: FE-025, BE-035, OP-022,
  // BE-049, BE-042, BE-043 and FE-036 contain correctly escaped pipes, were never damaged, and a
  // repair driven by that measurement would have mangled seven healthy rows. Only five were really
  // split (BE-028, BE-047, BE-040, FE-041, WK-033) and all five are now repaired. The split below
  // therefore ignores a pipe preceded by a backslash, which is both correct and what makes a
  // repaired row measurable at all.
  //
  // The exception list is now EMPTY, and that is the intended end state rather than a loosened
  // check: every row the guard ever flagged has been fixed, so nothing is exempt. The list and its
  // self-pruning assertions are kept because a future split must be named somewhere, and a named
  // exemption is a decision while a missing guard is an accident. Adding an entry here fails the
  // suite until the prose says why; removing one fails until the row is repaired.
  const WIDTH_EXCEPTIONS = {};
  const splitCells = (line) => line.split(/(?<!\\)\|/);
  const headerWidth = splitCells(text.split(/\r?\n/).find((l) => /^\|\s*ID\s*\|/.test(l))).length;
  const overWide = [];
  for (const line of text.split(/\r?\n/)) {
    const m = /^\|\s*`((?:FE|BE|WK|AG|OP)-\d{3})`\s*\|/.exec(line);
    if (!m) continue;
    const width = splitCells(line).length;
    if (width > headerWidth && !(m[1] in WIDTH_EXCEPTIONS)) {
      overWide.push(`${m[1]} (${width} cells, header is ${headerWidth})`);
    }
  }
  assert.equal(
    overWide.length,
    0,
    `these rows are WIDER than the header, so a literal | in their prose split a cell into extra ` +
    `columns: ${overWide.join(', ')}. Escape it as \\| , or reword. Note that the summary checks ` +
    `above still pass on a split row, because they only read the first four cells.`,
  );
  // The exception list must not rot: an entry whose row is no longer over-wide has been repaired,
  // and leaving it would make the exemption permanent and invisible.
  for (const [id, why] of Object.entries(WIDTH_EXCEPTIONS)) {
    const line = text.split(/\r?\n/).find((l) => new RegExp(`^\\|\\s*\`${id}\`\\s*\\|`).test(l));
    assert.ok(line, `WIDTH_EXCEPTIONS lists ${id}, which is not a canonical row any more`);
    assert.ok(
      splitCells(line).length > headerWidth,
      `${id} is in WIDTH_EXCEPTIONS but is no longer over-wide (${splitCells(line).length} cells, ` +
      `header ${headerWidth}) - it has been repaired, so delete the entry. Why it was listed: ${why}`,
    );
  }

  // A duplicate id means one of the two rows is silently not counted, which would
  // make every total below wrong in a way no reader could see.
  const seen = new Map();
  for (const r of rows) {
    assert.ok(!seen.has(r.id), `duplicate canonical id ${r.id} - one of the two rows would be uncounted`);
    seen.set(r.id, r);
  }

// A row counts as FIXED only when it claims to be. The negative lookbehind is
// load-bearing, not decoration: `BE-036`'s status cell reads
// `**ratcheted, not fixed** (ratchet `.` shipped; 372 sites remain)`, and a bare
// `/fixed/` matches the substring INSIDE "not fixed" - so the row the ledger
// itself says is not fixed was counted as fixed, and the whole P1 line was
// derived from it. This check shipped that bug and a review pass caught it.
//
// The predicate must also accept the BARE `fixed` spelling (some cells are not
// bolded), so anchoring on `**fixed**` is not the fix - it would silently drop
// real rows instead, which is the same class of error pointing the other way.
//
// AND THE SECOND HALF OF THE SAME BUG, FOUND BY THE GATE ITSELF ON 2026-09-29.
// `(?<!not )fixed` is satisfied by "**partially fixed — 2 of the 3 named sites
// closed; the settings staging site is NOT closed**", so TWO rows that the
// ledger explicitly says are only partly done - BE-026 and WK-012 - were counted
// as CLOSED, and the prose total, the severity table, the queue table and the
// open-P1 list were all derived from that. This is the campaign's own dominant
// defect class living inside the gate written to catch it: a verdict read off a
// substring that does not mean what it appears to mean. A partial is not a fix, so
// ONE definition of "this row claims to be fixed", shared by every check that
// needs it. It used to exist as two independent literals, which is how the two
// halves of this gate came to disagree about the same row in the same run.
//
// THE LOOKBEHIND IS CASE-INSENSITIVE AND SPELLING-TOLERANT, and both are
// corrections rather than belt-and-braces.
//
// Case: it had no `i` flag, so a row whose prose contains the capitalised
// "NOT fixed by that lane" - a perfectly ordinary way to write "measured, and
// deliberately left alone" - matched `fixed` and was counted FIXED while its
// own first word read `**open**`. Measured on the tree as it stood: exactly
// one row, WK-038.
//
// Spelling: the lookbehind was the LITERAL string "partially ", so it fired on
// "partially fixed" and not on "partly fixed" - one word deciding whether a
// row counts as closed, in a gate whose whole purpose is to be right about that
// word. The `partly \*?\*?` alternative tolerates the `**` markdown emphasis
// between the two words, because emphasis is presentation and a presentation
// character must not decide a status.
//
// The lookbehind is deliberately NOT anchored to a word boundary, so an
// incidental "partly" earlier in a status cell also reads the row as open. That
// is the safe direction: a row wrongly counted as open is re-derived by a human,
// and a row wrongly counted as closed is not. Both shapes are pinned in
// backend/tests/ledger-derived-views.test.ts, which must declare this same
// predicate - a third copy of this rule is what the alignment removed.
//
// THE SHAPE IS THE CAMPAIGN'S OWN DEFECT: a verdict read off a substring that
// does not mean what it appears to mean, inside the gate written to catch
// precisely that. A capital letter is not a status, and neither is a synonym.
const SHARED_CLAIMS_FIXED = /(?<!not )(?<!partly \*?\*?)(?<!partially )fixed/i;
const CLAIMS_FIXED = SHARED_CLAIMS_FIXED;

  const fixed = rows.filter((r) => CLAIMS_FIXED.test(r.status)).length;
  const open = rows.length - fixed;

  // 1. The prose line. Its own wording is quoted so a reword cannot silently skip it.
  const prose = /Confirmed canonical rows: \*\*(\d+)\*\*\.\s*\*\*(\d+) open, (\d+) fixed\.\*\*/.exec(text);
  assert.ok(prose, 'no "Confirmed canonical rows: **N**. **X open, Y fixed.**" line to check');
  assert.equal(Number(prose[1]), rows.length, `prose claims ${prose[1]} rows; the rows contain ${rows.length}`);
  assert.equal(Number(prose[2]), open, `prose claims ${prose[2]} open; the rows contain ${open}`);
  assert.equal(Number(prose[3]), fixed, `prose claims ${prose[3]} fixed; the rows contain ${fixed}`);

  // 2. The summary table, per severity. Column order is Total | Fixed | Open | ...
  // THE HEADER IS ASSERTED, NOT ASSUMED, and that is a correction rather than
  // belt-and-braces. The table's `Open` and `Fixed` header cells were transposed
  // in all four severity rows while every NUMBER stayed correct - so this check,
  // which compares numbers against the rows, passed the whole time. A reader saw
  // "17 open P0s" where there is exactly 1. A numbers-only assertion is blind to
  // that by construction, and the defect it missed is the one a human reads first.
  const header = text.split(/\r?\n/).find((l) => /^\|\s*Severity\s*\|/.test(l));
  assert.ok(header, 'no "| Severity | Definition | Confirmed | ... " summary header to check');
  const headCells = header.split('|').map((c) => c.trim().toLowerCase());
  const idxConfirmed = headCells.indexOf('confirmed');
  const idxOpen = headCells.indexOf('open');
  const idxFixed = headCells.indexOf('fixed');
  assert.ok(idxConfirmed >= 0 && idxOpen >= 0 && idxFixed >= 0,
    `summary header must name Confirmed, Open and Fixed; got ${JSON.stringify(headCells.filter(Boolean))}`);
  assert.ok(idxConfirmed < idxOpen && idxOpen < idxFixed,
    `summary header columns are transposed: Confirmed@${idxConfirmed}, Open@${idxOpen}, Fixed@${idxFixed} - the numbers under a label are what a reader believes`);

  const want = { P0: 0, P1: 0, P2: 0, P3: 0 };
  for (const r of rows) want[r.sev] += 1;
  for (const [sev, total] of Object.entries(want)) {
    const line = text.split(/\r?\n/).find((l) => new RegExp(`^\\|\\s*${sev}\\s*\\|`).test(l));
    assert.ok(line, `no "${sev} | ..." summary row to check`);
    const cells = line.split('|').map((c) => c.trim());
    // Read each number BY THE HEADER'S OWN INDEX rather than by a hard-coded
    // position, so the check follows the labels it just verified.
    const numAt = (i) => {
      const v = cells[i];
      assert.ok(v !== undefined && /^\d+$/.test(v),
        `${sev}: the cell under the "${headCells[i]}" column is ${JSON.stringify(v)}, not a count`);
      return Number(v);
    };
    const actualFixed = rows.filter((r) => r.sev === sev && CLAIMS_FIXED.test(r.status)).length;
    assert.equal(numAt(idxConfirmed), total, `${sev}: summary says ${numAt(idxConfirmed)} confirmed, rows contain ${total}`);
    assert.equal(numAt(idxOpen), total - actualFixed, `${sev}: summary says ${numAt(idxOpen)} open, rows contain ${total - actualFixed}`);
    assert.equal(numAt(idxFixed), actualFixed, `${sev}: summary says ${numAt(idxFixed)} fixed, rows contain ${actualFixed}`);
  }

  // 14. The ledger's OTHER two derived views, which this file did NOT read until two
  //     campaign merges were already wrong because of it.
  //
  //     THE DEFECT THIS RECORDS. Check 13 above reads the prose total, the Severity
  //     Summary's three count columns, and (below) the reservation table. It does
  //     NOT read the **Remediation Queues** table or the **open-P1 id list**. Both
  //     are derived from the same rows and both were stale after a merge - and the
  //     contract was GREEN while they were wrong, because a gate that does not read
  //     a line cannot keep that line true. It happened twice in one campaign, and in
  //     both cases the only thing that caught it was a person reading by hand.
  //
  //     WHY IT KEPT HAPPENING. Six lanes each closed rows in the same ledger file,
  //     and every lane was told "do not touch the derived numbers, the lead
  //     re-derives once after merging". That instruction is correct - two lanes
  //     computing the same number from their own view of the rows is a conflict
  //     waiting to happen - but it means the DERIVE step is one human action with no
  //     gate, and a human action is exactly the thing that gets skipped under
  //     pressure. Making the rule executable is the difference.
  //
  //     The Remediation Queues table is the sharper of the two, because of what it
  //     also got WRONG: it declared FOUR columns (`Queue | Finding IDs | Count |
  //     Promotion rule`) over rows carrying FIVE values, so a reader saw the label
  //     "Promotion rule" sitting above a column of plain counts. Nothing in the
  //     suite noticed, for the same reason - nothing read it.
  test('the ledger\'s Remediation Queues table and open-P1 list are derived, not typed', () => {
    const file = join(repo, 'docs', 'audits', '2026-09-24-production-readiness-findings.md');
    const text = readFileSync(file, 'utf8');
    const lines = text.split(/\r?\n/);

    // THE SAME extraction and the SAME predicate as check 13, deliberately. A second
    // definition of "open" in the same file is a second answer for one question, which
    // is the exact failure mode the ledger's own width guard exists to stop.
    const rows = [];
    for (const line of lines) {
      const m = /^\|\s*`((?:FE|BE|WK|AG|OP)-\d{3})`\s*\|\s*(P[0-3])\s*\|\s*([^|]*?)\s*\|\s*([^|]*?)\s*\|/.exec(line);
      if (m) rows.push({ id: m[1], sev: m[2], status: m[4] });
    }
    // POSITIVE CONTROL, for the same reason as everywhere else in this file: an
    // extraction that matched nothing would make both assertions below vacuously true.
    assert.ok(rows.length >= 100, `only ${rows.length} rows parsed - this check proved nothing`);
    // Case-insensitive, and SHARED rather than restated: this predicate was a
    // second literal copy of the one check 13 declares, and when check 13's copy
    // was corrected to read "NOT fixed" as open this one was not, so the two
    // halves of the same gate disagreed about the same row on the same run -
    // check 13 counting it open while this check counted it fixed. A restated
    // regex is two answers to one question, and the campaign has been bitten by
    // a restated expression four times for exactly this reason.
    const CLAIMS_FIXED = SHARED_CLAIMS_FIXED;
    const isOpen = (r) => !CLAIMS_FIXED.test(r.status.trim());

    // ---- the Remediation Queues table, anchored on its OWN header text ----
    const hdrIdx = lines.findIndex((l) => /^\|\s*Queue\s*\|\s*Finding IDs/.test(l));
    assert.ok(hdrIdx >= 0, 'no "| Queue | Finding IDs | ..." Remediation Queues header to check');
    const hdr = lines[hdrIdx].split('|').map((c) => c.trim());
    // Named by label, not by position - a positional guess is how this table lost its
    // header names in the first place.
    for (const label of ['Queue', 'Finding IDs', 'Confirmed', 'Open', 'Fixed']) {
      assert.ok(hdr.indexOf(label) >= 0,
        `the Remediation Queues header must name a "${label}" column; got ${JSON.stringify(hdr.filter(Boolean))}`);
    }
    const iC = hdr.indexOf('Confirmed'), iO = hdr.indexOf('Open'), iF = hdr.indexOf('Fixed'), iIds = hdr.indexOf('Finding IDs');
    assert.ok(iC < iO && iO < iF,
      `Remediation Queues columns are transposed: Confirmed@${iC}, Open@${iO}, Fixed@${iF}`);

    const seenQueues = [];
    for (let i = hdrIdx + 1; i < lines.length; i++) {
      if (/^\|\s*-{2,}:?\s*\|/.test(lines[i])) continue;
      const m = /^\|\s*(P[0-3])\s*\|/.exec(lines[i]);
      if (!m) break;
      const sev = m[1];
      seenQueues.push(sev);
      const cells = lines[i].split('|').map((c) => c.trim());
      const want = rows.filter((r) => r.sev === sev);
      const wantFixed = want.filter((r) => CLAIMS_FIXED.test(r.status.trim())).length;
      const wantOpen = want.length - wantFixed;
      const numAt = (idx) => {
        const v = cells[idx];
        assert.ok(v !== undefined && /^\d+$/.test(v),
          `${sev}: the cell under "${hdr[idx]}" is ${JSON.stringify(v)}, not a count`);
        return Number(v);
      };
      assert.equal(numAt(iC), want.length, `${sev} queue: confirmed says ${numAt(iC)}, rows say ${want.length}`);
      assert.equal(numAt(iO), wantOpen, `${sev} queue: open says ${numAt(iO)}, rows say ${wantOpen}`);
      assert.equal(numAt(iF), wantFixed, `${sev} queue: fixed says ${numAt(iF)}, rows say ${wantFixed}`);

      // And the Finding IDs cell must be the OPEN ids, because this is the queue of work
      // that REMAINS. A stale list here reads as "this is what you still owe" and is the
      // single most misleading number in the file.
      const listed = [...lines[i].matchAll(/`([A-Z]{2}-\d{3})`/g)].map((mm) => mm[1]).sort();
      const shouldBe = want.filter(isOpen).map((r) => r.id).sort();
      assert.deepEqual(listed, shouldBe,
        `${sev} queue lists ${listed.length} finding id(s) but ${shouldBe.length} are open. ` +
        `stale: ${listed.filter((x) => !shouldBe.includes(x)).join(', ') || 'none'}; ` +
        `missing: ${shouldBe.filter((x) => !listed.includes(x)).join(', ') || 'none'}`);
    }
    assert.deepEqual(seenQueues.sort(), ['P0', 'P1', 'P2', 'P3'],
      `the Remediation Queues table has rows for ${seenQueues.join(', ')}, want exactly P0-P3`);

    // ---- the open-P1 id list in the prose ----
    // Not contract-checked until now, and wrong after a merge with the contract green.
    const openP1 = rows.filter((r) => r.sev === 'P1' && isOpen(r)).map((r) => r.id).sort();
    const listLine = lines.find((l) => /P1 security and tenant foundations/.test(l));
    assert.ok(listLine, 'no "P1 security and tenant foundations" list to check');
    const listed = [...listLine.matchAll(/`([A-Z]{2}-\d{3})`/g)].map((m) => m[1]).sort();
    assert.deepEqual(listed, openP1,
      `the open-P1 list names ${listed.length} id(s) and ${openP1.length} P1 rows are open. ` +
      `stale (listed but fixed): ${listed.filter((x) => !openP1.includes(x)).join(', ') || 'none'}; ` +
      `missing (open but unlisted): ${openP1.filter((x) => !listed.includes(x)).join(', ') || 'none'}`);
  });

  // 3. The prefix reservation table's "First available ID", derived the same way.
  //
  // WHY: the un-derived summary this check already covers was rotted in three of five
  // rows while every one of them read as authoritative - `FE` claimed `FE-034` with
  // rows through `FE-042`, `BE` claimed `BE-041` with rows through `BE-055`, `AG`
  // claimed `AG-031` with rows through `AG-031`. A reader handing out the next ID
  // would have reused an id the ledger says is assigned, and the ledger's own ID
  // policy is "IDs are never reused".
  //
  // IT IS CHEAP TO MAKE VACUOUS, so it is not: the expected value is recomputed
  // from the rows parsed ABOVE (max id per prefix, plus one), not from a second
  // table, and the header is matched by its own text rather than by position.
  // A check that read the value it is checking from the same place twice would
  // verify nothing - which is how `BE-036`'s `/fixed/` came to match the substring
  // inside "not fixed".
  const highest = new Map();
  for (const r of rows) {
    const m = /^(FE|BE|WK|AG|OP)-(\d{3})$/.exec(r.id);
    assert.ok(m, `row id ${r.id} is not PREFIX-NNN, so "first available" cannot be derived from it`);
    const n = Number(m[2]);
    if (!highest.has(m[1]) || n > highest.get(m[1])) highest.set(m[1], n);
  }

  // POSITIVE CONTROL: the derivation must have found every prefix the table names.
  // If this loop ran zero times, a table of invented prefixes would pass.
  const reserveHeader = text.split(/\r?\n/).find((l) => /^\|\s*Prefix\s*\|/.test(l));
  assert.ok(reserveHeader, 'no "| Prefix | Subsystem | ... | First available ID |" reservation header to check');
  const reserveHeadCells = reserveHeader.split('|').map((c) => c.trim().toLowerCase());
  const idxFirstAvailable = reserveHeadCells.indexOf('first available id');
  assert.ok(idxFirstAvailable >= 0,
    `reservation header must name the "First available ID" column; got ${JSON.stringify(reserveHeadCells.filter(Boolean))}`);

  let checked = 0;
  for (const line of text.split(/\r?\n/)) {
    const m = /^\|\s*`(FE|BE|WK|AG|OP)`\s*\|/.exec(line);
    if (!m) continue;
    const prefix = m[1];
    const cells = line.split('|').map((c) => c.trim());
    const claimed = (cells[idxFirstAvailable] || '').replace(/`/g, '');
    const want = `${prefix}-${String(highest.get(prefix) + 1).padStart(3, '0')}`;
    assert.equal(claimed, want,
      `the reservation table's first available ${prefix} id is ${claimed}, but the rows run through ${prefix}-${String(highest.get(prefix)).padStart(3, '0')} - handing out ${claimed} would REUSE an assigned id`);
    checked += 1;
  }
  assert.ok(checked >= 5, `only ${checked} reservation rows checked - the sweep proved nothing`);
});

test('the API route map states the public-read gate in the same direction as the code', () => {
  const doc = read('docs/api/README.md');
  const code = read('backend/src/main.ts');

  // Positive control: this is the code's actual form. If the gate is refactored,
  // the contract must be updated with it rather than passing vacuously.
  assert.match(
    code,
    /if \(PUBLIC_READ && req\.method === 'GET'\) return next\(\);/,
    'the global gate no longer has the expected PUBLIC_READ form; update this check with the code',
  );
  assert.match(
    doc,
    /other GETs require a JWT unless `VMR_PUBLIC_READ=true`/,
    'docs/api/README.md must state that GETs require a JWT unless VMR_PUBLIC_READ=true',
  );
  assert.doesNotMatch(
    doc,
    /other GETs are public unless `VMR_PUBLIC_READ=true`/,
    'docs/api/README.md inverts the gate: VMR_PUBLIC_READ=true OPENS reads, it does not close them',
  );
  assert.doesNotMatch(
    code,
    /GETs public unless VMR_PUBLIC_READ=false/,
    'the main.ts comment inverts the gate: VMR_PUBLIC_READ=true OPENS reads, it does not close them',
  );
});
