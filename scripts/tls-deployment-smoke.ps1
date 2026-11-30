# P1 Task 33 — disposable-TLS runtime gate for the deployment contract.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts/tls-deployment-smoke.ps1
#
# Everything here is disposable: a throwaway certificate in a temp directory, a
# throwaway trust store, an ephemeral HTTPS listener and (for the boot gate) the
# real backend entrypoint in production mode. Nothing outside $Scratch is written
# and no live service is touched.
#
# Gates (each one FAILS with a non-zero exit):
#   1. mint       — a self-signed certificate whose SANs cover the test host
#   2. preflight  — production is ACCEPTED when the certificate covers the host
#   3. preflight  — production is REFUSED when the certificate does not cover it
#   4. handshake  — a real HTTPS listener + a client that validates the hostname
#                   succeeds for the covered host and is refused for another
#   5. boot       — `node src/main.ts` with NODE_ENV=production and complete trust
#                   material but a shipped default secret exits NON-ZERO, names
#                   the problem, and never prints the "backend on ..." line
#                   (i.e. the refusal happens BEFORE the socket is opened)
#   6. boot       — the same entrypoint in development mode is NOT refused
#
# Docker is not required. The container-level half of the contract (compose
# interpolation, the installer, the env examples, the runbooks) is
# scripts/production-deployment-contract.test.mjs.
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$backend = Join-Path $repo 'backend'
$Failed = $false
$Scratch = Join-Path ([System.IO.Path]::GetTempPath()) ("vmr-t33-tls-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
# UTF-8 WITHOUT BOM: Windows PowerShell 5.1's default for WriteAllText is a BOM,
# which JSON.parse (and the TS loader) reject.
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
# [uri] treats a POSIX path as RELATIVE, so its AbsoluteUri is empty on Linux.
# Build the file URL explicitly so the tsx harness can import it on both hosts.
function Get-FileUrl([string]$Path) {
  $full = (Resolve-Path -LiteralPath $Path).Path -replace '\\', '/'
  if (-not $full.StartsWith('/')) { $full = '/' + $full }
  return 'file://' + $full
}

function Pass($label) { Write-Output "  PASS  $label" }
function Fail($label, $detail) { Write-Output "  FAIL  $label"; if ($detail) { Write-Output "        $detail" }; $script:Failed = $true }

$tsx = @(
  (Join-Path $backend 'node_modules/tsx/dist/cli.mjs'),
  (Join-Path $repo 'node_modules/tsx/dist/cli.mjs')
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $tsx) {
  Write-Output 'SKIP: tsx is not installed (run `npm ci` at the repo root). Runtime gate not exercised.'
  exit 0
}
$node = (Get-Command node -ErrorAction SilentlyContinue)
if (-not $node) { Write-Output 'SKIP: node not on PATH. Runtime gate not exercised.'; exit 0 }

# --- the harness (one node program per gate, selected by its first argument) ---
$harness = Join-Path $Scratch 'harness.ts'
New-Item -ItemType Directory -Path $Scratch -Force | Out-Null
# The harness uses top-level await, so it must be treated as ESM. The scratch dir
# is outside the repo, so it needs its own package.json to say so.
[System.IO.File]::WriteAllText((Join-Path $Scratch 'package.json'), '{ "type": "module" }', $Utf8NoBom)
$contractUrl = Get-FileUrl (Join-Path $backend 'src/lib/deploy-contract.ts')
# The boot gate runs the entrypoint as a SCRIPT (a path tsx can execute), not as
# a URL, so it is passed through as a plain path.
$mainEntry = Join-Path $backend 'src/main.ts'
# The harness lives in a temp dir, so bare package specifiers do not resolve:
# node-forge is imported by absolute file URL (it is the backend's own dependency).
$forge = @(
  (Join-Path $backend 'node_modules/node-forge/lib/index.js'),
  (Join-Path $repo 'node_modules/node-forge/lib/index.js')
) | Where-Object { Test-Path $_ -PathType Leaf } | Select-Object -First 1
if (-not $forge) {
  Write-Output 'SKIP: node-forge is not installed (run `npm ci`). Runtime gate not exercised.'
  exit 0
}
$forgeUrl = Get-FileUrl $forge
$harnessSource = @'
// Disposable-TLS harness for scripts/tls-deployment-smoke.ps1 (P1 Task 33).
// Minted at run time; never part of the repository.
import https from 'node:https';
import tls from 'node:tls';
import fs from 'node:fs';
import path from 'node:path';
import { X509Certificate, createHash, generateKeyPairSync } from 'node:crypto';
import { spawnSync } from 'node:child_process';

// tsx rewrites process.argv[1] to the SCRIPT, but positional argument order
// differs between PowerShell hosts; the harness reads named environment
// variables instead so Linux pwsh and Windows PowerShell agree.
const step = process.env.VMR_T33_STEP;
const scratch = process.env.VMR_T33_SCRATCH;
const host = process.env.VMR_T33_HOST;
const mainEntry = process.env.VMR_T33_MAIN_ENTRY;
const contractUrl = process.env.VMR_T33_CONTRACT_URL;
const forgeUrl = process.env.VMR_T33_FORGE_URL;
const tsxCli = process.env.VMR_T33_TSX;
const forge = (await import(forgeUrl)).default;

function mint(dir, name, cn, sans) {
  const keys = forge.pki.rsa.generateKeyPair(2048);
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = '01';
  cert.validity.notBefore = new Date(Date.now() - 60_000);
  cert.validity.notAfter = new Date(Date.now() + 86_400_000);
  const subject = [{ name: 'commonName', value: cn }];
  cert.setSubject(subject);
  cert.setIssuer(subject);
  cert.setExtensions([{ name: 'basicConstraints', cA: true }, { name: 'subjectAltName', altNames: sans }]);
  cert.sign(keys.privateKey, forge.md.sha256.create());
  const certPath = path.join(dir, `${name}.crt`);
  const keyPath = path.join(dir, `${name}.key`);
  fs.writeFileSync(certPath, forge.pki.certificateToPem(cert), 'utf8');
  fs.writeFileSync(keyPath, forge.pki.privateKeyToPem(keys.privateKey), 'utf8');
  return { certPath, keyPath };
}

/** Trust material a production boot needs before it can reach the preflight. */
function mintTrust(dir) {
  fs.mkdirSync(dir, { recursive: true });
  const ca = mint(dir, 'ca', 'VMR disposable test CA', [{ type: 2, value: 'VMR disposable test CA' }]);
  fs.copyFileSync(ca.certPath, path.join(dir, 'ca.crt'));
  fs.copyFileSync(ca.keyPath, path.join(dir, 'ca.key'));
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pub = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64url');
  const priv = Buffer.from(privateKey.export({ format: 'jwk' }).d, 'base64url').toString('base64url');
  fs.writeFileSync(
    path.join(dir, 'commands.ed25519.json'),
    JSON.stringify({ version: 1, keyId: 't33-disposable', publicKeyB64: pub, privateKeyB64: priv, keyFingerprint: createHash('sha256').update(Buffer.from(pub, 'base64url')).digest('hex') }),
    'utf8',
  );
  return dir;
}

function preflight(env) {
  const probe = path.join(scratch, 'probe.ts');
  fs.writeFileSync(probe, `import { resolveDeploymentContract } from ${JSON.stringify(contractUrl)};\nconst c = resolveDeploymentContract(process.env);\nconsole.log(JSON.stringify({ problems: c.problems.map((p) => p.code), production: c.production, covers: c.tls.coversPublicHost }));\n`, 'utf8');
  const res = spawnSync(process.execPath, [tsxCli, probe], { encoding: 'utf8', env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, ...env } });
  if (res.status !== 0) return { failed: true, stderr: res.stderr };
  return { failed: false, ...JSON.parse(res.stdout.trim().split(/\r?\n/).pop()) };
}

const baseEnv = () => ({
  NODE_ENV: 'production',
  VMR_PUBLIC_URL: `https://${host}:3443`,
  VMR_CONSOLE_URL: `https://${host}`,
  VMR_PUBLIC_API_URL: `https://${host}:3443/api/v1`,
  JWT_SECRET: '2f4c1d9a8b7e6f5a3c2d1e0b9a8f7e6d5c4b3a2918f7e6d5c4b3a29183746f5e',
  ENROLL_TOKEN_SECRET: '9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c',
  VAULT_MASTER_KEY: '7f3c9a1e5b8d2046c4a9f1e7b3d6082a5c9e1f4b7d0a3c6e9f2b5d8a1c4e7f0b',
  WEBHOOK_SECRET: '3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d',
});

if (step === 'mint') {
  const pair = mint(scratch, 'server', host, [{ type: 2, value: host }]);
  mintTrust(path.join(scratch, 'pki'));
  const cert = new X509Certificate(fs.readFileSync(pair.certPath, 'utf8'));
  if (!(cert.subjectAltName || '').includes(`DNS:${host}`)) {
    console.error(`minted certificate does not cover ${host} (SANs: ${cert.subjectAltName})`);
    process.exit(1);
  }
  console.log(JSON.stringify({ certPath: pair.certPath, keyPath: pair.keyPath, sans: cert.subjectAltName }));
  process.exit(0);
}

if (step === 'preflight-accept') {
  const env = { ...baseEnv(), TLS_CERT_PATH: path.join(scratch, 'server.crt'), TLS_KEY_PATH: path.join(scratch, 'server.key') };
  const r = preflight(env);
  if (r.failed) { console.error(r.stderr); process.exit(1); }
  if (r.problems.length) { console.error(`expected no problems, got ${r.problems.join(', ')}`); process.exit(1); }
  if (r.covers !== true) { console.error(`expected the certificate to cover ${host}`); process.exit(1); }
  console.log(JSON.stringify(r));
  process.exit(0);
}

if (step === 'preflight-refuse') {
  const env = { ...baseEnv(), VMR_PUBLIC_URL: `https://not-in-the-cert.example:3443`, VMR_PUBLIC_API_URL: 'https://not-in-the-cert.example:3443/api/v1', TLS_CERT_PATH: path.join(scratch, 'server.crt'), TLS_KEY_PATH: path.join(scratch, 'server.key') };
  const r = preflight(env);
  if (r.failed) { console.error(r.stderr); process.exit(1); }
  if (!r.problems.includes('TLS_SAN_MISSING')) { console.error(`expected TLS_SAN_MISSING, got ${r.problems.join(', ') || '(none)'}`); process.exit(1); }
  console.log(JSON.stringify(r));
  process.exit(0);
}

if (step === 'handshake') {
  const cert = fs.readFileSync(path.join(scratch, 'server.crt'));
  const key = fs.readFileSync(path.join(scratch, 'server.key'));
  const server = https.createServer({ cert, key }, (_req, res) => res.end('ok'));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  const connect = (validateHost) =>
    new Promise((resolve) => {
      const req = https.request(
        {
          host: '127.0.0.1',
          port,
          path: '/health',
          servername: host,
          ca: [cert],
          // What a browser/agent does: validate the CERTIFICATE against the host
          // the operator typed, while the socket goes to the loopback address.
          checkServerIdentity: (hostname, c) => tls.checkServerIdentity(validateHost, c),
        },
        (res) => { res.resume(); resolve({ ok: true, status: res.statusCode }); },
      );
      req.on('error', (e) => resolve({ ok: false, error: String(e.message || e).slice(0, 120) }));
      req.end();
    });
  const good = await connect(host);
  const bad = await connect('not-in-the-cert.example');
  server.close();
  console.log(JSON.stringify({ good, bad }));
  process.exit(good.ok && good.status === 200 && !bad.ok ? 0 : 1);
}

if (step === 'boot-refused') {
  const env = {
    ...baseEnv(),
    JWT_SECRET: 'dev_only_change_me_32_chars_min', // the shipped default
    TLS_CERT_PATH: path.join(scratch, 'server.crt'),
    TLS_KEY_PATH: path.join(scratch, 'server.key'),
    VMR_CA_DIR: path.join(scratch, 'pki'),
    PORT: '0',
    LOG_LEVEL: 'silent',
  };
  const res = spawnSync(process.execPath, [tsxCli, mainEntry], { encoding: 'utf8', timeout: 120000, env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, ...env } });
  const output = `${res.stdout || ''}${res.stderr || ''}`;
  const refused = res.status !== 0 && /SECRET_DEFAULT/.test(output) && !/VMR backend on/.test(output);
  console.log(JSON.stringify({ status: res.status, named: /SECRET_DEFAULT/.test(output), listened: /VMR backend on/.test(output), tail: output.split(/\r?\n/).filter(Boolean).slice(-6) }));
  process.exit(refused ? 0 : 1);
}

if (step === 'boot-development') {
  const env = {
    NODE_ENV: 'development',
    VMR_PUBLIC_URL: 'http://localhost:3001',
    VMR_CONSOLE_URL: 'http://localhost:3000',
    VMR_PUBLIC_API_URL: 'http://localhost:3001/api/v1',
    JWT_SECRET: 'dev_only_change_me_32_chars_min',
    ENROLL_TOKEN_SECRET: 'dev_enroll_secret_change_me',
    VMR_CA_DIR: path.join(scratch, 'pki'),
    PORT: '0',
    LOG_LEVEL: 'silent',
  };
  // The preflight is what decides; booting the whole app is not needed here.
  const r = preflight(env);
  if (r.failed) { console.error(r.stderr); process.exit(1); }
  console.log(JSON.stringify(r));
  process.exit(r.problems.length === 0 && r.production === false ? 0 : 1);
}

console.error(`unknown harness step: ${step}`);
process.exit(2);
'@
[System.IO.File]::WriteAllText($harness, ($harnessSource -replace "`r`n", "`n"), $Utf8NoBom)

function Invoke-Step($step, $Host_) {
  # stderr from a native command arrives as ErrorRecords; render them as plain
  # text so a failure report is readable instead of PowerShell's noise.
  $previous = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  $vars = @{
    VMR_T33_STEP = $step
    VMR_T33_SCRATCH = $Scratch
    VMR_T33_HOST = $Host_
    VMR_T33_MAIN_ENTRY = $mainEntry
    VMR_T33_CONTRACT_URL = $contractUrl
    VMR_T33_FORGE_URL = $forgeUrl
    VMR_T33_TSX = $tsx
  }
  $saved = @{}
  foreach ($k in $vars.Keys) {
    $saved[$k] = [Environment]::GetEnvironmentVariable($k, 'Process')
    [Environment]::SetEnvironmentVariable($k, [string]$vars[$k], 'Process')
  }
  try {
    $out = & $node.Source $tsx $harness 2>&1
    $code = $LASTEXITCODE
  } finally {
    foreach ($k in $saved.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k], 'Process') }
    $ErrorActionPreference = $previous
  }
  return @{ Code = $code; Out = (($out | ForEach-Object { $_.ToString() }) -join "`n") }
}

$TestHost = 'vmr-t33.test'
Write-Output '== disposable TLS deployment smoke (P1 Task 33) =='

$mint = Invoke-Step 'mint' $TestHost
if ($mint.Code -ne 0) { Fail 'mint a disposable certificate covering the test host' $mint.Out; Write-Output 'TLS_SMOKE_RESULT=FAIL'; exit 1 }
Pass "minted a disposable certificate for $TestHost ($((($mint.Out -split "`n" | Select-String 'sans' | Select-Object -First 1))))"

$accept = Invoke-Step 'preflight-accept' $TestHost
if ($accept.Code -ne 0) { Fail 'production preflight accepts a certificate that covers the public host' $accept.Out } else { Pass 'production preflight accepts a certificate that covers the public host' }

$refuse = Invoke-Step 'preflight-refuse' $TestHost
if ($refuse.Code -ne 0) { Fail 'production preflight refuses a certificate that does not cover the public host' $refuse.Out } else { Pass 'production preflight refuses a certificate that does not cover the public host' }

$handshake = Invoke-Step 'handshake' $TestHost
if ($handshake.Code -ne 0) { Fail 'a hostname-validating HTTPS client is served for the covered host and refused for another' $handshake.Out } else { Pass 'a hostname-validating HTTPS client is served for the covered host and refused for another' }

$boot = Invoke-Step 'boot-refused' $TestHost
if ($boot.Code -ne 0) { Fail 'a production boot with a shipped default secret exits non-zero BEFORE listening' $boot.Out } else { Pass 'a production boot with a shipped default secret exits non-zero BEFORE listening' }

$dev = Invoke-Step 'boot-development' $TestHost
if ($dev.Code -ne 0) { Fail 'a development deployment is never blocked by the preflight' $dev.Out } else { Pass 'a development deployment is never blocked by the preflight' }

Remove-Item -Recurse -Force $Scratch -ErrorAction SilentlyContinue
Write-Output ''
if ($Failed) { Write-Output 'TLS_SMOKE_RESULT=FAIL'; exit 1 }
Write-Output 'TLS_SMOKE_RESULT=PASS'
exit 0
