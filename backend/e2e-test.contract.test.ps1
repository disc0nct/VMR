# VMR - backend/e2e-test.ps1 process contract (PowerShell 5.1, ASCII only)
#
# Behavioural contract for backend/e2e-test.ps1, the campaign's PRIMARY
# VERIFICATION INSTRUMENT: a "36 passed, 0 failed" line from it is quoted as
# proof, so the only interesting question is whether it can report that line over
# a failed step. It could (OP-012 + OP-013, closed by P1 Task 35).
#
# WHAT USED TO BE TRUE:
#   - $ErrorActionPreference was Continue, so a timed-out request or a null
#     dereference wrote an error record to stderr and the script carried on.
#     $F only ever saw explicit boolean assertions, so an ERRORED STEP WAS NOT
#     COUNTED. Live proof: 36 PASS lines, 0 FAIL lines, a missing "PASS 9a" line,
#     three stderr errors, and a successful process.
#   - Nothing ever called exit 1, so a nonzero fail count never reached the
#     process status at all.
#   - Nothing recorded that a step had run.
#   - cleanup was a normal tail path, so every early exit left a device, an
#     MFA-locked admin, a temp payload and a running backend behind.
#   - the script stacked its own `node dist/main.js` on top of a rebuild that had
#     already started one on the same port.
#
# EVERY test here is BEHAVIOURAL and runs the REAL script file, copied byte for
# byte into a disposable fake repository root. Nothing is grepped: the stub
# server, the drift gate, the rebuild and vmrctl are all real collaborators, and
# every verdict is read out of the script's own machine-readable result line plus
# the request ledger the stub recorded while it was serving.
#
# Nothing in the real repository is touched: no dev.db, no dist/, no
# node_modules, no logs/, and the fake root lives in the OS temp directory (a
# node_modules JUNCTION is used only so `npx tsx` / `npx tsc` resolve). The only
# real port is 3001, which the stub binds; a test that finds 3001 or 3000 busy
# declares itself INCONCLUSIVE rather than passing.
#
# SLOW BY DESIGN: a run that enrolls a device waits out the real 30s quiesce
# poll twice, so a full flow costs ~65s. That wait is production behaviour and is
# deliberately NOT shortened to make this suite fast.
#
# Run (Pester 3.4/4 `Should` syntax, which is what ships in the Windows image;
# Pester 5 needs `Should -Be`, so pin your runner accordingly):
#   powershell -NoProfile -ExecutionPolicy Bypass -Command "Invoke-Pester -Script backend\e2e-test.contract.test.ps1 -EnableExit"
#
# IN CI: the `e2e-contract` job in .github/workflows/ci.yml runs this on
# windows-latest with Pester 4.10.1 pinned. Windows-only by construction (it
# links node_modules with `mklink /J` so `npx tsx`/`npx tsc` resolve inside the
# fake root), which is why it needs its own runner rather than joining the
# ubuntu jobs. The job treats a SKIP as a hard failure: a busy 3000/3001 makes
# this suite raise Set-TestInconclusive, and a skip is not a failure, so a run in
# which every test skipped would otherwise report success and prove nothing.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir '..')).Path
$RealE2E = Join-Path $ScriptDir 'e2e-test.ps1'
$RealRebuild = Join-Path $RepoRoot 'scripts\rebuild.ps1'
$RealNodeModules = Join-Path $RepoRoot 'node_modules'
$ContractToken = 'e2e-contract-token'
$Port = 3001

# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
$script:Scratch = $null
$script:Link = $null

function Write-AsciiFile($Path, [string]$Content) {
  $parent = Split-Path -Parent $Path
  if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
  [System.IO.File]::WriteAllText($Path, $Content, [System.Text.Encoding]::ASCII)
  return $Path
}

function New-Scratch {
  $script:Scratch = Join-Path ([System.IO.Path]::GetTempPath()) ('vmr-e2e-contract-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
  New-Item -ItemType Directory -Path $script:Scratch -Force | Out-Null
  return $script:Scratch
}

function Get-StrayStub {
  # A stub server (node dist/main.js) or a rebuild-started service (npm start)
  # that is still holding the port a previous test owned. Matched by PORT, which
  # is safe only because every test first proves the port was free: a stack an
  # operator is running makes the suite inconclusive, it is never killed.
  $pids = @()
  try {
    $conns = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
    foreach ($c in @($conns)) { $pids += [int]$c.OwningProcess }
  } catch { return @() }
  return @($pids | Where-Object { $_ -gt 0 } | Select-Object -Unique)
}

function Remove-Scratch {
  # Kill a leaked stub BEFORE deleting the tree, and never recurse into the
  # node_modules junction (that would delete the real repository's modules).
  # ($PID is a read-only automatic variable - never use it as a loop variable.)
  foreach ($strayPid in @(Get-StrayStub)) {
    try { Stop-Process -Id $strayPid -Force -ErrorAction SilentlyContinue } catch {}
  }
  # Wait for the port to ACTUALLY come free, on a DEADLINE over that postcondition
  # rather than a fixed number of iterations. Get-StrayStub is a full TCP-table
  # enumeration: measured at ~15 ms quiet and 2 300 ms with five test lanes
  # running, so `20 x 250 ms` was not a 5 s wait at all - it was 47 s loaded and
  # 0.3 s quiet, a budget that changed with the machine. Measured release after a
  # kill on this box is 640-1140 ms (30 cycles), so 15 s is a >13x margin and the
  # postcondition is still what is being waited for.
  $releaseDeadline = (Get-Date).AddSeconds(15)
  while ((Get-Date) -lt $releaseDeadline -and @(Get-StrayStub).Count -gt 0) { Start-Sleep -Milliseconds 250 }
  if ($script:Link -and (Test-Path -LiteralPath $script:Link)) {
    # Non-recursive delete of a reparse point removes the LINK, not its target.
    try { [System.IO.Directory]::Delete($script:Link, $false) } catch { Remove-Item -LiteralPath $script:Link -Force -ErrorAction SilentlyContinue }
  }
  $script:Link = $null
  if ($script:Scratch -and (Test-Path -LiteralPath $script:Scratch)) {
    Remove-Item -LiteralPath $script:Scratch -Recurse -Force -ErrorAction SilentlyContinue
  }
  $script:Scratch = $null
}

# The smoke binds 3001 and the frontend is irrelevant to it, but an occupied
# 3000 means an operator has the stack up: refuse to touch anything.
function Assert-PortsFree([string]$Why) {
  foreach ($p in @(3000, $Port)) {
    $busy = $false
    try { $busy = [bool](Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue) } catch {}
    if ($busy) { Set-TestInconclusive -Message "port $p is in use ($Why). Stop the stack (.\stop-windows.ps1) to run this contract suite." }
  }
}

# --------------------------------------------------------------------------
# the disposable collaborators
# --------------------------------------------------------------------------
$DriftGateStub = @'
// Stand-in for backend/scripts/check-migration-drift.ts.
// Records that it ran FROM THIS ROOT (drift-probe.txt next to the gate) and
// answers with the exit code the test asked for. It never reads or writes a
// database. Everything is resolved relative to the gate's own location, never to
// the working directory, so the probe proves which gate was executed.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const backendDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
let ctl = {};
try { ctl = JSON.parse(fs.readFileSync(path.join(backendDir, "stub-control.json"), "utf8")); } catch {}
fs.writeFileSync(path.join(backendDir, "drift-probe.txt"), new Date().toISOString() + "\n");
if (ctl.driftExit) {
  console.error("MIGRATION DRIFT: the database is BEHIND the schema.");
  console.error("  not applied: " + (ctl.missingMigration || "20260925020000_enrollment_claim"));
  process.exit(1);
}
console.log("Migration drift check OK: 42 applied, all 42 migrations on disk are present.");
process.exit(0);
'@

$CsrStub = @'
// Stand-in for backend/dist/e2e-csr.js (node-forge CSR generation). Same
// export shape, same call, so the smoke's step 2 is exercised for real.
function makeTestCsr(cn) {
  const filler = "MIIB".repeat(320);
  return {
    csrPem: "-----BEGIN CERTIFICATE REQUEST-----\n" + filler + "\n-----END CERTIFICATE REQUEST-----\n# CN=" + (cn || "") + "\n",
    privateKeyPem: "-----BEGIN RSA PRIVATE KEY-----\n" + filler + "\n-----END RSA PRIVATE KEY-----\n",
  };
}
exports.makeTestCsr = makeTestCsr;
exports.default = { makeTestCsr };
'@

$StubServiceJs = @'
// What `npm --prefix backend run start` runs in the fake root. It writes a
// marker (so a rebuild that STARTS the service is observable) and answers
// /health (so rebuild.ps1's Wait-Url succeeds instead of retrying for 90s).
const http = require("http");
const fs = require("fs");
const path = require("path");
fs.writeFileSync(path.join(process.cwd(), "service-was-started.marker"), "npm start ran\n");
fs.writeFileSync(path.join(process.cwd(), "service.pid"), String(process.pid));
http.createServer((req, res) => {
  res.writeHead(200, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ status: "ok", service: "fake-root-npm-start" }));
}).listen(3001);
'@

$VmrctlStub = @'
// Stand-in for the repository's vmrctl.js: the smoke's step 15 must see a
// "VMR on-prem" status line, and a non-zero exit must be reported as a failure.
const args = process.argv.slice(2);
const cmd = args[0];
if (cmd === "login") process.exit(0);
if (cmd === "status") { console.log("VMR on-prem 1.0.0  backend http://localhost:3001  (contract stub)"); process.exit(0); }
process.stdout.write("");
process.exit(3);
'@

# The fake API server. It is started by the smoke itself, as
# `node dist/main.js`, exactly as the real backend is - so the single-owner rule
# and the PID-based cleanup are exercised against a real listening process.
$StubServerJs = @'
"use strict";
const http = require("http");
const fs = require("fs");
const path = require("path");

const cwd = process.cwd();
let ctl = {};
try { ctl = JSON.parse(fs.readFileSync(path.join(cwd, "stub-control.json"), "utf8")); } catch (e) {}
const ledgerPath = path.join(cwd, "stub-ledger.jsonl");
const log = (entry) => {
  try { fs.appendFileSync(ledgerPath, JSON.stringify(Object.assign({ t: new Date().toISOString() }, entry)) + "\n"); } catch (e) {}
};

const DEVICE_ID = "dev-stub-0001";
const FINGERPRINT = "a".repeat(64);
const SIG = "ed25519:" + "b".repeat(32);
const TASK_ID = "task-stub-0001";
const SCAN_ID = "scan-stub-0001";
const state = { mfaEnabled: false, deviceId: null, userCreated: false };
let quiesceReads = 0;
const hangSet = new Set(ctl.hangPaths || []);
const failSet = new Set(ctl.failPaths || []);

log({ event: "boot", pid: process.pid, cwd: cwd });

function sendJson(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) });
  res.end(body);
}
function sendRaw(res, code, buf) {
  res.writeHead(code, { "Content-Type": "application/octet-stream", "Content-Length": buf.length });
  res.end(buf);
}

const server = http.createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const raw = Buffer.concat(chunks).toString("utf8");
    const u = new URL(req.url, "http://localhost:3001");
    const p = u.pathname;
    if (hangSet.has(p)) {
      // A request that never answers. The smoke's own -TimeoutSec is what has
      // to notice, exactly like the live "The request was aborted" failure.
      log({ event: "hang", method: req.method, path: p });
      return;
    }
    // The ledger records the body TRUNCATED to 600 chars, and an /enroll payload
    // carries a ~960-char CSR - so `hostname` sits PAST the cut, and an assertion
    // that regexes `body` for it is reading a string that structurally cannot
    // contain it. It could only ever have passed when PowerShell's unordered
    // hashtable happened to serialise hostname before the CSR. Record the short
    // scalar fields separately, at parse time, so an identity assertion depends on
    // neither serialisation order nor the truncation. `body` is unchanged.
    let ids = null;
    try {
      const parsed = raw ? JSON.parse(raw) : null;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        ids = {};
        for (const k of Object.keys(parsed)) {
          const v = parsed[k];
          if (typeof v === "string") ids[k] = v.length <= 80 ? v : '[string ' + v.length + ']';
          else if (typeof v === "number" || typeof v === "boolean") ids[k] = v;
          else ids[k] = '[' + (Array.isArray(v) ? 'array' : typeof v) + ']';
        }
      }
    } catch (e) { ids = null; }
    log({ event: "request", method: req.method, path: p, query: u.search || "", body: raw.slice(0, 600), ids, fingerprint: req.headers["x-vmr-cert-fingerprint"] || null });
    if (failSet.has(p)) return sendJson(res, 500, { error: "stub injected 500 for " + p });
    // SAFETY: this stub binds the real :3001, so a REAL agent on the machine
    // (the fleet does poll localhost:3001) can reach it. It must never be served
    // a command, so anything addressed to a device other than the stub's own is
    // refused exactly as the real server refuses an unknown device. Only the two
    // device-addressed shapes are matched - /devices/ingest/<jobId> is a job, not
    // a device, and refusing it would stall the smoke's ingest polling.
    const agent = p.match(/^\/api\/v1\/agents\/([^/]+)\//);
    const device = p.match(/^\/api\/v1\/devices\/([^/]+)$/);
    const target = agent ? agent[1] : (device ? device[1] : null);
    if (target && target !== DEVICE_ID) {
      log({ event: "foreign", method: req.method, path: p });
      return sendJson(res, 404, { error: "stub: unknown device " + target });
    }
    try { route(res, req, p, u, raw); } catch (e) { sendJson(res, 500, { error: String((e && e.message) || e) }); }
  });
});

function route(res, req, p, u, raw) {
  if (p === "/health") return sendJson(res, 200, { status: "ok", service: "e2e-contract-stub" });
  // Counted injection: make the FIRST N quiesce reads fail, then behave. The
  // cleanup quiesce poll is the only caller that asks for limit=1, so this
  // reaches that poll and nothing in the declared flow. It exists to pin the
  // difference between "the read failed" and "the drain is still running" - two
  // things the old poll could not tell apart, and telling them apart wrongly is
  // what made a busy machine cost this run minutes.
  if (ctl.quiesceFailFirst && /\/findings$/.test(p) && /limit=1/.test(u.search || "")) {
    quiesceReads++;
    if (quiesceReads <= ctl.quiesceFailFirst) {
      log({ event: "quiesce-injected-failure", n: quiesceReads });
      return sendJson(res, 500, { error: "stub injected quiesce read failure " + quiesceReads });
    }
  }
  let body = {};
  try { body = raw ? JSON.parse(raw) : {}; } catch (e) { body = {}; }
  const auth = String(req.headers.authorization || "");
  const kind = auth.indexOf("viewer") >= 0 ? "Viewer" : auth.indexOf("auditor") >= 0 ? "Auditor" : auth.indexOf("admin") >= 0 ? "SuperAdmin" : "";
  const r = p.replace(/^\/api\/v1\//, "");

  if (r === "auth/login") {
    const email = String(body.email || "");
    if (/^admin@/.test(email) && state.mfaEnabled && !body.totpCode) {
      return sendJson(res, 401, { error: "mfa_required", mfaRequired: true });
    }
    const role = /^viewer@/.test(email) ? "Viewer" : /^auditor@/.test(email) ? "Auditor" : "SuperAdmin";
    // Token length matters: the smoke asserts a real JWT is > 50 chars.
    return sendJson(res, 200, { token: "stub-token-" + role.toLowerCase() + "-" + "c".repeat(64), user: { id: "user-" + role, email: email, role: role } });
  }
  if (r === "auth/enroll-token") return sendJson(res, 200, { enrollToken: "stub-enroll-token" });
  if (r === "enroll" || r === "auth/enroll") {
    state.deviceId = DEVICE_ID;
    return sendJson(res, 200, {
      deviceId: DEVICE_ID,
      deviceCert: "-----BEGIN CERTIFICATE-----\n" + "C".repeat(1400) + "\n-----END CERTIFICATE-----\n",
      certFingerprint: FINGERPRINT,
      serverPublicKey: "S".repeat(64),
    });
  }
  if (r.indexOf("devices/ingest/") === 0) return sendJson(res, 200, { job: { id: r.split("/").pop(), status: ctl.ingestStatus || "done" } });
  if (/\/inventory$/.test(r)) return sendJson(res, 200, { jobId: "ingest-stub-1", accepted: true, queued: 1 });
  if (/\/heartbeat$/.test(r)) {
    return sendJson(res, 200, {
      commands: [
        { envelopeVersion: 1, taskId: TASK_ID, action: "pkg_update", params: { pkg: "openssl" }, signature: SIG, simulated: false, kernelState: null, resultKind: "ok" },
        { envelopeVersion: 1, taskId: "scan-command-1", action: "run_scan", params: {}, signature: SIG, simulated: false, kernelState: null, resultKind: "ok" },
      ],
    });
  }
  if (r === "findings") {
    return sendJson(res, 200, {
      total: 2454,
      findings: [
        { id: "finding-stub-openssl", status: "open", vulnerability: { cveId: "CVE-2022-0778" } },
        { id: "finding-stub-nginx", status: "open", vulnerability: { cveId: "CVE-2023-44487" } },
      ],
    });
  }
  if (r === "remediations") {
    if (kind !== "SuperAdmin") return sendJson(res, 403, { error: "forbidden" });
    return sendJson(res, 200, { task: { id: TASK_ID, status: "pending_approval", signature: SIG } });
  }
  if (/\/approve$/.test(r)) return sendJson(res, 200, { task: { id: TASK_ID, status: "scheduled", signature: SIG } });
  if (/\/schedule$/.test(r)) return sendJson(res, 200, { task: { id: TASK_ID, status: "dispatched", signature: SIG } });
  if (/\/result$/.test(r)) return sendJson(res, 200, { ok: true, receiptId: "receipt-stub-1" });
  if (/\/verify$/.test(r)) {
    if (ctl.verifyConflict) return sendJson(res, 409, { error: "task is not verified" });
    return sendJson(res, 200, { verified: true, evidence: { method: "version-compare", installedVersion: "1.1.1f-1ubuntu2.12", targetVersion: "1.1.1f-1ubuntu2.12" } });
  }
  if (/^remediations\/[^/]+$/.test(r)) return sendJson(res, 200, { task: { id: TASK_ID, status: "dispatched" } });
  if (r === "scans/trigger") return sendJson(res, 200, { scans: [{ id: SCAN_ID, status: ctl.scanRequestedStatus || "requested" }] });
  if (r === "scans") return sendJson(res, 200, { scans: [{ id: SCAN_ID, status: ctl.scanRunningStatus || "running" }] });
  if (r === "audit") return sendJson(res, 200, { total: 42, chainValid: ctl.chainValid !== false });
  if (r === "policies") {
    if (kind !== "SuperAdmin") return sendJson(res, 403, { error: "forbidden" });
    return sendJson(res, 200, { id: "policy-stub-1" });
  }
  if (r === "auth/mfa/setup") return sendJson(res, 200, { secret: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", otpauthUrl: "otpauth://totp/VMR:admin@vmr.local?secret=JBSWY3DPEHPK3PXP&issuer=VMR" });
  if (r === "auth/mfa/enable") { state.mfaEnabled = true; return sendJson(res, 200, { mfaEnabled: true }); }
  if (r === "auth/mfa/disable") { state.mfaEnabled = false; return sendJson(res, 200, { mfaEnabled: false }); }
  if (r === "reports/compliance/pdf") {
    return sendJson(res, 200, { filename: "compliance.pdf", pdf: Buffer.from("%PDF-1.4\n% e2e contract stub\n", "ascii").toString("base64") });
  }
  if (r === "reports/evidence/bundle.zip") return sendRaw(res, 200, Buffer.from("PKe2e-contract-stub-zip", "binary"));
  if (r === "users" && req.method === "POST") {
    state.userCreated = true;
    return sendJson(res, 200, { user: { id: "user-stub-e2e", email: body.email, role: body.role || "Viewer" } });
  }
  if (r === "users") {
    return sendJson(res, 200, {
      total: 6,
      users: [
        { id: "u1", email: "admin@vmr.local", role: "SuperAdmin" },
        { id: "u2", email: "analyst@vmr.local", role: "Analyst" },
        { id: "u3", email: "operator@vmr.local", role: "Operator" },
        { id: "u4", email: "auditor@vmr.local", role: "Auditor" },
        { id: "u5", email: "viewer@vmr.local", role: "Viewer" },
        { id: "u6", email: "e2e-test@vmr.local", role: "Viewer" },
      ],
    });
  }
  if (/^devices\/[^/]+$/.test(r) && req.method === "DELETE") {
    state.deviceId = null;
    return sendJson(res, 200, { status: "deleted", findingsRemoved: 2454, agentDeleted: true, certRevoked: true });
  }
  return sendJson(res, 404, { error: "stub: no route for " + p });
}

server.listen(3001);
process.on("SIGTERM", () => { log({ event: "sigterm" }); process.exit(0); });
'@

$TsconfigOk = @'
{
  "compilerOptions": { "noEmit": true, "skipLibCheck": true, "target": "es2020", "module": "commonjs", "moduleResolution": "node", "strict": false },
  "files": ["noop.ts"]
}
'@

$TsconfigBroken = @'
{
  "compilerOptions": { "noEmit": true, "skipLibCheck": true, "target": "es2020", "module": "commonjs", "moduleResolution": "node", "strict": true },
  "files": ["broken.ts"]
}
'@

$PackageJson = @'
{
  "name": "vmr-e2e-contract-backend",
  "private": true,
  "version": "0.0.0",
  "scripts": { "start": "node stub-service.js" }
}
'@

function New-FakeRoot([string]$Name) {
  Assert-PortsFree 'the smoke must own port 3001'
  $root = Join-Path $script:Scratch $Name
  foreach ($d in @('backend\dist', 'backend\scripts', 'scripts', 'logs')) {
    New-Item -ItemType Directory -Path (Join-Path $root $d) -Force | Out-Null
  }
  # `npx tsx` / `npx tsc` have to resolve from inside the fake root. A JUNCTION
  # gives them the real modules without putting anything in the real tree; it is
  # removed non-recursively so the target can never be deleted. mklink refuses to
  # overwrite, so the link path must not exist yet.
  $link = Join-Path $root 'node_modules'
  $mk = cmd /c mklink /J $link $RealNodeModules 2>&1 | Out-String
  if (-not (Test-Path -LiteralPath (Join-Path $link '.bin'))) { throw "could not link node_modules into the fake root ($link): $mk" }
  $script:Link = $link

  # The REAL harness files, byte for byte, so the contract can never drift from
  # what ships. A mismatch here is a broken test fixture, not a failing run.
  [System.IO.File]::Copy($RealE2E, (Join-Path $root 'backend\e2e-test.ps1'), $true)
  [System.IO.File]::Copy($RealRebuild, (Join-Path $root 'scripts\rebuild.ps1'), $true)
  foreach ($pair in @(, @('backend\e2e-test.ps1', $RealE2E)) + @(, @('scripts\rebuild.ps1', $RealRebuild))) {
    $copied = (Get-FileHash -LiteralPath (Join-Path $root $pair[0]) -Algorithm SHA256).Hash
    $origin = (Get-FileHash -LiteralPath $pair[1] -Algorithm SHA256).Hash
    if ($copied -ne $origin) { throw "the fake root's $($pair[0]) is not the shipped file (hash mismatch)" }
  }

  Write-AsciiFile (Join-Path $root 'backend\stub-control.json') '{}' | Out-Null
  Write-AsciiFile (Join-Path $root 'backend\dist\main.js') $StubServerJs | Out-Null
  Write-AsciiFile (Join-Path $root 'backend\dist\e2e-csr.js') $CsrStub | Out-Null
  Write-AsciiFile (Join-Path $root 'backend\scripts\check-migration-drift.ts') $DriftGateStub | Out-Null
  Write-AsciiFile (Join-Path $root 'backend\stub-service.js') $StubServiceJs | Out-Null
  Write-AsciiFile (Join-Path $root 'backend\package.json') $PackageJson | Out-Null
  Write-AsciiFile (Join-Path $root 'backend\tsconfig.json') $TsconfigOk | Out-Null
  Write-AsciiFile (Join-Path $root 'backend\noop.ts') "export {}`r`n" | Out-Null
  Write-AsciiFile (Join-Path $root 'vmrctl.js') $VmrctlStub | Out-Null
  return $root
}

function Set-StubControl($Root, [hashtable]$Control) {
  $json = $Control | ConvertTo-Json -Depth 4
  [System.IO.File]::WriteAllText((Join-Path $Root 'backend\stub-control.json'), $json, [System.Text.Encoding]::ASCII)
}

function Read-StubLedger($Root) {
  $p = Join-Path $Root 'backend\stub-ledger.jsonl'
  if (-not (Test-Path -LiteralPath $p)) { return @() }
  $rows = @()
  foreach ($line in [System.IO.File]::ReadAllLines($p)) {
    if ($line.Trim()) { $rows += ($line | ConvertFrom-Json) }
  }
  return $rows
}

function Get-RequestLog($Root) {
  return @(Read-StubLedger $Root | Where-Object { $_.event -eq 'request' } | ForEach-Object { "$($_.method) $($_.path)" })
}

function Get-CallCount($Root, [string]$Method, [string]$PathPattern) {
  return @(Read-StubLedger $Root | Where-Object { $_.event -eq 'request' -and $_.method -eq $Method -and $_.path -match $PathPattern }).Count
}

function Get-BootCount($Root) {
  return @(Read-StubLedger $Root | Where-Object { $_.event -eq 'boot' }).Count
}

<#
  Run a child powershell and keep its stderr as DATA.

  $ErrorActionPreference must be relaxed for the call: in PowerShell 5.1 a
  native command's stderr becomes a terminating NativeCommandError as soon as it
  is redirected, so a child that legitimately writes to stderr (the drift gate
  reporting drift, a failed build) would throw here instead of being judged by its
  exit code.
#>
function Invoke-ChildPowerShell([string[]]$Arguments) {
  $previous = $ErrorActionPreference
  $lines = @()
  try {
    $ErrorActionPreference = 'Continue'
    $lines = @(& (Join-Path $PSHOME 'powershell.exe') @Arguments 2>&1 | ForEach-Object { [string]$_ })
  } finally {
    $ErrorActionPreference = $previous
  }
  return [pscustomobject]@{ Code = $LASTEXITCODE; Out = ($lines -join [Environment]::NewLine) }
}

<#
  Runs the smoke in a CHILD powershell, so its `exit N` is observed as a real
  process exit code and $ErrorActionPreference cannot leak between runs. The
  contract gate is an environment variable the child inherits plus the same value
  on the command line; either alone must be refused.
#>
function Invoke-E2E($Root, [string[]]$Arguments, [switch]$ArmGate) {
  $target = Join-Path $Root 'backend\e2e-test.ps1'
  $argv = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $target) + $Arguments
  if ($ArmGate) { $argv += @('-ContractToken', $ContractToken) }
  $hadGate = $null -ne $env:VMR_E2E_CONTRACT
  $previous = $env:VMR_E2E_CONTRACT
  # Run the smoke the way an operator runs it - from inside backend/ - so the
  # comparison is about the script, not about which directory it happened to be
  # invoked from. (The new script resolves its drift gate by absolute path, so it
  # does not care; the old one did, and a harness that hid that would be
  # measuring the wrong thing.)
  $here = (Get-Location).Path
  try {
    if ($ArmGate) { $env:VMR_E2E_CONTRACT = $ContractToken } else { Remove-Item Env:VMR_E2E_CONTRACT -ErrorAction SilentlyContinue }
    Set-Location (Join-Path $Root 'backend')
    return Invoke-ChildPowerShell $argv
  } finally {
    Set-Location $here
    if ($hadGate) { $env:VMR_E2E_CONTRACT = $previous } else { Remove-Item Env:VMR_E2E_CONTRACT -ErrorAction SilentlyContinue }
  }
}

<#
  A failed exit-code assertion has to CARRY THE RUN'S OWN EVIDENCE.

  The smoke prints why it went red - every "FAIL step ... errored", the
  "E2E FAILURES" list, "E2E NOT RUN", the abort reason and the machine-readable
  E2E_EXIT_STATUS line - and all of it is on the captured output. Asserting the
  code on its own threw that away. A red run reported exactly
  "Expected 0, but got 1." and nothing else, which is a report with no diagnosis
  in it: the next person has to re-run the whole 18-test suite by hand to find
  out which of the 16 steps failed and why. That is precisely the situation this
  suite exists to prevent, reproduced in its own harness.

  So the value under test is "<actual code> expected <code> plus the run's own
  report", and it is compared against the SAME report built for the expected
  code. The evidence is therefore identical on both sides and CANCELS OUT of the
  comparison - only the two codes can make the two values differ - while being
  present in the Pester message, where it is worth something. This is not a
  weakened check: swap the codes and the assertion fails exactly as before.

  It is also plain Pester 3.4-compatible string comparison - no `Should -Be`, no
  `-Because` - because the Windows image ships 3.4 and the suite must run there.
#>
function Get-ExitCodeWithEvidence($Actual, $Expected, $Result, [int]$Tail = 25) {
  $evidence = ''
  if ($null -ne $Result) {
    $lines = @($Result.Out -split "`r?`n" | Where-Object { $_.Trim() -ne '' })
    # The verdict block is at the very END of the output, so the tail always has
    # the RESULT/DETAIL/ABORTED/FAILURES/NOT RUN/EXIT_STATUS lines. The FAIL lines
    # themselves are printed as they happen, so they sit earlier and never reappear
    # in the tail - they are pulled out separately.
    $marks = @($lines | Where-Object { $_ -match '^(FAIL |E2E ABORT|E2E ERROR|E2E INJECTED)' })
    $body = @(($marks + @($lines | Select-Object -Last $Tail)) | Select-Object -Unique)
    $evidence = ($body -join [Environment]::NewLine)
    if ($evidence.Length -gt 4000) { $evidence = $evidence.Substring($evidence.Length - 4000) }
  }
  return ('exit=' + $Actual + ' expected exit=' + $Expected + [Environment]::NewLine +
          '--- what the run reported ---' + [Environment]::NewLine + $evidence)
}

# The script's own machine-readable verdict. A release job reads this line, so
# the contract is about what it says, not about how the source is worded.
function Get-E2EStatus($Out) {
  $m = [regex]::Match($Out, 'E2E_EXIT_STATUS: (.+)')
  if (-not $m.Success) { return $null }
  $fields = @{}
  foreach ($kv in ($m.Groups[1].Value -split '\s+')) {
    if ($kv -match '^(\w+)=(\S+)$') { $fields[$Matches[1]] = $Matches[2] }
  }
  return $fields
}

function Get-ResultLine($Out) {
  $m = [regex]::Match($Out, '=== E2E RESULT: (\d+) passed, (\d+) failed ===')
  if (-not $m.Success) { return $null }
  return [pscustomobject]@{ Pass = [int]$m.Groups[1].Value; Fail = [int]$m.Groups[2].Value }
}

<#
  The run's own machine-readable CLEANUP line: what the cleanup cost, and whether
  it proved the quiesce precondition before deleting the device.

  This is the fact the old cleanup could not state. It decided "who owns port
  3001?" by running a full TCP-table query once per node process on the machine -
  measured at 4 113 ms per query with five test lanes running against ~15 ms
  quiet, 197.7 s for the sweep against 0.1 s - so the cleanup's cost was a
  function of the box, and nothing in the report said so. And when the quiesce
  poll ran out of iterations it deleted the device anyway and reported success,
  having proved nothing at all. Both are now numbers in the run's own output.
#>
function Get-E2ECleanup($Out) {
  $m = [regex]::Match($Out, 'E2E_CLEANUP: (.+)')
  if (-not $m.Success) { return $null }
  $fields = @{}
  foreach ($kv in ($m.Groups[1].Value -split '\s+')) {
    if ($kv -match '^(\w+)=(\S+)$') { $fields[$Matches[1]] = $Matches[2] }
  }
  return $fields
}

function Invoke-FakeRebuild($Root, [switch]$BuildOnly, [switch]$Broken) {
  if ($Broken) {
    # A tsconfig that actually compiles the broken file, and a file that really
    # does not typecheck - a build that "fails" only if tsc is really run.
    Write-AsciiFile (Join-Path $Root 'backend\broken.ts') "const broken: number = 'not a number';`r`n" | Out-Null
    Write-AsciiFile (Join-Path $Root 'backend\tsconfig.json') $TsconfigBroken | Out-Null
  }
  $target = Join-Path $Root 'scripts\rebuild.ps1'
  $argv = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $target, '-Backend')
  if ($BuildOnly) { $argv += '-BuildOnly' }
  return Invoke-ChildPowerShell $argv
}

# ==========================================================================
Describe 'the live E2E gate reports a failed run as a failed process' {
  It 'exits nonzero and names the step when a step errors after enrollment' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'step-error'
      $r = Invoke-E2E $root @('-InjectFailure', 'enrollment') -ArmGate
      # A parameter-binding failure or any other accident would also be nonzero,
      # so the verdict is taken from the run's OWN report, not from the code.
      $r.Out | Should Match "FAIL step 'enrollment' errored"
      $r.Out | Should Match 'E2E INJECTED FAILURE'
      $status = Get-E2EStatus $r.Out
      $status | Should Not BeNullOrEmpty
      $r.Code | Should Not Be 0
      $status.exit | Should Be '1'
      $status.fail | Should Be '1'
      $status.errors | Should Be '0'
      # The steps after the failed one are counted as never run, never as passed.
      $status.missing | Should Be '12'
      $r.Out | Should Match 'E2E NOT RUN'
      $r.Out | Should Match 'inventory rescan remediation'
      # The device existed, so cleanup had real work: it is claimed as an
      # invariant, not as a tail path.
      (Get-CallCount $root 'DELETE' '/devices/dev-stub-0001$') | Should Be 1
      $r.Out | Should Match '16 E2E device cleaned up'
      # MFA was never enabled, so cleanup must not pretend to undo it.
      (Get-CallCount $root 'POST' '/auth/mfa/disable$') | Should Be 0
      (Get-StrayStub).Count | Should Be 0
    } finally { Remove-Scratch }
  }

  It 'exits nonzero when EVERY assertion passed but an error record was never counted' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'uncounted-error'
      $r = Invoke-E2E $root @('-InjectUncounted', 'reports') -ArmGate
      # This is the historical false green, reproduced: the human line says
      # "N passed, 0 failed" and the process still refuses to report success.
      $line = Get-ResultLine $r.Out
      $line | Should Not BeNullOrEmpty
      $line.Pass | Should BeGreaterThan 0
      $line.Fail | Should Be 0
      $status = Get-E2EStatus $r.Out
      $status | Should Not BeNullOrEmpty
      $r.Code | Should Not Be 0
      $status.exit | Should Be '1'
      $status.fail | Should Be '0'
      $status.errors | Should Be '1'
      $status.missing | Should Be '0'
      $r.Out | Should Match 'unclaimed-error-record'
      $r.Out | Should Match 'E2E INJECTED UNCOUNTED ERROR RECORD'
    } finally { Remove-Scratch }
  }

  It 'exits nonzero when a required request times out mid-flow (the live 9a failure)' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'scan-timeout'
      # The real recorded failure: POST /scans/trigger never answers, so the
      # smoke's own -TimeoutSec has to notice. On the old script this produced
      # stderr errors, no "PASS 9a" line, and a successful process.
      Set-StubControl $root @{ hangPaths = @('/api/v1/scans/trigger') }
      $r = Invoke-E2E $root @() -ArmGate
      $r.Out | Should Match "FAIL step 'scan' errored"
      $r.Out | Should Match 'timed out'
      $status = Get-E2EStatus $r.Out
      $status | Should Not BeNullOrEmpty
      $r.Code | Should Not Be 0
      $status.exit | Should Be '1'
      $status.fail | Should Be '1'
      # Every step after the timed-out one is reported as never run, so the
      # totals can never look complete.
      $status.missing | Should Be '6'
      $r.Out | Should Match 'E2E NOT RUN'
      $r.Out | Should Match 'audit rbac mfa reports users vmrctl'
      $r.Out | Should Not Match 'PASS 9a'
      (Get-CallCount $root 'DELETE' '/devices/dev-stub-0001$') | Should Be 1
    } finally { Remove-Scratch }
  }

  It 'counts a failed assertion, keeps running, and still exits nonzero' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'bad-assertion'
      # A real assertion going false is a FAILURE, not a crash: the flow must
      # finish (so the operator sees everything) and the run must still be red.
      Set-StubControl $root @{ chainValid = $false }
      $r = Invoke-E2E $root @() -ArmGate
      $r.Out | Should Match "FAIL 10a audit chainValid"
      $status = Get-E2EStatus $r.Out
      $status | Should Not BeNullOrEmpty
      $r.Code | Should Not Be 0
      $status.exit | Should Be '1'
      $status.fail | Should Be '1'
      $status.errors | Should Be '0'
      # A false assertion does not abort the flow, so nothing is missing.
      $status.missing | Should Be '0'
      $r.Out | Should Match 'PASS 15 vmrctl status works'
      (Get-ResultLine $r.Out).Fail | Should Be 1
    } finally { Remove-Scratch }
  }

  It 'fails the run when a required call returns 500' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'enroll-token-500'
      # A plain HTTP 500 from a required call, before anything was enrolled, so
      # this one costs no quiesce wait.
      Set-StubControl $root @{ failPaths = @('/api/v1/auth/enroll-token') }
      $r = Invoke-E2E $root @() -ArmGate
      $r.Out | Should Match "FAIL step 'enrollment' errored"
      $r.Out | Should Match '500'
      $status = Get-E2EStatus $r.Out
      $r.Code | Should Not Be 0
      $status.exit | Should Be '1'
      $status.fail | Should Be '1'
      $status.missing | Should Be '12'
      # Nothing was enrolled, so there is nothing to clean up - and the run says
      # so instead of pretending it deleted a device.
      (Get-CallCount $root 'POST' '/api/v1/enroll$') | Should Be 0
      (Get-StrayStub).Count | Should Be 0
    } finally { Remove-Scratch }
  }
}

Describe 'cleanup is an invariant, not a tail path' {
  It 'still leaves no leftovers when the cleanup phase itself fails' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'cleanup-failure'
      # A failure in the cleanup phase, before any of its work. Every other
      # cleanup task must still run, and the run must be red.
      $r = Invoke-E2E $root @('-InjectFailure', 'cleanup') -ArmGate
      $status = Get-E2EStatus $r.Out
      $status | Should Not BeNullOrEmpty
      $r.Code | Should Not Be 0
      $status.exit | Should Be '1'
      $status.fail | Should Be '1'
      $r.Out | Should Match 'FAIL cleanup/phase-startup errored'
      # ... and yet: no leftovers.
      (Get-CallCount $root 'DELETE' '/devices/dev-stub-0001$') | Should Be 1
      (Get-CallCount $root 'POST' '/auth/mfa/disable$') | Should BeGreaterThan 0
      (Get-StrayStub).Count | Should Be 0
      @(Get-ChildItem -LiteralPath ([System.IO.Path]::GetTempPath()) -Filter 'vmr-e2e-enroll-*.json' -ErrorAction SilentlyContinue).Count | Should Be 0
    } finally { Remove-Scratch }
  }

  It 'disables the MFA it enabled when the run dies inside the MFA step' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'mfa-cleanup'
      $r = Invoke-E2E $root @('-InjectFailure', 'mfa') -ArmGate
      $r.Out | Should Match "FAIL step 'mfa' errored"
      $status = Get-E2EStatus $r.Out
      $r.Code | Should Not Be 0
      $status.exit | Should Be '1'
      # The steps after mfa never ran; the finally still had to undo the MFA.
      $status.missing | Should Be '3'
      (Get-CallCount $root 'POST' '/auth/mfa/disable$') | Should Be 1
      $r.Out | Should Match 'mfa: disabled again by cleanup'
      (Get-CallCount $root 'DELETE' '/devices/dev-stub-0001$') | Should Be 1
      (Get-StrayStub).Count | Should Be 0
    } finally { Remove-Scratch }
  }
}

Describe 'the gate owns exactly one backend process' {
  It 'exits zero, reports every step, and stops the one backend it started' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'green'
      $r = Invoke-E2E $root @() -ArmGate
      $status = Get-E2EStatus $r.Out
      $status | Should Not BeNullOrEmpty
      # A green run is the ONLY thing that may report success. The expected value
      # carries the run's own reporting, so a red run says WHICH step failed
      # instead of only "Expected 0, but got 1."
      (Get-ExitCodeWithEvidence $r.Code 0 $r) | Should Be (Get-ExitCodeWithEvidence 0 0 $r)
      $status.exit | Should Be '0'
      $status.fail | Should Be '0'
      $status.errors | Should Be '0'
      $status.missing | Should Be '0'
      $line = Get-ResultLine $r.Out
      $line | Should Not BeNullOrEmpty
      $line.Pass | Should BeGreaterThan 30
      $line.Fail | Should Be 0
      # Line-anchored: "0 failed ===" is not a FAIL line, and the point is that a
      # green run prints none of the script's own.
      $r.Out | Should Not Match '(?m)^FAIL '
      $r.Out | Should Not Match 'E2E FAILURES'
      # Every declared step ran.
      $r.Out | Should Match 'E2E DETAIL: 0 errors, 16/16 steps started'
      # ONE backend, and it is gone.
      (Get-BootCount $root) | Should Be 1
      (Get-StrayStub).Count | Should Be 0
      # The flow really did exercise the enrolled identity and the RBAC denies.
      (Get-CallCount $root 'POST' '/agents/dev-stub-0001/heartbeat$') | Should BeGreaterThan 0
      (Get-CallCount $root 'POST' '/agents/dev-stub-0001/inventory$') | Should Be 3
      (Get-CallCount $root 'DELETE' '/devices/dev-stub-0001$') | Should Be 1
      # Every agent-path call carried the fingerprint the enrollment returned -
      # checked per row, because a REAL agent on this machine also polls :3001
      # and the ledger therefore carries foreign traffic the stub refuses.
      $ledger = Read-StubLedger $root
      $ownHeartbeats = @($ledger | Where-Object { $_.event -eq 'request' -and $_.path -eq '/api/v1/agents/dev-stub-0001/heartbeat' })
      $ownHeartbeats.Count | Should BeGreaterThan 0
      @($ownHeartbeats | Where-Object { $_.fingerprint -ne ('a' * 64) }).Count | Should Be 0
      $r.Out | Should Match '11a viewer write blocked'
      $r.Out | Should Match '16 E2E device cleaned up'
    } finally { Remove-Scratch }
  }

  It 'refuses to run when port 3001 already belongs to another process' {
    New-Scratch | Out-Null
    $listener = $null
    try {
      $root = New-FakeRoot 'port-busy'
      $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 3001)
      $listener.Start()
      $r = Invoke-E2E $root @() -ArmGate
      (Get-ExitCodeWithEvidence $r.Code 2 $r) | Should Be (Get-ExitCodeWithEvidence 2 2 $r)
      $r.Out | Should Match 'already owned by another process'
      $r.Out | Should Match 'E2E ABORT'
      # The old flow started a second process here and then tested the first.
      (Get-BootCount $root) | Should Be 0
      $status = Get-E2EStatus $r.Out
      $status.exit | Should Be '2'
      # Refusing to run is not itself a failed assertion, and the run must not
      # invent a cleanup failure for a process it never started.
      $status.fail | Should Be '0'
      $status.errors | Should Be '0'
      $r.Out | Should Not Match 'cleanup/backend-process'
      $r.Out | Should Match 'this run started no process'
      # ... and it did not kill the listener that owns the port either: something
      # can still connect to it after the run.
      $client = New-Object System.Net.Sockets.TcpClient
      try {
        $client.Connect('127.0.0.1', 3001)
        $client.Connected | Should Be $true
      } finally { $client.Close() }
    } finally {
      if ($listener) { try { $listener.Stop() } catch {} }
      Remove-Scratch
    }
  }

  It 'aborts on migration drift before it boots anything' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'drift'
      Set-StubControl $root @{ driftExit = $true; missingMigration = '20260925020000_enrollment_claim' }
      $r = Invoke-E2E $root @() -ArmGate
      (Get-ExitCodeWithEvidence $r.Code 2 $r) | Should Be (Get-ExitCodeWithEvidence 2 2 $r)
      $r.Out | Should Match 'not at the current migration'
      $r.Out | Should Match '20260925020000_enrollment_claim'
      # The operator guidance the smoke adds around the gate's own report. (That
      # the real gate never migrates is check-migration-drift's own contract test;
      # here the fake gate could not migrate anything anyway.)
      $r.Out | Should Match 'Back up prisma\\dev.db first'
      (Get-E2EStatus $r.Out).exit | Should Be '2'
      (Get-BootCount $root) | Should Be 0
      # The preflight resolved the fake root's own gate, by absolute path and
      # with the working directory anchored to that root: the probe lands there
      # and NOWHERE in the real repository.
      (Test-Path -LiteralPath (Join-Path $root 'backend\drift-probe.txt')) | Should Be $true
      (Test-Path -LiteralPath (Join-Path $RepoRoot 'backend\drift-probe.txt')) | Should Be $false
      (Test-Path -LiteralPath (Join-Path $RepoRoot 'drift-probe.txt')) | Should Be $false
      # No build happened either: the abort is before the rebuild.
      (Test-Path -LiteralPath (Join-Path $root 'backend\service-was-started.marker')) | Should Be $false
    } finally { Remove-Scratch }
  }
}

Describe 'the test-only injection switches cannot be used to fake a green run' {
  It 'refuses an injection without the contract gate and starts nothing' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'gate-refused'
      $r = Invoke-E2E $root @('-InjectFailure', 'scan')
      $r.Code | Should Not Be 0
      (Get-ExitCodeWithEvidence $r.Code 2 $r) | Should Be (Get-ExitCodeWithEvidence 2 2 $r)
      $r.Out | Should Match 'are test-only'
      $r.Out | Should Match 'never make one pass'
      (Get-BootCount $root) | Should Be 0
      (Test-Path -LiteralPath (Join-Path $root 'backend\drift-probe.txt')) | Should Be $false
      $status = Get-E2EStatus $r.Out
      $status.exit | Should Be '2'
    } finally { Remove-Scratch }
  }

  It 'refuses a gated injection of a step it does not declare' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'gate-unknown-step'
      $r = Invoke-E2E $root @('-InjectFailure', 'not-a-step') -ArmGate
      (Get-ExitCodeWithEvidence $r.Code 2 $r) | Should Be (Get-ExitCodeWithEvidence 2 2 $r)
      $r.Out | Should Match 'is not a declared step'
      (Get-BootCount $root) | Should Be 0
    } finally { Remove-Scratch }
  }
}

Describe 'every run uses its own fixture identity' {
  It 'names a different fixture host on every run' {
    New-Scratch | Out-Null
    try {
      # -InjectFailure login stops the run at the FIRST step, so this compares two
      # runs without paying for the quiesce wait twice. The enrolled identity is
      # checked against the same value in the enrollment test above.
      $rootA = New-FakeRoot 'fixture-a'
      $rA = Invoke-E2E $rootA @('-InjectFailure', 'login') -ArmGate
      $rA.Code | Should Be 1
      $hostA = [regex]::Match($rA.Out, 'fixture (E2E-HOST-[0-9a-f]+)').Groups[1].Value
      $hostA | Should Match '^E2E-HOST-[0-9a-f]{8}$'

      $rootB = New-FakeRoot 'fixture-b'
      $rB = Invoke-E2E $rootB @('-InjectFailure', 'login') -ArmGate
      $rB.Code | Should Be 1
      $hostB = [regex]::Match($rB.Out, 'fixture (E2E-HOST-[0-9a-f]+)').Groups[1].Value
      $hostB | Should Match '^E2E-HOST-[0-9a-f]{8}$'
      # A fixed E2E-HOST-01 (what this smoke used to enroll every single run)
      # would make two runs - or a rerun after an interrupted one - collide.
      $hostB | Should Not Be $hostA
    } finally { Remove-Scratch }
  }

  It 'enrolls the CSR subject it announced, not a leftover constant' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'fixture-enrolled'
      $r = Invoke-E2E $root @('-InjectFailure', 'enrollment') -ArmGate
      $r.Code | Should Not Be 0
      $announced = [regex]::Match($r.Out, 'fixture (E2E-HOST-[0-9a-f]+)').Groups[1].Value
      $csrCn = [regex]::Match($r.Out, 'CN=(E2E-HOST-[0-9a-f]+)').Groups[1].Value
      $csrCn | Should Be $announced
      # What the server was ACTUALLY asked to enroll carries the same identity.
      # Read the ledger's parsed `ids`, NOT the truncated `body`: the enroll
      # payload's CSR is ~960 chars and `body` is cut at 600, so regexing `body`
      # for `hostname` reads a string that cannot hold it. See the stub logger.
      $row = Read-StubLedger $root | Where-Object { $_.event -eq 'request' -and $_.path -eq '/api/v1/enroll' } | Select-Object -First 1
      $row | Should Not BeNullOrEmpty
      # And the CSR really is in that request - otherwise `ids` could be empty for
      # a reason unrelated to ordering, which is the mistake this assertion made.
      ([string]$row.ids.csr) | Should Match '^\[string \d+\]$'
      [string]$row.ids.hostname | Should Be $announced
    } finally { Remove-Scratch }
  }
}

Describe 'the suite exercises the shipped script and touches nothing real' {
  It 'runs the shipped files byte for byte and leaves the live database alone' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'isolation'
      # The script under test is the shipped one, not a copy someone edited.
      (Get-FileHash -LiteralPath (Join-Path $root 'backend\e2e-test.ps1') -Algorithm SHA256).Hash | Should Be (Get-FileHash -LiteralPath $RealE2E -Algorithm SHA256).Hash
      (Get-FileHash -LiteralPath (Join-Path $root 'scripts\rebuild.ps1') -Algorithm SHA256).Hash | Should Be (Get-FileHash -LiteralPath $RealRebuild -Algorithm SHA256).Hash

      # Fingerprint the real database directory (dev.db and its sidecars) and the
      # real log directory: a full run must not move a byte in either.
      $livePrisma = Join-Path $RepoRoot 'backend\prisma'
      $liveLogs = Join-Path $RepoRoot 'backend\logs'
      $prismaBefore = Get-FileHash -LiteralPath (Join-Path $livePrisma 'dev.db') -Algorithm SHA256 -ErrorAction SilentlyContinue
      $logsBefore = Test-Path -LiteralPath $liveLogs

      $r = Invoke-E2E $root @() -ArmGate
      (Get-ExitCodeWithEvidence $r.Code 0 $r) | Should Be (Get-ExitCodeWithEvidence 0 0 $r)
      (Get-E2EStatus $r.Out).exit | Should Be '0'

      $prismaAfter = Get-FileHash -LiteralPath (Join-Path $livePrisma 'dev.db') -Algorithm SHA256 -ErrorAction SilentlyContinue
      if ($null -ne $prismaBefore) {
        $prismaAfter.Hash | Should Be $prismaBefore.Hash
      } else {
        # No dev.db in this checkout: the suite must not have created one.
        (Test-Path -LiteralPath (Join-Path $livePrisma 'dev.db')) | Should Be $false
      }
      (Test-Path -LiteralPath $liveLogs) | Should Be $logsBefore
      # The drift gate ran in the fake root, not in the real backend.
      (Test-Path -LiteralPath (Join-Path $RepoRoot 'backend\drift-probe.txt')) | Should Be $false
      (Test-Path -LiteralPath (Join-Path $RepoRoot 'drift-probe.txt')) | Should Be $false
      (Test-Path -LiteralPath (Join-Path $RepoRoot 'backend\stub-ledger.jsonl')) | Should Be $false
    } finally { Remove-Scratch }
  }
}

Describe 'the cleanup asks for facts instead of guessing at them' {
  It 'stops the backend without probing every node process on the machine' {
    New-Scratch | Out-Null
    $decoys = @()
    try {
      $root = New-FakeRoot 'port-sweep-cost'
      # Real node processes that hold NO port: exactly the population the old
      # cleanup walked, one full TCP-table query each, to find the one process
      # that mattered. On a quiet box that is invisible; with five test lanes
      # running, each query measured 4 113 ms, so the sweep was 197.7 s of a run
      # whose real work is 110 s. The dependence is on the MACHINE, and it is
      # now a number the run reports about itself.
      $decoyScript = Join-Path $script:Scratch 'decoy.js'
      Write-AsciiFile $decoyScript "setTimeout(function () {}, 900000);`r`n" | Out-Null
      for ($i = 0; $i -lt 24; $i++) {
        $decoys += Start-Process -FilePath 'node' -ArgumentList $decoyScript -WindowStyle Hidden -PassThru
      }
      # The decoys are really there, or the assertion below proves nothing.
      @(Get-Process -Id $decoys.Id -ErrorAction SilentlyContinue).Count | Should Be 24

      $r = Invoke-E2E $root @() -ArmGate
      (Get-ExitCodeWithEvidence $r.Code 0 $r) | Should Be (Get-ExitCodeWithEvidence 0 0 $r)

      $cleanup = Get-E2ECleanup $r.Out
      $cleanup | Should Not BeNullOrEmpty
      # Measured on this box with the 24 decoys running: portQueries=3 (the
      # backstop, the release wait, and its final check) against 43+ for a sweep
      # that probes per node process. The bound is 6 rather than 3 so a legitimate
      # extra port check does not break this, while 24 decoys still cannot hide.
      [int]$cleanup.portQueries | Should BeLessThan 6
      # ... and the cleanup still reported on the precondition it had to establish.
      [int]$cleanup.quiesceReads | Should Be 3
      $cleanup.quiesceConverged | Should Be 'True'
      # Single ownership still proved: the port is free and this run's stub is gone.
      (Get-BootCount $root) | Should Be 1
      (Get-StrayStub).Count | Should Be 0
      # The decoys were never this run's business, and none of them was touched.
      @(Get-Process -Id $decoys.Id -ErrorAction SilentlyContinue).Count | Should Be 24
    } finally {
      foreach ($d in $decoys) { try { Stop-Process -Id $d.Id -Force -ErrorAction SilentlyContinue } catch {} }
      Remove-Scratch
    }
  }

  It 'does not mistake a failed quiesce read for a drain that is still running' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'quiesce-read-failure'
      # The quiesce poll is the only caller that asks for limit=1, so this fails
      # the first two polls of the cleanup and nothing in the declared flow.
      # A transient read failure is what a busy machine produces, and the old
      # poll counted it as "not stable yet": it reset the two-strikes counter, so
      # one bad moment restarted convergence, at 10s of timeout plus 30s of sleep
      # apiece, twelve times over, before deleting the device regardless.
      Set-StubControl $root @{ quiesceFailFirst = 2 }
      $r = Invoke-E2E $root @() -ArmGate
      (Get-ExitCodeWithEvidence $r.Code 0 $r) | Should Be (Get-ExitCodeWithEvidence 0 0 $r)

      $cleanup = Get-E2ECleanup $r.Out
      $cleanup | Should Not BeNullOrEmpty
      [int]$cleanup.quiesceFailedReads | Should Be 2
      # THREE successful observations, not five. A read that failed is not a
      # sample of the findings total: it can neither advance convergence nor
      # reset it. Counting it either way is the defect.
      [int]$cleanup.quiesceReads | Should Be 3
      $cleanup.quiesceConverged | Should Be 'True'
      # The device really was deleted, and the drain really was waited out.
      (Get-CallCount $root 'DELETE' '/devices/dev-stub-0001$') | Should Be 1
      $r.Out | Should Match '16 E2E device cleaned up'
    } finally { Remove-Scratch }
  }
}

Describe 'rebuild.ps1 -BuildOnly is a real behavioural switch' {
  It 'builds without stopping or starting any service' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'rebuild-buildonly'
      $r = Invoke-FakeRebuild $root -BuildOnly
      $r.Code | Should Be 0
      $r.Out | Should Match 'backend build OK'
      $r.Out | Should Match 'build-only: not stopping or starting the service'
      # Nothing was started: no `npm start`, so the marker the fake root's start
      # script writes does not exist, and nothing is listening.
      (Test-Path -LiteralPath (Join-Path $root 'backend\service-was-started.marker')) | Should Be $false
      (Get-StrayStub).Count | Should Be 0
    } finally { Remove-Scratch }
  }

  It 'starts the service when -BuildOnly is absent (so the switch is not cosmetic)' {
    New-Scratch | Out-Null
    $started = $null
    $startedAt = Get-Date
    try {
      $root = New-FakeRoot 'rebuild-restart'
      $r = Invoke-FakeRebuild $root
      $r.Code | Should Be 0
      $r.Out | Should Match 'backend UP'
      (Test-Path -LiteralPath (Join-Path $root 'backend\service-was-started.marker')) | Should Be $true
      $stray = @(Get-StrayStub)
      $stray.Count | Should Be 1
      $started = $stray[0]
    } finally {
      # Undo what this test started: the fake service by pid, and the console
      # window rebuild.ps1 opened for it (only one that did not already exist).
      if ($started) { try { Stop-Process -Id $started -Force -ErrorAction SilentlyContinue } catch {} }
      Get-Process | Where-Object { $_.MainWindowTitle -like 'VMR Backend*' -and $_.StartTime -ge $startedAt } | ForEach-Object {
        try { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue } catch {}
      }
      Remove-Scratch
    }
  }

  It 'fails a broken build and still starts nothing' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'rebuild-broken'
      $r = Invoke-FakeRebuild $root -BuildOnly -Broken
      $r.Code | Should Not Be 0
      $r.Code | Should Be 1
      $r.Out | Should Match 'REBUILD FAILED: backend tsc build failed'
      (Test-Path -LiteralPath (Join-Path $root 'backend\service-was-started.marker')) | Should Be $false
      (Get-StrayStub).Count | Should Be 0
    } finally { Remove-Scratch }
  }
}
