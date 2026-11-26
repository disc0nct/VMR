# P2 Task 30 — the Windows lifecycle scripts honour a VERIFIED postcondition.
#
# Run:
#   powershell -NoProfile -ExecutionPolicy Bypass -Command "Import-Module Pester -RequiredVersion 4.10.1 -Force; Invoke-Pester -Script scripts\windows-lifecycle.contract.test.ps1 -Show Summary -PassThru"
#
# What was wrong (the defect class this file exists to close):
#   - stop-windows.ps1 killed what it could find, printed "Stopped." and exited 0
#     whether or not 3000/3001 were actually free. A port held by anything it
#     did not own produced a green result and then a baffling "Port 3001 already
#     in use" on the next start.
#   - scripts/rebuild.ps1 ended its stop phase with `Start-Sleep -Seconds 2` and
#     then accepted ANY 200 on the port as "the new service is up". Losing that
#     race is invisible: the replacement server cannot bind, the previous one
#     keeps answering /health, and the rebuild reports a green restart of a
#     service that died.
#   - run-windows.ps1 printed "=== VMR Running on Windows ===" BEFORE it had
#     waited for anything, polled only the backend, never the console, and when
#     the backend did not come up it printed a yellow note and exited 0.
#
# How this file proves the fix. Every assertion runs the SHIPPED code:
#   - stop-windows.ps1 is executed, in a child powershell, against a REAL
#     disposable listener on a disposable port, and the verdict is read from the
#     process exit code.
#   - scripts/rebuild.ps1 is executed byte-for-byte out of this repository, in a
#     disposable fake repo root (mklink'd node_modules, a one-file tsconfig and a
#     stub `npm start`), against a REAL impostor on :3001.
#   - run-windows.ps1's readiness gate is loaded the way
#     scripts/check-run-windows-contract.ps1 already loads its production gate -
#     the REAL functions, driven against REAL listeners that answer 200, answer
#     404, and never answer at all.
#
# It needs :3000 and :3001 FREE for the rebuild tests, because those drive the
# real 3001 the way an operator does. That is a HARD FAILURE and not a skip: a
# suite that skips itself proves nothing. It never touches backend\prisma\dev.db,
# never writes inside the repository, and never kills a process it did not start:
# every port it uses is either a disposable high port it verified was free, or
# 3000/3001 which it verified were free before it began.
#
# Pester 3.4/4 `Should` syntax (no dashes), like the other two Windows contract
# suites, so it runs on the image's default 3.4.0 as well as under 4.10.1. Under
# both, the Describe bodies run during DISCOVERY and the It bodies run after the
# whole file has been read - so every helper is declared above the first
# Describe, and every cleanup lives in the It that created the fixture.

$ErrorActionPreference = 'Stop'
$RepoRoot = Split-Path -Parent $PSScriptRoot
$RealStop = Join-Path $RepoRoot 'stop-windows.ps1'
$RealRun = Join-Path $RepoRoot 'run-windows.ps1'
$RealRebuild = Join-Path $RepoRoot 'scripts\rebuild.ps1'
$RealConsoleEnvLib = Join-Path $RepoRoot 'scripts\lib\vmr-console-env.ps1'
$RealNodeModules = Join-Path $RepoRoot 'node_modules'

$script:Started = @()      # every process this suite launched, for the invariant check
$script:Scratch = $null    # the disposable fake-repo-root parent
# Every cleanup is scoped to windows that appeared after this moment, so a VMR
# window the operator opened before the suite ran is never touched.
$script:TestStartedAt = Get-Date

# ---------------------------------------------------------------------------
# Fixtures and helpers. Declared here, in this file: no helper is inherited from
# another suite and no assumed global is referenced.
# ---------------------------------------------------------------------------

function Get-ListeningOwner([int]$Port) {
  try {
    $c = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
    if ($c.Count -gt 0) { return [int]$c[0].OwningProcess }
  } catch {}
  return 0
}

function Test-PortBusy([int]$Port) {
  if ((Get-ListeningOwner $Port) -ne 0) { return $true }
  try {
    $client = New-Object Net.Sockets.TcpClient
    try {
      $iar = $client.BeginConnect("127.0.0.1", $Port, $null, $null)
      if ($iar.AsyncWaitHandle.WaitOne(400) -and $client.Connected) { return $true }
    } finally { $client.Close() }
  } catch {}
  return $false
}

function Assert-FixtureOwnsPort([int]$Port, $Proc, [string]$What) {
  # A fixture that merely found the port BUSY is not a fixture: something else
  # may be holding it (a sibling lane's e2e run, an operator's stack), and every
  # assertion built on it would then describe that stranger's behaviour. The
  # fixture must be the OWNER.
  $owner = Get-ListeningOwner $Port
  if ($owner -ne $Proc.Id) {
    throw "$What (PID $($Proc.Id)) never owned port $Port - it is held by PID $owner. This suite needs :3001 to itself; close whatever holds it and re-run."
  }
}

<#
  Re-check, immediately before a test that is ABOUT :3001, that :3001 is still
  free. The preflight runs once per suite; a sibling lane can take the port in
  between, and a test that silently measured the wrong process is worse than one
  that refuses to run.
#>
function Assert-PortAvailable([int]$Port) {
  if (Test-PortBusy $Port) {
    $owner = Get-ListeningOwner $Port
    $who = 'an unknown process'
    if ($owner -ne 0) {
      $p = Get-Process -Id $owner -ErrorAction SilentlyContinue
      if ($p) { $who = "$($p.ProcessName) (PID $owner)" }
    }
    throw "port $Port is held by $who. This suite needs :3001 to itself - stop that process (or wait for the lane using it) and re-run."
  }
}

<#
  A real listening process that is NOT a VMR service: a PowerShell TcpListener
  answering {"status":"ok"} on /health and 404 on anything else. This is the
  shape of the orphan an operator actually meets - a port proxy, a leftover
  process under another name, an ssh tunnel - and it is exactly the case
  stop-windows.ps1 used to report "Stopped." about.
#>
function Start-ForeignListener([int]$Port) {
  $body = @"
`$l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $Port)
`$l.Start()
while (`$true) {
  try {
    `$c = `$l.AcceptTcpClient()
    `$s = `$c.GetStream()
    `$buf = New-Object byte[] 2048
    `$n = `$s.Read(`$buf, 0, 2048)
    `$req = [Text.Encoding]::ASCII.GetString(`$buf, 0, `$n)
    if (`$req -like '* /health *') {
      `$payload = [Text.Encoding]::ASCII.GetBytes('{"status":"ok"}')
      `$head = "HTTP/1.1 200 OK`r`nContent-Type: application/json`r`nContent-Length: `$(`$payload.Length)`r`nConnection: close`r`n`r`n"
    } else {
      `$payload = [Text.Encoding]::ASCII.GetBytes('not found')
      `$head = "HTTP/1.1 404 Not Found`r`nContent-Type: text/plain`r`nContent-Length: `$(`$payload.Length)`r`nConnection: close`r`n`r`n"
    }
    `$hb = [Text.Encoding]::ASCII.GetBytes(`$head)
    `$s.Write(`$hb, 0, `$hb.Length)
    `$s.Write(`$payload, 0, `$payload.Length)
    `$s.Flush()
    `$c.Close()
  } catch { }
}
"@
  $file = Join-Path $env:TEMP ("vmr-t30-foreign-$Port.ps1")
  [System.IO.File]::WriteAllText($file, $body, [System.Text.Encoding]::ASCII)
  $p = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') `
    -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $file) -PassThru -WindowStyle Hidden
  $script:Started += $p
  $deadline = (Get-Date).AddSeconds(20)
  while ((Get-Date) -lt $deadline -and (Get-ListeningOwner $Port) -ne $p.Id) { Start-Sleep -Milliseconds 200 }
  Assert-FixtureOwnsPort $Port $p 'the disposable foreign listener'
  return $p
}

<#  A real listening process that IS shaped like a VMR service: a node http server. #>
function Start-NodeListener([int]$Port, [string]$MarkerDir) {
  $marker = (($MarkerDir -replace '\\', '/') + "/node-listener-$Port.marker")
  $code = "const http=require('http');const fs=require('fs');fs.writeFileSync('$marker','x');http.createServer((q,r)=>{r.writeHead(200,{'Content-Type':'application/json'});r.end(JSON.stringify({status:'ok'}))}).listen($Port);"
  $file = Join-Path $env:TEMP ("vmr-t30-node-$Port.js")
  [System.IO.File]::WriteAllText($file, $code, [System.Text.Encoding]::ASCII)
  $p = Start-Process -FilePath 'node' -ArgumentList @($file) -PassThru -WindowStyle Hidden
  $script:Started += $p
  $deadline = (Get-Date).AddSeconds(25)
  while ((Get-Date) -lt $deadline -and (Get-ListeningOwner $Port) -ne $p.Id) { Start-Sleep -Milliseconds 200 }
  Assert-FixtureOwnsPort $Port $p 'the disposable node listener'
  return $p
}

<#
  Run a child powershell and keep its stderr as DATA. $ErrorActionPreference is
  relaxed for the call: in PowerShell 5.1 a native command's stderr becomes a
  terminating NativeCommandError as soon as it is redirected, so a child that
  legitimately writes to stderr would throw here instead of being judged by its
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

function Invoke-StopScript([string]$Ports, [int]$TimeoutSec = 12) {
  $argv = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $RealStop, '-TimeoutSec', "$TimeoutSec", '-Port', $Ports)
  return Invoke-ChildPowerShell $argv
}

<#
  A disposable fake repo root holding the REAL scripts/rebuild.ps1, byte for
  byte, plus a one-file tsconfig and a stub `npm start` - the same shape
  backend\e2e-test.contract.test.ps1 builds, for the same reason: the contract
  must be about the shipped script, not about a paraphrase of it.
#>
function New-FakeRoot([string]$Name) {
  $root = Join-Path $script:Scratch $Name
  foreach ($d in @('backend', 'scripts', 'logs')) {
    New-Item -ItemType Directory -Path (Join-Path $root $d) -Force | Out-Null
  }
  # `npx tsc` has to resolve from inside the fake root. A JUNCTION gives it the
  # real modules without putting anything in the real tree; it is removed
  # non-recursively so the target can never be deleted. mklink refuses to
  # overwrite, so the link path must not exist yet.
  $link = Join-Path $root 'node_modules'
  $mk = cmd /c mklink /J $link $RealNodeModules 2>&1 | Out-String
  if (-not (Test-Path -LiteralPath (Join-Path $link '.bin'))) { throw "could not link node_modules into the fake root ($link): $mk" }

  [System.IO.File]::Copy($RealRebuild, (Join-Path $root 'scripts\rebuild.ps1'), $true)
  if ((Get-FileHash -LiteralPath (Join-Path $root 'scripts\rebuild.ps1') -Algorithm SHA256).Hash -ne
      (Get-FileHash -LiteralPath $RealRebuild -Algorithm SHA256).Hash) {
    throw 'the fake root rebuild.ps1 is not the shipped file (hash mismatch)'
  }

  # The shared settings lib that the shipped rebuild.ps1 dot-sources, copied byte
  # for byte and hash-verified the same way rebuild.ps1 itself is. Without it
  # every case below fails at rebuild.ps1's dot-source rather than at the
  # behaviour under test - which is how three of these tests were briefly
  # reporting a verdict about a missing file instead of about an exit code.
  New-Item -ItemType Directory -Path (Join-Path $root 'scripts\lib') -Force | Out-Null
  [System.IO.File]::Copy($RealConsoleEnvLib, (Join-Path $root 'scripts\lib\vmr-console-env.ps1'), $true)
  if ((Get-FileHash -LiteralPath (Join-Path $root 'scripts\lib\vmr-console-env.ps1') -Algorithm SHA256).Hash -ne
      (Get-FileHash -LiteralPath $RealConsoleEnvLib -Algorithm SHA256).Hash) {
    throw 'the fake root vmr-console-env.ps1 is not the shipped file (hash mismatch)'
  }

  # A tsconfig that really compiles, over one file that really typechecks.
  $tsconfig = '{ "compilerOptions": { "outDir": "dist", "rootDir": ".", "module": "commonjs", "target": "es2020", "moduleResolution": "node", "esModuleInterop": true, "skipLibCheck": true, "strict": false }, "include": ["noop.ts"] }'
  [System.IO.File]::WriteAllText((Join-Path $root 'backend\tsconfig.json'), $tsconfig, [System.Text.Encoding]::ASCII)
  [System.IO.File]::WriteAllText((Join-Path $root 'backend\noop.ts'), "const x: number = 1;`r`nexport { x };`r`n", [System.Text.Encoding]::ASCII)

  # What `npm --prefix backend run start` runs.
  $pkg = '{ "name": "t30-fake", "version": "1.0.0", "private": true, "scripts": { "start": "node service-stub.js" } }'
  [System.IO.File]::WriteAllText((Join-Path $root 'backend\package.json'), $pkg, [System.Text.Encoding]::ASCII)
  return $root
}

# `$T30_BIND` is read from the environment the child inherits, so one stub file
# serves every case: 3001 = a healthy service, 0 = a service that never listens.
$ServiceStubJs = @'
const http = require("http");
const fs = require("fs");
const path = require("path");
fs.writeFileSync(path.join(process.cwd(), "service-was-started.marker"), "npm start ran\n");
fs.writeFileSync(path.join(process.cwd(), "service.pid"), String(process.pid));
const port = Number(process.env.T30_BIND || 0);
if (port > 0) {
  http.createServer((req, res) => {
    if (req.url === "/health") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ status: "ok", service: "t30-fake-root" }));
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end("<html>ok</html>");
  }).listen(port);
} else {
  // A service that starts and immediately dies: the shape of a boot that failed.
  setTimeout(() => process.exit(3), 500);
}
'@

function Invoke-FakeRebuild($Root, [switch]$BuildOnly, [string]$Bind = '3001') {
  [System.IO.File]::WriteAllText((Join-Path $Root 'backend\service-stub.js'), $ServiceStubJs, [System.Text.Encoding]::ASCII)
  $had = $null -ne $env:T30_BIND
  $previous = $env:T30_BIND
  try {
    $env:T30_BIND = $Bind
    $argv = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $Root 'scripts\rebuild.ps1'), '-Backend')
    if ($BuildOnly) { $argv += '-BuildOnly' }
    return Invoke-ChildPowerShell $argv
  } finally {
    if ($had) { $env:T30_BIND = $previous } else { Remove-Item Env:T30_BIND -ErrorAction SilentlyContinue }
  }
}

function Stop-FixtureProcess($Proc) {
  if (-not $Proc) { return }
  foreach ($one in @($Proc)) {
    if (-not $one) { continue }
    try {
      $p = Get-Process -Id $one.Id -ErrorAction SilentlyContinue
      if ($p) { Stop-Process -Id $one.Id -Force -ErrorAction SilentlyContinue }
    } catch {}
  }
}

<#
  Every process whose command line names THIS fake root - the `cmd /k` window
  rebuild.ps1 opened, the npm shim, the stub service. Scoped by path, so nothing
  outside the disposable root is ever touched, and it is what makes the root
  removable: a live process holding a directory as its working directory keeps a
  handle on it and the removal fails.
#>
function Stop-ProcessesUnder($Root) {
  if (-not $Root) { return }
  $needle = [regex]::Escape($Root)
  Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
    $_.CommandLine -and $_.CommandLine -match $needle
  } | ForEach-Object {
    # The redirect is INSIDE the cmd string so taskkill's own "not found"
    # chatter can never become a PowerShell error record in a test.
    cmd /c "taskkill /PID $($_.ProcessId) /T /F >nul 2>&1" | Out-Null
  }
}

function Stop-ListenerOnPort([int]$Port) {
  $owner = Get-ListeningOwner $Port
  if ($owner -ne 0) { try { Stop-Process -Id $owner -Force -ErrorAction SilentlyContinue } catch {} }
}

function Cleanup-FakeRoot($Root) {
  if (-not $Root) { return }
  # The stub service records its own pid, so its tree can be killed directly too.
  $pidFile = Join-Path $Root 'backend\service.pid'
  if (Test-Path -LiteralPath $pidFile) {
    $childPid = 0
    [void][int]::TryParse(([System.IO.File]::ReadAllText($pidFile)).Trim(), [ref]$childPid)
    if ($childPid -ne 0) { cmd /c "taskkill /PID $childPid /T /F >nul 2>&1" | Out-Null }
  }
  # The console window rebuild.ps1 opened, and only windows that appeared while
  # this suite was running.
  Get-Process -ErrorAction SilentlyContinue | Where-Object {
    $_.MainWindowTitle -like 'VMR Backend*' -and $_.StartTime -ge $script:TestStartedAt
  } | ForEach-Object { try { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue } catch {} }
  # A console window started by `cmd /k title VMR Backend && npm ...` keeps the
  # fake root as its CWD but often has no MainWindowTitle in a headless/remote
  # session, and its CommandLine names no path under the root. Kill those too,
  # scoped to windows this suite created, or the final "no roots left" check
  # reports a directory that is only held open by the service window.
  Get-CimInstance Win32_Process -Filter "Name = 'cmd.exe'" -ErrorAction SilentlyContinue | Where-Object {
    $_.CommandLine -like '*title VMR Backend*' -and
      (Get-Process -Id $_.ProcessId -ErrorAction SilentlyContinue).StartTime -ge $script:TestStartedAt
  } | ForEach-Object { cmd /c "taskkill /PID $($_.ProcessId) /T /F >nul 2>&1" | Out-Null }

  if (Test-Path -LiteralPath $Root) {
    # node_modules is a JUNCTION: remove the link non-recursively so the real
    # tree can never be deleted through it.
    $link = Join-Path $Root 'node_modules'
    if (Test-Path -LiteralPath $link) { cmd /c "rmdir `"$link`" >nul 2>&1" | Out-Null }
    # A live process holding the directory as its working directory keeps a
    # handle on it, so keep sweeping and retrying rather than leaving a root
    # (and its junction) behind in TEMP.
    for ($i = 0; $i -lt 20 -and (Test-Path -LiteralPath $Root); $i++) {
      Stop-ProcessesUnder $Root
      Remove-Item -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue
      if (Test-Path -LiteralPath $Root) { Start-Sleep -Milliseconds 300 }
    }
  }
}

# ---------------------------------------------------------------------------
# Preflight. A busy 3000/3001 is a FAILURE, never a skip.
# ---------------------------------------------------------------------------
$BusyPorts = @(3000, 3001) | Where-Object { Test-PortBusy $_ }
if ($BusyPorts.Count -gt 0) {
  Write-Host "PREFLIGHT FAILURE: port(s) $($BusyPorts -join ', ') are in use." -ForegroundColor Red
  Write-Host "This suite drives the real :3001 the way an operator does, so it must own that port." -ForegroundColor Red
  Write-Host "Run .\stop-windows.ps1 (or close whatever holds it) and re-run. Nothing was started." -ForegroundColor Red
  exit 1
}
if (-not (Test-Path -LiteralPath $RealNodeModules)) {
  Write-Host 'PREFLIGHT FAILURE: node_modules is missing; run npm ci at the repository root first.' -ForegroundColor Red
  exit 1
}

# Two disposable high ports for the stop tests, plus two for the gate tests.
# Each is verified free, so this suite can never end up killing a process it did
# not start.
$StopPortA = 39117
$StopPortB = 39118
foreach ($p in @($StopPortA, $StopPortB, 39121, 39122, 39123, 39124, 39125, 39126, 39127, 39128)) {
  if (Test-PortBusy $p) {
    Write-Host "PREFLIGHT FAILURE: the disposable port $p is in use. Free it and re-run." -ForegroundColor Red
    exit 1
  }
}

$script:Scratch = Join-Path ([System.IO.Path]::GetTempPath()) ("vmr-t30-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Path $script:Scratch -Force | Out-Null

# ---------------------------------------------------------------------------
# The run-windows.ps1 readiness gate: the REAL functions, loaded the way
# scripts/check-run-windows-contract.ps1 already loads the launcher's real
# production gate. Everything above the boot-mode marker is loaded verbatim; the
# launcher's own plumbing (param(), Set-Location $PSScriptRoot, the dotenv seed)
# is stripped because those are illegal outside a script file.
# ---------------------------------------------------------------------------
$runText = [System.IO.File]::ReadAllText($RealRun)
$marker = '# Resolve the boot mode BEFORE anything expensive happens'
$markerAt = $runText.IndexOf($marker)
if ($markerAt -lt 0) { Write-Host 'PREFLIGHT FAILURE: the run-windows.ps1 boot-mode marker is gone; the gate cannot be loaded.' -ForegroundColor Red; exit 1 }
$prelude = $runText.Substring(0, $markerAt)
$prelude = [regex]::Replace($prelude, '(?s)\A.*?param\(\s*\[switch\]\$Production\s*\)', '')
$prelude = [regex]::Replace($prelude, '(?m)^\s*Set-Location \$PSScriptRoot\s*$', '')
$prelude = [regex]::Replace($prelude, '(?m)^\s*\$VmrRoot = \$PSScriptRoot\s*$', '')
$prelude = [regex]::Replace($prelude, '(?m)^\s*\$DotEnv = Read-DotEnv .*$', '')
# The shared settings lib is dot-sourced BY PATH, which is empty in a bare
# scriptblock - the same reason as the four lines above. Loaded from the REAL file
# immediately after, so the gate functions below run against the shipped
# Get-VmrSetting rather than a paraphrase of it.
$prelude = [regex]::Replace($prelude, '(?m)^\s*\. \(Join-Path \$PSScriptRoot .*$', '')
. ([scriptblock]::Create($prelude))
$VmrRoot = $RepoRoot
$DotEnv = @{}
. (Join-Path $RepoRoot 'scripts\lib\vmr-console-env.ps1')
foreach ($fn in @('Get-VmrPortOwner', 'Test-VmrPortFree', 'Wait-VmrPortReleased', 'Test-VmrHttpReady', 'Wait-VmrStartup')) {
  if (-not (Get-Command $fn -ErrorAction SilentlyContinue)) {
    Write-Host "PREFLIGHT FAILURE: run-windows.ps1 does not define $fn - the readiness gate is missing." -ForegroundColor Red
    exit 1
  }
}

#
# ORDERING NOTE: the :3001 rebuild tests run FIRST. They need :3001 to
# themselves, and on a busy machine another lane can take the port in the
# seconds between the preflight and the rebuild block. Running them first
# minimises that window; it does not remove it, which is why every one of
# those tests re-checks :3001 and why a busy port is a hard failure rather
# than a skip.

# ===========================================================================
Describe 'rebuild.ps1 proves the port was released and that ITS OWN service answered' {
  It 'refuses to call a restart successful when an impostor still owns :3001' {
    # The impostor answers /health with {"status":"ok"} - exactly what the old
    # poll accepted - and it is not a node process, so the stop phase cannot kill
    # it. The old script slept 2s, started a replacement that could not bind,
    # got a 200 from the impostor, printed "backend UP" and exited 0.
    Assert-PortAvailable 3001
    $impostor = Start-ForeignListener 3001
    $root = New-FakeRoot 'rebuild-impostor'
    try {
      $r = Invoke-FakeRebuild $root
      $r.Code | Should Not Be 0
      $r.Out | Should Match 'REBUILD FAILED: VMR Backend could not release port 3001'
      $r.Out | Should Match 'still held by'
      $r.Out | Should Not Match 'backend UP'
      $r.Out | Should Not Match 'Rebuild complete'
      # The impostor is still the one serving: nothing was quietly adopted.
      (Get-Process -Id $impostor.Id -ErrorAction SilentlyContinue) | Should Not BeNullOrEmpty
      (Get-ListeningOwner 3001) | Should Be $impostor.Id
    } finally {
      Stop-FixtureProcess $impostor
      Cleanup-FakeRoot $root
    }
  }

  It 'fails, and does not claim a rebuild, when the service it starts never listens' {
    Assert-PortAvailable 3001
    $root = New-FakeRoot 'rebuild-dead'
    try {
      $r = Invoke-FakeRebuild $root -Bind '0'
      $r.Code | Should Not Be 0
      $r.Code | Should Be 1
      $r.Out | Should Not Match 'Rebuild complete'
      $r.Out | Should Match 'never became ready'
      # A named reason beats "check the window": nothing was ever bound.
      $r.Out | Should Match 'nothing ever bound port 3001'
    } finally {
      Cleanup-FakeRoot $root
    }
  }

  It 'restarts cleanly when the previous instance is a VMR service it can actually stop' {
    # The control: the gate is not simply always-fail. A previous VMR-shaped
    # node service is stopped, the port really is released, the replacement binds
    # it, and the readiness answer is attributed to the replacement.
    Assert-PortAvailable 3001
    $previous = Start-NodeListener 3001 $script:Scratch
    $root = New-FakeRoot 'rebuild-clean'
    try {
      $r = Invoke-FakeRebuild $root
      $r.Code | Should Be 0
      $r.Out | Should Match 'port 3001 released'
      $r.Out | Should Match 'backend UP'
      $r.Out | Should Match 'Rebuild complete'
      # The old instance is gone and the port belongs to somebody else now.
      (Get-Process -Id $previous.Id -ErrorAction SilentlyContinue) | Should BeNullOrEmpty
      (Get-ListeningOwner 3001) | Should Not Be $previous.Id
    } finally {
      Stop-ListenerOnPort 3001
      Cleanup-FakeRoot $root
    }
  }

  # A FRONTEND side for the fake root: a `build` script that behaves the way
  # `next build` actually behaves - it can print a diagnostic to STDERR and still
  # exit 0. `T30_BUILD_EXIT` decides the verdict, so one stub serves both the
  # passing and the failing case.
  #
  # This exists because of a real defect: rebuild.ps1 ran under
  # `$ErrorActionPreference = "Stop"`, so `2>&1` turned next build's harmless
  # "Unrecognized key(s): CSP_DIRECTIVES" warning into a TERMINATING error. The
  # script reported a failed build, skipped the restart, and left the previous
  # frontend serving - so a build that had in fact succeeded read as a failure and
  # the change appeared not to take.
  $BuildStubJs = @'
  // stderr, exactly as next build does for an unrecognized config key.
  process.stderr.write("warning - Unrecognized key(s) in object: 'CSP_DIRECTIVES'\n");
  process.stdout.write("Compiled successfully\n");
  process.exit(Number(process.env.T30_BUILD_EXIT || "0"));
'@

  function New-FakeFrontendRoot([string]$Name) {
    $root = New-FakeRoot $Name
    New-Item -ItemType Directory -Path (Join-Path $root 'frontend') -Force | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $root 'frontend\build-stub.js'), $BuildStubJs, [System.Text.Encoding]::ASCII)
    $pkg = '{ "name": "t30-fake-frontend", "version": "1.0.0", "private": true, "scripts": { "build": "node build-stub.js" } }'
    [System.IO.File]::WriteAllText((Join-Path $root 'frontend\package.json'), $pkg, [System.Text.Encoding]::ASCII)
    return $root
  }

  function Invoke-FakeFrontendRebuild($Root, [string]$BuildExit = '0') {
    $had = $null -ne $env:T30_BUILD_EXIT
    $previous = $env:T30_BUILD_EXIT
    try {
      $env:T30_BUILD_EXIT = $BuildExit
      $argv = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $Root 'scripts\rebuild.ps1'), '-Frontend', '-BuildOnly')
      return Invoke-ChildPowerShell $argv
    } finally {
      if ($had) { $env:T30_BUILD_EXIT = $previous } else { Remove-Item Env:T30_BUILD_EXIT -ErrorAction SilentlyContinue }
    }
  }

  It 'reports a build that WARNS on stderr and exits 0 as a SUCCESS' {
    # The regression, stated as behaviour.
    $root = New-FakeFrontendRoot 'rebuild-stderr-warning'
    try {
      $r = Invoke-FakeFrontendRebuild $root '0'
      $r.Code | Should Be 0
      $r.Out | Should Match 'frontend build OK'
      # The warning is still VISIBLE - the fix suppresses the false FAILURE, not
      # the diagnostic. A fix that silenced the output would be its own defect.
      $r.Out | Should Match 'CSP_DIRECTIVES'
      $r.Out | Should Not Match 'REBUILD FAILED'
    } finally { Cleanup-FakeRoot $root }
  }

  It 'still reports a build that genuinely fails, exit code and all' {
    # The control for the case above, and the reason that one is not "fixed" by
    # ignoring the verdict. Without this, tolerating stderr could be satisfied by
    # never failing anything.
    $root = New-FakeFrontendRoot 'rebuild-real-failure'
    try {
      $r = Invoke-FakeFrontendRebuild $root '2'
      $r.Code | Should Not Be 0
      $r.Out | Should Match 'REBUILD FAILED'
      $r.Out | Should Match 'frontend next build failed'
      $r.Out | Should Not Match 'frontend build OK'
    } finally { Cleanup-FakeRoot $root }
  }

  It 'pins the console API base BEFORE building, so the built CSP can reach the API' {
    # The second defect in this script, found while proving the first one fixed.
    # NEXT_PUBLIC_API_URL is read at BUILD time and decides the console's CSP
    # `connect-src`. rebuild.ps1 did not set it, so every frontend rebuild
    # produced a console whose policy collapsed to `connect-src 'self'` - the
    # console on :3000 and the API on :3001 are different origins, so the browser
    # blocked every API call while the backend answered 200. Silent: the build
    # succeeded, the restart succeeded, the readiness gate passed, and the console
    # reported its settings as unreadable.
    $root = New-FakeFrontendRoot 'rebuild-csp-pin'
    try {
      # VMR_PUBLIC_URL is what the base is DERIVED from when nothing is configured,
      # and the dev launcher pins it to the API origin. Set here so the derivation
      # has something true to work from, exactly as it does in a real dev session.
      $had = $null -ne $env:VMR_PUBLIC_URL
      $previous = $env:VMR_PUBLIC_URL
      try {
        $env:VMR_PUBLIC_URL = 'http://127.0.0.1:3999'
        $r = Invoke-FakeFrontendRebuild $root '0'
        $r.Code | Should Be 0
        # The value is echoed, and it carries the /api/v1 path the backend mounts
        # under - it is the full base, not an origin.
        $r.Out | Should Match 'NEXT_PUBLIC_API_URL=http://127\.0\.0\.1:3999/api/v1'
      } finally {
        if ($had) { $env:VMR_PUBLIC_URL = $previous } else { Remove-Item Env:VMR_PUBLIC_URL -ErrorAction SilentlyContinue }
      }
    } finally { Cleanup-FakeRoot $root }
  }

  It 'still builds and starts NOTHING under -BuildOnly' {
    # backend\e2e-test.contract.test.ps1 already asserts the -BuildOnly switch
    # against the shipped file; this asserts the same switch in the fake root
    # this suite builds, so a change here cannot quietly move the switch's
    # meaning.
    $root = New-FakeRoot 'rebuild-buildonly'
    try {
      $r = Invoke-FakeRebuild $root -BuildOnly
      $r.Code | Should Be 0
      $r.Out | Should Match 'build-only: not stopping or starting the service'
      (Test-Path -LiteralPath (Join-Path $root 'backend\service-was-started.marker')) | Should Be $false
    } finally {
      Cleanup-FakeRoot $root
    }
  }
}

# ===========================================================================
Describe 'stop-windows.ps1 reports the postcondition it actually achieved' {
  It 'stops the VMR service on its port, and the port is free when it returns' {
    $listener = Start-NodeListener $StopPortA $script:Scratch
    try {
      (Get-ListeningOwner $StopPortA) | Should Be $listener.Id

      $r = Invoke-StopScript "$StopPortA"
      $r.Code | Should Be 0
      $r.Out | Should Match 'are free'
      # The postcondition, checked by the CALLER the instant the script returns:
      # not "a kill was issued", but "the port is free right now".
      (Test-PortBusy $StopPortA) | Should Be $false
      (Get-Process -Id $listener.Id -ErrorAction SilentlyContinue) | Should BeNullOrEmpty
    } finally {
      Stop-FixtureProcess $listener
    }
  }

  It 'exits NONZERO and names the holder when it cannot free a port it does not own' {
    # A PowerShell TcpListener: not a node process, no VMR window title, not a
    # dev watcher. stop-windows.ps1 must not claim success over it - that claim
    # is what turned a stuck port into a baffling failure on the NEXT start.
    $foreign = Start-ForeignListener $StopPortB
    try {
      $r = Invoke-StopScript "$StopPortB" 6
      $r.Code | Should Not Be 0
      $r.Out | Should Match 'STOP INCOMPLETE'
      $r.Out | Should Match ":$StopPortB is held by"
      $r.Out | Should Match ([regex]::Escape("PID $($foreign.Id)"))
      # And it is a REPORT, not a licence to kill a stranger: the holder is
      # still there, untouched.
      (Get-Process -Id $foreign.Id -ErrorAction SilentlyContinue) | Should Not BeNullOrEmpty
      (Test-PortBusy $StopPortB) | Should Be $true
    } finally {
      Stop-FixtureProcess $foreign
    }
  }

  It 'keeps stopping the side it CAN stop, and still reports the side it cannot' {
    # The VMR-owned service and the foreign holder are two ports of ONE stop
    # call. A stop script that gave up on the whole job because of one stuck
    # port would be its own kind of lie.
    $owned = Start-NodeListener $StopPortA $script:Scratch
    $foreign = Start-ForeignListener $StopPortB
    try {
      $r = Invoke-StopScript "$StopPortA,$StopPortB" 6
      $r.Code | Should Not Be 0
      # Both ports were asked for, and the verdict accounts for BOTH of them -
      # the multi-port form is exactly where a narrower stop reads like a
      # complete one.
      $r.Out | Should Match ([regex]::Escape("Port(s) $($StopPortB) are still in use"))
      (Test-PortBusy $StopPortA) | Should Be $false
      (Test-PortBusy $StopPortB) | Should Be $true
      $r.Out | Should Match ":$StopPortB is held by"
      $r.Out | Should Not Match ":$StopPortA is held by"
    } finally {
      Stop-FixtureProcess $owned
      Stop-FixtureProcess $foreign
    }
  }
}

# ===========================================================================
Describe 'the run-windows.ps1 readiness gate can fail, and says which side failed' {
  It 'is ready only when BOTH the API and the console answer their own signal' {
    $api = Start-NodeListener 39121 $script:Scratch
    $console = Start-NodeListener 39122 $script:Scratch
    try {
      $v = Wait-VmrStartup -BackendPort 39121 -FrontendPort 39122 `
        -BackendUrl 'http://127.0.0.1:39121/health' -FrontendUrl 'http://127.0.0.1:39122/login' -TimeoutSec 25
      $v.Ready | Should Be $true
      $v.BackendOwner | Should Be $api.Id
      $v.FrontendOwner | Should Be $console.Id
    } finally {
      Stop-FixtureProcess $api
      Stop-FixtureProcess $console
    }
  }

  It 'fails when the CONSOLE never comes up, even though the API is healthy' {
    # The plan's own example for this task - "fails when frontend readiness
    # fails" - made real against the shipped gate. The old launcher never looked
    # at the console at all, so it had no answer to give here.
    $api = Start-NodeListener 39123 $script:Scratch
    try {
      $v = Wait-VmrStartup -BackendPort 39123 -FrontendPort 39124 `
        -BackendUrl 'http://127.0.0.1:39123/health' -FrontendUrl 'http://127.0.0.1:39124/login' -TimeoutSec 8
      $v.Ready | Should Be $false
      $v.Detail | Should Match 'frontend \(:39124\) NOT ready'
      $v.Detail | Should Match 'nothing is listening on port 39124'
      # The healthy side is still reported healthy: a partial start is named
      # precisely, not collapsed into "something went wrong".
      $v.BackendReason | Should Match 'answering'
    } finally {
      Stop-FixtureProcess $api
    }
  }

  It 'fails when the port is bound but the readiness signal is not there' {
    # A bound port is not a healthy service. The API's own readiness signal is
    # status=ok on /health, and a listener that answers 404 for it must not pass
    # this gate - which is also the shape of "the server is up and the route is
    # not mounted". One listener serves both ports here so the assertion is only
    # about the side under test.
    $impostor = Start-ForeignListener 39125
    try {
      $healthy = Wait-VmrStartup -BackendPort 39125 -FrontendPort 39125 `
        -BackendUrl 'http://127.0.0.1:39125/health' -FrontendUrl 'http://127.0.0.1:39125/health' -TimeoutSec 12
      $healthy.Ready | Should Be $true
      $healthy.BackendOwner | Should Be $impostor.Id

      $notReady = Wait-VmrStartup -BackendPort 39125 -FrontendPort 39125 `
        -BackendUrl 'http://127.0.0.1:39125/not-health' -FrontendUrl 'http://127.0.0.1:39125/health' -TimeoutSec 8
      $notReady.Ready | Should Be $false
      $notReady.Detail | Should Match 'backend \(:39125\) NOT ready'
      $notReady.Detail | Should Match 'holds port 39125 but'
      $notReady.Detail | Should Match ([regex]::Escape("PID $($impostor.Id) holds port 39125"))
      # The console side of the same stack is fine, and is still reported fine -
      # a budget spent on one side must not make the other side's reason a lie.
      $notReady.FrontendReason | Should Match 'answering'
    } finally {
      Stop-FixtureProcess $impostor
    }
  }

  It 'refuses to accept a listener that was already there before the start' {
    # The attribution rule. Without it, a stale instance answers the probe, the
    # replacement that lost the bind race is never noticed, and the launcher
    # reports a service up that is not the one it launched.
    $stale = Start-NodeListener 39126 $script:Scratch
    $console = Start-NodeListener 39122 $script:Scratch
    try {
      $v = Wait-VmrStartup -BackendPort 39126 -FrontendPort 39122 `
        -BackendUrl 'http://127.0.0.1:39126/health' -FrontendUrl 'http://127.0.0.1:39122/login' `
        -TimeoutSec 6 -BackendPriorOwner $stale.Id
      $v.Ready | Should Be $false
      $v.BackendReason | Should Match 'pre-existing process'
      $v.BackendReason | Should Match ([regex]::Escape("PID $($stale.Id)"))
    } finally {
      Stop-FixtureProcess $stale
      Stop-FixtureProcess $console
    }
  }

  It 'waits for a port to be released, and reports one that never is' {
    (Wait-VmrPortReleased 39127 2) | Should Be $true
    $holder = Start-NodeListener 39127 $script:Scratch
    try {
      (Wait-VmrPortReleased 39127 2) | Should Be $false
    } finally {
      Stop-FixtureProcess $holder
    }
    (Wait-VmrPortReleased 39127 4) | Should Be $true
  }
}

# ===========================================================================
Describe 'cleanup is an invariant, not a tail path' {
  It 'leaves no fixture process listening and the real ports free' {
    # Runs last, so every fixture the tests above created has already been
    # released. If any of them leaked, the next run of this suite - or the
    # operator's own stack - is the thing that pays for it.
    foreach ($p in $script:Started) {
      (Get-Process -Id $p.Id -ErrorAction SilentlyContinue) | Should BeNullOrEmpty
    }
    foreach ($port in @($StopPortA, $StopPortB, 39121, 39122, 39123, 39125, 39126, 39127, 39128)) {
      (Test-PortBusy $port) | Should Be $false
    }
    # Every fake repo root - and its node_modules junction - is gone. A leaked
    # junction in TEMP is how a later run ends up deleting the real tree.
    Get-ChildItem -LiteralPath $script:Scratch -Directory -ErrorAction SilentlyContinue | Should BeNullOrEmpty
  }
}
