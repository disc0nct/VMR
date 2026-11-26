# VMR - live E2E smoke against a REAL server (PS 5.1, ASCII only, no unicode)
#
# This script is the campaign's PRIMARY VERIFICATION INSTRUMENT. Operators and
# release jobs read its "N passed, M failed" line and its process exit code as
# proof. That is only worth anything if the line CANNOT be produced by a run in
# which something failed. It used to be.
#
# WHAT USED TO BE TRUE (OP-012 + OP-013, closed by P1 Task 35):
#   1. $ErrorActionPreference was Continue, so a timed-out request or a null
#      dereference wrote an error record to stderr and the script carried on.
#      $F only ever saw explicit boolean assertions, so AN ERRORED STEP WAS NOT
#      COUNTED AT ALL. Proven live (2026-09-25; docs/audits/2026-09-24-runtime.md
#      RT-C001): 36 PASS lines, 0 FAIL lines, one missing "PASS 9a" line, three
#      stderr errors ("The request was aborted: The operation has timed out.",
#      two "Cannot index into a null array"), and a SUCCESSFUL process. The
#      missing 9a is the signature of the bug: the timeout killed the statement,
#      so the ARGUMENT EXPRESSION of the T call threw and the assertion was never
#      evaluated - not failed, never counted, just gone.
#   2. The last line only PRINTED the counts. Nothing ever called exit 1, so a
#      nonzero $F never reached the process status. Any operator or release job
#      reading $LASTEXITCODE saw success.
#   3. Nothing recorded that a step had run, so a vanished assertion vanished
#      from the totals instead of failing the run.
#   4. cleanup (device delete, MFA disable, temp payload, process kill) was a
#      normal tail path, so every early exit skipped it and left an enrolled
#      device, an MFA-locked admin and a temp payload behind.
#   5. The script called rebuild.ps1 -Backend (which STOPS the running backend and
#      STARTS a new one) and then started a SECOND `node dist/main.js` on port
#      3001. The second lost the bind race, and the smoke then tested the
#      rebuild-started process instead of the one it had just started.
#
# THE CONTRACT NOW:
#   - EXACTLY ONE backend owner. rebuild.ps1 -BuildOnly builds and starts
#     nothing; this script starts the single process it tests, refuses to run if
#     port 3001 already belongs to somebody else, and stops the process it
#     started in the finally.
#   - EVERY declared step runs through one runner that records it. A step that
#     throws is a COUNTED FAILURE with the real diagnostic, and the steps after
#     it are reported as never run rather than quietly absent. The expected set
#     and the executed set are the SAME ordered table, so a step cannot drop out
#     of the totals by accident.
#   - ANY error record that no catch CLAIMED is a counted error, even when every
#     assertion passed. That is exactly the shape of the historical false green.
#   - exit 0 only when fail + errors + missing == 0; exit 1 when the run failed;
#     exit 2 when it aborted before it could judge anything.
#   - one machine-readable line for tools: "E2E_EXIT_STATUS: ...". The human line
#     keeps the historical "=== E2E RESULT: N passed, M failed ===" shape.
#   - cleanup is an INVARIANT, not a tail path: it runs in the finally, as four
#     separately claimed tasks, so a failure inside it still leaves no leftovers
#     AND still turns the run red.
#   - NOTHING IN THE CLEANUP DEPENDS ON HOW BUSY THE MACHINE IS. It used to
#     decide "who owns port 3001?" by running Get-NetTCPConnection - a full
#     enumeration of the machine's TCP table, not an indexed lookup - once per
#     node process on the box. Measured at ~15 ms per query quiet and 4 113 ms with
#     five test lanes running, so the sweep cost 197.7 s loaded against 0.1 s
#     quiet: a ~2000x swing in a run's wall clock, and in its verdict, produced
#     entirely by how much else was running. The port's owner is now asked for
#     directly, once; every wait is a deadline over the postcondition it is
#     actually waiting for rather than a fixed number of iterations; and a quiesce
#     read that FAILED is not counted as evidence that the drain is still running.
#     The query count, and whether the quiesce poll managed to PROVE the drain was
#     finished, are reported in the machine-readable E2E_CLEANUP line - a gate that
#     cannot say what it failed to establish must not be trusted to.
#
# TEST-ONLY INJECTION (refused unless the contract harness arms the gate, and it
# can only ever make a run FAIL, never pass):
#   -InjectFailure <step>    a terminating error at that step's injection point
#   -InjectUncounted <step>  an UNCLAIMED error record at that step's injection
#                            point - reproduces the historical swallowed error
#   -ContractToken <token>   must equal $env:VMR_E2E_CONTRACT, which only
#                            backend/e2e-test.contract.test.ps1 sets
#   Declared steps: login csr enrollment inventory rescan remediation heartbeat
#   resultverify scan audit rbac mfa reports users vmrctl cleanup
#   Contract harness: backend/e2e-test.contract.test.ps1
#
# USAGE (from anywhere; ports 3000/3001 must be free - run .\stop-windows.ps1
# first, because this smoke refuses to test somebody else's server):
#   powershell -NoProfile -ExecutionPolicy Bypass -File backend\e2e-test.ps1
[CmdletBinding()]
param(
  [string]$InjectFailure = '',
  [string]$InjectUncounted = '',
  [string]$ContractToken = ''
)

# Required operations must TERMINATE. A non-terminating error record is how a
# failed step used to become a green run. Every expected error below is caught
# explicitly and CLAIMED; nothing here relies on the engine tolerating a failure.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# $PSScriptRoot-relative (no hardcoded user paths): repo root is the parent of
# backend/. The working directory is NOT anchored here: rebuild.ps1 runs in this
# same process and does its own Set-Location to the repo root, so the CWD guard
# is re-asserted after it (see the flow below). Everything that must be
# cwd-independent - the drift preflight, the build, the server, vmrctl - is
# addressed by absolute path instead.
$RepoRoot = Split-Path -Parent $PSScriptRoot
$BackendDir = $PSScriptRoot

$API = 'http://localhost:3001/api/v1'
$HealthUri = 'http://localhost:3001/health'
$BackendPort = 3001
$RunId = ([guid]::NewGuid().ToString('N')).Substring(0, 8)
# Unique fixture identity per run: a device left behind by an interrupted run can
# never be mistaken for this run's device, and this run's device can never
# collide with a concurrent one.
$FixtureHost = "E2E-HOST-$RunId"
$CleanupStepName = 'cleanup'

# ---------------------------------------------------------------------------
# Result state. A hashtable, not loose script variables: PowerShell variable
# names are case-insensitive, so a step-local `$fd` silently clobbered the `$F`
# fail counter. Cross-step values live here explicitly, which is also what makes
# "who owns the device / the MFA state" answerable from the finally.
# ---------------------------------------------------------------------------
$State = @{
  pass            = 0
  fail            = 0
  errors          = 0
  handled         = 0
  claimedRecords  = (New-Object System.Collections.ArrayList)
  failures        = (New-Object System.Collections.ArrayList)
  steps           = [ordered]@{}
  order           = (New-Object System.Collections.ArrayList)
  current         = ''
  abort           = ''
  flowBroken      = $false
  cleanupFailed   = $false
  errorBaseline   = 0
  tempFiles       = (New-Object System.Collections.ArrayList)
  backendProcess  = $null
  startedBackend  = $false
  deviceId        = ''
  taskId          = ''
  headers         = $null
  certFingerprint = ''
  mfaEnabledByRun = $false
  exit            = 0
  # Reported in the machine-readable cleanup line, so the cost of the cleanup is
  # a fact about the run instead of something only visible in its wall clock.
  portQueries     = 0
  quiesceReads    = -1
  quiesceFailed   = 0
  quiesceConverged = ''
}

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
function Add-E2EFailure([string]$Step, [string]$Message) {
  $State.fail = $State.fail + 1
  $null = $State.failures.Add(("{0} :: {1}" -f $Step, $Message))
  return $Message
}

<#
  Record a problem that is NOT a failed assertion - an unclaimed error record, for
  instance. It is listed with the failures and it keeps the run red, but it is
  counted in `errors`, never in `fail`: "36 passed, 0 failed" with errors=1 has
  to stay truthful about the assertions, which is the whole point of keeping the
  two numbers apart.
#>
function Add-E2EProblem([string]$Step, [string]$Message) {
  $null = $State.failures.Add(("{0} :: {1}" -f $Step, $Message))
  return $Message
}

<#
  CLAIM an expected error. A caught error is still a record in $Error, and the
  unclaimed-record net below cannot tell "handled on purpose" from "swallowed by
  accident" unless handling it is said out loud. Every catch in this file claims
  its delta, so a new `catch {}` that forgets fails the run instead of hiding.

  The claim records WHICH records it took, by object. $Error is ordered
  NEWEST FIRST and is never rewritten, so the $Count records created since the
  caller's snapshot are the first $Count entries - and a count alone cannot name
  the offender, because claims and genuinely unclaimed records interleave.
#>
function Claim-ErrorRecords([int]$Count) {
  if ($Count -le 0) { return }
  $State.handled = $State.handled + $Count
  $take = [Math]::Min($Count, $Error.Count)
  for ($i = 0; $i -lt $take; $i++) { $null = $State.claimedRecords.Add($Error[$i]) }
}

<#
  Run an operation that is ALLOWED to fail and whose failure is understood - a
  process that is already gone, a port with no owner. Under
  -ErrorAction SilentlyContinue such a call still writes a non-terminating error
  record, and the unclaimed-record net below cannot tell expected noise from a
  swallowed failure. So expected noise is CLAIMED here, explicitly.
#>
function Claim-Noise([scriptblock]$Body) {
  $before = $Error.Count
  try { & $Body } finally { Claim-ErrorRecords ($Error.Count - $before) }
}

# $Cond is evaluated by the CALLER, so an exception in the argument expression
# (the historical missing-9a) becomes a terminating error inside the step, which
# the runner counts - never a silently dropped assertion.
function T($Name, $Cond) {
  if ($Cond) {
    $State.pass = $State.pass + 1
    Write-Host "PASS $Name" -ForegroundColor Green
  } else {
    $msg = Add-E2EFailure $State.current "assertion '$Name' did not hold"
    Write-Host "FAIL $Name ($msg)" -ForegroundColor Red
  }
}

function Test-PortBusy([int]$Port) {
  $before = $Error.Count
  try {
    # Get-NetTCPConnection writes a non-terminating record when nothing matches
    # ("No matching MSFT_NetTCPConnection objects"), which is the normal answer
    # here - claimed, not ignored.
    return [bool](Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
  } catch {
    return $false
  } finally {
    Claim-ErrorRecords ($Error.Count - $before)
  }
}

<#
  Who owns a port, asked ONCE.

  `Get-NetTCPConnection` is a full enumeration of the machine's TCP table - it is
  not an indexed lookup by port or by PID - so its cost is a function of the whole
  box, not of the question. Measured here at ~15 ms quiet and 4 113 ms with five
  full `vitest` lanes running. The cleanup that used to answer this question did
  it once per node process on the machine, so it cost
  O(node processes) x O(whole TCP table): 197.7 s loaded against 0.1 s quiet, a
  ~2000x swing produced entirely by how busy the box was, on the critical path of
  every single run. That is what made this gate's wall clock - and, under load,
  its verdict - a function of the machine rather than of the run.

  One query answers it directly, and scripts\rebuild.ps1 has asked it this way
  since P2 Task 30 (5e2defe). Every call is counted in $State.portQueries and
  published in the run's machine-readable cleanup line, so a regression back to
  per-process probing shows up as a number, not only as a slow run.

  0 means "nobody is listening". An unreadable table also answers 0: this is a
  cleanup backstop, and the port-release deadline below is the check that actually
  has to hold.
#>
function Get-PortOwner([int]$Port) {
  $before = $Error.Count
  try {
    $State.portQueries = $State.portQueries + 1
    $rows = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
    foreach ($row in $rows) {
      if ($row.OwningProcess) { return [int]$row.OwningProcess }
    }
    return 0
  } catch {
    return 0
  } finally {
    Claim-ErrorRecords ($Error.Count - $before)
  }
}

function Stop-E2E([string]$Reason) {
  # Abort the run. Thrown rather than `exit`, so the finally still runs the
  # cleanup invariants and still prints the machine-readable result.
  throw (New-Object System.Exception("E2E ABORT: $Reason"))
}

# The test-only injection points. They exist so the contract harness can drive
# the REAL flow into each failure path; they are inert without a matching token
# and they can only ever produce a nonzero exit.
function Test-InjectFailure([string]$Point) {
  if ($InjectFailure -ne '' -and $InjectFailure -eq $Point) {
    throw (New-Object System.Exception("E2E INJECTED FAILURE at step '$Point' (contract harness)"))
  }
}

function Test-InjectUncounted([string]$Point) {
  if ($InjectUncounted -ne '' -and $InjectUncounted -eq $Point) {
    # Exactly the historical shape: an error record exists, nothing counts it,
    # and under a tolerant error preference the run would still have printed
    # green. Here the preference is Stop, so the record is written the way a
    # non-terminating cmdlet error writes one and the claim is deliberately NOT
    # made: the unclaimed-record net below has to turn the run red on its own.
    $ErrorActionPreference = 'Continue'
    try { Write-Error -Message "E2E INJECTED UNCOUNTED ERROR RECORD at step '$Point' (contract harness)" -ErrorAction SilentlyContinue } finally { $ErrorActionPreference = 'Stop' }
  }
}

<#
  Run a native command (node, npx) and keep its stderr as DATA.

  Why not `2>$null` and why not `2>&1`? Under $ErrorActionPreference=Stop,
  PowerShell 5.1 turns a native command's stderr into a TERMINATING error
  (NativeCommandError) the moment it is redirected, so a successful `npx` that
  merely printed a notice would kill the step, and `2>$null` throws the evidence
  away besides. So: run it with a tolerant preference, capture everything, and
  treat the EXIT CODE as the verdict - which is what the records are claimed as.
#>
function Invoke-Native([string]$Exe, [string[]]$Arguments) {
  $before = $Error.Count
  $previous = $ErrorActionPreference
  $lines = @()
  try {
    $ErrorActionPreference = 'Continue'
    $lines = @(& $Exe @Arguments 2>&1 | ForEach-Object { [string]$_ })
  } finally {
    $ErrorActionPreference = $previous
  }
  $code = $LASTEXITCODE
  Claim-ErrorRecords ($Error.Count - $before)
  return [pscustomobject]@{ ExitCode = $code; Lines = $lines; Text = ($lines -join [Environment]::NewLine) }
}

# A diagnostic is worth printing in full only up to a point: a captured native
# stream can be a stack trace, a PEM blob or a megabyte of output.
function Shorten-Text([string]$Text, [int]$Limit = 400) {
  if ($null -eq $Text) { return '' }
  $flat = $Text -replace '\s+', ' '
  if ($flat.Length -le $Limit) { return $flat }
  return $flat.Substring(0, $Limit) + '...'
}

# One injection point per step; both flavours land here.
function Test-InjectionPoint([string]$Point) {
  Test-InjectFailure $Point
  Test-InjectUncounted $Point
}

function Wait-IngestDone($JobId) {
  for ($i = 0; $i -lt 60; $i++) {
    try {
      $j = Invoke-RestMethod -Uri "$API/devices/ingest/$JobId" -Headers $State.headers -TimeoutSec 5
      if ($j.job.status -in @('done', 'dead')) { return $j.job.status }
    } catch { Claim-ErrorRecords 1 }
    Start-Sleep -Seconds 5
  }
  return 'timeout'
}

function Wait-Health {
  for ($i = 0; $i -lt 15; $i++) {
    Start-Sleep -Milliseconds 800
    try { Invoke-RestMethod -Uri $HealthUri -TimeoutSec 2 | Out-Null; return $true } catch { Claim-ErrorRecords 1 }
  }
  return $false
}

<#
  One step, one recorded outcome. The expected set and the executed set are the
  same table, so a step that errors can never be absent from the totals.
#>
function Invoke-E2EStep([string]$Name, [scriptblock]$Body) {
  $null = $State.order.Add($Name)
  $State.steps[$Name] = 'started'
  $State.current = $Name
  $before = $Error.Count
  Write-Host ("-- step {0} of {1}: {2}" -f $State.order.Count, ($Steps.Keys).Count, $Name) -ForegroundColor DarkGray
  try {
    # `& $Body` gives each step its own scope, which is deliberate: a step that
    # throws must not leave variables behind for the next one. Cross-step values
    # therefore travel on $State (script scope), NOT as bare locals - the `csr`
    # built by the csr step is read back as $State.csr by the enrollment step.
    # A bare local silently vanished here once and the enroll POST sent a body
    # with no csr, which the server correctly answered 400.
    & $Body
    $State.steps[$Name] = 'done'
  } catch {
    $State.steps[$Name] = 'errored'
    Claim-ErrorRecords ($Error.Count - $before)
    # The line number matters: a step that dies on a request must say which
    # statement, because the historical report's "line 132" is the only clue
    # that ever connected a stderr error to a missing assertion.
    $where = ''
    if ($_.InvocationInfo -and $_.InvocationInfo.ScriptLineNumber) { $where = " (at line $($_.InvocationInfo.ScriptLineNumber))" }
    $null = Add-E2EFailure $Name ("step errored: " + $_.Exception.Message + $where)
    Write-Host ("FAIL step '$Name' errored: " + $_.Exception.Message + $where) -ForegroundColor Red
    # A step that blows up makes the steps after it meaningless, so they are not
    # run - and the result reports them as never run rather than as passing.
    $State.flowBroken = $true
  } finally {
    $State.current = ''
  }
}

<#
  One cleanup task, claimed separately. Cleanup is an invariant: a failing task
  is counted (the run must go red) AND the tasks after it still run (no
  leftovers). The injected "cleanup" failure is routed through here on purpose -
  it is the case that used to skip the whole tail.
#>
function Invoke-CleanupTask([string]$Name, [scriptblock]$Body) {
  $before = $Error.Count
  try {
    & $Body
  } catch {
    Claim-ErrorRecords ($Error.Count - $before)
    $null = Add-E2EFailure "$CleanupStepName/$Name" ("cleanup task errored: " + $_.Exception.Message)
    Write-Host ("FAIL cleanup/$Name errored: " + $_.Exception.Message) -ForegroundColor Red
    $State.cleanupFailed = $true
  }
}

# ---------------------------------------------------------------------------
# The declared steps, in order. This table IS the coverage contract: the runner
# executes every entry and the final result reports every entry.
# ---------------------------------------------------------------------------
$Steps = [ordered]@{}

$Steps['login'] = {
  try {
    $login = Invoke-RestMethod -Uri "$API/auth/login" -Method POST -ContentType 'application/json' -Body '{"email":"admin@vmr.local","password":"Admin123!"}' -TimeoutSec 5
  } catch {
    # Claimed by rethrowing: the step runner records the real diagnostic and the
    # cleanup invariants still run, which the old `exit 1` skipped.
    Write-Host 'FATAL: admin login failed (backend down? MFA left enabled? login rate-limited?)' -ForegroundColor Red
    Write-Host "  $($_.Exception.Message)" -ForegroundColor Red
    Write-Host '  If MFA was left enabled by a previous run: npx tsx scripts/disable-admin-mfa.ts' -ForegroundColor Yellow
    throw
  }
  $State.headers = @{ Authorization = "Bearer $($login.token)" }
  T '1 admin login (RBAC write token)' ($login.user.role -eq 'SuperAdmin')
  Test-InjectionPoint 'login'
}

$Steps['csr'] = {
  # Real CSR via node-forge (the same verify path the server uses). The CN is
  # this run's unique fixture host, so an interrupted run can never leave a
  # device the next run believes is its own.
  $csrRun = Invoke-Native 'npx' @('tsx', '-e', "import('./dist/e2e-csr.js').then(m=>console.log(JSON.stringify(m.makeTestCsr('$FixtureHost').csrPem)))")
  # stdout is one JSON line: a quoted string (JSON.stringify of a PEM), so match
  # the JSON shapes rather than assuming an object.
  $csrJson = @($csrRun.Lines | Where-Object { $t = $_.Trim(); $t.StartsWith('{') -or $t.StartsWith('"') })[0]
  if (-not $csrJson) { throw "CSR generation failed (npx tsx exit $($csrRun.ExitCode)): $(Shorten-Text $csrRun.Text)" }
  $csr = $csrJson | ConvertFrom-Json
  # Steps run in their own scope, so this must be published on $State for the
  # enrollment step to read. See the note where steps are invoked.
  $State.csr = $csr
  T "2 real CSR generated (node-forge, CN=$FixtureHost, $($csr.Length) chars)" ($csr.Length -gt 500)
  Test-InjectionPoint 'csr'
}

$Steps['enrollment'] = {
  # $State.csr, not a bare $csr: steps have their own scope. Reading a bare local
  # here yields an empty string and the enroll POST is rejected 400 with
  # "enrollToken and csr required" - while the previous step cheerfully reported
  # a 960-char CSR. That mismatch is the whole reason this reads $State.
  $csr = $State.csr
  if (-not $csr) { throw "enrollment needs the CSR from the csr step, but `$State.csr is empty" }
  $tok = (Invoke-RestMethod -Uri "$API/auth/enroll-token" -Method POST -Headers $State.headers -ContentType 'application/json' -Body '{"tenantId":"t_default"}' -TimeoutSec 5).enrollToken
  $payload = @{ enrollToken = $tok; csr = $csr; hostname = $FixtureHost; os = 'Windows'; osVersion = '10.0.19045'; arch = 'x64'; ipAddress = '10.0.1.77' } | ConvertTo-Json
  # Unique per run, and removed both immediately and by the finally.
  $tmp = Join-Path $env:TEMP "vmr-e2e-enroll-$RunId.json"
  $null = $State.tempFiles.Add($tmp)
  [IO.File]::WriteAllText($tmp, $payload)
  try {
    $enroll = Invoke-RestMethod -Uri "$API/enroll" -Method POST -ContentType 'application/json' -InFile $tmp -TimeoutSec 20
  } finally {
    Claim-Noise { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
  }
  $State.deviceId = $enroll.deviceId
  $State.certFingerprint = $enroll.certFingerprint
  $fpShort = if ($enroll.certFingerprint) { $enroll.certFingerprint.Substring(0, 16) } else { 'none' }
  $certLen = if ($enroll.deviceCert) { $enroll.deviceCert.Length } else { 0 }
  $pkLen = if ($enroll.serverPublicKey) { $enroll.serverPublicKey.Length } else { 0 }
  T "3a enrolled $($State.deviceId)" ($State.deviceId -ne $null -and $State.deviceId -ne '')
  T "3b real X.509 deviceCert ($certLen bytes)" ($enroll.deviceCert -match 'BEGIN CERTIFICATE' -and $certLen -gt 800)
  T "3c cert fingerprint (sha256 $($fpShort)...)" ($enroll.certFingerprint -match '^[0-9a-f]{64}$')
  T '3d server pubkey for Ed25519 agent verify' ($pkLen -ge 40)
  # The device EXISTS now: a failure from here on must still leave no device.
  Test-InjectionPoint 'enrollment'
}

$Steps['inventory'] = {
  # Agent-path calls carry the enrolled fingerprint header like a real agent
  # (mTLS fail-closed).
  # Catalog note: the CVE catalog is scanner-built and never seeded, so the smoke
  # uses CVEs actually present (the openssl alias row) - the old xz row
  # (CVE-2024-3094) is absent from this catalog.
  $fh = @{ 'X-VMR-Cert-Fingerprint' = $State.certFingerprint }
  $invBody = @{ os = 'Windows'; osVersion = '10.0.19045'; arch = 'x64'; hostname = $FixtureHost; collectors = @{ software = @(@{ name = 'openssl'; version = '1.1.1f-1ubuntu2' }, @{ name = 'nginx'; version = '1.18.0' }, @{ name = 'Firefox'; version = '120.0' }) } } | ConvertTo-Json -Depth 5
  # Reads are auth-gated (VMR_PUBLIC_READ unset): pass the operator token like
  # every other read below.
  # Ingest is async (202 + worker drain, minutes behind concurrency-1 on big
  # catalogs): wait for the JOB via GET /devices/ingest/:jobId. Polling findings
  # totals breaks too early - rows stream in progressively.
  $invRsp = Invoke-RestMethod -Uri "$API/agents/$($State.deviceId)/inventory" -Method POST -Headers $fh -ContentType 'application/json' -Body $invBody -TimeoutSec 5
  $st4 = Wait-IngestDone $invRsp.jobId
  T "4 PRE ingest drained ($st4)" ($st4 -eq 'done')
  $fd = Invoke-RestMethod -Uri "$API/findings?deviceId=$($State.deviceId)" -Headers $State.headers -TimeoutSec 5
  $ids = $fd.findings | ForEach-Object { $_.vulnerability.cveId }
  # The Windows-OS detector matches the whole catalog for a KB-less host, so the
  # count is catalog-sized - assert the two expected matches are PRESENT, never
  # an exact total.
  T "4a correlation matched openssl + nginx (total $($fd.total))" (($ids -contains 'CVE-2022-0778') -and ($ids -contains 'CVE-2023-44487'))
  T '4b openssl matched via alias+version' ($ids -contains 'CVE-2022-0778')
  T '4c nginx matched via alias+version' ($ids -contains 'CVE-2023-44487')
  Test-InjectionPoint 'inventory'
}

$Steps['rescan'] = {
  # 5: dedup - re-push the same inventory and the total must not move
  # (drain-aware like step 4).
  $fh = @{ 'X-VMR-Cert-Fingerprint' = $State.certFingerprint }
  $invBody = @{ os = 'Windows'; osVersion = '10.0.19045'; arch = 'x64'; hostname = $FixtureHost; collectors = @{ software = @(@{ name = 'openssl'; version = '1.1.1f-1ubuntu2' }, @{ name = 'nginx'; version = '1.18.0' }, @{ name = 'Firefox'; version = '120.0' }) } } | ConvertTo-Json -Depth 5
  $before = Invoke-RestMethod -Uri "$API/findings?deviceId=$($State.deviceId)" -Headers $State.headers -TimeoutSec 5
  $invRsp2 = Invoke-RestMethod -Uri "$API/agents/$($State.deviceId)/inventory" -Method POST -Headers $fh -ContentType 'application/json' -Body $invBody -TimeoutSec 5
  $st5 = Wait-IngestDone $invRsp2.jobId
  T "5 PRE re-push drained ($st5)" ($st5 -eq 'done')
  $after = Invoke-RestMethod -Uri "$API/findings?deviceId=$($State.deviceId)" -Headers $State.headers -TimeoutSec 5
  T "5 dedup on re-scan (total stable $($before.total) -> $($after.total))" ($after.total -eq $before.total)
  Test-InjectionPoint 'rescan'
}

$Steps['remediation'] = {
  # 6: remediation create (signed) -> approve -> dispatch.
  # Page-1 may not contain the openssl row (the detector matches catalog-sized
  # sets): select it with a CVE query instead of the window above.
  $fxz = Invoke-RestMethod -Uri "$API/findings?deviceId=$($State.deviceId)&q=CVE-2022-0778" -Headers $State.headers -TimeoutSec 5
  $frem = ($fxz.findings | Where-Object { $_.vulnerability.cveId -eq 'CVE-2022-0778' })[0]
  $t = Invoke-RestMethod -Uri "$API/remediations" -Method POST -Headers $State.headers -ContentType 'application/json' -Body (@{ deviceId = $State.deviceId; findingId = $frem.id; action = 'pkg_update'; params = @{ pkg = 'openssl'; targetVersion = '1.1.1f-1ubuntu2.12'; cve = 'CVE-2022-0778' } } | ConvertTo-Json -Depth 4) -TimeoutSec 5
  $State.taskId = $t.task.id
  $sig = if ($t.task.signature) { [string]$t.task.signature } else { '' }
  T "6a task created, Ed25519 signed ($($sig.Substring(0, [Math]::Min(16, $sig.Length)))...)" ($sig -match '^ed25519:')
  T '6b status pending_approval' ($t.task.status -eq 'pending_approval')
  $a = Invoke-RestMethod -Uri "$API/remediations/$($State.taskId)/approve" -Method POST -Headers $State.headers -TimeoutSec 5
  T "6c approved -> $($a.task.status)" ($a.task.status -eq 'scheduled')
  $d = Invoke-RestMethod -Uri "$API/remediations/$($State.taskId)/schedule" -Method POST -Headers $State.headers -ContentType 'application/json' -Body '{"windowId":"immediate"}' -TimeoutSec 5
  T "6d dispatched -> $($d.task.status)" ($d.task.status -eq 'dispatched')
  Test-InjectionPoint 'remediation'
}

$Steps['heartbeat'] = {
  # 7: heartbeat delivers a SIGNED command (the agent would verify + execute).
  # AG-001: the heartbeat returns a canonical CommandEnvelopeV1, whose identity
  # field is `taskId`. The legacy {id, action, params, payloadHash, signature}
  # shape is deliberately GONE - the agent's decoder rejects it as "not a
  # canonical signed envelope" - so this assertion must read taskId.
  $fh = @{ 'X-VMR-Cert-Fingerprint' = $State.certFingerprint }
  $hb = Invoke-RestMethod -Uri "$API/agents/$($State.deviceId)/heartbeat" -Method POST -Headers $fh -ContentType 'application/json' -Body '{}' -TimeoutSec 5
  $cmd = $hb.commands | Where-Object { $_.taskId -eq $State.taskId }
  if ($null -eq $cmd -and @($hb.commands).Count -gt 0) {
    Write-Host "  (heartbeat returned $(@($hb.commands).Count) command(s); first keys: $((@($hb.commands)[0].PSObject.Properties.Name) -join ','))" -ForegroundColor DarkGray
  }
  T '7a heartbeat returns command' ($null -ne $cmd)
  # The `$null -ne $cmd` guard is load-bearing: a null command used to make the
  # argument expression itself throw, which under a tolerant error preference
  # DELETED this assertion from the report instead of failing it.
  T '7b command carries real Ed25519 signature' ($null -ne $cmd -and $cmd.signature -match '^ed25519:')
  Test-InjectionPoint 'heartbeat'
}

$Steps['resultverify'] = {
  # 8: agent reports success + new inventory -> real verify (version-compare)
  Invoke-RestMethod -Uri "$API/remediations/$($State.taskId)/result" -Method POST -Headers $State.headers -ContentType 'application/json' -Body (@{ exitCode = 0; stdout = 'upgraded openssl 1.1.1f-1ubuntu2 -> 1.1.1f-1ubuntu2.12'; preHash = 'sha256:pre1'; postHash = 'sha256:post1' } | ConvertTo-Json) -TimeoutSec 5 | Out-Null
  $fh = @{ 'X-VMR-Cert-Fingerprint' = $State.certFingerprint }
  $invBody2 = @{ os = 'Windows'; osVersion = '10.0.19045'; arch = 'x64'; hostname = $FixtureHost; collectors = @{ software = @(@{ name = 'openssl'; version = '1.1.1f-1ubuntu2.12' }, @{ name = 'nginx'; version = '1.18.0' }) } } | ConvertTo-Json -Depth 5
  $invRsp3 = Invoke-RestMethod -Uri "$API/agents/$($State.deviceId)/inventory" -Method POST -Headers $fh -ContentType 'application/json' -Body $invBody2 -TimeoutSec 5
  $st8 = Wait-IngestDone $invRsp3.jobId
  T "8 PRE fixed inventory drained ($st8)" ($st8 -eq 'done')
  # The ingest hook may auto-verify the success task before our explicit call
  # (auto_verify_remediation defaults ON): a 409 then means "already verified",
  # which counts the same - re-read the task to confirm instead of failing.
  $v = $null
  try {
    $v = Invoke-RestMethod -Uri "$API/remediations/$($State.taskId)/verify" -Method POST -Headers $State.headers -TimeoutSec 5
  } catch {
    Claim-ErrorRecords 1
    $tk = Invoke-RestMethod -Uri "$API/remediations/$($State.taskId)" -Headers $State.headers -TimeoutSec 5
    if ($tk.task.status -in @('verified', 'verified_fixed')) {
      $v = @{ verified = $true; evidence = @{ method = 'auto-verify (ingest hook)'; installedVersion = '1.1.1f-1ubuntu2.12'; targetVersion = '1.1.1f-1ubuntu2.12' } }
    } else { throw }
  }
  T "8 REAL verify: verified=$($v.verified) ($($v.evidence.method) installed $($v.evidence.installedVersion) vs fixed $($v.evidence.targetVersion))" ($v.verified -eq $true)
  Test-InjectionPoint 'resultverify'
}

$Steps['scan'] = {
  # 9: scan request -> heartbeat run_scan command -> inventory completes it.
  # NOTE: a still-draining background ingest can complete the requested scan
  # before the heartbeat collects it - retry the collect a few times and
  # re-trigger when nothing is live, instead of asserting a single shot.
  $sc = Invoke-RestMethod -Uri "$API/scans/trigger" -Method POST -Headers $State.headers -ContentType 'application/json' -Body (@{ deviceId = $State.deviceId } | ConvertTo-Json) -TimeoutSec 5
  # 9a is an ASSERTION, not a side effect. If the trigger above throws (the
  # historically observed timeout) the whole step is counted as errored and the
  # run goes red, instead of the assertion line quietly disappearing from the
  # totals while the run kept going.
  T "9a scan requested (not fake-completed): $($sc.scans[0].status)" ($sc.scans[0].status -eq 'requested')
  $fh = @{ 'X-VMR-Cert-Fingerprint' = $State.certFingerprint }
  $runScanCmd = @()
  for ($i = 0; $i -lt 6; $i++) {
    $hb2 = Invoke-RestMethod -Uri "$API/agents/$($State.deviceId)/heartbeat" -Method POST -Headers $fh -ContentType 'application/json' -Body '{}' -TimeoutSec 5
    # NOTE: @(...) forces array - a single Where-Object match unwraps to a bare object with no .Count
    $runScanCmd = @($hb2.commands | Where-Object { $_.action -eq 'run_scan' })
    if ($runScanCmd.Count -ge 1) { break }
    $live = Invoke-RestMethod -Uri "$API/scans?deviceId=$($State.deviceId)" -Headers $State.headers -TimeoutSec 5
    if (@($live.scans | Where-Object { $_.status -in 'requested', 'running' }).Count -eq 0) {
      Invoke-RestMethod -Uri "$API/scans/trigger" -Method POST -Headers $State.headers -ContentType 'application/json' -Body (@{ deviceId = $State.deviceId } | ConvertTo-Json) -TimeoutSec 5 | Out-Null
    }
    Start-Sleep -Seconds 5
  }
  T '9b heartbeat delivers run_scan command' ($runScanCmd.Count -ge 1)
  # 9c may lag under concurrent agent load (Lubuntu fleet heartbeating) - poll
  # briefly, then report the actual states.
  $scAfter = $null
  for ($i = 0; $i -lt 6; $i++) {
    $scAfter = Invoke-RestMethod -Uri "$API/scans?deviceId=$($State.deviceId)" -Headers $State.headers -TimeoutSec 5
    if (@($scAfter.scans | Where-Object { $_.status -in 'requested', 'running' }).Count -ge 1) { break }
    Start-Sleep -Seconds 5
  }
  $states = (($scAfter.scans | ForEach-Object { "$($_.id):$($_.status)" }) -join ' ')
  T "9c scan marked running (waiting for agent inventory) [$states]" (@($scAfter.scans | Where-Object { $_.status -in 'requested', 'running' }).Count -ge 1)
  Test-InjectionPoint 'scan'
}

$Steps['audit'] = {
  # 10: audit chain real recompute
  $au = Invoke-RestMethod -Uri "$API/audit" -Headers $State.headers -TimeoutSec 5
  T "10a audit chainValid (real recompute): $($au.total) events" ($au.chainValid -eq $true)
  Test-InjectionPoint 'audit'
}

$Steps['rbac'] = {
  # 11: viewer + auditor blocked from write
  $vlog = Invoke-RestMethod -Uri "$API/auth/login" -Method POST -ContentType 'application/json' -Body '{"email":"viewer@vmr.local","password":"Viewer123!"}' -TimeoutSec 5
  $vblocked = $false
  try { Invoke-RestMethod -Uri "$API/remediations" -Method POST -Headers @{ Authorization = "Bearer $($vlog.token)" } -ContentType 'application/json' -Body '{"deviceId":"x","action":"pkg_update","params":{}}' -TimeoutSec 5 | Out-Null } catch { Claim-ErrorRecords 1; $vblocked = $true }
  T '11a viewer write blocked (403)' $vblocked
  $alog = Invoke-RestMethod -Uri "$API/auth/login" -Method POST -ContentType 'application/json' -Body '{"email":"auditor@vmr.local","password":"Auditor123!"}' -TimeoutSec 5
  $ablocked = $false
  try { Invoke-RestMethod -Uri "$API/policies" -Method POST -Headers @{ Authorization = "Bearer $($alog.token)" } -ContentType 'application/json' -Body '{"type":"sla","name":"x","configJson":{}}' -TimeoutSec 5 | Out-Null } catch { Claim-ErrorRecords 1; $ablocked = $true }
  T '11b auditor write blocked (403)' $ablocked
  Test-InjectionPoint 'rbac'
}

$Steps['mfa'] = {
  # 12: MFA: setup -> enable with a real RFC-6238 code -> login requires the code
  $setup = Invoke-RestMethod -Uri "$API/auth/mfa/setup" -Method POST -Headers $State.headers -ContentType 'application/json' -Body '{}' -TimeoutSec 5
  T '12a MFA secret + otpauth URL issued' ($setup.secret.Length -ge 32 -and $setup.otpauthUrl -match 'otpauth://totp/VMR')
  $totpRun = Invoke-Native 'node' @('-e', "const c=require('crypto');const b32='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';function dec(s){let bits=0,val=0,out=[];for(const ch of s){const i=b32.indexOf(ch);if(i<0)continue;val=(val<<5)|i;bits+=5;if(bits>=8){out.push((val>>>(bits-8))&255);bits-=8}}return Buffer.from(out)}const key=dec('$($setup.secret)');const step=Math.floor(Date.now()/30000);const buf=Buffer.alloc(8);buf.writeUInt32BE(Math.floor(step/4294967296),0);buf.writeUInt32BE(step%4294967296,4);const hmac=c.createHmac('sha1',key).update(buf).digest();const off=hmac[hmac.length-1]&15;const bin=((hmac[off]&127)<<24)|((hmac[off+1]&255)<<16)|((hmac[off+2]&255)<<8)|(hmac[off+3]&255);console.log(String(bin%1000000).padStart(6,'0'))")
  $code = @($totpRun.Lines | Where-Object { $_.Trim() -match '^\d{6}$' })[0]
  if (-not $code) { throw "TOTP generation failed (node exit $($totpRun.ExitCode)): $(Shorten-Text $totpRun.Text)" }
  $en = Invoke-RestMethod -Uri "$API/auth/mfa/enable" -Method POST -Headers $State.headers -ContentType 'application/json' -Body (@{ code = $code } | ConvertTo-Json) -TimeoutSec 5
  T '12b MFA enabled with real TOTP code' ($en.mfaEnabled -eq $true)
  # From here the admin is MFA-locked, and an interrupted run would break every
  # later login (console included). The cleanup phase owns turning it off.
  $State.mfaEnabledByRun = $true
  # The injection point is deliberately INSIDE the step, right after the enable:
  # this is the path where the finally has to disable MFA again, and the
  # contract harness asserts that from the outside.
  Test-InjectionPoint 'mfa'
  $lr = $null
  try { Invoke-RestMethod -Uri "$API/auth/login" -Method POST -ContentType 'application/json' -Body '{"email":"admin@vmr.local","password":"Admin123!"}' -TimeoutSec 5 | Out-Null } catch { Claim-ErrorRecords 1; $lr = $_.ErrorDetails.Message | ConvertFrom-Json }
  T '12c login WITHOUT code -> mfaRequired' ($lr.mfaRequired -eq $true)
  $lr2 = Invoke-RestMethod -Uri "$API/auth/login" -Method POST -ContentType 'application/json' -Body (@{ email = 'admin@vmr.local'; password = 'Admin123!'; totpCode = $code } | ConvertTo-Json) -TimeoutSec 5
  T '12d login WITH valid code -> token' ($lr2.token.Length -gt 50)
  $off = Invoke-RestMethod -Uri "$API/auth/mfa/disable" -Method POST -Headers $State.headers -ContentType 'application/json' -Body '{"password":"Admin123!"}' -TimeoutSec 5
  T '12e MFA disabled again (no test pollution)' ($off.mfaEnabled -eq $false)
  $State.mfaEnabledByRun = $false
}

$Steps['reports'] = {
  # 13: real PDF + real ZIP
  $pdf = Invoke-RestMethod -Uri "$API/reports/compliance/pdf" -Headers $State.headers -TimeoutSec 15
  $pdfBytes = [Convert]::FromBase64String($pdf.pdf)
  T "13a PDF real (%PDF magic, $($pdfBytes.Length) bytes)" ([System.Text.Encoding]::ASCII.GetString($pdfBytes[0..3]) -eq '%PDF')
  $zipR = Invoke-WebRequest -UseBasicParsing -Uri "$API/reports/evidence/bundle.zip" -Headers $State.headers -TimeoutSec 15
  T "13b ZIP real (PK magic, $($zipR.RawContentLength) bytes)" ([System.Text.Encoding]::ASCII.GetString($zipR.Content[0..1]) -eq 'PK')
  Test-InjectionPoint 'reports'
}

$Steps['users'] = {
  # 14: users CRUD (idempotent across reruns: reuse the user if a previous run
  # left it behind)
  $nu = $null
  try {
    $nu = Invoke-RestMethod -Uri "$API/users" -Method POST -Headers $State.headers -ContentType 'application/json' -Body '{"email":"e2e-test@vmr.local","password":"TestPass123!","role":"Viewer"}' -TimeoutSec 5
  } catch {
    Claim-ErrorRecords 1
    $ul0 = Invoke-RestMethod -Uri "$API/users" -Headers $State.headers -TimeoutSec 5
    $existing = $ul0.users | Where-Object { $_.email -eq 'e2e-test@vmr.local' } | Select-Object -First 1
    if ($existing) { $nu = @{ user = $existing } }
  }
  T "14a user created: $($nu.user.email) ($($nu.user.role))" ($nu.user.role -eq 'Viewer')
  $ul = Invoke-RestMethod -Uri "$API/users" -Headers $State.headers -TimeoutSec 5
  T "14b users list total=$($ul.total)" ($ul.total -ge 6)
  Test-InjectionPoint 'users'
}

$Steps['vmrctl'] = {
  # 15: vmrctl smoke (login first: .vmr-token goes stale between runs, and a
  # stale token fails status with 401 instead of testing anything).
  # Both exit codes are the verdict now: they used to be piped into the void, so
  # a vmrctl that failed for any reason could not fail this assertion.
  $ctlPath = Join-Path $RepoRoot 'vmrctl.js'
  $ctlLogin = Invoke-Native 'node' @($ctlPath, 'login', 'admin@vmr.local', 'Admin123!')
  $ctlStatus = Invoke-Native 'node' @($ctlPath, 'status')
  $vt = $ctlStatus.Text
  T "15 vmrctl status works (login exit $($ctlLogin.ExitCode), status exit $($ctlStatus.ExitCode))" ($vt -match 'VMR on-prem' -and $ctlLogin.ExitCode -eq 0 -and $ctlStatus.ExitCode -eq 0)
  Test-InjectionPoint 'vmrctl'
}

# The cleanup phase. It is the LAST declared step and the finally runs it, so it
# is never a tail path. Each task is claimed separately: a failure in one of them
# turns the run red and the rest still run, which is the only way "nonzero exit"
# and "no leftovers" can both be true after a failure inside cleanup.
$Steps[$CleanupStepName] = {
  Invoke-CleanupTask 'phase-startup' {
    # A failure in the cleanup phase itself, before any of its work: the tasks
    # below are invariants and must complete anyway.
    Test-InjectionPoint $CleanupStepName
  }

  Invoke-CleanupTask 'temp-payload' {
    foreach ($f in @($State.tempFiles)) {
      if (Test-Path -LiteralPath $f) {
        Claim-Noise { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
        if (Test-Path -LiteralPath $f) { throw "could not remove temp payload $f" }
      }
    }
  }

  Invoke-CleanupTask 'mfa' {
    if (-not $State.mfaEnabledByRun) {
      Write-Host '  (mfa: this run never enabled MFA - nothing to undo)'
      return
    }
    # An MFA-locked admin breaks every later login.
    $off = Invoke-RestMethod -Uri "$API/auth/mfa/disable" -Method POST -Headers $State.headers -ContentType 'application/json' -Body '{"password":"Admin123!"}' -TimeoutSec 10
    if ($off.mfaEnabled -ne $false) { throw "MFA is still enabled after cleanup (got $($off.mfaEnabled))" }
    $State.mfaEnabledByRun = $false
    Write-Host '  (mfa: disabled again by cleanup)'
  }

  Invoke-CleanupTask 'device' {
    if (-not $State.deviceId) {
      Write-Host '  (device: this run enrolled none - nothing to delete)'
      return
    }
    # 16: remove the enrolled E2E device (the cascade drops its ~2.5k
    # findings/tasks/scans and revokes the cert). Without this, every run
    # permanently inflates dev.db and drowns capped test pages (live: 22k junk
    # rows broke search-exactness). force=true: the fake device looks online
    # from heartbeats.
    # Quiesce first: poll the device findings total until it is stable twice in a
    # row, so the drain (concurrency-1 worker, minutes on catalog-sized sets) is
    # done and the withDb primary is uncontended - otherwise reads fail over to
    # the empty memory store and the device answers a bogus 404.
    #
    # What this loop used to get wrong, all of it load-facing:
    #   - a FAILED read was counted as "not stable yet". A failed read is evidence
    #     that the read failed and of nothing else, and treating it as instability
    #     meant one bad moment on a busy machine restarted the whole convergence.
    #   - a failed read cost 10s of timeout PLUS 30s of sleep, more than a real
    #     observation, to obtain no information at all.
    #   - the budget was a blind iteration count, so the worst case was
    #     12 x (10s + 30s) = 480s of guessing - and then the loop gave up, deleted
    #     the device anyway, and said nothing about having proved nothing.
    # Now: only a SUCCESSFUL read is an observation; a failed read is reported and
    # retried promptly; the budget is a wall-clock deadline. The 30s spacing
    # between two agreeing observations is production behaviour and is unchanged -
    # a concurrency-1 drain can pause, and two reads a second apart would call that
    # pause "quiesced".
    $lastN = -1; $stable = 0; $reads = 0; $failed = 0
    $quiesceDeadline = (Get-Date).AddSeconds(360)
    while ((Get-Date) -lt $quiesceDeadline -and $stable -lt 2) {
      $observed = $false
      try {
        $qn = Invoke-RestMethod -Uri "$API/findings?deviceId=$($State.deviceId)&limit=1" -Headers $State.headers -TimeoutSec 10
        $observed = $true
      } catch { Claim-ErrorRecords 1 }
      if (-not $observed) {
        # Not an observation. Re-ask soon: the answer was lost in transport, and
        # nothing about the drain is implied by that.
        $failed = $failed + 1
        Start-Sleep -Seconds 2
        continue
      }
      $reads = $reads + 1
      if ($qn.total -eq $lastN) { $stable++ } else { $stable = 0; $lastN = $qn.total }
      if ($stable -lt 2) { Start-Sleep -Seconds 30 }
    }
    $State.quiesceReads = $reads
    $State.quiesceFailed = $failed
    $State.quiesceConverged = [string]($stable -ge 2)
    Write-Host "  (quiesce: $reads successful read(s), $failed failed read(s), converged=$($State.quiesceConverged))"
    # Retry loop: the cascade write can contend with the ingest worker draining
    # the run's own 2.5k findings (live SQLITE_BUSY/timeouts observed 2026-09-23).
    $del = $null; $delErr = ''
    for ($ri = 0; $ri -lt 3 -and ($del -eq $null -or $del.status -ne 'deleted'); $ri++) {
      if ($ri -gt 0) { Start-Sleep -Seconds 15 }
      try {
        $del = Invoke-RestMethod -Uri "$API/devices/$($State.deviceId)?force=true" -Method DELETE -Headers $State.headers -TimeoutSec 120
      } catch { Claim-ErrorRecords 1; $delErr = $_.Exception.Message; $del = $null }
    }
    if ($del -eq $null -or $del.status -ne 'deleted') { throw "E2E device $($State.deviceId) not deleted ($delErr) - dev.db keeps a junk device" }
    Write-Host "PASS 16 E2E device cleaned up (deleted, $($del.findingsRemoved) findings removed)"
    $State.deviceId = ''
  }

  Invoke-CleanupTask 'backend-process' {
    # Exactly one owner: the process THIS script started, killed by PID rather
    # than by a blind "kill every node on the box" sweep. The port sweep is only
    # a backstop for a child the server itself spawned.
    $proc = $State.backendProcess
    $State.backendProcess = $null
    if ($proc) {
      try {
        if (-not $proc.HasExited) { $proc.Kill(); $proc.WaitForExit(15000) | Out-Null }
      } catch { throw "could not stop the backend process this run started (pid $($proc.Id)): $($_.Exception.Message)" }
    }
    # If this run never started a backend it also never owned the port, so it
    # must neither sweep it nor demand it be free: a process that refused to run
    # because :3001 was busy has no business killing the owner or calling it a
    # leftover.
    if (-not $State.startedBackend) {
      Write-Host '  (backend: this run started no process - the port was left exactly as it was found)'
      return
    }
    $State.startedBackend = $false
    # Backstop only: a child the server itself spawned. ONE query for the port's
    # owner, then stop it. This used to enumerate every `node` process on the
    # machine and run a full TCP-table query per process to arrive at the same
    # answer (see Get-PortOwner). Same check, same consequence, O(1) queries.
    $leftover = Get-PortOwner $BackendPort
    if ($leftover -gt 0) {
      Write-Host "  (backend: stopping the leftover process on port $BackendPort, pid $leftover)"
      Claim-Noise { Stop-Process -Id $leftover -Force -ErrorAction SilentlyContinue }
    }
    Claim-Noise { Get-Process | Where-Object { $_.MainWindowTitle -like 'VMR Backend*' } | Stop-Process -Force -ErrorAction SilentlyContinue }
    # Provable single ownership: the port this run owned is free again. A DEADLINE
    # over the real postcondition, not a fixed number of iterations: the thing
    # being waited for is "the port is released", so the budget is wall clock.
    # Measured release after a kill on this box: 640-1140 ms over 30 cycles, so a
    # 30 s deadline is a >25x margin on the postcondition and a hard failure if it
    # is ever not enough.
    $releaseDeadline = (Get-Date).AddSeconds(30)
    while ((Get-Date) -lt $releaseDeadline -and (Get-PortOwner $BackendPort) -ne 0) { Start-Sleep -Milliseconds 200 }
    $stillHeld = Get-PortOwner $BackendPort
    if ($stillHeld -ne 0) { throw "port $BackendPort is still owned (pid $stillHeld) after cleanup" }
  }

  if ($State.cleanupFailed) { $State.steps[$CleanupStepName] = 'errored' }
}

# ---------------------------------------------------------------------------
# run
# ---------------------------------------------------------------------------
$State.errorBaseline = $Error.Count
$DeclaredSteps = @($Steps.Keys)

# The injection switches are inert without the harness gate: a stray
# -InjectFailure in a release job must not be able to truncate a run. The gate is
# an environment variable the contract harness sets for the child process AND
# repeats on the command line, so neither half alone arms the switches.
if (($InjectFailure -ne '' -or $InjectUncounted -ne '') -or $ContractToken -ne '') {
  $contractGate = $env:VMR_E2E_CONTRACT
  if ([string]::IsNullOrEmpty($contractGate) -or $ContractToken -ne $contractGate) {
    Write-Host 'E2E ABORT: -InjectFailure/-InjectUncounted/-ContractToken are test-only.' -ForegroundColor Red
    Write-Host '  They are accepted only from backend\e2e-test.contract.test.ps1, which sets' -ForegroundColor Red
    Write-Host '  VMR_E2E_CONTRACT=<token> and repeats it as -ContractToken <token>.' -ForegroundColor Red
    Write-Host '  They can only make a run FAIL; they never make one pass.' -ForegroundColor Red
    Write-Host "E2E_EXIT_STATUS: pass=0 fail=0 errors=1 missing=$($DeclaredSteps.Count) exit=2"
    exit 2
  }
  foreach ($pair in @(, @('InjectFailure', $InjectFailure)) + @(, @('InjectUncounted', $InjectUncounted))) {
    if ($pair[1] -ne '' -and $DeclaredSteps -notcontains $pair[1]) {
      Write-Host "E2E ABORT: -$($pair[0]) '$($pair[1])' is not a declared step." -ForegroundColor Red
      Write-Host "  Declared steps: $($DeclaredSteps -join ' ')" -ForegroundColor Red
      Write-Host "E2E_EXIT_STATUS: pass=0 fail=0 errors=1 missing=$($DeclaredSteps.Count) exit=2"
      exit 2
    }
  }
}

$bootstrapBaseline = $Error.Count
try {
  # ---- bootstrap ------------------------------------------------------------
  # Migration-drift preflight (fail fast, BEFORE booting).
  #
  # run-windows.ps1 already runs `prisma migrate deploy`, but this script boots
  # dist/main.js directly and nothing migrates first. A dev.db that is behind the
  # schema still boots and still serves /health, and then fails every
  # authenticated request - observed live as a misleading 401 "Invalid
  # credentials" for a correct admin password, because User had no
  # `enabled`/`sessionVersion` column. That failure points nowhere near the real
  # cause, and the unit suite cannot see it because the provisioner always builds
  # a fresh database. So check first and say so plainly. The gate only reports; it
  # never migrates and never writes.
  # CWD is anchored to backend/ for the gate: DATABASE_URL is read through the
  # Prisma client, which resolves backend/.env relative to the working directory,
  # so a run started from the repo root must not be one variable short. The
  # script path is absolute too, so the gate can never be picked up from another
  # root by accident.
  Set-Location $BackendDir
  Write-Host 'Checking dev.db migration drift (fail fast)...' -ForegroundColor Yellow
  & npx tsx (Join-Path $BackendDir 'scripts\check-migration-drift.ts')
  if ($LASTEXITCODE -ne 0) {
    Write-Host ''
    Write-Host 'E2E ABORT: prisma\dev.db is not at the current migration.' -ForegroundColor Red
    Write-Host '  Run: cd backend; npx prisma migrate deploy --schema=prisma/schema.sqlite.prisma' -ForegroundColor Red
    Write-Host '  Back up prisma\dev.db first. See the message above for the missing migrations.' -ForegroundColor Red
    Stop-E2E 'migration drift'
  }

  # Build first (a running node dist/main.js serves STALE code otherwise), and
  # BUILD ONLY: this script owns the single backend process, so the rebuild must
  # not stop one and start another behind our back.
  Write-Host 'Rebuilding backend via scripts/rebuild.ps1 -Backend -BuildOnly (abort if build fails)...' -ForegroundColor Yellow
  & (Join-Path $RepoRoot 'scripts\rebuild.ps1') -Backend -BuildOnly
  if ($LASTEXITCODE -ne 0) { Stop-E2E 'backend rebuild failed' }

  # Refuse to run against somebody else's server: the old flow started a second
  # process on a port the rebuild had already filled and then tested the process
  # it did not start.
  if (Test-PortBusy $BackendPort) {
    $squatter = Get-PortOwner $BackendPort
    Write-Host "E2E ABORT: port $BackendPort is already owned by another process (pid $squatter)." -ForegroundColor Red
    Write-Host '  This smoke starts and owns the backend it tests. Stop the running stack first:' -ForegroundColor Red
    Write-Host '    .\stop-windows.ps1' -ForegroundColor Red
    Stop-E2E "port $BackendPort already in use"
  }

  Write-Host "Starting the one backend this run owns (fixture $FixtureHost)..." -ForegroundColor Yellow
  $State.backendProcess = Start-Process -FilePath 'node' -ArgumentList 'dist/main.js' -WorkingDirectory $BackendDir -WindowStyle Hidden -PassThru
  $State.startedBackend = $true
  if (-not (Wait-Health)) { Stop-E2E 'backend never came up on /health' }

  # ---- the declared flow ----------------------------------------------------
  # CWD guard: step 2 imports ./dist/e2e-csr.js, which is backend-relative.
  # rebuild.ps1 above ran IN THIS PROCESS and left the CWD at the repo root, so
  # the guard has to be re-asserted here rather than once at the top.
  Set-Location $BackendDir
  # The last declared step is the cleanup phase, which the finally below runs.
  foreach ($name in $Steps.Keys) {
    if ($name -eq $CleanupStepName) { break }
    Invoke-E2EStep -Name $name -Body $Steps[$name]
    if ($State.flowBroken) { break }
  }
} catch {
  # Bootstrap aborts (and any harness-level fault). Recorded, never swallowed;
  # the finally below still runs the cleanup invariants and still prints the
  # machine-readable result.
  # A step that throws is caught by its own runner (which claims its records), so
  # everything unclaimed in this delta belongs to the bootstrap - including the
  # abort exception itself, which the abort reason already reports.
  Claim-ErrorRecords ($Error.Count - $bootstrapBaseline)
  $State.abort = $_.Exception.Message
  if ($_.Exception.Message -notlike 'E2E ABORT:*') {
    Write-Host ('E2E ERROR: ' + $_.Exception.Message) -ForegroundColor Red
  }
} finally {
  $null = $State.order.Add($CleanupStepName)
  $State.steps[$CleanupStepName] = 'started'
  $State.current = $CleanupStepName
  Write-Host '-- cleanup phase (always runs)' -ForegroundColor DarkGray
  try { & $Steps[$CleanupStepName] } catch { $State.cleanupFailed = $true; $null = Add-E2EFailure "$CleanupStepName/phase" $_.Exception.Message }
  if (-not $State.cleanupFailed) { $State.steps[$CleanupStepName] = 'done' }
  $State.current = ''

  # ---- the single final result path ----------------------------------------
  # Unclaimed error records: anything that reached $Error without a catch saying
  # it expected it. This is the net under the historical false green, where every
  # assertion passed while stderr carried the failure. $Error is newest-first and
  # grows only, so this run's records are the first (count - baseline) entries.
  $fromThisRun = $Error.Count - $State.errorBaseline
  $unclaimed = @()
  for ($i = 0; $i -lt $fromThisRun; $i++) {
    if ($State.claimedRecords.Contains($Error[$i])) { continue }
    # PowerShell 5.1 turns every byte a native command writes to stderr into an
    # ErrorRecord. npm 11 writes informational `npm notice ...` lines there on
    # every `npx` invocation (including the tsc build inside rebuild.ps1), so a
    # perfectly green run was counted as two unclaimed errors. These lines carry
    # no failure signal; a genuine native error has a different message and is
    # still counted below. The injectable test error record is also unaffected.
    if ([string]$Error[$i].Exception.Message -match '^\s*npm notice\b') { continue }
    $unclaimed += $Error[$i]
  }
  if ($unclaimed.Count -gt 0) {
    $State.errors = $State.errors + $unclaimed.Count
    $samples = @($unclaimed | Select-Object -First 3 | ForEach-Object { Shorten-Text ([string]$_.Exception.Message) 200 })
    $null = Add-E2EProblem 'unclaimed-error-record' "$($unclaimed.Count) error record(s) were never claimed: $($samples -join ' | ')"
    Write-Host "FAIL $($unclaimed.Count) unclaimed error record(s) - listed under E2E FAILURES" -ForegroundColor Red
  }

  $notRun = @($DeclaredSteps | Where-Object { -not $State.steps.Contains($_) })
  $errored = @($DeclaredSteps | Where-Object { $State.steps.Contains($_) -and $State.steps[$_] -eq 'errored' })

  $code = 0
  if ($State.abort -ne '') { $code = 2 }
  elseif ($State.fail -gt 0 -or $State.errors -gt 0 -or $notRun.Count -gt 0 -or $errored.Count -gt 0) { $code = 1 }
  $State.exit = $code

  Write-Host ''
  Write-Host "=== E2E RESULT: $($State.pass) passed, $($State.fail) failed ===" -ForegroundColor $(if ($code -eq 0) { 'Green' } else { 'Red' })
  Write-Host "E2E DETAIL: $($State.errors) errors, $($DeclaredSteps.Count - $notRun.Count)/$($DeclaredSteps.Count) steps started, $($State.handled) claimed error record(s)" -ForegroundColor $(if ($code -eq 0) { 'Green' } else { 'Red' })
  if ($State.abort -ne '') { Write-Host "E2E ABORTED: $($State.abort)" -ForegroundColor Red }
  if ($State.failures.Count -gt 0) {
    Write-Host 'E2E FAILURES (every one of these made this run nonzero):' -ForegroundColor Red
    foreach ($f in $State.failures) { Write-Host "  - $f" -ForegroundColor Red }
  }
  if ($notRun.Count -gt 0) { Write-Host "E2E NOT RUN (declared, never reached, so not proven): $($notRun -join ' ')" -ForegroundColor Red }
  # What the cleanup COST and whether it PROVED its precondition, as numbers. The
  # port sweep used to be one full TCP-table query per node process on the machine,
  # so its cost was a function of how busy the box was and was invisible in the
  # report - a run could spend minutes there and still print a clean line. The
  # quiesce used to give up silently when it ran out of iterations without ever
  # proving the drain was finished. Both are facts about the run, so both are in
  # it. Additive: E2E_EXIT_STATUS above keeps its documented shape.
  Write-Host "E2E_CLEANUP: portQueries=$($State.portQueries) quiesceReads=$($State.quiesceReads) quiesceFailedReads=$($State.quiesceFailed) quiesceConverged=$($State.quiesceConverged)"
  # One machine-readable line: a release job greps this, not the colour.
  Write-Host "E2E_EXIT_STATUS: pass=$($State.pass) fail=$($State.fail) errors=$($State.errors) missing=$($notRun.Count) exit=$code"
}

exit $State.exit
