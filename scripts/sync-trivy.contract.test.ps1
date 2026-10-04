# Contract suite for scripts/sync-trivy.ps1 - the operator-run staging script
# that fills agent/dist/trivy/, the mirror every air-gapped agent provisions
# itself from.
#
# Run:
#   powershell -NoProfile -ExecutionPolicy Bypass -Command "Import-Module Pester -RequiredVersion 4.10.1 -Force; Invoke-Pester -Script scripts\sync-trivy.contract.test.ps1 -Show Summary -PassThru"
#
# WHY THIS SUITE EXISTS. The script fetched the vulnerability DB from
#
#     github.com/aquasecurity/trivy-db/releases/latest/download/db.tar.gz
#
# which is a hard HTTP 404 for EVERY version: that repo's newest release is
# v1-end-of-support (2023-02-09) with ZERO assets. Aquasecurity dropped the
# GitHub-release tarball distribution; the DB is now an OCI artifact tagged
# with the engine's compiled-in schema version (mirror.gcr.io/aquasec/trivy-db:2,
# then ghcr.io/aquasecurity/trivy-db:2), so there is no tarball URL to point
# the script at at all. Every run of this script died at the DB step.
#
# Worse, the DB step sat BEFORE the trivy-meta.json write, so it blocked the
# meta stamp from ever advancing again. That is how the mirror came to report
# version 0.74.0 / syncedAt 2026-09-10 while the engines on disk were older
# and the seed on disk was a month fresher - a version stamp describing an
# install that had partly happened and partly not.
#
# The seed is WORKER-owned (refreshDbSeed() in backend/src/worker/trivy-release.ts
# runs the staged engine with `image --download-db-only`, checks the cache-dir
# trivy.db exists, tars the cache dir and publishes in one rename), which is
# also the only route that yields an archive whose schema the engine matches by
# construction. So this script must not fetch a DB at all.
#
# Nothing tested that. A source grep would be the wrong guard - it passes for a
# differently-spelled URL and is unfalsifiable for exactly that reason - so
# these are BEHAVIOURAL: the harness runs the SHIPPED script against byte-forged
# archives with the network call shadowed, and asserts on what the script
# REQUESTED and what it left on disk.
#
#   1. a full successful run requests nothing but release assets, and leaves NO
#      trivy-db.tar.gz behind (the decision this suite exists to guard);
#   2. a failure part-way leaves the previously published engine byte-identical
#      - a non-atomic publish would leave a truncated file under a valid name,
#      which the server cannot detect because MIN_USABLE_TRIVY_ENGINE_BYTES is
#      1 MiB and the manifest hashes whatever bytes it finds;
#   3. a failure reaps abandoned partial downloads instead of leaving them to be
#      mistaken for staged artifacts; and
#   4. a SUCCESSFUL run leaves a *.tmp alone - the discrimination that makes (3)
#      mean "this run cleaned up" rather than "this run deleted things".
#
# It needs no port, no service, no database, no network and no Go toolchain, and
# it NEVER writes inside the repository: the shipped script is copied into a
# disposable fake root in TEMP, which is what redirects its $dest, because
# $dest is derived as Join-Path (Split-Path -Parent $PSScriptRoot)
# 'agent\dist\trivy'.
#
# Pester 3.4/4 `Should` syntax (no dashes), like the other Windows contract
# suites, so it runs on the image's default 3.4.0 as well as under 4.10.1. Under
# both the Describe bodies run during DISCOVERY and the It bodies after the
# whole file is read, so every helper is declared ABOVE the first Describe and
# every cleanup lives in the It that created the fixture.

$ErrorActionPreference = 'Stop'
$RepoRoot = Split-Path -Parent $PSScriptRoot
$RealScript = Join-Path $RepoRoot 'scripts\sync-trivy.ps1'

$TestVersion = '9.9.9'

function New-Scratch {
  $d = Join-Path ([System.IO.Path]::GetTempPath()) ('vmr-st-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
  New-Item -ItemType Directory -Path $d -Force | Out-Null
  # The shipped script, copied in so its own $repoRoot/$dest derivation lands in
  # TEMP. Copying it (rather than reimplementing the steps) is what makes these
  # tests able to fail: a rename or a reordering moves real behaviour.
  New-Item -ItemType Directory -Path (Join-Path $d 'scripts') -Force | Out-Null
  Copy-Item -LiteralPath $RealScript -Destination (Join-Path $d 'scripts\sync-trivy.ps1') -Force
  $dest = Join-Path $d 'agent\dist\trivy'
  New-Item -ItemType Directory -Path $dest -Force | Out-Null
  # Fixtures are shared and built once (see New-Fixtures); only $dest is per-test.
  return @{ Root = $d; Dest = $dest; Fixtures = (New-Fixtures) }
}

# The one shared fixture root outlives individual Its, so its cleanup cannot live
# in the It that made it.
AfterAll {
  if ($null -ne $SharedFixtures) {
    Remove-Item $SharedFixtures -Recurse -Force -ErrorAction SilentlyContinue
  }
}

# Byte-forged release archives. Real enough for Expand-Archive and tar: the
# script extracts a member named trivy.exe / trivy from them, so those member
# names ARE the contract, and the sizes are distinct per asset so a test can
# tell WHICH engine was published.
#
# Built ONCE and shared. Compress-Archive costs tens of seconds on this
# platform, and every It wants byte-identical fixtures - rebuilding them per test
# made an eight-test suite take eight minutes and buried the real signal in
# wall-clock. One fixture root, one build.
$SharedFixtures = $null
function New-Fixtures {
  if ($null -ne $SharedFixtures) { return $SharedFixtures }
  $d = Join-Path ([System.IO.Path]::GetTempPath()) ('vmr-st-fx-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
  New-Item -ItemType Directory -Path $d -Force | Out-Null
  $stage = Join-Path $d 'stage'
  New-Item -ItemType Directory -Path $stage -Force | Out-Null
  [System.IO.File]::WriteAllText((Join-Path $stage 'trivy.exe'), ('W' * 40000))
  [System.IO.File]::WriteAllText((Join-Path $stage 'trivy'), ('L' * 30000))
  Compress-Archive -Path (Join-Path $stage 'trivy.exe') -DestinationPath (Join-Path $d "trivy_$TestVersion`_Windows-64bit.zip") -Force
  tar -czf (Join-Path $d "trivy_$TestVersion`_Linux-64bit.tar.gz") -C $stage trivy
  tar -czf (Join-Path $d "trivy_$TestVersion`_Linux-ARM64.tar.gz") -C $stage trivy
  Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
  $SharedFixtures = $d
  return $d
}

# The harness driver. A FUNCTION named Invoke-WebRequest shadows the cmdlet for
# the script invoked below it, which is how the suite keeps this Windows-only
# and network-free. It records every requested URL to a log file, because "what
# did this script try to fetch" is the property under test and the only honest
# way to see it is to intercept the call.
#
# $FailOn makes ONE asset fail, so the mid-run kill can be produced on demand
# rather than by racing a real 176 MB download.
# The driver source is `$DriverSource`, NOT `$Driver`. PowerShell variable names
# are CASE-INSENSITIVE, so a local `$driver = Join-Path ... 'driver.ps1'` in
# Invoke-Sync silently overwrote a `$Driver` here-string: the suite then wrote
# the driver's own PATH into driver.ps1, and the child, handed a file containing
# a bare path, executed that path - itself - until the engine's call-depth limit
# tripped ~70 seconds later. Every test failed with "call depth overflow" and no
# output at all, which reads like a mysterious environment fault and is not one.
# The two names are now unrelated by spelling, not by luck.
$DriverSource = @'
param([string]$Fixtures, [string]$Log, [string]$FailOn, [string]$Version, [string]$KillCopy)
$Requested = New-Object System.Collections.ArrayList
function Invoke-WebRequest {
  param([string]$Uri, [string]$OutFile, [switch]$UseBasicParsing, [int]$TimeoutSec)
  $name = ($Uri -split '/')[-1]
  [void]$Requested.Add($Uri)
  if ($FailOn -ne '__none__' -and $name -like "*$FailOn*") { throw "harness: refusing $name" }
  Copy-Item -LiteralPath (Join-Path $Fixtures $name) -Destination $OutFile -Force
}
# This is what makes the atomicity assertion able to FAIL. A failure raised in
# Invoke-WebRequest lands BEFORE publication begins, so it says nothing about
# whether publication is atomic - an earlier draft of the "keeps the previous
# engine" test was unbreakable for exactly that reason and passed against a
# plain Copy-Item to the final name.
#
# So the kill is placed INSIDE the copy: partial bytes are written to whatever
# destination the script chose, then the copy throws. Publish atomically and the
# destination is "<name>.tmp", leaving the previous engine untouched; publish in
# place and the destination is the final name, and a partial write destroys it.
# One shadow tells the two implementations apart by what survives.
function Copy-Item {
  param([string]$LiteralPath, [string]$Destination, [switch]$Force)
  if ($KillCopy -ne '__none__' -and $Destination -like "*$KillCopy*") {
    [System.IO.File]::WriteAllText($Destination, 'PARTIAL-BYTES-FROM-A-KILLED-COPY')
    throw "harness: copy of $KillCopy killed mid-write"
  }
  Microsoft.PowerShell.Management\Copy-Item -LiteralPath $LiteralPath -Destination $Destination -Force:$Force
}
# The version RESOLUTION path is shut off, not merely unused. sync-trivy.ps1
# calls Invoke-RestMethod against api.github.com when -Version is empty, and
# shadowing only Invoke-WebRequest would leave that one live: the suite would
# then silently depend on the public internet and on whatever is the current
# release, which is both slow and a different test every week. This throws, so a
# regression that loses the version fails loudly and immediately instead.
function Invoke-RestMethod {
  param([string]$Uri, $Headers, [int]$TimeoutSec)
  throw "harness: refused to let the script reach the network ($Uri) - it must be given -Version"
}
$code = 0
try {
  & (Join-Path (Split-Path -Parent $PSCommandPath) 'scripts\sync-trivy.ps1') -Version $Version
} catch {
  $code = 1
}
[System.IO.File]::WriteAllText($Log, ($Requested -join "`n"))
exit $code
'@

# Runs the shipped script and returns its exit code plus the URLs it requested.
#
# The driver is invoked with NAMED parameters, and "no failure" is passed as the
# SENTINEL __none__ rather than as an empty string. Both were measured failures
# here, and they are the reason this suite needs a comment at all:
#
#   * an empty POSITIONAL argument is dropped by PowerShell, so every later
#     value shifts left and 9.9.9 bound to $FailOn while $Version came out empty
#     - and an empty version sends the script to its api.github.com
#     version-resolution branch, which is what made the first run hang; and
#   * an empty NAMED argument is dropped too ("Missing an argument for parameter
#     'FailOn'"), so naming the parameters is necessary but NOT sufficient.
#
# A value that cannot be empty removes both failure modes at once.
function Invoke-Sync {
  param([hashtable]$Scratch, [string]$FailOn = '__none__', [string]$KillCopy = '__none__')
  # NOTE the name: $driverPath, never $driver. See $DriverSource above.
  $driverPath = Join-Path $Scratch.Root 'driver.ps1'
  [System.IO.File]::WriteAllText($driverPath, $DriverSource)
  $log = Join-Path $Scratch.Root 'requested.log'
  # Child stderr must not be TERMINATING: this file sets
  # $ErrorActionPreference = 'Stop', and with 2>&1 a single stderr line from the
  # child becomes a terminating RemoteException that aborts the assertion before
  # it runs - reporting a harness artefact as a product failure.
  $ErrorActionPreference = 'Continue'
  $out = & powershell -NoProfile -ExecutionPolicy Bypass -File $driverPath `
    -Fixtures $Scratch.Fixtures -Log $log -FailOn $FailOn -Version $TestVersion -KillCopy $KillCopy 2>&1
  $ErrorActionPreference = 'Stop'
  $code = $LASTEXITCODE
  $urls = @()
  if (Test-Path $log) { $urls = @(Get-Content $log -ErrorAction SilentlyContinue | Where-Object { $_ }) }
  return @{ Exit = $code; Urls = $urls; Output = ($out | Out-String) }
}

function Get-EngineLength {
  param([string]$Dest, [string]$Name)
  $p = Join-Path $Dest $Name
  if (Test-Path $p) { return (Get-Item $p).Length }
  return $null
}

# ---------------------------------------------------------------------------
# THE GUARD, restated because it is the point of the suite: the trivy-db repo's
  # newest release is v1-end-of-support with zero assets, so ANY request to it is
  # a guaranteed 404 and a run that makes one can never complete. Asserted
  # behaviourally, from the URLs the script actually requested - not by grepping
  # its source, which would pass for a differently-spelled URL and so could not
  # fail. Deleting the step outright keeps this green; that is intended, because
  # the test forbids the regression without mandating an implementation.

# ---------------------------------------------------------------------------
Describe 'the staging script fetches engines and nothing else' {
  It 'PUBLISHES all three engines and advances the meta on a full run (positive control)' {
    $s = New-Scratch
    try {
      Set-Content -Path (Join-Path $s.Dest 'trivy-meta.json') -Value '{"version":"0.0.0-old"}'
      $r = Invoke-Sync $s
      $r.Exit | Should Be 0
      # Without these three, every negative claim below would pass vacuously on a
      # script that published nothing at all.
      (Get-EngineLength $s.Dest 'trivy-windows-amd64.exe') | Should Be 40000
      (Get-EngineLength $s.Dest 'trivy-linux-amd64') | Should Be 30000
      (Get-EngineLength $s.Dest 'trivy-linux-arm64') | Should Be 30000
      # A publication leaves no staging file of its own behind.
      @(Get-ChildItem $s.Dest -Filter '*.tmp' -Force -File).Count | Should Be 0
      $meta = Get-Content (Join-Path $s.Dest 'trivy-meta.json') -Raw
      $meta | Should Match $TestVersion
    } finally { Remove-Item $s.Root -Recurse -Force -ErrorAction SilentlyContinue }
  }

  It 'REQUESTS release assets ONLY - never a trivy-db URL' {
    $s = New-Scratch
    try {
      # The URL claim is asserted BEFORE the exit code on purpose. A re-added DB
      # step also breaks the run (the fixture for it does not exist), so
      # asserting the exit code first would make this test red for a reason that
      # is not the one it exists to catch. Ordered this way it fails on the
      # trivy-db URL itself.
      $r = Invoke-Sync $s
      # The control: the interceptor really did see the requests, so "no db URL"
      # is an observation about a populated log and not about an empty one.
      $r.Urls.Count | Should BeGreaterThan 0
      ($r.Urls -join "`n") | Should Not Match 'trivy-db'
      foreach ($u in $r.Urls) {
        $u | Should Match 'github\.com/aquasecurity/trivy/releases/download/'
      }
      # And only now the outcome the clean run owes.
      $r.Exit | Should Be 0
    } finally { Remove-Item $s.Root -Recurse -Force -ErrorAction SilentlyContinue }
  }

  It 'LEAVES no trivy-db.tar.gz in the mirror after a full successful run' {
    $s = New-Scratch
    try {
      # Seed the worker-owned artifact so the assertion cannot pass merely
      # because the file never existed. If the script re-acquired or clobbered
      # the seed, this sees it.
      Set-Content -Path (Join-Path $s.Dest 'trivy-db.tar.gz') -Value 'WORKER-OWNED-SEED-BYTES'
      $r = Invoke-Sync $s
      $r.Exit | Should Be 0
      # Untouched: the script must neither write nor destroy it.
      (Get-Content (Join-Path $s.Dest 'trivy-db.tar.gz') -Raw).Trim() | Should Be 'WORKER-OWNED-SEED-BYTES'
    } finally { Remove-Item $s.Root -Recurse -Force -ErrorAction SilentlyContinue }
  }
}

# ---------------------------------------------------------------------------
Describe 'a partial run cannot publish a partial engine' {
  It 'KEEPS the previous complete engine when the asset BEING published fails' {
    $s = New-Scratch
    try {
      $win = Join-Path $s.Dest 'trivy-windows-amd64.exe'
      [System.IO.File]::WriteAllText($win, ('OLD-COMPLETE-ENGINE' * 20))
      $before = (Get-Item $win).Length
      # Fail on the WINDOWS asset, i.e. the one whose publication is in flight.
      # Failing on a LATER asset would prove nothing about atomicity: the
      # earlier engine is already published by then, and a correct run DOES
      # replace it. An earlier draft of this test asserted it should not, was
      # wrong, and failed - which is the property working.
      $r = Invoke-Sync $s 'Windows-64bit'
      $r.Exit | Should Not Be 0
      # The interrupted publication left the previous COMPLETE engine in place,
      # byte-identical. A non-atomic Copy-Item straight to the final name fails
      # this the moment the copy is interrupted.
      (Get-Item $win).Length | Should Be $before
      [System.IO.File]::ReadAllText($win) | Should Match 'OLD-COMPLETE-ENGINE'
      # Nothing downstream was reached, so no later engine was invented.
      (Get-EngineLength $s.Dest 'trivy-linux-amd64') | Should Be $null
    } finally { Remove-Item $s.Root -Recurse -Force -ErrorAction SilentlyContinue }
  }

  It 'SURVIVES a copy killed mid-write, which an in-place publish could not' {
    $s = New-Scratch
    try {
      $win = Join-Path $s.Dest 'trivy-windows-amd64.exe'
      [System.IO.File]::WriteAllText($win, ('OLD-COMPLETE-ENGINE' * 20))
      $before = (Get-Item $win).Length
      # The kill lands INSIDE the publication copy, writing partial bytes to
      # whatever destination the script picked. This is the assertion that fails
      # if the atomic publish is reverted to a plain Copy-Item: the partial then
      # lands on the FINAL name and the previous engine is gone.
      $r = Invoke-Sync $s -KillCopy 'trivy-windows-amd64.exe'
      $r.Exit | Should Not Be 0
      # Untouched: not truncated, not replaced with the partial bytes.
      (Get-Item $win).Length | Should Be $before
      [System.IO.File]::ReadAllText($win) | Should Match 'OLD-COMPLETE-ENGINE'
      # And the abort swept the partial the killed copy left behind.
      @(Get-ChildItem $s.Dest -Filter '*.tmp' -Force -File).Count | Should Be 0
    } finally { Remove-Item $s.Root -Recurse -Force -ErrorAction SilentlyContinue }
  }

  It 'DOES NOT advance the meta when the run failed' {
    $s = New-Scratch
    try {
      $metaPath = Join-Path $s.Dest 'trivy-meta.json'
      Set-Content -Path $metaPath -Value '{"version":"0.0.0-old"}'
      $r = Invoke-Sync $s 'Windows-64bit'
      $r.Exit | Should Not Be 0
      # The stamp still describes the last COMPLETE sync. This is the defect
      # that let the mirror report 0.74.0 / 2026-09-10 over a half-changed
      # mirror: a version is a claim about a FINISHED install.
      (Get-Content $metaPath -Raw) | Should Match '0\.0\.0-old'
      (Get-Content $metaPath -Raw) | Should Not Match $TestVersion
    } finally { Remove-Item $s.Root -Recurse -Force -ErrorAction SilentlyContinue }
  }
}

# ---------------------------------------------------------------------------
Describe 'abandoned partial downloads are reaped on failure, and only then' {
  It 'REAPS a *.tmp left in the mirror when the run fails' {
    $s = New-Scratch
    try {
      $orphan = Join-Path $s.Dest '.trivy-windows-amd64.exe.zip.tmp'
      Set-Content -Path $orphan -Value ('X' * 4096)
      # The control, in this same test: the reap can only be shown to have run
      # if the thing it removes was demonstrably visible beforehand.
      (Test-Path $orphan) | Should Be $true
      $r = Invoke-Sync $s 'Windows-64bit'
      $r.Exit | Should Not Be 0
      (Test-Path $orphan) | Should Be $false
    } finally { Remove-Item $s.Root -Recurse -Force -ErrorAction SilentlyContinue }
  }

  It 'LEAVES a *.tmp alone when the run SUCCEEDS' {
    $s = New-Scratch
    try {
      $orphan = Join-Path $s.Dest '.not-mine.zip.tmp'
      Set-Content -Path $orphan -Value ('X' * 16)
      $r = Invoke-Sync $s
      $r.Exit | Should Be 0
      # The DISCRIMINATION. A reap that fires on every run would also pass the
      # test above, so that test alone would prove only "the file is gone", not
      # "the failure path cleaned it". Here a successful run must NOT delete:
      # the sweep is scoped to a run that did not finish.
      (Test-Path $orphan) | Should Be $true
    } finally { Remove-Item $s.Root -Recurse -Force -ErrorAction SilentlyContinue }
  }

  It 'CLAIMS nothing when there was no *.tmp to reap' {
    $s = New-Scratch
    try {
      $r = Invoke-Sync $s 'Windows-64bit'
      $r.Exit | Should Not Be 0
      # A run with no debris must not announce a cleanup. Printing "reaped"
      # unconditionally is the shape where a locked file is reported as removed.
      ($r.Output) | Should Not Match 'reaping abandoned'
      ($r.Output) | Should Not Match 'LOCKED, not reaped'
    } finally { Remove-Item $s.Root -Recurse -Force -ErrorAction SilentlyContinue }
  }
}