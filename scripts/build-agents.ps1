# Build-VMR-Agents - the ONE agent build implementation. Build all 4 flavors,
# verify each, stage to the mirror. PS 5.1 compatible, ASCII-only.
#
# THIS SCRIPT IS THE SINGLE DERIVATION of "how an agent flavor is built".
# run-windows.ps1 used to carry its own copy of the win7 recipe (a go.mod
# rewritten out of the modern one by two regex replacements) and
# agent/README.md a third (hand-typed prose). Three expressions of one pin is
# how the two go.mod directives drifted in the first place, so run-windows.ps1
# now DELEGATES here instead of restating anything.
#
# The repo build discipline it encodes (see agent/README.md):
#   - modern flavors (linux-amd64, linux-arm64, windows-amd64): default go
#     toolchain, CGO_ENABLED=0, -trimpath
#   - win7 flavor: pinned Go 1.20 toolchain + isolated dir with its own
#     go.mod, -ldflags "-s -w"
# Verification per flavor (an artifact that fails is never staged):
#   - linux binaries start with ELF magic (7F 45 4C 46)
#   - windows binaries start with MZ magic (4D 5A)
#   - the win7 binary embeds the LEGACY toolchain's marker and must NOT contain
#     the MODERN one (the toolchain-drift guard)
#   - modern binaries embed the current toolchain's marker
#   - every binary larger than 1MB (truncated-output guard)
# The expected toolchain markers are DERIVED from the compilers that are
# actually installed (Get-GoToolchainMarker), not typed in: this file used to
# hardcode "go1.27" three times and "go1.20.14" once, which is the same
# restatement defect one level up.
#
# OUTCOMES, and the distinction between the last two is the point of this file:
#   exit 0  every requested flavor built, verified and staged
#   exit 3  the win7 flavor was DECLINED - the legacy toolchain is ABSENT, so
#           nothing was attempted. A legitimate operator choice, but reported
#           as a decline and never as a success.
#   exit 1  something FAILED - a build, or a verification that rejected an
#           artifact. An attempted build that did not work.
# run-windows.ps1 maps these three onto its own report, so "we chose not to
# ship win7" and "we tried and broke it" can never print the same line. Before
# this, both printed one gray sentence that said "start continues".
#
# A non-Built win7 outcome also QUARANTINES any win7 binary left in the mirror
# by an earlier run. backend/src/lib/agent-binary.ts routes every Windows host
# below build 10240 to the exact filename vmr-agent-windows-amd64-win7.exe and
# modules/agent/routes.ts serves that name, so a stale one keeps being handed
# to the fleet that most needs a correct binary, with nothing saying it is old.
#
# Usage: powershell -File scripts\build-agents.ps1 [-RunTests] [-NoBackup]
#   -RunTests   : run the full main-tree `go test ./...` before building
#   -NoBackup   : skip the .bak rotation (dist is gitignored + rebuildable)
#
# Test-only seams, REFUSED unless VMR_BUILD_AGENTS_CONTRACT=1 (the same gate
# shape as e2e-test.ps1's -InjectFailure, and for the same reason: a seam that
# can be reached without a gate is a way to make the build lie on a real box):
#   -Win7Go   : path to the legacy toolchain
#   -DistDir  : where to stage, so a suite never writes into agent/dist
#
# Requires: go on PATH (modern flavors), C:\tools\go-1.20.14 for the win7 flavor.
param(
  [switch]$RunTests,
  [switch]$NoBackup,
  [string]$Win7Go = "",
  [string]$DistDir = ""
)
$ErrorActionPreference = "Stop"

# Exit codes. Named so the mapping in run-windows.ps1 reads as a decision and
# not as a magic number.
$EXIT_OK = 0
$EXIT_FAILED = 1
$EXIT_DECLINED = 3

if (($Win7Go -or $DistDir) -and ($env:VMR_BUILD_AGENTS_CONTRACT -ne "1")) {
  Write-Host "BUILD FAILED: -Win7Go/-DistDir are test-only seams and require VMR_BUILD_AGENTS_CONTRACT=1." -ForegroundColor Red
  exit $EXIT_FAILED
}

# ---------------------------------------------------------------------------
# Verbs. Each one REPORTS; none of them exit. A function that exits cannot be
# told apart from one that failed, which is how a decline came to read as a
# failure and both came to read as a success.
# ---------------------------------------------------------------------------

# The Go version marker a binary built by $exe will embed, derived from $exe
# itself: "go version go1.27.0 windows/amd64" -> "go1.27". Returns $null when
# the toolchain cannot be run or says something unrecognised, which the caller
# must treat as "cannot verify" rather than "assume fine".
function Get-GoToolchainMarker([string]$exe) {
  if (-not $exe -or -not (Test-Path $exe)) { return $null }
  try {
    $v = & $exe version 2>&1 | Select-Object -First 1
  } catch {
    return $null
  }
  if ($LASTEXITCODE -ne 0 -or -not $v) { return $null }
  $m = [regex]::Match([string]$v, "go\d+\.\d+(\.\d+)?")
  if (-not $m.Success) { return $null }
  # Drop the patch: the binary embeds go1.20.14, the marker is go1.20.
  $parts = $m.Value -split '\.'
  return ($parts[0..1] -join '.')
}

function Get-GoMarkers([string]$path) {
  $t = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($path))
  $out = @()
  foreach ($m in [regex]::Matches($t, "go1\.\d+(\.\d+)?")) { $out += $m.Value }
  return ($out | Select-Object -Unique)
}

# Is $Path a usable artifact? Returns @{ Ok = $bool; Problem = '...' }.
# $Toolchain must be embedded; each of $Forbid must be absent. An empty
# $Toolchain means "no marker could be derived" and is itself a rejection -
# an unverifiable artifact is not a verified one.
function Test-AgentBinary {
  param(
    [string]$Path,
    [string]$Kind,
    [string]$Toolchain,
    [string[]]$Forbid = @()
  )
  if (-not (Test-Path $Path)) { return @{ Ok = $false; Problem = "missing after build" } }
  $len = (Get-Item $Path).Length
  if ($len -lt 1MB) { return @{ Ok = $false; Problem = "suspiciously small ($([math]::Round($len / 1MB, 1)) MB)" } }
  $b = [System.IO.File]::ReadAllBytes($Path)[0..3]
  $magicOk = if ($Kind -eq "elf") {
    ($b[0] -eq 127 -and $b[1] -eq 69 -and $b[2] -eq 76 -and $b[3] -eq 70)
  } else {
    ($b[0] -eq 77 -and $b[1] -eq 90)
  }
  if (-not $magicOk) { return @{ Ok = $false; Problem = "bad magic header" } }
  $markers = @(Get-GoMarkers $Path)
  if (-not $Toolchain) { return @{ Ok = $false; Problem = "no toolchain marker could be derived to check against (got: $($markers -join ','))" } }
  # Prefix match: marker "go1.27" matches an embedded "go1.27.0" (exact
  # -contains would miss the patch version).
  if (-not ($markers | Where-Object { $_ -like "$Toolchain*" })) {
    return @{ Ok = $false; Problem = "missing toolchain marker $Toolchain (got: $($markers -join ','))" }
  }
  foreach ($f in $Forbid) {
    if ($markers | Where-Object { $_ -like "$f*" }) { return @{ Ok = $false; Problem = "contains forbidden marker $f" } }
  }
  return @{ Ok = $true; Problem = ""; Markers = $markers; SizeMB = [math]::Round($len / 1MB, 1) }
}

# THE ONE place the Win7 module's identity is written. This literal is the
# single expression of the legacy pin: the modern go.mod pins go 1.27 / x/sys
# v0.47.0, and this is where the win7 flavor's go 1.20 / x/sys v0.17.0 lives.
# It is generated content in TEMP, so ASCII encoding here is deliberate.
function New-Win7Module([string]$Dir) {
  New-Item -ItemType Directory -Path $Dir -Force | Out-Null
  Set-Content (Join-Path $Dir "go.mod") "module vmr-agent`n`ngo 1.20`n`nrequire golang.org/x/sys v0.17.0" -Encoding Ascii
}

# Build the win7 flavor into $StageDir.
#
# Returns @{ Outcome = 'Built' | 'Declined' | 'Failed'; ... } and the three are
# kept apart on purpose:
#   Declined - the legacy toolchain is not installed. Nothing was attempted.
#   Failed   - the build WAS attempted and did not produce a verified artifact.
# Collapsing them is the defect this function exists to remove: a fleet that
# silently stops receiving Win7 patches is a security posture loss, and the
# operator cannot tell a choice from an accident if both print "start continues".
function Resolve-Win7Flavor {
  param(
    [string]$GoExe,
    [string]$SrcDir,
    [string]$StageDir,
    [string]$ExpectedToolchain,
    [string]$ForbiddenToolchain
  )
  $outName = "vmr-agent-windows-amd64-win7.exe"
  $outPath = Join-Path $StageDir $outName
  # Created here, not left to the caller: `go build -o` into a directory that
  # does not exist fails, and a build that quietly produced no file is the
  # exact shape of defect this script exists to remove.
  New-Item -ItemType Directory -Path $StageDir -Force | Out-Null

  if (-not $GoExe -or -not (Test-Path $GoExe)) {
    return @{
      Outcome = "Declined"
      Reason = "legacy Go toolchain is not installed at $GoExe"
      Output = ""
      Path = ""
    }
  }

  # The go.mod is written into its own dir and go.sum is deliberately NOT
  # copied from the modern module: that file pins x/sys v0.47.0, and the legacy
  # toolchain re-resolves the whole graph anyway. `go mod tidy` is what makes
  # the v0.17.0 pin real instead of aspirational.
  $work = Join-Path $StageDir "win7-module"
  New-Win7Module $work
  Copy-Item (Join-Path $SrcDir "*.go") $work

  $captured = New-Object System.Collections.ArrayList
  Push-Location $work
  try {
    $env:GOOS = "windows"; $env:GOARCH = "amd64"; $env:CGO_ENABLED = "0"
    $env:GOFLAGS = "-mod=mod"
    # Output is CAPTURED, not discarded. run-windows.ps1 piped the compiler to
    # Out-Null and then printed a gray one-liner, so a win7 build that failed
    # left behind no evidence at all of why.
    & $GoExe mod tidy 2>&1 | ForEach-Object { [void]$captured.Add([string]$_) }
    if ($LASTEXITCODE -eq 0) {
      & $GoExe build -trimpath -ldflags "-s -w" -o $outPath . 2>&1 | ForEach-Object { [void]$captured.Add([string]$_) }
    }
    $exit = $LASTEXITCODE
  } finally {
    Remove-Item Env:\GOFLAGS -ErrorAction SilentlyContinue
    Remove-Item Env:\GOOS -ErrorAction SilentlyContinue
    Remove-Item Env:\GOARCH -ErrorAction SilentlyContinue
    Pop-Location
  }
  $text = ($captured -join "`n")

  if ($exit -ne 0) {
    return @{ Outcome = "Failed"; Reason = "the Go 1.20 build exited $exit"; Output = $text; Path = "" }
  }

  # The build exiting 0 is not the artifact being right. Verify it, so "Win7
  # agent OK" can never be printed for a binary the fleet cannot run.
  $v = Test-AgentBinary -Path $outPath -Kind "mz" -Toolchain $ExpectedToolchain -Forbid @($ForbiddenToolchain)
  if (-not $v.Ok) {
    return @{ Outcome = "Failed"; Reason = "the built artifact was rejected: $($v.Problem)"; Output = $text; Path = "" }
  }
  return @{ Outcome = "Built"; Reason = "built and verified ($($v.SizeMB) MB, $($v.Markers -join ','))"; Output = $text; Path = $outPath }
}

# A win7 binary left in the mirror by an earlier run keeps being served to
# every Windows host below build 10240, because agentBinaryFile() and the
# download route both use this exact name. So a run that did not produce a
# verified artifact takes the served name out of the mirror and leaves the
# bytes beside it as .stale for inspection.
function Quarantine-StaleWin7([string]$Dir) {
  $served = Join-Path $Dir "vmr-agent-windows-amd64-win7.exe"
  if (-not (Test-Path $served)) { return $false }
  Move-Item $served ($served + ".stale") -Force
  return $true
}

# ---------------------------------------------------------------------------
# Skip-already-staged logic. A full run re-verifies and restages all four
# flavors, rewrites the .bak rotation, and re-runs the win7 module dance even
# when no Go source and no toolchain changed. The fingerprint below (every
# *.go file + go.mod/go.sum + the FULL version strings of both toolchains)
# plus a stamp in the dist dir lets a repeat run reuse the staged artifacts
# after re-verifying them byte-for-byte with the same Test-AgentBinary the
# build path uses. Any doubt - missing stamp, missing artifact, failed
# verification, stale win7 binary while the legacy toolchain is absent -
# falls through to the full build. Test seams (-Win7Go/-DistDir) and
# -RunTests always disable the skip: a contract fixture must really build.
# ---------------------------------------------------------------------------
function Get-GoVersionString([string]$exe) {
  if (-not $exe -or -not (Test-Path $exe)) { return "" }
  try {
    $v = & $exe version 2>&1 | Select-Object -First 1
    if ($LASTEXITCODE -ne 0 -or -not $v) { return "" }
    return ([string]$v).Trim()
  } catch { return "" }
}

function Get-AgentFingerprint([string]$SrcDir, [string]$ModernVersion, [string]$LegacyVersion) {
  $files = @()
  if (Test-Path -LiteralPath $SrcDir) {
    $files += @(Get-ChildItem -LiteralPath $SrcDir -Recurse -File -ErrorAction SilentlyContinue | Where-Object {
      $_.Extension -eq '.go' -or $_.Name -eq 'go.mod' -or $_.Name -eq 'go.sum'
    })
  }
  if ($files.Count -eq 0) { return $null }
  $lines = @($files | Sort-Object -Property FullName | ForEach-Object {
    "$($_.FullName)|$((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash)"
  })
  $text = ($lines -join "`n") + "`n--toolchains--`n" + $ModernVersion + "`n" + $LegacyVersion
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try {
    $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($text))
    return (($bytes | ForEach-Object { $_.ToString('x2') }) -join '')
  } finally {
    $sha.Dispose()
  }
}

# ---------------------------------------------------------------------------
# Main. Reached only when this file is RUN, so a contract suite can dot-source
# it and drive the verbs above directly (the same trick
# check-run-windows-contract.ps1 uses to exercise the launcher's gate).
# ---------------------------------------------------------------------------
function Invoke-BuildAgents {
  # Capture seam use BEFORE the $distDir/$win7Go locals below shadow the
  # $DistDir/$Win7Go parameters (PowerShell variables are case-insensitive,
  # so after those assignments the params read as the resolved paths and
  # every seam check would see "provided").
  $script:AgentSeamsUsed = [bool]$DistDir -or [bool]$Win7Go
  $repoRoot = Split-Path -Parent $PSScriptRoot
  $srcDir = Join-Path $repoRoot "agent\supervisor"
  $distDir = if ($DistDir) { $DistDir } else { Join-Path $repoRoot "agent\dist" }
  $win7Go = if ($Win7Go) { $Win7Go } else { "C:\tools\go-1.20.14\bin\go.exe" }
  $stageDir = Join-Path $env:TEMP ("vmr-agent-build-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
  $pushed = 0
  $declined = $false
  $failed = $false
  $staged = @()

  try {
    if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
      Write-Host "BUILD FAILED: go not on PATH" -ForegroundColor Red
      return $EXIT_FAILED
    }
    $goExe = (Get-Command go).Source
    $modern = Get-GoToolchainMarker $goExe
    $legacy = Get-GoToolchainMarker $win7Go

    # Reuse already-staged artifacts when nothing that could change them has:
    # sources, both toolchain versions, and the stamp from the run that staged
    # them - plus a fresh Test-AgentBinary pass over every expected artifact
    # in the dist dir. See Get-AgentFingerprint above.
    $script:AgentFingerprint = $null
    $noSeams = -not $script:AgentSeamsUsed
    if ($noSeams) {
      $modernFull = Get-GoVersionString $goExe
      $legacyFull = if (-not [string]::IsNullOrWhiteSpace([string]$legacy)) { Get-GoVersionString $win7Go } else { "absent" }
      $script:AgentFingerprint = Get-AgentFingerprint -SrcDir $srcDir -ModernVersion $modernFull -LegacyVersion $legacyFull
    }
    $cacheAllowed = $noSeams -and (-not $RunTests) -and (-not [string]::IsNullOrWhiteSpace([string]$modern))
    if ($cacheAllowed) {
      $fp = $script:AgentFingerprint
      $expected = @(
        @{ file = "vmr-agent-linux-amd64"; kind = "elf"; tool = $modern; forbid = @() },
        @{ file = "vmr-agent-linux-arm64"; kind = "elf"; tool = $modern; forbid = @() },
        @{ file = "vmr-agent-windows-amd64.exe"; kind = "mz"; tool = $modern; forbid = @() }
      )
      if (-not [string]::IsNullOrWhiteSpace([string]$legacy)) {
        $expected += @{ file = "vmr-agent-windows-amd64-win7.exe"; kind = "mz"; tool = $legacy; forbid = @($modern) }
      }
      $staleWin7 = [string]::IsNullOrWhiteSpace([string]$legacy) -and (Test-Path (Join-Path $distDir "vmr-agent-windows-amd64-win7.exe"))
      $stampPath = Join-Path $distDir ".build-stamp.txt"
      $stampOk = $false
      if ($fp -and -not $staleWin7 -and (Test-Path -LiteralPath $stampPath)) {
        try { $stampOk = (([System.IO.File]::ReadAllText($stampPath)).Trim() -eq $fp) } catch { $stampOk = $false }
      }
      $artifactsOk = $stampOk
      if ($artifactsOk) {
        foreach ($f in $expected) {
          $v = Test-AgentBinary -Path (Join-Path $distDir $f.file) -Kind $f.kind -Toolchain $f.tool -Forbid $f.forbid
          if (-not $v.Ok) { $artifactsOk = $false; break }
        }
      }
      if ($artifactsOk) {
        $script:BuildStaged = $expected.Count
        if (-not [string]::IsNullOrWhiteSpace([string]$legacy)) {
          $script:BuildOutcome = "ok"
          Write-Host "[skip] agent sources and toolchains unchanged since the last staged build - reusing verified artifacts in agent\dist"
          return $EXIT_OK
        }
        $script:BuildOutcome = "declined"
        Write-Host "[skip] agent sources unchanged since the last staged build (win7 declined then too) - reusing verified artifacts in agent\dist"
        return $EXIT_DECLINED
      }
    }

    New-Item -ItemType Directory -Path $stageDir -Force | Out-Null
    $env:CGO_ENABLED = "0"

    Push-Location $srcDir; $pushed++

    Write-Host "[1/5] go vet (main tree)..."
    & go vet ./... 2>&1 | ForEach-Object { Write-Host "  $_" }
    if ($LASTEXITCODE -ne 0) {
      Write-Host "BUILD FAILED: go vet failed" -ForegroundColor Red
      return $EXIT_FAILED
    }

    if ($RunTests) {
      Write-Host "[2/5] go test (main tree)..."
      & go test ./... -count=1 2>&1 | Select-Object -Last 3 | ForEach-Object { Write-Host "  $_" }
      if ($LASTEXITCODE -ne 0) {
        Write-Host "BUILD FAILED: go test failed" -ForegroundColor Red
        return $EXIT_FAILED
      }
    } else {
      Write-Host "[2/5] tests skipped (pass -RunTests to gate on them)"
    }

    Write-Host "[3/5] building modern flavors..."
    $flavors = @(
      @{ file = "vmr-agent-linux-amd64"; kind = "elf"; goos = "linux"; goarch = "amd64" },
      @{ file = "vmr-agent-linux-arm64"; kind = "elf"; goos = "linux"; goarch = "arm64" },
      @{ file = "vmr-agent-windows-amd64.exe"; kind = "mz"; goos = "windows"; goarch = "amd64" }
    )
    foreach ($f in $flavors) {
      $env:GOOS = $f.goos; $env:GOARCH = $f.goarch
      & go build -trimpath -o (Join-Path $stageDir $f.file) . 2>&1 | ForEach-Object { Write-Host "  $_" }
      if ($LASTEXITCODE -ne 0) {
        Write-Host "BUILD FAILED: $($f.file) build" -ForegroundColor Red
        return $EXIT_FAILED
      }
      $v = Test-AgentBinary -Path (Join-Path $stageDir $f.file) -Kind $f.kind -Toolchain $modern
      if (-not $v.Ok) {
        Write-Host "BUILD FAILED: $($f.file) $($v.Problem)" -ForegroundColor Red
        return $EXIT_FAILED
      }
      Write-Host ("  OK {0} {1}MB [{2}]" -f $f.file, $v.SizeMB, ($v.Markers -join ","))
      $staged += $f.file
    }

    Write-Host "[4/5] win7 flavor (pinned Go 1.20, isolated module)..."
    $win7 = Resolve-Win7Flavor -GoExe $win7Go -SrcDir $srcDir -StageDir $stageDir `
      -ExpectedToolchain $legacy -ForbiddenToolchain $modern
    if ($win7.Outcome -eq "Built") {
      Write-Host "  win7 flavor built: $($win7.Reason)" -ForegroundColor Green
      $staged += "vmr-agent-windows-amd64-win7.exe"
    } else {
      # The distinction the whole file exists for. A DECLINE says the operator
      # has no legacy toolchain; a FAILURE says we tried and it broke. They get
      # different words, different colours, and the failure keeps its output.
      if ($win7.Outcome -eq "Declined") { $declined = $true } else { $failed = $true }
      $word = if ($win7.Outcome -eq "Declined") { "DECLINED" } else { "FAILED" }
      $colour = if ($win7.Outcome -eq "Declined") { "Yellow" } else { "Red" }
      Write-Host ""
      Write-Host "  !! Win7 agent $word - $($win7.Reason)" -ForegroundColor $colour
      Write-Host "     vmr-agent-windows-amd64-win7.exe was NOT produced." -ForegroundColor $colour
      Write-Host "     Windows 7 / Server 2008 R2 hosts take this artifact (build < 10240) and" -ForegroundColor $colour
      Write-Host "     will receive no patching until it exists. Any earlier copy has been" -ForegroundColor $colour
      Write-Host "     taken out of the mirror so a stale one cannot be served." -ForegroundColor $colour
      if ($win7.Outcome -eq "Declined") {
        Write-Host "     This is a DECLINE (the toolchain was never invoked), not a build failure." -ForegroundColor $colour
        Write-Host "     To support Win7: install Go 1.20 at $win7Go and re-run this script." -ForegroundColor $colour
      } else {
        Write-Host "     This is a FAILURE: the build was ATTEMPTED and did not work." -ForegroundColor $colour
        Write-Host "     Compiler output (retained, not discarded):" -ForegroundColor $colour
        if ($win7.Output) {
          $win7.Output -split "`n" | ForEach-Object { if ($_ -ne "") { Write-Host "       $_" -ForegroundColor Red } }
        } else {
          Write-Host "       (the toolchain produced no output before exiting)" -ForegroundColor $colour
        }
      }
      Write-Host ""
    }

    Write-Host "[5/5] staging to $distDir ..."
    New-Item -ItemType Directory -Path $distDir -Force | Out-Null
    $script:BuildStaged = $staged.Count
    foreach ($name in $staged) {
      $dst = Join-Path $distDir $name
      if ((Test-Path $dst) -and (-not $NoBackup)) { Copy-Item $dst ($dst + ".bak") -Force }
      Copy-Item (Join-Path $stageDir $name) $dst -Force
    }
    Write-Host ("Staged {0} flavor(s) to agent/dist (fleet self-update source)." -f $staged.Count)
    if ($staged.Count -lt 4) {
      $moved = Quarantine-StaleWin7 $distDir
      if ($moved) { Write-Host "  quarantined a stale win7 binary as *.stale (it would have been served to Win7 hosts)" -ForegroundColor Yellow }
    }
    if (-not $failed -and -not $script:AgentSeamsUsed -and $script:AgentFingerprint) {
      try {
        [System.IO.File]::WriteAllText((Join-Path $distDir ".build-stamp.txt"), "$($script:AgentFingerprint)`n", [System.Text.Encoding]::ASCII)
      } catch {}
    }
    if ($failed) { $script:BuildOutcome = "failed"; return $EXIT_FAILED }
    if ($declined) { $script:BuildOutcome = "declined"; return $EXIT_DECLINED }
    $script:BuildOutcome = "ok"
    return $EXIT_OK
  } finally {
    $env:GOOS = ""; $env:GOARCH = ""; $env:CGO_ENABLED = ""
    while ($pushed -gt 0) { try { Pop-Location } catch { }; $pushed-- }
    Remove-Item -Recurse -Force $stageDir -ErrorAction SilentlyContinue
  }
}

if ($MyInvocation.InvocationName -ne '.') {
  $script:BuildOutcome = "failed"
  $script:BuildStaged = 0
  $code = Invoke-BuildAgents
  # The verdict is reported on BOTH channels from the one $code above, so they
  # cannot disagree: the exit status for a human or a CI step, and a parseable
  # line for a caller.
  #
  # The line exists because the exit status alone is NOT a usable channel. A
  # script invoked with `&` from inside another script does not update the
  # caller's $LASTEXITCODE (it does at the top level of a shell, and it does not
  # from inside a script - verified, not assumed). run-windows.ps1 spent one
  # build scoring every run as a failure because of it, and would have done the
  # opposite just as silently. `&` DOES capture pipeline output at any depth, so
  # this is the channel a caller can rely on. A missing line means the build
  # never reached a verdict, which the caller must read as failure.
  Write-Output ("VMR_AGENT_BUILD_STATUS: outcome={0} staged={1} exit={2}" -f $script:BuildOutcome, $script:BuildStaged, $code)
  exit $code
}
