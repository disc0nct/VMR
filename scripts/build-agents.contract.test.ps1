# Contract suite for scripts/build-agents.ps1 - the ONE agent build
# implementation, and the place the Win7 flavor's outcome is decided.
#
# Run:
#   powershell -NoProfile -ExecutionPolicy Bypass -Command "Import-Module Pester -RequiredVersion 4.10.1 -Force; Invoke-Pester -Script scripts\build-agents.contract.test.ps1 -Show Summary -PassThru"
#
# WHY THIS SUITE EXISTS. The launcher and build-agents.ps1 each had their own
# copy of "build the Win7 flavor", they disagreed about which x/sys Win7 gets,
# and neither verified what it produced. Proven by running the shipped launcher
# block with only the toolchain path swapped for the modern Go: it printed
#
#     Win7 agent OK (vmr-agent-windows-amd64-win7.exe, Go 1.20 build)
#
# in GREEN, for an 8.4 MB binary embedding go1.27.0 - which Windows 7 cannot
# load, and which agentBinaryFile() still routes to every host below build
# 10240. The message was a claim about the toolchain that no code checked.
#
# So this suite asserts the two properties that were missing:
#   1. an artifact is only called good after the magic bytes, the size, and the
#      EMBEDDED toolchain marker have all been checked against the toolchain
#      that is actually installed; and
#   2. "the toolchain is absent" (Declined) and "we tried and it broke"
#      (Failed) are DIFFERENT outcomes, with different words, and a decline
#      never reports success.
#
# It drives the SHIPPED functions, dot-sourcing the real script the same way
# check-run-windows-contract.ps1 loads the launcher's real gate - so a rename
# cannot make these pass. It needs no port, no service, no database, no
# network, and no Go toolchain: the fixtures are byte-forged artifacts and a
# stub toolchain, so the suite runs identically on a box with only the modern Go
# and on one with both. It never writes inside the repository.
#
# Pester 3.4/4 `Should` syntax (no dashes), like the other three Windows
# contract suites, so it runs on the image's default 3.4.0 as well as under
# 4.10.1. Under both the Describe bodies run during DISCOVERY and the It bodies
# after the whole file is read, so every helper is declared above the first
# Describe and every cleanup lives in the It that created the fixture.

$ErrorActionPreference = 'Stop'
$RepoRoot = Split-Path -Parent $PSScriptRoot
$RealBuild = Join-Path $RepoRoot 'scripts\build-agents.ps1'
$RealSrc = Join-Path $RepoRoot 'agent\supervisor'

# The real toolchain markers, derived exactly as the real script derives them.
# A suite that hardcoded "go1.20" would go stale on the same day the script did.
function Get-RealMarkers {
  $legacyPath = "C:\tools\go-1.20.14\bin\go.exe"
  $modernPath = (Get-Command go -ErrorAction SilentlyContinue).Source
  $legacy = $null; $modern = $null
  if ($legacyPath -and (Test-Path $legacyPath)) { $legacy = & $legacyPath version 2>&1 | Select-Object -First 1 }
  if ($modernPath) { $modern = & $modernPath version 2>&1 | Select-Object -First 1 }
  $pick = { param($line) if (-not $line) { return $null }
    $m = [regex]::Match([string]$line, 'go\d+\.\d+(\.\d+)?')
    if (-not $m.Success) { return $null }
    $p = $m.Value -split '\.'; return ($p[0..1] -join '.') }
  return @{ Legacy = (& $pick $legacy); Modern = (& $pick $modern)
           LegacyPath = $legacyPath; ModernPath = $modernPath }
}

# Byte-forged stand-ins for a compiled agent. Real enough for the verifier:
# correct magic, over 1MB, and a go1.xx marker at a fixed offset. FORGED, not
# built, so the suite needs no toolchain and cannot be satisfied by an
# accidentally-correct build.
function New-Artifact([string]$Path, [string]$Marker, [string]$Magic, [int]$Bytes) {
  $b = New-Object byte[] $Bytes
  if ($Magic -eq 'mz') { $b[0] = 0x4D; $b[1] = 0x5A } else { $b[0] = 0x7F; $b[1] = 0x45; $b[2] = 0x4C; $b[3] = 0x46 }
  for ($i = 4; $i -lt $b.Length; $i++) { $b[$i] = 0x41 }
  $s = [System.Text.Encoding]::ASCII.GetBytes($Marker)
  [Array]::Copy($s, 0, $b, [int]($Bytes / 2), $s.Length)
  [System.IO.File]::WriteAllBytes($Path, $b)
}

# A stub "toolchain": a .cmd that answers `version`, succeeds at `mod tidy`,
# and then either writes the artifact to the -o path the caller was given or
# exits nonzero. The suite drives the REAL Resolve-Win7Flavor against it, so
# the outcome vocabulary and the output retention under test are the shipped
# ones rather than a reimplementation.
#
# $OutPath is passed in rather than parsed out of -o: the caller already knows
# the stage dir it handed Resolve-Win7Flavor, and a batch loop that hunts for
# -o is a second, quieter place for this suite to be wrong.
function New-StubGo([string]$Dir, [string]$Artifact, [int]$ExitCode, [string]$OutPath) {
  $go = Join-Path $Dir 'go.cmd'
  $lines = @(
    '@echo off',
    'if "%1"=="version" (echo go version go1.20.14 windows/amd64& exit /b 0)',
    'if "%1"=="mod" (exit /b 0)',
    'echo stub-toolchain: simulating the pinned Go 1.20 build'
  )
  if ($Artifact) { $lines += ('copy /y "{0}" "{1}" >nul' -f $Artifact, $OutPath) }
  $lines += "exit /b $ExitCode"
  [System.IO.File]::WriteAllLines($go, $lines, (New-Object Text.UTF8Encoding($false)))
  return $go
}

function New-Scratch {
  $d = Join-Path ([System.IO.Path]::GetTempPath()) ('vmr-ba-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
  New-Item -ItemType Directory -Path $d -Force | Out-Null
  return $d
}

$Markers = Get-RealMarkers

# Load the SHIPPED verbs. Dot-sourcing is what makes these tests able to fail:
# build-agents.ps1 guards its main body with `if ($MyInvocation.InvocationName
# -ne '.')`, so dot-sourcing defines Test-AgentBinary / Resolve-Win7Flavor /
# Quarantine-StaleWin7 / Get-GoToolchainMarker without running a single build.
# A renamed function makes these tests fail; a reworded one does not silently
# pass them.
. $RealBuild

# ---------------------------------------------------------------------------
Describe 'the verifier only calls an artifact good on evidence' {
  It 'ACCEPTS a correct win7 artifact (positive control: it can say yes)' {
    $d = New-Scratch
    try {
      $p = Join-Path $d 'win7.exe'
      New-Artifact $p 'go1.20.14' 'mz' 1300000
      $r = Test-AgentBinary -Path $p -Kind 'mz' -Toolchain $Markers.Legacy
      $r.Ok | Should Be $true
      # `Should Contain` on a STRING means "file contains" in Pester 3.4 (it
      # resolves its argument as a path), so the collection membership is
      # asserted as a boolean to run identically on 3.4 and 4.
      @($r.Markers) -contains 'go1.20.14' | Should Be $true
      $r.SizeMB | Should BeGreaterThan 1
    } finally { Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue }
  }

  It 'REJECTS a go1.27 binary when go1.20 is required - the exact launcher defect' {
    $d = New-Scratch
    try {
      $p = Join-Path $d 'win7.exe'
      New-Artifact $p 'go1.27.0' 'mz' 1300000
      $r = Test-AgentBinary -Path $p -Kind 'mz' -Toolchain $Markers.Legacy
      $r.Ok | Should Be $false
      $r.Problem | Should Match 'missing toolchain marker'
    } finally { Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue }
  }

  It 'REJECTS a win7 artifact that also embeds the modern toolchain' {
    $d = New-Scratch
    try {
      $p = Join-Path $d 'win7.exe'
      # Both markers present: the drift guard is the forbid list, not the
      # require list, and a binary carrying both is precisely the drift.
      $b = New-Object byte[] 1300000
      $b[0] = 0x4D; $b[1] = 0x5A
      for ($i = 2; $i -lt $b.Length; $i++) { $b[$i] = 0x41 }
      $s = [System.Text.Encoding]::ASCII.GetBytes('go1.20.14 go1.27.0')
      [Array]::Copy($s, 0, $b, 600000, $s.Length)
      [System.IO.File]::WriteAllBytes($p, $b)
      $r = Test-AgentBinary -Path $p -Kind 'mz' -Toolchain $Markers.Legacy -Forbid @($Markers.Modern)
      $r.Ok | Should Be $false
      $r.Problem | Should Match 'forbidden marker'
    } finally { Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue }
  }

  It 'REJECTS a truncated binary and one with the wrong magic' {
    $d = New-Scratch
    try {
      $small = Join-Path $d 'small.exe'
      New-Artifact $small 'go1.20.14' 'mz' 900
      (Test-AgentBinary -Path $small -Kind 'mz' -Toolchain $Markers.Legacy).Ok | Should Be $false
      # An ELF where a PE belongs: right size, right marker, wrong platform.
      $elf = Join-Path $d 'elf.exe'
      New-Artifact $elf 'go1.20.14' 'elf' 1300000
      (Test-AgentBinary -Path $elf -Kind 'mz' -Toolchain $Markers.Legacy).Ok | Should Be $false
    } finally { Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue }
  }
}

Describe 'Declined and Failed are different outcomes' {
  It 'DECLINES when the legacy toolchain is absent, and attempts nothing' {
    $d = New-Scratch
    try {
      $stage = Join-Path $d 'stage'
      $r = Resolve-Win7Flavor -GoExe (Join-Path $d 'no-such-go.exe') -SrcDir $RealSrc -StageDir $stage `
        -ExpectedToolchain $Markers.Legacy -ForbiddenToolchain $Markers.Modern
      $r.Outcome | Should Be 'Declined'
      $r.Reason | Should Match 'not installed'
      $r.Path | Should Be ''
      # The absence must not manufacture an artifact.
      Test-Path (Join-Path $stage 'vmr-agent-windows-amd64-win7.exe') | Should Be $false
    } finally { Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue }
  }

  It 'FAILS - not declines - when the build is attempted and breaks, and KEEPS the output' {
    $d = New-Scratch
    try {
      $stage = Join-Path $d 'stage'
      $out = Join-Path $stage 'vmr-agent-windows-amd64-win7.exe'
      $go = New-StubGo $d $null 1 $out
      $r = Resolve-Win7Flavor -GoExe $go -SrcDir $RealSrc -StageDir $stage `
        -ExpectedToolchain $Markers.Legacy -ForbiddenToolchain $Markers.Modern
      $r.Outcome | Should Be 'Failed'
      $r.Path | Should Be ''
      # The old launcher piped the compiler to Out-Null and then printed one gray
      # line, so a failed win7 build left behind no evidence of why at all.
      $r.Output | Should Not BeNullOrEmpty
      $r.Output | Should Match 'stub-toolchain'
    } finally { Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue }
  }

  It 'BUILDS and verifies when the toolchain produces a correct artifact' {
    $d = New-Scratch
    try {
      $prep = Join-Path $d 'prep.exe'
      New-Artifact $prep 'go1.20.14' 'mz' 1300000
      $stage = Join-Path $d 'stage'
      $out = Join-Path $stage 'vmr-agent-windows-amd64-win7.exe'
      $go = New-StubGo $d $prep 0 $out
      $r = Resolve-Win7Flavor -GoExe $go -SrcDir $RealSrc -StageDir $stage `
        -ExpectedToolchain $Markers.Legacy -ForbiddenToolchain $Markers.Modern
      $r.Outcome | Should Be 'Built'
      $r.Path | Should Not BeNullOrEmpty
      Test-Path $r.Path | Should Be $true
    } finally { Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue }
  }

  It 'FAILS when the toolchain succeeds but the artifact is the wrong one' {
    $d = New-Scratch
    try {
      # The build "works" and produces a go1.27 binary. This is the defect the
      # suite exists to catch, so it must be a FAILURE, not a success.
      $prep = Join-Path $d 'drift.exe'
      New-Artifact $prep 'go1.27.0' 'mz' 1300000
      $stage = Join-Path $d 'stage'
      $out = Join-Path $stage 'vmr-agent-windows-amd64-win7.exe'
      $go = New-StubGo $d $prep 0 $out
      $r = Resolve-Win7Flavor -GoExe $go -SrcDir $RealSrc -StageDir $stage `
        -ExpectedToolchain $Markers.Legacy -ForbiddenToolchain $Markers.Modern
      $r.Outcome | Should Be 'Failed'
      $r.Reason | Should Match 'rejected'
      $r.Path | Should Be ''
    } finally { Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue }
  }
}

Describe 'the Win7 module identity is written in exactly one place' {
  It 'has one literal go.mod, and the launcher no longer restates it' {
    # Not a source-text grep for its own sake: the defect WAS a restatement, and
    # a second expression of one pin is exactly what drifts. This asserts there
    # is one owner of the win7 pin, which is the invariant the change bought.
    $build = [System.IO.File]::ReadAllText($RealBuild)
    $launcher = [System.IO.File]::ReadAllText((Join-Path $RepoRoot 'run-windows.ps1'))

    # The pin itself appears once, in the function that writes the go.mod.
    ([regex]::Matches($build, 'golang\.org/x/sys v0\.17\.0')).Count | Should Be 1
    ([regex]::Matches($build, 'module vmr-agent`n`ngo 1\.20')).Count | Should Be 1
    # The launcher must not RESTATE the pin. It still names Go 1.20 in prose
    # (that is documentation, and it is correct), so the assertion is on the
    # restatement itself: the x/sys version, the go directive it used to derive,
    # and the rewrite that produced them.
    $launcher | Should Not Match 'x/sys'
    $launcher | Should Not Match "-replace 'go 1\\"
    # Assignments only, not the comment that explains why the old code used one.
    $launcher | Should Not Match '(?m)^\s*\$env:GOFLAGS\s*='
    # ...and it must delegate rather than build the agent itself.
    $launcher | Should Match 'scripts\\build-agents\.ps1'
  }

  It 'derives the expected toolchain marker instead of typing one in' {
    # build-agents.ps1 used to hardcode "go1.27" three times and "go1.20.14"
    # once - the same restatement defect one level up. Get-GoToolchainMarker
    # derives it from the compiler, so bumping CI's Go cannot silently
    # invalidate every check.
    $d = New-Scratch
    try {
      Get-GoToolchainMarker (Join-Path $d 'nope.exe') | Should BeNullOrEmpty
      $modernPath = (Get-Command go -ErrorAction SilentlyContinue).Source
      if ($modernPath) {
        $m = Get-GoToolchainMarker $modernPath
        $m | Should Match '^go\d+\.\d+$'
        # Same answer as parsing `go version` by hand: it is derived, not typed.
        (& $modernPath version | Select-Object -First 1) | Should Match ([regex]::Escape($m))
      }
    } finally { Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue }
  }
}

Describe 'the launcher reads the outcome from a status line, not a guess' {
  It 'maps ok, declined and failed onto three different verdicts' {
    $d = New-Scratch
    try {
      # The shipped launcher block is extracted and run against a stub build
      # script that reports each outcome, because `& script.ps1` does NOT set
      # the caller's $LASTEXITCODE from inside a script - so an exit-status-only
      # contract scores every run the same way and cannot tell them apart.
      $lines = [System.IO.File]::ReadAllLines((Join-Path $RepoRoot 'run-windows.ps1'))
      $start = ($lines | Select-String -Pattern 'if \(Test-Cmd go\) \{' | Select-Object -First 1).LineNumber
      $end = ($lines | Select-String -Pattern 'Go not on PATH - nothing was attempted' | Select-Object -First 1).LineNumber
      $start | Should Not BeNullOrEmpty
      $end | Should Not BeNullOrEmpty
      $block = Join-Path $d 'block.ps1'
      $prelude = "param([string]`$VmrRoot)`nfunction Test-Cmd([string]`$n){ return [bool](Get-Command `$n -ErrorAction SilentlyContinue) }`n"
      [System.IO.File]::WriteAllText($block, ($prelude + (($lines[($start - 1)..($end - 1)]) -join "`n") + "`n"), (New-Object Text.UTF8Encoding($false)))

      $map = @{}
      foreach ($case in @(
        @{ name = 'ok';       line = 'VMR_AGENT_BUILD_STATUS: outcome=ok staged=4 exit=0' },
        @{ name = 'declined'; line = 'VMR_AGENT_BUILD_STATUS: outcome=declined staged=3 exit=3' },
        @{ name = 'failed';   line = 'VMR_AGENT_BUILD_STATUS: outcome=failed staged=0 exit=1' },
        @{ name = 'silent';   line = '' }
      )) {
        $root = Join-Path $d ('root-' + $case.name)
        New-Item -ItemType Directory -Path (Join-Path $root 'scripts') -Force | Out-Null
        $body = if ($case.line) { "Write-Output '$($case.line)'" } else { "Write-Host 'no status line'" }
        [System.IO.File]::WriteAllText((Join-Path $root 'scripts\build-agents.ps1'), $body, (New-Object Text.UTF8Encoding($false)))
        # 6>&1 redirects the information stream, which is where Write-Host lands
        # in PS 5.1. Without it the block's verdict is printed to the console and
        # the capture comes back EMPTY - a test that would then assert on "" and
        # could never fail for the right reason.
        $map[$case.name] = ((& $block -VmrRoot $root) 6>&1 | Out-String)
      }

      $map['ok'] | Should Match 'Agent binaries OK - 4 flavors'
      $map['declined'] | Should Match 'DECLINED'
      $map['declined'] | Should Match '3 of 4 flavors staged'
      # A decline must not read as a success, and a failure must not read as a decline.
      $map['declined'] | Should Not Match 'Agent binaries OK'
      $map['failed'] | Should Match 'Agent build FAILED'
      $map['failed'] | Should Not Match 'DECLINED'
      # No status line at all is failure, not an optimistic default.
      $map['silent'] | Should Match 'no parseable status line'
      $map['silent'] | Should Match 'Agent build FAILED'
    } finally { Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue }
  }

  It 'quarantines a stale win7 binary so the mirror cannot keep serving it' {
    $d = New-Scratch
    try {
      # agentBinaryFile() routes every Windows host below build 10240 to this
      # exact filename and the download route serves that name, so a leftover
      # from an earlier run keeps reaching the fleet that most needs a correct
      # binary, with nothing saying it is stale.
      $stale = Join-Path $d 'vmr-agent-windows-amd64-win7.exe'
      New-Artifact $stale 'go1.27.0' 'mz' 1300000
      Test-Path $stale | Should Be $true
      Quarantine-StaleWin7 $d | Should Be $true
      Test-Path $stale | Should Be $false
      Test-Path ($stale + '.stale') | Should Be $true
      # Nothing to quarantine is not an error.
      Quarantine-StaleWin7 $d | Should Be $false
    } finally { Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue }
  }
}

Describe 'the build script refuses its test-only seams without the contract gate' {
  It 'refuses -Win7Go unless VMR_BUILD_AGENTS_CONTRACT=1' {
    # A seam reachable without a gate is a way to make a real build lie, so it
    # is refused rather than honoured - the same shape as e2e-test.ps1's
    # -InjectFailure switches. Driven in a child process because the script
    # exits, which would otherwise take the suite down with it.
    $r = & $PSHOME\powershell.exe -NoProfile -ExecutionPolicy Bypass -File $RealBuild -Win7Go 'C:\some\go.exe' 2>&1
    $r | Should Match 'VMR_BUILD_AGENTS_CONTRACT'
    $LASTEXITCODE | Should Not Be 0
  }

  It 'refuses -DistDir on the same gate, so a suite cannot write into agent\dist' {
    $r = & $PSHOME\powershell.exe -NoProfile -ExecutionPolicy Bypass -File $RealBuild -DistDir 'C:\somewhere\else' 2>&1
    $r | Should Match 'VMR_BUILD_AGENTS_CONTRACT'
  }
}
