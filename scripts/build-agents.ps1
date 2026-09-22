# Build-VMR-Agents - build all 4 agent flavors + verify + stage to mirror.
# Encodes the repo build discipline (see agent/README.md) so a manual
# multi-step process cannot drift:
#   - modern flavors (linux-amd64, linux-arm64, windows-amd64): default go
#     toolchain, CGO_ENABLED=0, -trimpath
#   - win7 flavor: pinned Go 1.20 toolchain + isolated dir with its own
#     go.mod (go 1.20, x/sys v0.17.0), -ldflags "-s -w"
# Verification per flavor (build FAILS unless all pass):
#   - linux binaries start with ELF magic (7F 45 4C 46)
#   - windows binaries start with MZ magic (4D 5A)
#   - win7 binary embeds go1.20.14 and NOT go1.27 (toolchain-drift guard)
#   - modern binaries embed the current toolchain marker
#   - every binary larger than 1MB (truncated-output guard)
# Staging: verified binaries replace the live files in agent/dist (the
# server mirror + fleet self-update source). Replaced live files rotate to
# *.bak first (single fallback generation, overwritten each run).
#
# Usage: powershell -File scripts\build-agents.ps1 [-RunTests] [-NoBackup]
#   -RunTests   : run the full main-tree `go test ./...` before building
#   -NoBackup   : skip the .bak rotation (dist is gitignored + rebuildable)
#
# Requires: go on PATH (modern), C:\tools\go-1.20.14 for the win7 flavor.
# PS 5.1 compatible, ASCII-only.
param(
  [switch]$RunTests,
  [switch]$NoBackup
)
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$srcDir = Join-Path $repoRoot "agent\supervisor"
$distDir = Join-Path $repoRoot "agent\dist"
$win7Go = "C:\tools\go-1.20.14\bin\go.exe"
$win7Dir = Join-Path $env:TEMP "vmr-win7-build"
$stageDir = Join-Path $env:TEMP ("vmr-agent-build-" + [guid]::NewGuid().ToString("N").Substring(0, 8))

function Fail($msg) { Write-Host "BUILD FAILED: $msg" -ForegroundColor Red; exit 1 }

function Test-Header($path, $kind) {
  $b = [System.IO.File]::ReadAllBytes($path)[0..3]
  if ($kind -eq "elf") { return ($b[0] -eq 127 -and $b[1] -eq 69 -and $b[2] -eq 76 -and $b[3] -eq 70) }
  return ($b[0] -eq 77 -and $b[1] -eq 90)
}

function Get-GoMarkers($path) {
  $t = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($path))
  $out = @()
  foreach ($m in [regex]::Matches($t, "go1\.\d+(\.\d+)?")) { $out += $m.Value }
  return ($out | Select-Object -Unique)
}

try {
  if (-not (Get-Command go -ErrorAction SilentlyContinue)) { Fail "go not on PATH" }
  if (-not (Test-Path $win7Go)) { Fail "win7 toolchain missing at $win7Go" }
  Push-Location $srcDir

  Write-Host "[1/5] go vet (main tree)..."
  & go vet ./... 2>&1 | ForEach-Object { Write-Host "  $_" }
  if ($LASTEXITCODE -ne 0) { Fail "go vet failed" }

  if ($RunTests) {
    Write-Host "[2/5] go test (main tree)..."
    & go test ./... -count=1 2>&1 | Select-Object -Last 3 | ForEach-Object { Write-Host "  $_" }
    if ($LASTEXITCODE -ne 0) { Fail "go test failed" }
  } else {
    Write-Host "[2/5] tests skipped (pass -RunTests to gate on them)"
  }

  New-Item -ItemType Directory -Path $stageDir -Force | Out-Null
  $env:CGO_ENABLED = "0"

  Write-Host "[3/5] building modern flavors..."
  $env:GOOS = "linux"; $env:GOARCH = "amd64"
  & go build -trimpath -o (Join-Path $stageDir "vmr-agent-linux-amd64") .
  if ($LASTEXITCODE -ne 0) { Fail "linux-amd64 build" }
  $env:GOARCH = "arm64"
  & go build -trimpath -o (Join-Path $stageDir "vmr-agent-linux-arm64") .
  if ($LASTEXITCODE -ne 0) { Fail "linux-arm64 build" }
  $env:GOOS = "windows"; $env:GOARCH = "amd64"
  & go build -trimpath -o (Join-Path $stageDir "vmr-agent-windows-amd64.exe") .
  if ($LASTEXITCODE -ne 0) { Fail "windows-amd64 build" }
  Write-Host "  modern flavors built"

  Write-Host "[4/5] building win7 flavor (go1.20 isolated)..."
  Remove-Item -Recurse -Force $win7Dir -ErrorAction SilentlyContinue
  New-Item -ItemType Directory -Path $win7Dir -Force | Out-Null
  Copy-Item (Join-Path $srcDir "*.go") $win7Dir
  # P3: explicit ASCII encoding — PS 5.1 Set-Content default encoding is
  # host-dependent; go.mod must stay byte-deterministic (run-windows.ps1
  # already uses -Encoding ASCII for the same reason).
  Set-Content (Join-Path $win7Dir "go.mod") "module vmr-agent`n`ngo 1.20`n`nrequire golang.org/x/sys v0.17.0" -Encoding Ascii
  Push-Location $win7Dir
  try {
    & $win7Go mod tidy 2>&1 | Select-Object -First 3 | ForEach-Object { Write-Host "  $_" }
    if ($LASTEXITCODE -ne 0) { Fail "win7 go mod tidy failed" }
    $env:GOOS = "windows"; $env:GOARCH = "amd64"; $env:CGO_ENABLED = "0"
    & $win7Go build -trimpath -ldflags "-s -w" -o (Join-Path $stageDir "vmr-agent-windows-amd64-win7.exe") . 2>&1 | ForEach-Object { Write-Host "  $_" }
    if ($LASTEXITCODE -ne 0) { Fail "win7 build failed" }
  } finally {
    Pop-Location
  }
  Write-Host "  win7 flavor built"

  Write-Host "[5/5] verifying + staging to agent/dist..."
  $checks = @(
    @{ file = "vmr-agent-linux-amd64"; kind = "elf"; toolchain = "go1.27"; forbid = @() },
    @{ file = "vmr-agent-linux-arm64"; kind = "elf"; toolchain = "go1.27"; forbid = @() },
    @{ file = "vmr-agent-windows-amd64.exe"; kind = "mz"; toolchain = "go1.27"; forbid = @() },
    @{ file = "vmr-agent-windows-amd64-win7.exe"; kind = "mz"; toolchain = "go1.20.14"; forbid = @("go1.27") }
  )
  foreach ($c in $checks) {
    $p = Join-Path $stageDir $c.file
    if (-not (Test-Path $p)) { Fail "$($c.file) missing after build" }
    $sizeMB = [math]::Round((Get-Item $p).Length / 1MB, 1)
    if ((Get-Item $p).Length -lt 1MB) { Fail "$($c.file) suspiciously small ($sizeMB MB)" }
    if (-not (Test-Header $p $c.kind)) { Fail "$($c.file) bad magic header" }
    $markers = Get-GoMarkers $p
    # Prefix match: toolchain "go1.27" matches embedded "go1.27.0" (exact
    # -contains would miss the patch version).
    if (-not ($markers | Where-Object { $_ -like "$($c.toolchain)*" })) { Fail "$($c.file) missing toolchain marker $($c.toolchain) (got: $($markers -join ','))" }
    foreach ($f in $c.forbid) { if ($markers | Where-Object { $_ -like "$f*" }) { Fail "$($c.file) contains forbidden marker $f" } }
    Write-Host ("  OK {0} {1}MB [{2}]" -f $c.file, $sizeMB, ($markers -join ","))
  }
  if (-not (Test-Path $distDir)) { New-Item -ItemType Directory -Path $distDir -Force | Out-Null }
  foreach ($c in $checks) {
    $dst = Join-Path $distDir $c.file
    if ((Test-Path $dst) -and (-not $NoBackup)) { Copy-Item $dst ($dst + ".bak") -Force }
    Copy-Item (Join-Path $stageDir $c.file) $dst -Force
  }
  Write-Host "Staged 4 flavors to agent/dist (fleet self-update source)."
} finally {
  $env:GOOS = ""; $env:GOARCH = ""; $env:CGO_ENABLED = ""
  Pop-Location
  Remove-Item -Recurse -Force $stageDir -ErrorAction SilentlyContinue
  Remove-Item -Recurse -Force $win7Dir -ErrorAction SilentlyContinue
}
