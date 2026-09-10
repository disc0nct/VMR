# Sync-Posture mirror staging script (PS 5.1, ASCII-only)
# Downloads the posture auditing tools into agent/dist/posture/ so agents can
# provision themselves from the VMR server (air-gapped-safe):
#   - Lynis    (Linux/macOS auditor, GPLv3)  - official GitHub source tarball
#   - Apotrope (Windows auditor, MIT)        - release exe, SHA verified
#     against the release's own SHA256SUMS before it is staged.
#
# Usage:  powershell -File scripts\sync-posture.ps1 [-LynisVersion 3.1.7] [-ApotropeVersion 0.2.0]
#         (omit a version to use the latest GitHub release)
#
# Layout produced (served by GET /agent/posture/manifest|lynis|apotrope):
#   agent/dist/posture/lynis-<ver>.tar.gz
#   agent/dist/posture/apotrope.exe
#   agent/dist/posture/posture-meta.json  { lynis{version,tarball}, apotrope{version,exe} }
# sha256/sizeBytes are computed server-side at request time (never trusted
# from the meta file) - the same fail-closed model as the trivy mirror.
param(
  [string]$LynisVersion = "",
  [string]$ApotropeVersion = ""
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$hdr = @{ "User-Agent" = "VMR-sync-posture/0.1" }

$repoRoot = Split-Path -Parent $PSScriptRoot
$dest = Join-Path $repoRoot "agent\dist\posture"
New-Item -ItemType Directory -Force -Path $dest | Out-Null

# 1. Lynis: official source tarball (no compilation needed; agents extract it)
if (-not $LynisVersion) {
  Write-Host "Resolving latest lynis release from GitHub API..."
  $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/CISOfy/lynis/releases/latest" -Headers $hdr -TimeoutSec 30
  $LynisVersion = ($rel.tag_name -replace "^v", "")
  if (-not $LynisVersion) { throw "could not resolve latest lynis version" }
}
$lynisFile = "lynis-$LynisVersion.tar.gz"
Write-Host "Staging lynis v$LynisVersion"
Invoke-WebRequest -Uri "https://github.com/CISOfy/lynis/archive/refs/tags/$LynisVersion.tar.gz" -OutFile (Join-Path $dest $lynisFile) -Headers $hdr -UseBasicParsing -TimeoutSec 300
Write-Host "  staged $lynisFile ($((Get-Item (Join-Path $dest $lynisFile)).Length) bytes)"

# 2. Apotrope: release exe, verified against the release SHA256SUMS BEFORE staging
if (-not $ApotropeVersion) {
  Write-Host "Resolving latest apotrope release from GitHub API..."
  $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/hexorcist404/apotrope/releases/latest" -Headers $hdr -TimeoutSec 30
  $ApotropeVersion = ($rel.tag_name -replace "^v", "")
  if (-not $ApotropeVersion) { throw "could not resolve latest apotrope version" }
}
$tmp = Join-Path $env:TEMP ("apotrope-sync-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
try {
  $base = "https://github.com/hexorcist404/apotrope/releases/download/v$ApotropeVersion"
  Write-Host "Staging apotrope v$ApotropeVersion"
  Invoke-WebRequest -Uri "$base/apotrope.exe" -OutFile (Join-Path $tmp "apotrope.exe") -Headers $hdr -UseBasicParsing -TimeoutSec 900
  Invoke-WebRequest -Uri "$base/SHA256SUMS" -OutFile (Join-Path $tmp "SHA256SUMS") -Headers $hdr -UseBasicParsing -TimeoutSec 60
  $sha = (Get-FileHash (Join-Path $tmp "apotrope.exe") -Algorithm SHA256).Hash.ToLower()
  $sums = (Get-Content (Join-Path $tmp "SHA256SUMS")) -join "`n"
  if ($sums -notmatch [regex]::Escape($sha)) { throw "apotrope.exe sha256 mismatch (got $sha) - refusing to stage" }
  Copy-Item (Join-Path $tmp "apotrope.exe") (Join-Path $dest "apotrope.exe") -Force
  Write-Host "  staged apotrope.exe (sha256 verified: $sha)"
} finally {
  Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

# 3. Meta (versions read by the server manifest route)
$meta = @{
  lynis    = @{ version = $LynisVersion;    tarball = @{ file = $lynisFile } }
  apotrope = @{ version = $ApotropeVersion; exe     = @{ file = "apotrope.exe" } }
  syncedAt = (Get-Date).ToUniversalTime().ToString("o")
} | ConvertTo-Json -Depth 5
[System.IO.File]::WriteAllText((Join-Path $dest "posture-meta.json"), $meta)
Write-Host "Done. Mirror contents:"
Get-ChildItem $dest | ForEach-Object { Write-Host ("  {0}  {1:N0} bytes" -f $_.Name, $_.Length) }
Write-Host ""
Write-Host "Agents now provision posture tools from this server: /api/v1/agent/posture/manifest"
