# Sync-Packages mirror staging script (PS 5.1, ASCII-only)
# Stages ONE app installer at a time into agent/dist/packages/ so agents can
# provision it from the VMR server (air-gapped-safe). ON-DEMAND by design:
# nothing is pre-staged - run this when an app is first needed (or POST the
# installer to /api/v1/settings/packages/stage from any machine).
#
# Usage:  powershell -File scripts\sync-packages.ps1 -App 7zip -Version 22.01 -Url https://www.7-zip.org/a/7z2201-x64.msi [-Sha256 <hex>]
#
# Layout produced (served by GET /agent/packages/manifest|<app>):
#   agent/dist/packages/<app>-<version>.msi
#   agent/dist/packages/packages-meta.json  { apps: { <app>: { version, file } } }
# sha256/sizeBytes are computed server-side at request time (never trusted
# from the meta file) - the same fail-closed model as the trivy mirror.
# Retention honors the package_mirror_retain_server toggle (default ON):
# OFF = the server deletes staged files after serving (pass-through cache).
param(
  [Parameter(Mandatory = $true)][string]$App,
  [Parameter(Mandatory = $true)][string]$Version,
  [Parameter(Mandatory = $true)][string]$Url,
  [string]$Sha256 = ""
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$hdr = @{ "User-Agent" = "VMR-sync-packages/0.1" }

if ($App -notmatch "^[a-z0-9._-]{1,64}$") { throw "App must match [a-z0-9._-], max 64 chars" }
if ($Version -notmatch "^[A-Za-z0-9._-]{1,32}$") { throw "Version must match [A-Za-z0-9._-], max 32 chars" }

$repoRoot = Split-Path -Parent $PSScriptRoot
$dest = Join-Path $repoRoot "agent\dist\packages"
New-Item -ItemType Directory -Force -Path $dest | Out-Null

$ext = [System.IO.Path]::GetExtension($Url.Split("?")[0]).ToLower()
if ($ext -notin @(".msi", ".exe", ".msix", ".msixbundle", ".nupkg", ".zip")) { throw "URL must point to .msi/.exe/.msix/.msixbundle/.nupkg/.zip (got '$ext')" }
$file = "$App-$Version$ext"
Write-Host "Staging $App $Version from $Url"
$tmp = Join-Path $env:TEMP ("pkg-sync-" + [guid]::NewGuid().ToString("N").Substring(0, 8) + $ext)
try {
  Invoke-WebRequest -Uri $Url -OutFile $tmp -Headers $hdr -UseBasicParsing -TimeoutSec 1800
  $got = (Get-FileHash $tmp -Algorithm SHA256).Hash.ToLower()
  if ($Sha256 -and ($got -ne $Sha256.ToLower())) { throw "sha256 mismatch (expected $Sha256, got $got) - refusing to stage" }
  Copy-Item $tmp (Join-Path $dest $file) -Force
  Write-Host "  staged $file (sha256: $got)"
} finally {
  Remove-Item $tmp -Force -ErrorAction SilentlyContinue
}

$metaPath = Join-Path $dest "packages-meta.json"
$meta = @{ apps = @{} }
if (Test-Path $metaPath) {
  try { $meta = Get-Content $metaPath -Raw | ConvertFrom-Json -AsHashtable } catch { $meta = @{ apps = @{} } }
  if (-not $meta.apps) { $meta.apps = @{} }
}
$meta.apps[$App.ToLower()] = @{ version = $Version; file = $file }
$meta.syncedAt = (Get-Date).ToUniversalTime().ToString("o")
$meta | ConvertTo-Json -Depth 5 | Set-Content $metaPath -Encoding Ascii
Write-Host "Done. $App $Version is now served at /api/v1/agent/packages/$($App.ToLower())"
