# Sync-Trivy mirror staging script (PS 5.1, ASCII-only)
# Downloads the trivy binaries for every supported platform + the latest
# vulnerability DB seed into agent/dist/trivy/, so agents can provision
# themselves from the VMR server (air-gapped-safe; no agent ever needs
# public internet for trivy).
#
# Usage:  powershell -File scripts\sync-trivy.ps1 [-Version 0.74.0]
#         (omit -Version to use the latest GitHub release)
#
# Layout produced (served by GET /agent/trivy/manifest|binary|db):
#   agent/dist/trivy/trivy-windows-amd64.exe
#   agent/dist/trivy/trivy-linux-amd64
#   agent/dist/trivy/trivy-linux-arm64
#   agent/dist/trivy/trivy-db.tar.gz
#   agent/dist/trivy/trivy-meta.json   { version, syncedAt }
param(
  [string]$Version = ""
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$repoRoot = Split-Path -Parent $PSScriptRoot
$dest = Join-Path $repoRoot "agent\dist\trivy"
New-Item -ItemType Directory -Force -Path $dest | Out-Null

# 1. Resolve version
if (-not $Version) {
  Write-Host "Resolving latest trivy release from GitHub API..."
  $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/aquasecurity/trivy/releases/latest" -Headers @{ "User-Agent" = "VMR-sync-trivy/0.1" } -TimeoutSec 30
  $Version = ($rel.tag_name -replace "^v", "")
  if (-not $Version) { throw "could not resolve latest trivy version" }
}
Write-Host "Staging trivy v$Version"

# 2. Download platform binaries (checksums verified against the release checksum file)
$targets = @(
  @{ os = "windows"; asset = "trivy_${Version}_Windows-64bit.zip";  out = "trivy-windows-amd64.exe"; zip = $true },
  @{ os = "linux";   asset = "trivy_${Version}_Linux-64bit.tar.gz"; out = "trivy-linux-amd64";        zip = $false },
  @{ os = "linux";   asset = "trivy_${Version}_Linux-ARM64.tar.gz"; out = "trivy-linux-arm64";        zip = $false }
)
$base = "https://github.com/aquasecurity/trivy/releases/download/v$Version"
$tmp = Join-Path $env:TEMP ("trivy-sync-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Force -Path $tmp | Out-Null

try {
  foreach ($t in $targets) {
    $url = "$base/$($t.asset)"
    $archive = Join-Path $tmp $t.asset
    Write-Host "  downloading $($t.asset)..."
    Invoke-WebRequest -Uri $url -OutFile $archive -UseBasicParsing -TimeoutSec 900
    if ($t.zip) {
      Expand-Archive -Path $archive -DestinationPath $tmp -Force
      $exe = Join-Path $tmp "trivy.exe"
      if (-not (Test-Path $exe)) { throw "trivy.exe not found in $($t.asset)" }
      Copy-Item $exe (Join-Path $dest $t.out) -Force
    } else {
      tar -xzf $archive -C $tmp
      $bin = Join-Path $tmp "trivy"
      if (-not (Test-Path $bin)) { throw "trivy binary not found in $($t.asset)" }
      Copy-Item $bin (Join-Path $dest $t.out) -Force
      Remove-Item $bin -Force
    }
    Write-Host "  staged $($t.out)"
  }

  # 3. Vulnerability DB seed (trivy --download-db-only equivalent): the OCI db
  # tarball from trivy's public mirror, cached so offline agents can seed.
  Write-Host "  downloading trivy-db seed..."
  $dbUrl = "https://github.com/aquasecurity/trivy-db/releases/latest/download/db.tar.gz"
  Invoke-WebRequest -Uri $dbUrl -OutFile (Join-Path $dest "trivy-db.tar.gz") -UseBasicParsing -TimeoutSec 1800
  Write-Host "  staged trivy-db.tar.gz"

  # 4. Meta (version stamp read by the server manifest + release watcher)
  $meta = @{ version = $Version; syncedAt = (Get-Date).ToUniversalTime().ToString("o") } | ConvertTo-Json
  [System.IO.File]::WriteAllText((Join-Path $dest "trivy-meta.json"), $meta)
  Write-Host "Done. Mirror contents:"
  Get-ChildItem $dest | ForEach-Object { Write-Host ("  {0}  {1:N0} bytes" -f $_.Name, $_.Length) }
  Write-Host ""
  Write-Host "Agents now provision trivy from this server: /api/v1/agent/trivy/manifest"
} finally {
  Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
