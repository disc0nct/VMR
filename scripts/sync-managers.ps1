# Sync-Managers mirror staging script (PS 5.1, ASCII-only)
# Downloads the Windows package-manager installers into agent/dist/managers/
# so agents can provision them from the VMR server (air-gapped-safe):
#   - Winget   (Windows 10 1809+ only) - MSIXbundle from GitHub releases
#   - Chocolatey (all Windows builds incl. 1507/Win7) - nupkg from community feed
#   - Chocolatey legacy 1.x (.NET 4.x floor hosts: Win10 1507, .NET 4.6) -
#     choco 2.x requires .NET 4.8 and chains into a failing NDP48 retry loop
#     there (live E2E); legacy 1.4.7 runs on .NET 4.x and is PINNED on purpose
#     (resolving "latest" would re-admit 2.x).
#
# Usage:  powershell -File scripts\sync-managers.ps1 [-WingetVersion 1.8.0] [-ChocoVersion 2.2.2] [-ChocoLegacyVersion 1.4.7]
#         (omit a version to use the latest release; ChocoLegacyVersion defaults
#         to the pinned 1.4.7 - pass "" to skip staging legacy entirely)
#
# Layout produced (served by GET /agent/managers/manifest|winget|choco|choco-legacy|osquery-amd64|osquery-arm64):
#   agent/dist/managers/winget-<ver>.msixbundle
#   agent/dist/managers/chocolatey.<ver>.nupkg
#   agent/dist/managers/osquery-<ver>-<arch>.deb
#   agent/dist/managers/managers-meta.json  { winget{version,file}, choco{version,file}, chocoLegacy{version,file}, osqueryAmd64{version,file}, osqueryArm64{version,file} }
# sha256/sizeBytes are computed server-side at request time (never trusted
# from the meta file) - the same fail-closed model as the trivy mirror.
param(
  [string]$WingetVersion = "",
  [string]$ChocoVersion = "",
  [string]$ChocoLegacyVersion = "1.4.7",
  [string]$OsqueryVersion = "5.12.1"
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$hdr = @{ "User-Agent" = "VMR-sync-managers/0.1" }

$repoRoot = Split-Path -Parent $PSScriptRoot
$dest = Join-Path $repoRoot "agent\dist\managers"
New-Item -ItemType Directory -Force -Path $dest | Out-Null

# 1. Winget: MSIXbundle from the official GitHub releases. Microsoft signs
# the bundle; the server re-hashes staged bytes at serve time.
if (-not $WingetVersion) {
  Write-Host "Resolving latest winget release from GitHub API..."
  $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/microsoft/winget-cli/releases/latest" -Headers $hdr -TimeoutSec 30
  $WingetVersion = ($rel.tag_name -replace "^v", "")
  if (-not $WingetVersion) { throw "could not resolve latest winget version" }
}
$wingetFile = "winget-$WingetVersion.msixbundle"
if (Test-Path (Join-Path $dest $wingetFile)) {
  Write-Host "  $wingetFile already staged - skipping download"
} else {
  Write-Host "Staging winget v$WingetVersion"
  Invoke-WebRequest -Uri "https://github.com/microsoft/winget-cli/releases/download/v$WingetVersion/Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.msixbundle" -OutFile (Join-Path $dest $wingetFile) -Headers $hdr -UseBasicParsing -TimeoutSec 900
}
$wingetLen = (Get-Item (Join-Path $dest $wingetFile)).Length
if ($wingetLen -lt 1000000) { throw "winget bundle suspiciously small ($wingetLen bytes) - refusing to stage" }
Write-Host "  staged $wingetFile ($wingetLen bytes)"

# 2. Chocolatey: nupkg from the community feed API (works on 1507/Win7 where
# winget can never run - this is the adaptive fallback manager). The
# versionless package URL always serves the latest nupkg; the true version
# is read back out of the embedded .nuspec (fail-closed on mismatch).
if (-not $ChocoVersion) {
  Write-Host "Resolving latest chocolatey release from community feed..."
  $tmpNupkg = Join-Path $env:TEMP ("choco-latest-" + [guid]::NewGuid().ToString("N").Substring(0, 8) + ".nupkg")
  try {
    Invoke-WebRequest -Uri "https://community.chocolatey.org/api/v2/package/chocolatey/" -OutFile $tmpNupkg -Headers $hdr -UseBasicParsing -TimeoutSec 900
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($tmpNupkg)
    try {
      $nuspecEntry = $zip.Entries | Where-Object { $_.FullName -like "*.nuspec" } | Select-Object -First 1
      if (-not $nuspecEntry) { throw "no .nuspec inside chocolatey nupkg" }
      $reader = New-Object System.IO.StreamReader($nuspecEntry.Open())
      try { [xml]$nuspec = $reader.ReadToEnd() } finally { $reader.Close() }
      $ChocoVersion = $nuspec.package.metadata.version
    } finally { $zip.Dispose() }
  } finally {
    if ($ChocoVersion) {
      $ChocoVersion = $ChocoVersion.Trim()
      # The versionless URL already gave us the latest artifact: keep it as
      # the staged file so the step below skips its re-download.
      Move-Item $tmpNupkg (Join-Path $dest ("chocolatey.$ChocoVersion.nupkg")) -Force
    }
    else { Remove-Item $tmpNupkg -Force -ErrorAction SilentlyContinue }
  }
  if (-not $ChocoVersion) { throw "could not resolve latest chocolatey version (pass -ChocoVersion explicitly)" }
  $ChocoVersion = $ChocoVersion.Trim()
  Write-Host "  latest chocolatey is v$ChocoVersion"
}
$chocoFile = "chocolatey.$ChocoVersion.nupkg"
if (Test-Path (Join-Path $dest $chocoFile)) {
  Write-Host "  $chocoFile already staged - skipping download"
} else {
  Write-Host "Staging chocolatey v$ChocoVersion"
  Invoke-WebRequest -Uri "https://community.chocolatey.org/api/v2/package/chocolatey/$ChocoVersion" -OutFile (Join-Path $dest $chocoFile) -Headers $hdr -UseBasicParsing -TimeoutSec 900
}
$chocoLen = (Get-Item (Join-Path $dest $chocoFile)).Length
if ($chocoLen -lt 100000) { throw "chocolatey nupkg suspiciously small ($chocoLen bytes) - refusing to stage" }
Write-Host "  staged $chocoFile ($chocoLen bytes)"

# 2b. Chocolatey legacy 1.x (.NET 4.x floor): versioned community feed URL,
# pinned to 1.4.7 by default (see header). Skipped when -ChocoLegacyVersion "".
$legacyFile = $null
$legacyVersionOut = $null
if ($ChocoLegacyVersion -and $ChocoLegacyVersion.Trim()) {
  $legacyVersionOut = $ChocoLegacyVersion.Trim()
  $legacyFile = "chocolatey.$legacyVersionOut.nupkg"
  if (Test-Path (Join-Path $dest $legacyFile)) {
    Write-Host "  $legacyFile already staged - skipping download"
  } else {
    Write-Host "Staging chocolatey legacy v$legacyVersionOut (.NET 4.x floor)"
    Invoke-WebRequest -Uri "https://community.chocolatey.org/api/v2/package/chocolatey/$legacyVersionOut" -OutFile (Join-Path $dest $legacyFile) -Headers $hdr -UseBasicParsing -TimeoutSec 900
  }
  $legacyLen = (Get-Item (Join-Path $dest $legacyFile)).Length
  if ($legacyLen -lt 100000) { throw "chocolatey legacy nupkg suspiciously small ($legacyLen bytes) - refusing to stage" }
  Write-Host "  staged $legacyFile ($legacyLen bytes)"
}

# 2c. osquery Linux .debs (one per architecture). Debian/Ubuntu main have no
# osquery package, so Linux agents need these mirrored bytes (they are served
# with a server-computed sha256 and installed with dpkg). Windows keeps its
# MSI/Chocolatey path. A failed arch is a warning, not a failed sync: the
# manifest simply omits it and that arch stays on basic inventory.
$osqAmdFile = $null
$osqArmFile = $null
if ($OsqueryVersion -and $OsqueryVersion.Trim()) {
  $osqVer = $OsqueryVersion.Trim()
  foreach ($arch in @("amd64", "arm64")) {
    $osqFile = "osquery-$osqVer-$arch.deb"
    $osqUrl = "https://pkg.osquery.io/deb/osquery_$osqVer-1.linux_$arch.deb"
    try {
      if (Test-Path (Join-Path $dest $osqFile)) {
        Write-Host "  $osqFile already staged - skipping download"
      } else {
        Write-Host "Staging osquery v$osqVer ($arch)"
        Invoke-WebRequest -Uri $osqUrl -OutFile (Join-Path $dest $osqFile) -Headers $hdr -UseBasicParsing -TimeoutSec 900
      }
      $osqLen = (Get-Item (Join-Path $dest $osqFile)).Length
      if ($osqLen -lt 5000000) { throw "osquery .deb suspiciously small ($osqLen bytes) - refusing to stage" }
      Write-Host "  staged $osqFile ($osqLen bytes)"
      if ($arch -eq "amd64") { $osqAmdFile = $osqFile } else { $osqArmFile = $osqFile }
    } catch {
      Write-Warning "osquery $arch not staged: $($_.Exception.Message)"
    }
  }
}

# 3. Meta (versions read by the server manifest route)
$meta = @{
  winget   = @{ version = $WingetVersion; file = $wingetFile }
  choco    = @{ version = $ChocoVersion;  file = $chocoFile }
  syncedAt = (Get-Date).ToUniversalTime().ToString("o")
}
if ($legacyFile) { $meta['chocoLegacy'] = @{ version = $legacyVersionOut; file = $legacyFile } }
if ($osqAmdFile) { $meta['osqueryAmd64'] = @{ version = $OsqueryVersion; file = $osqAmdFile } }
if ($osqArmFile) { $meta['osqueryArm64'] = @{ version = $OsqueryVersion; file = $osqArmFile } }
$meta = $meta | ConvertTo-Json -Depth 5
[System.IO.File]::WriteAllText((Join-Path $dest "managers-meta.json"), $meta)
Write-Host "Done. Mirror contents:"
Get-ChildItem $dest | ForEach-Object { Write-Host ("  {0}  {1:N0} bytes" -f $_.Name, $_.Length) }
Write-Host ""
Write-Host "Agents now provision managers from this server: /api/v1/agent/managers/manifest"
