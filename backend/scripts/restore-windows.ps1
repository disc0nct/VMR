# VMR - Windows restore (PowerShell 5.1, ASCII only, no unicode)
# Restores a backup zip created by backend/scripts/backup-windows.ps1.
# Refuses to run while servers listen on 3000/3001. Without -Force nothing is written.
# Usage:
#   powershell -ExecutionPolicy Bypass -File .\backend\scripts\restore-windows.ps1 -BackupZip backend\backups\vmr-backup-<ts>.zip -DryRun
#   powershell -ExecutionPolicy Bypass -File .\backend\scripts\restore-windows.ps1 -BackupZip backend\backups\vmr-backup-<ts>.zip -Force
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$BackupZip,
  [switch]$DryRun,
  [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Test-ListeningPort($port) {
  try {
    $c = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
    if ($c) { return $true }
  } catch {}
  try {
    $client = New-Object Net.Sockets.TcpClient
    try {
      $iar = $client.BeginConnect("127.0.0.1", $port, $null, $null)
      $connected = $iar.AsyncWaitHandle.WaitOne(400)
      if ($connected -and $client.Connected) { return $true }
    } finally { $client.Close() }
  } catch {}
  return $false
}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir "..\..")).Path
$BackendDir = Join-Path $RepoRoot "backend"
$FrontendDir = Join-Path $RepoRoot "frontend"

function Get-RestoreTarget($name) {
  if ($name -eq "dev.db" -or $name -like "dev.db-*") { return Join-Path $script:BackendDir ("prisma\" + $name) }
  if ($name -eq "backend.env") { return Join-Path $script:BackendDir ".env" }
  if ($name -eq "frontend.env") { return Join-Path $script:FrontendDir ".env" }
  if ($name -eq "pki" -or $name -like "pki/*") { return Join-Path $script:BackendDir ("data\" + ($name -replace "/", "\")) }
  if ($name -eq "evidence" -or $name -like "evidence/*") { return Join-Path $script:BackendDir ("data\" + ($name -replace "/", "\")) }
  return $null
}

try {
  if (-not (Test-Path -LiteralPath $BackendDir -PathType Container)) { throw "Refusing restore: backend dir missing: $BackendDir" }
  if (-not (Test-Path -LiteralPath $BackupZip -PathType Leaf)) { throw "Refusing restore: backup zip not found: $BackupZip" }
  $ZipPath = (Resolve-Path -LiteralPath $BackupZip).Path

  foreach ($p in @(3000, 3001)) {
    if (Test-ListeningPort $p) { throw "Refusing restore: servers are running (port $p in use). Run .\stop-windows.ps1 first, then retry." }
  }

  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $Zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
  try {
    $Entries = @($Zip.Entries |
      Where-Object { $_.FullName -ne "" -and -not $_.FullName.EndsWith("/") } |
      ForEach-Object { $_.FullName })
  } finally {
    $Zip.Dispose()
  }
  if ($Entries.Count -eq 0) { throw "Refusing restore: backup zip is empty: $ZipPath" }

  if ($DryRun) {
    Write-Host "DryRun: would restore $($Entries.Count) file(s) from $ZipPath (changes nothing):"
    foreach ($e in $Entries) {
      $t = Get-RestoreTarget $e
      if ($null -eq $t) { Write-Host "  SKIP (unknown entry): $e" }
      else { Write-Host "  $e -> $t" }
    }
    if ($Force) { Write-Host "DryRun: -Force is ignored in preview mode." }
    exit 0
  }

  if (-not $Force) { throw "Refusing to write without -Force. Re-run with -DryRun to preview or -Force to restore." }

  $Tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("vmr-restore-" + [System.Guid]::NewGuid().ToString("N"))
  New-Item -ItemType Directory -Path $Tmp -Force | Out-Null
  try {
    [System.IO.Compression.ZipFile]::ExtractToDirectory($ZipPath, $Tmp)
    $Restored = 0
    $Skipped = 0
    $Files = Get-ChildItem -LiteralPath $Tmp -Recurse -File
    foreach ($f in $Files) {
      $Rel = $f.FullName.Substring($Tmp.Length + 1) -replace "\\", "/"
      $Target = Get-RestoreTarget $Rel
      if ($null -eq $Target) { Write-Host "WARNING: skipping unknown entry: $Rel"; $Skipped++; continue }
      # Redacted secret placeholders (backup-windows.ps1 redacts .env values
      # since 2026-09): NEVER overwrite a live .env with placeholders.
      if (($Rel -eq "backend.env" -or $Rel -eq "frontend.env") -and (Test-RedactedEnv -Path $f.FullName)) {
        Write-Host "SKIP (redacted secrets placeholder, re-create live secrets from your vault): $Rel"; $Skipped++; continue
      }
      if (($Rel -eq "backend.env" -or $Rel -eq "frontend.env")) {
        Write-Host "WARNING: legacy backup with PLAINTEXT secrets - rotate secrets after restore: $Rel"
      }
      $Parent = Split-Path -Parent $Target
      if (-not (Test-Path -LiteralPath $Parent -PathType Container)) { New-Item -ItemType Directory -Path $Parent -Force | Out-Null }
      Copy-Item -LiteralPath $f.FullName -Destination $Target -Force
      Write-Host "Restored: $Rel -> $Target"
      $Restored++
    }
  } finally {
    Remove-Item -LiteralPath $Tmp -Recurse -Force -ErrorAction SilentlyContinue
  }

  Write-Host ""
  Write-Host "Restore complete: $Restored file(s) restored, $Skipped skipped."
  Write-Host "Post-restore steps (from the repo root):"
  Write-Host "  0. Re-create backend/.env and frontend/.env secrets from your vault (backups carry REDACTED placeholders only)"
  Write-Host "  1. cd backend; npx prisma generate --schema=prisma/schema.sqlite.prisma"
  Write-Host "  2. npx prisma migrate deploy --schema=prisma/schema.sqlite.prisma"
  Write-Host "  3. Seed is SKIPPED (the restored DB already contains users and data)"
  Write-Host "  4. npx tsx scripts/chain-check.ts  (must report 0 mismatches)"
  Write-Host "  4b. npx tsx scripts/round6-denormalize.ts --dry  (backfill preview; re-run without --dry to heal index drift)"
  Write-Host "  5. Start: .\run-windows.ps1"
  exit 0
} catch {
  Write-Host "Restore FAILED: $($_.Exception.Message)"
  exit 1
}

# True when an extracted *.env file is a redacted backup placeholder (never a
# live secrets file): first line is the backup marker.
function Test-RedactedEnv($Path) {
  try {
    $first = Get-Content -LiteralPath $Path -Encoding ASCII -TotalCount 1
    return ($first -match 'VMR BACKUP COPY - secret values REDACTED')
  } catch { return $false }
}
