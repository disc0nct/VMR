# VMR - Windows backup (PowerShell 5.1, ASCII only, no unicode)
# Stops servers, then zips dev.db + pki + evidence + env files to backend/backups/.
# Keeps the newest 7 backups. Dry-run friendly: pass -WhatIf to preview.
# Usage:
#   powershell -ExecutionPolicy Bypass -File .\backend\scripts\backup-windows.ps1
#   powershell -ExecutionPolicy Bypass -File .\backend\scripts\backup-windows.ps1 -WhatIf
[CmdletBinding(SupportsShouldProcess = $true)]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir "..\..")).Path
$BackendDir = Join-Path $RepoRoot "backend"
$FrontendDir = Join-Path $RepoRoot "frontend"
$BackupDir = Join-Path $BackendDir "backups"

try {
  if (-not (Test-Path -LiteralPath $BackendDir -PathType Container)) { throw "Refusing backup: backend dir missing: $BackendDir" }
  if (-not (Test-Path -LiteralPath $FrontendDir -PathType Container)) { throw "Refusing backup: frontend dir missing: $FrontendDir" }

  $StopScript = Join-Path $RepoRoot "stop-windows.ps1"
  if (Test-Path -LiteralPath $StopScript) {
    if ($PSCmdlet.ShouldProcess("VMR servers", "Stop via stop-windows.ps1")) { & $StopScript }
  } else {
    Write-Host "WARNING: stop script not found, skipping server stop: $StopScript"
  }

  $DbFile = Join-Path $BackendDir "prisma\dev.db"
  $PkiDir = Join-Path $BackendDir "data\pki"
  $EvidenceDir = Join-Path $BackendDir "data\evidence"
  $BackendEnv = Join-Path $BackendDir ".env"
  $FrontendEnv = Join-Path $FrontendDir ".env"
  $Sources = @($DbFile, $PkiDir, $EvidenceDir, $BackendEnv, $FrontendEnv)

  $Found = @()
  foreach ($s in $Sources) {
    if (Test-Path -LiteralPath $s) { $Found += $s }
    else { Write-Host "WARNING: skipping missing path: $s" }
  }
  if ($Found.Count -eq 0) { throw "Refusing backup: none of the backup sources exist." }

  $Stamp = Get-Date -Format "yyyyMMdd-HHmmss"
  $ZipName = "vmr-backup-$Stamp.zip"
  $ZipPath = Join-Path $BackupDir $ZipName

  if ($PSCmdlet.ShouldProcess($ZipPath, "Create backup zip")) {
    New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
    $Stage = Join-Path ([System.IO.Path]::GetTempPath()) ("vmr-backup-" + $Stamp)
    New-Item -ItemType Directory -Path $Stage -Force | Out-Null
    try {
      if ($Found -contains $DbFile) {
        Copy-Item -LiteralPath $DbFile -Destination (Join-Path $Stage "dev.db") -Force
        foreach ($ext in @("-journal", "-wal", "-shm")) {
          $side = "$DbFile$ext"
          if (Test-Path -LiteralPath $side) { Copy-Item -LiteralPath $side -Destination (Join-Path $Stage ("dev.db" + $ext)) -Force }
        }
      }
      if ($Found -contains $PkiDir) { Copy-Item -LiteralPath $PkiDir -Destination (Join-Path $Stage "pki") -Recurse -Force }
      if ($Found -contains $EvidenceDir) { Copy-Item -LiteralPath $EvidenceDir -Destination (Join-Path $Stage "evidence") -Recurse -Force }
      if ($Found -contains $BackendEnv) { Copy-Item -LiteralPath $BackendEnv -Destination (Join-Path $Stage "backend.env") -Force }
      if ($Found -contains $FrontendEnv) { Copy-Item -LiteralPath $FrontendEnv -Destination (Join-Path $Stage "frontend.env") -Force }
      Add-Type -AssemblyName System.IO.Compression.FileSystem
      [System.IO.Compression.ZipFile]::CreateFromDirectory($Stage, $ZipPath)
    } finally {
      Remove-Item -LiteralPath $Stage -Recurse -Force -ErrorAction SilentlyContinue
    }
    Write-Host "Backup created: $ZipPath"
    Get-ChildItem -LiteralPath $BackupDir -Filter "vmr-backup-*.zip" |
      Sort-Object CreationTime -Descending |
      Select-Object -Skip 7 |
      ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force }
    Write-Host "Retention: kept newest 7 backups in $BackupDir"
  }
  Write-Host "NOTE: backup does not verify the audit chain. After any restore, run: cd backend; npx tsx scripts/chain-check.ts"
  exit 0
} catch {
  Write-Host "Backup FAILED: $($_.Exception.Message)"
  exit 1
}
