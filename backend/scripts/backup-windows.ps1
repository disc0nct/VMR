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

  # Hot-copy guard: abort if 3000/3001 still listen (WAL checkpoint races a
  # live writer — best-effort copies corrupt the backup).
  foreach ($p in @(3000, 3001)) {
    $listening = $false
    try { if (Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue) { $listening = $true } } catch {}
    if ($listening) { throw "Refusing backup: port $p still listening after stop (hot WAL copy would be corrupt). Run .\stop-windows.ps1 and retry." }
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
      # Secrets are NEVER zipped in plaintext: env files are stored with
      # secret values redacted (see Write-RedactedEnv below). The live .env
      # must be re-created from the vault on restore — placeholders in the
      # zip are marked and restore-windows.ps1 refuses to apply them.
      if ($Found -contains $BackendEnv) { Write-RedactedEnv -Src $BackendEnv -Dst (Join-Path $Stage "backend.env") }
      if ($Found -contains $FrontendEnv) { Write-RedactedEnv -Src $FrontendEnv -Dst (Join-Path $Stage "frontend.env") }
      $Manifest = @{ tool = "backup-windows.ps1"; createdAt = (Get-Date).ToUniversalTime().ToString("o"); host = $env:COMPUTERNAME; secrets = "redacted (see backend.env/frontend.env headers)"; chainCheck = "after any restore run: cd backend; npx tsx scripts/chain-check.ts (must report 0 mismatches)" } | ConvertTo-Json
      Set-Content -LiteralPath (Join-Path $Stage "manifest.json") -Value $Manifest -Encoding ASCII
      Add-Type -AssemblyName System.IO.Compression.FileSystem
      [System.IO.Compression.ZipFile]::CreateFromDirectory($Stage, $ZipPath)
    } finally {
      Remove-Item -LiteralPath $Stage -Recurse -Force -ErrorAction SilentlyContinue
    }
    # Tighten ACLs: full control for Administrators + the backing-up user only
    # (backups still contain the DB + PKI + evidence). Non-fatal if icacls fails.
    try { & icacls $ZipPath /inheritance:r /grant:r "BUILTIN\Administrators:(F)" "$env:USERNAME:(F)" | Out-Null } catch {}
    Write-Host "Backup created: $ZipPath"
    Get-ChildItem -LiteralPath $BackupDir -Filter "vmr-backup-*.zip" |
      Sort-Object CreationTime -Descending |
      Select-Object -Skip 7 |
      ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force }
    Write-Host "Retention: kept newest 7 backups in $BackupDir"
  }
  Write-Host "NOTE: backup does not verify the audit chain. After any restore, run: cd backend; npx tsx scripts/chain-check.ts"
  Write-Host "NOTE: secrets in the zip are REDACTED placeholders - re-create live .env files from your vault after restore."
  exit 0
} catch {
  Write-Host "Backup FAILED: $($_.Exception.Message)"
  exit 1
}

# Copies an env file with secret values redacted. Any KEY=VALUE line whose
# name looks like a secret (SECRET/PRIVATE/TOKEN/PASSWORD/KEY/SIGNATURE) has
# its value replaced; structure, comments and non-secret values are kept so
# the file documents the expected shape. ASCII-only (PS 5.1 safe).
function Write-RedactedEnv($Src, $Dst) {
  $secretRx = 'SECRET|PRIVATE|TOKEN|PASSWORD|PASSWD|\bKEY\b|KEY_|_KEY|SIGNATURE'
  # DATABASE_URL carries pg credentials in the authority section
  # (postgresql://user:pass@host/db) — redact the whole value; sqlite
  # file: URLs are harmless but redacting them too keeps one code path.
  $out = @('# VMR BACKUP COPY - secret values REDACTED. Restore NEVER applies this file to a live .env; re-create secrets from your vault.')
  foreach ($line in (Get-Content -LiteralPath $Src -Encoding ASCII)) {
    # Every -match clobbers $Matches, so snapshot the name into a plain
    # string BEFORE testing it against the secret pattern.
    $nm = $null
    if ($line -match '^\s*(?<name>[^#\s=][^=]*?)\s*=(.*)$') { $nm = $Matches['name'].Trim() }
    if ($nm -and (($nm -match $secretRx) -or ($nm -eq 'DATABASE_URL'))) {
      $out += ($nm + '=***REDACTED-BY-VMR-BACKUP***')
    } else {
      $out += $line
    }
  }
  Set-Content -LiteralPath $Dst -Value $out -Encoding ASCII
}
