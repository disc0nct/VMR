# VMR - Windows backup (PowerShell 5.1, ASCII only, no unicode)
#
# THE one backup implementation. Both Windows launchers call this file:
#   run-windows.ps1                -> -PreMigration (prisma\dev.db + SQLite sidecars)
#   operator / docs / install flow -> no arguments (full zip: db, pki, evidence, env)
#   maintenance                    -> -PruneDir <dir> (retention only, no new backup)
# Keeping retention in ONE place is the point: the launchers used to prune
# independently, so a sidecar could outlive its database and a "retained
# backup" was not a complete group.
#
# Retention keeps exactly $Keep newest COMPLETE timestamp groups. A group is
# one dev-<stamp>.db plus its -journal/-wal/-shm sidecars, or one
# vmr-backup-<stamp>.zip. A group is pruned whole or not at all.
#
# PREVIEW: -WhatIf prints the plan and exits 0 BEFORE stopping the servers and
# BEFORE the hot-copy guard. The guard used to run unconditionally, so a
# preview on a normally running stack failed instead of showing a plan.
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File .\backend\scripts\backup-windows.ps1 -WhatIf
#   powershell -ExecutionPolicy Bypass -File .\backend\scripts\backup-windows.ps1
#   powershell -ExecutionPolicy Bypass -File .\backend\scripts\backup-windows.ps1 -PruneDir .\backend\backups -WhatIf
[CmdletBinding(SupportsShouldProcess = $true)]
param(
  # Repository root to operate on. Defaults to the checkout this script lives
  # in; overridable so a disposable tree (contract test, off-host copy,
  # alternate install prefix) can be backed up without touching the real one.
  [string]$Root = '',
  # Retention-only: prune old backup GROUPS in this directory and exit.
  [string]$PruneDir = '',
  # Pre-migration mode used by run-windows.ps1: copy prisma\dev.db plus its
  # SQLite sidecars into backend\backups as ONE group, then apply the same
  # retention routine. Does not stop the servers and is non-fatal for the caller.
  [switch]$PreMigration
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Retention contract, shared by every caller.
$Keep = 7
# SQLite sidecars travel with their database or not at all.
$SidecarExt = @('-journal', '-wal', '-shm')

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($Root)) { $Root = (Join-Path $ScriptDir "..\..") }
# (Get-Item).FullName canonicalises an 8.3 short path to its long form;
# Resolve-Path does NOT, and every path built from $Root is later compared
# against a Get-ChildItem result (which is always long-form).
$Root = (Get-Item -LiteralPath $Root).FullName
$BackendDir = Join-Path $Root "backend"
$FrontendDir = Join-Path $Root "frontend"
$BackupDir = Join-Path $BackendDir "backups"

# --------------------------------------------------------------------------
# Grouping + retention (ONE implementation, used by every mode)
# --------------------------------------------------------------------------

# dev-20260925-101112.db[-wal|-shm|-journal] -> dev-20260925-101112
# vmr-backup-20260925-101112.zip              -> vmr-backup-20260925-101112
# anything else                               -> $null (never touched by retention)
function Get-VmrBackupGroupKey($Name) {
  if ($Name -match '^(?<key>dev-\d{8}-\d{6})\.db(?:-(?:journal|wal|shm))?$') { return $Matches['key'] }
  if ($Name -match '^(?<key>vmr-backup-\d{8}-\d{6})\.zip$') { return $Matches['key'] }
  return $null
}

# All retention groups in $Dir, NEWEST first. Sorting is by the timestamp in
# the name (not CreationTime): a restored/off-host copy must retain the same
# seven groups the original would have kept.
function Get-VmrBackupGroups($Dir) {
  if (-not (Test-Path -LiteralPath $Dir -PathType Container)) { return @() }
  $byKey = @{}
  foreach ($f in @(Get-ChildItem -LiteralPath $Dir -File -ErrorAction SilentlyContinue)) {
    $key = Get-VmrBackupGroupKey $f.Name
    if ($null -eq $key) { continue }
    if (-not $byKey.ContainsKey($key)) { $byKey[$key] = @() }
    $byKey[$key] += $f.FullName
  }
  $out = @()
  foreach ($k in $byKey.Keys) { $out += [pscustomobject]@{ Key = $k; Stamp = ($k -replace '.*-(\d{8}-\d{6})$', '$1'); Files = $byKey[$k] } }
  return @($out | Sort-Object -Property Stamp -Descending)
}

# Prunes whole groups beyond $Keep. Returns the pruned keys (nothing is
# removed when the caller is previewing).
function Invoke-VmrBackupRetention($Dir, [int]$KeepCount) {
  $groups = @(Get-VmrBackupGroups $Dir)
  $pruned = @()
  if ($groups.Count -le $KeepCount) { return $pruned }
  foreach ($g in $groups[$KeepCount..($groups.Count - 1)]) {
    if ($PSCmdlet.ShouldProcess("$($g.Key) in $Dir", "Remove expired backup group")) {
      foreach ($f in $g.Files) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
    }
    $pruned += $g.Key
  }
  return $pruned
}

# --------------------------------------------------------------------------
# Manifest records (what restore-windows.ps1 validates before touching live)
# --------------------------------------------------------------------------
function Get-VmrSha256($Path) {
  return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

# One manifest record for a file that lives at <stage>\<rel>.
function New-VmrManifestFile($Stage, $Rel) {
  $full = Join-Path $Stage ($Rel -replace '/', '\')
  return [ordered]@{ path = $Rel; sha256 = (Get-VmrSha256 $full); bytes = (Get-Item -LiteralPath $full).Length }
}

# Every staged file except manifest.json itself, sorted for a stable manifest.
function Get-VmrManifestFiles($Stage) {
  $records = @()
  foreach ($f in @(Get-ChildItem -LiteralPath $Stage -Recurse -File)) {
    $rel = $f.FullName.Substring($Stage.Length + 1) -replace '\\', '/'
    if ($rel -eq 'manifest.json') { continue }
    $records += New-VmrManifestFile $Stage $rel
  }
  return @($records | Sort-Object { $_.path })
}

# Copies an env file with secret values redacted. Any KEY=VALUE line whose
# name looks like a secret (SECRET/PRIVATE/TOKEN/PASSWORD/KEY/SIGNATURE) has
# its value replaced; structure, comments and non-secret values are kept so
# the file documents the expected shape. ASCII-only (PS 5.1 safe).
#
# DEFINED BEFORE THE MAIN BODY ON PURPOSE. This helper used to sit at the very
# bottom of the file, below the try block that calls it, so the full backup
# mode failed with "The term 'Write-RedactedEnv' is not recognized" for every
# deployment that has a .env - i.e. every deployment.
function Write-RedactedEnv($Src, $Dst) {
  $secretRx = 'SECRET|PRIVATE|TOKEN|PASSWORD|PASSWD|\bKEY\b|KEY_|_KEY|SIGNATURE'
  # DATABASE_URL carries pg credentials in the authority section
  # (postgresql://user:pass@host/db) - redact the whole value; sqlite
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

# --------------------------------------------------------------------------
# Modes
# --------------------------------------------------------------------------

function Write-BackupPlan {
  param($Label, $Sources, $Stamp, $BackupDirPath)
  Write-Host "$Label"
  foreach ($s in $Sources) {
    if (Test-Path -LiteralPath $s) { Write-Host "  include: $s" }
    else { Write-Host "  MISSING (skipped): $s" }
  }
  Write-Host "  destination: $(Join-Path $BackupDirPath "vmr-backup-$Stamp.zip")"
  $groups = @(Get-VmrBackupGroups $BackupDirPath)
  if ($groups.Count -gt $Keep) {
    Write-Host "  retention: would prune $($groups.Count - $Keep) expired group(s): $(($groups[$Keep..($groups.Count - 1)] | ForEach-Object { $_.Key }) -join ', ')"
  } else {
    Write-Host "  retention: nothing to prune ($($groups.Count)/$Keep group(s) present)"
  }
  Write-Host "  writes nothing (preview)."
}

try {
  # --- retention-only ------------------------------------------------------
  if ($PruneDir) {
    $Target = (Resolve-Path -LiteralPath $PruneDir).Path
    $groups = @(Get-VmrBackupGroups $Target)
    Write-Host "Retention on $Target : $($groups.Count) group(s) present, keeping the newest $Keep"
    if ($groups.Count -gt $Keep) {
      $stale = @($groups[$Keep..($groups.Count - 1)] | ForEach-Object { "$($_.Key) ($($_.Files.Count) file(s))" })
      if ($WhatIfPreference) { Write-Host "  WhatIf: would prune $($stale.Count) expired group(s): $($stale -join ', ')"; Write-Host "  writes nothing (preview)." }
      else {
        $pruned = @(Invoke-VmrBackupRetention $Target $Keep)
        Write-Host "  Pruned $($pruned.Count) expired group(s): $($pruned -join ', ')"
        $after = @(Get-VmrBackupGroups $Target)
        Write-Host "  Retention: kept newest $Keep complete group(s) in $Target (now $($after.Count))"
        foreach ($g in $after) { Write-Host "    keep: $($g.Key) -> $(($g.Files | ForEach-Object { Split-Path -Leaf $_ }) -join ' ')" }
      }
    } else {
      Write-Host "  Nothing to prune."
    }
    exit 0
  }

  # --- pre-migration database group (called by run-windows.ps1) -----------
  if ($PreMigration) {
    $DbFile = Join-Path $BackendDir "prisma\dev.db"
    if (-not (Test-Path -LiteralPath $DbFile -PathType Leaf)) {
      Write-Host "  Pre-migrate backup skipped (no database at $DbFile)"
      exit 0
    }
    $Stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $Key = "dev-$Stamp"
    if ($PSCmdlet.ShouldProcess((Join-Path $BackupDir $Key), "Pre-migration database backup group")) {
      New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
      Copy-Item -LiteralPath $DbFile -Destination (Join-Path $BackupDir ($Key + ".db")) -Force
      foreach ($ext in $SidecarExt) {
        $side = "$DbFile$ext"
        if (Test-Path -LiteralPath $side -PathType Leaf) { Copy-Item -LiteralPath $side -Destination (Join-Path $BackupDir ($Key + ".db" + $ext)) -Force }
      }
      # A database is only a COMPLETE group with its sidecars, so the group is
      # created by one routine that owns both halves.
      $group = @(Get-VmrBackupGroups $BackupDir | Where-Object { $_.Key -eq $Key })[0]
      Write-Host "  Pre-migrate backup OK ($($group.Files.Count) file(s) in group $($group.Key))"
      $pruned = @(Invoke-VmrBackupRetention $BackupDir $Keep)
      if ($pruned.Count -gt 0) { Write-Host "  Retention: kept newest $Keep complete group(s), pruned $($pruned.Count) ($($pruned -join ', '))" }
      else { Write-Host "  Retention: kept newest $Keep complete group(s) in $BackupDir" }
    }
    exit 0
  }

  # --- full backup --------------------------------------------------------
  if (-not (Test-Path -LiteralPath $BackendDir -PathType Container)) { throw "Refusing backup: backend dir missing: $BackendDir" }
  if (-not (Test-Path -LiteralPath $FrontendDir -PathType Container)) { throw "Refusing backup: frontend dir missing: $FrontendDir" }

  $DbFile = Join-Path $BackendDir "prisma\dev.db"
  $PkiDir = Join-Path $BackendDir "data\pki"
  $EvidenceDir = Join-Path $BackendDir "data\evidence"
  $BackendEnv = Join-Path $BackendDir ".env"
  $FrontendEnv = Join-Path $FrontendDir ".env"
  $Sources = @($DbFile, $PkiDir, $EvidenceDir, $BackendEnv, $FrontendEnv)
  $Stamp = Get-Date -Format "yyyyMMdd-HHmmss"
  $ZipName = "vmr-backup-$Stamp.zip"
  $ZipPath = Join-Path $BackupDir $ZipName

  # PREVIEW FIRST. -WhatIf must never stop a server, must never trip the
  # hot-copy guard, and must never write: it answers "what would this do".
  if ($WhatIfPreference) {
    Write-BackupPlan "Backup preview (-WhatIf):" $Sources $Stamp $BackupDir
    exit 0
  }

  $Found = @()
  foreach ($s in $Sources) {
    if (Test-Path -LiteralPath $s) { $Found += $s }
    else { Write-Host "WARNING: skipping missing path: $s" }
  }
  if ($Found.Count -eq 0) { throw "Refusing backup: none of the backup sources exist." }

  $StopScript = Join-Path $Root "stop-windows.ps1"
  if (Test-Path -LiteralPath $StopScript) {
    if ($PSCmdlet.ShouldProcess("VMR servers", "Stop via stop-windows.ps1")) { & $StopScript }
  } else {
    Write-Host "WARNING: stop script not found, skipping server stop: $StopScript"
  }

  # Hot-copy guard: abort if 3000/3001 still listen (WAL checkpoint races a
  # live writer - best-effort copies corrupt the backup). Reached ONLY on a
  # real run, never on a preview.
  foreach ($p in @(3000, 3001)) {
    $listening = $false
    try { if (Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue) { $listening = $true } } catch {}
    if ($listening) { throw "Refusing backup: port $p still listening after stop (hot WAL copy would be corrupt). Run .\stop-windows.ps1 and retry." }
  }

  $Stage = Join-Path ([System.IO.Path]::GetTempPath()) ("vmr-backup-" + $Stamp)
  New-Item -ItemType Directory -Path $Stage -Force | Out-Null
  # Canonicalised for the same reason as $Root: the manifest records are keyed
  # by a string offset into this path.
  $Stage = (Get-Item -LiteralPath $Stage).FullName
  try {
    New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
    if ($Found -contains $DbFile) {
      Copy-Item -LiteralPath $DbFile -Destination (Join-Path $Stage "dev.db") -Force
      foreach ($ext in $SidecarExt) {
        $side = "$DbFile$ext"
        if (Test-Path -LiteralPath $side) { Copy-Item -LiteralPath $side -Destination (Join-Path $Stage ("dev.db" + $ext)) -Force }
      }
    }
    if ($Found -contains $PkiDir) { Copy-Item -LiteralPath $PkiDir -Destination (Join-Path $Stage "pki") -Recurse -Force }
    if ($Found -contains $EvidenceDir) { Copy-Item -LiteralPath $EvidenceDir -Destination (Join-Path $Stage "evidence") -Recurse -Force }
    # Secrets are NEVER zipped in plaintext: env files are stored with secret
    # values redacted (see Write-RedactedEnv below). The live .env must be
    # re-created from the vault on restore - placeholders in the zip are marked
    # and restore-windows.ps1 refuses to apply them.
    if ($Found -contains $BackendEnv) { Write-RedactedEnv -Src $BackendEnv -Dst (Join-Path $Stage "backend.env") }
    if ($Found -contains $FrontendEnv) { Write-RedactedEnv -Src $FrontendEnv -Dst (Join-Path $Stage "frontend.env") }

    # The manifest is the restore's integrity contract: restore-windows.ps1
    # re-hashes every extracted file against these records and refuses before
    # touching a single live file if anything differs. Descriptive metadata
    # alone (the old manifest) proved nothing.
    $Pinned = @(Get-VmrManifestFiles $Stage)
    $Manifest = [ordered]@{
      tool = "backup-windows.ps1"
      createdAt = (Get-Date).ToUniversalTime().ToString("o")
      host = $env:COMPUTERNAME
      secrets = "redacted (see backend.env/frontend.env headers)"
      complete = @("dev.db", "pki/", "evidence/")
      chainCheck = "restore-windows.ps1 runs scripts/chain-check.ts on the staged database before it touches live data; you can also run it by hand: cd backend; npx tsx scripts/chain-check.ts"
      files = $Pinned
    }
    Set-Content -LiteralPath (Join-Path $Stage "manifest.json") -Value ($Manifest | ConvertTo-Json -Depth 5) -Encoding ASCII
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::CreateFromDirectory($Stage, $ZipPath)
    Write-Host "Backup created: $ZipPath ($($Pinned.Count) file(s) hash-pinned in manifest.json)"
  } finally {
    Remove-Item -LiteralPath $Stage -Recurse -Force -ErrorAction SilentlyContinue
  }

  # Tighten ACLs: full control for Administrators + the backing-up user only
  # (backups still contain the DB + PKI + evidence). Non-fatal if icacls fails.
  try { & icacls $ZipPath /inheritance:r /grant:r "BUILTIN\Administrators:(F)" "$env:USERNAME:(F)" | Out-Null } catch {}
  $pruned = @(Invoke-VmrBackupRetention $BackupDir $Keep)
  if ($pruned.Count -gt 0) { Write-Host "Retention: kept newest $Keep complete group(s), pruned $($pruned.Count) ($($pruned -join ', '))" }
  else { Write-Host "Retention: kept newest $Keep complete group(s) in $BackupDir" }
  Write-Host "NOTE: secrets in the zip are REDACTED placeholders - re-create live .env files from your vault after restore."
  exit 0
} catch {
  Write-Host "Backup FAILED: $($_.Exception.Message)"
  exit 1
}
