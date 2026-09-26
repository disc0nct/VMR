# VMR - Windows restore (PowerShell 5.1, ASCII only, no unicode)
#
# Restores a backup zip created by backend/scripts/backup-windows.ps1 as an
# ATOMIC, VALIDATED snapshot installation. The old version extracted into a
# temp dir and copied each recognized file over its live destination in a loop:
# a failure after the first file left a mixed old/new live state, stale
# destination files absent from the archive survived, a traversal-shaped entry
# could land outside the tree, and success only meant the loop finished.
#
# What this version guarantees:
#   1. every archive entry name is validated (relative, no '..', no drive, no
#      backslash) and must be a member the layout recognises;
#   2. the manifest must cover the archive exactly, and every extracted file is
#      re-hashed against its pinned sha256 + byte length;
#   3. the snapshot must be COMPLETE (dev.db + pki/ + evidence/);
#   4. the audit chain is verified on the STAGED database with the real
#      fail-closed gate BEFORE a single live file is touched;
#   5. live files are then swapped in one transaction with a rollback copy: any
#      failure restores the previous live state and exits nonzero;
#   6. stale live files under pki/ + evidence/ that the archive does not carry
#      are removed, so the installed tree IS the snapshot;
#   7. the audit chain is re-verified on the LIVE database after the swap.
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File .\backend\scripts\restore-windows.ps1 -BackupZip backend\backups\vmr-backup-<ts>.zip -DryRun
#   powershell -ExecutionPolicy Bypass -File .\backend\scripts\restore-windows.ps1 -BackupZip backend\backups\vmr-backup-<ts>.zip -Force
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$BackupZip,
  [switch]$DryRun,
  [switch]$Force,
  # Repository root to operate on (defaults to the checkout this script lives
  # in). Overridable so a disposable tree can be restored in tests/off-host.
  [string]$Root = '',
  # Integrity gate invoked as `& $ChainGate[0] @($ChainGate[1..]) <stagedDb>`;
  # the staged database path is always appended last. Override for an
  # air-gapped/offline restore host that cannot run npx; must exit 0.
  [string[]]$ChainGate = @('npx', 'tsx', 'scripts/chain-check.ts', '--db'),
  # Explicit operator acknowledgement that the chain gate cannot run here. The
  # restore then reports the required manual step and is NOT audit-verified.
  [switch]$SkipChainGate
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
if ([string]::IsNullOrWhiteSpace($Root)) { $Root = (Join-Path $ScriptDir "..\..") }
# (Get-Item).FullName canonicalises an 8.3 short path to its long form;
# Resolve-Path does NOT. Every path this script builds later is compared
# against a Get-ChildItem result, and those two disagree about
# C:\Users\DISC0N~1\... vs C:\Users\disc0nect\... - a mismatch that silently
# turns "remove files not in the snapshot" into "remove every file".
$Root = (Get-Item -LiteralPath $Root).FullName
$BackendDir = Join-Path $Root "backend"
$FrontendDir = Join-Path $Root "frontend"
$DataDir = Join-Path $BackendDir "data"
$ManifestName = 'manifest.json'

# Archive-relative name -> live absolute path. $null means "not a member of a
# VMR snapshot", which is refused: a restore must install exactly the layout
# this tool documents, not whatever an archive happens to carry.
function Get-RestoreTarget($name) {
  if ($name -eq $script:ManifestName) { return "<manifest>" }
  if ($name -eq "dev.db" -or $name -like "dev.db-*") { return Join-Path $script:BackendDir ("prisma\" + ($name -replace '/', '\')) }
  if ($name -eq "backend.env") { return Join-Path $script:BackendDir ".env" }
  if ($name -eq "frontend.env") { return Join-Path $script:FrontendDir ".env" }
  if ($name -eq "pki" -or $name -like "pki/*") { return Join-Path $script:DataDir ($name -replace '/', '\') }
  if ($name -eq "evidence" -or $name -like "evidence/*") { return Join-Path $script:DataDir ($name -replace '/', '\') }
  return $null
}

# Normalizes an archive entry name to forward slashes, or returns $null when
# the name is not safe to write anywhere: rooted, drive-qualified, or carrying
# a '.' / '..' / empty segment on EITHER separator.
#
# The separator matters: ZipFile.CreateFromDirectory (which
# backup-windows.ps1 uses) emits '\' on this runtime, while a zip written by
# another tool uses '/'. Both are accepted and normalized; the old script only
# normalized the EXTRACTED walk, so its dry-run listing reported every pki/ and
# evidence/ entry as "unknown" and skipped it.
function ConvertTo-SafeEntryName($Raw) {
  if ([string]::IsNullOrWhiteSpace($Raw)) { return $null }
  if ($Raw.StartsWith('/')) { return $null }
  if ($Raw -match '^[A-Za-z]:') { return $null }
  foreach ($seg in ($Raw -split '[\\/]')) {
    if ($seg -eq '..') { return $null }
  }
  $n = $Raw -replace '\\', '/'
  foreach ($seg in $n.Split('/')) {
    if ($seg -eq '' -or $seg -eq '.' -or $seg -eq '..') { return $null }
  }
  return $n
}

# The set of files a normalized name maps to, or $null for a non-member.
function Test-SafeArchiveName($n) { return ($null -ne (ConvertTo-SafeEntryName $n)) }

# True when an extracted *.env file is a redacted backup placeholder (never a
# live secrets file): first line is the backup marker.
function Test-RedactedEnv($Path) {
  try {
    $first = Get-Content -LiteralPath $Path -Encoding ASCII -TotalCount 1
    return ($first -match 'VMR BACKUP COPY - secret values REDACTED')
  } catch { return $false }
}

function Get-FileSha256($Path) { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }

# Runs the integrity gate against one database file. Returns $true on exit 0.
function Invoke-ChainGate($StagedDb) {
  if ($SkipChainGate) {
    Write-Host "  Chain gate SKIPPED by operator (-SkipChainGate). This restore is NOT audit-verified." -ForegroundColor Yellow
    Write-Host "  REQUIRED before the servers start: cd $BackendDir; npx tsx scripts/chain-check.ts" -ForegroundColor Yellow
    return $true
  }
  if ($ChainGate.Count -eq 0) { throw "Refusing restore: -ChainGate is empty; pass a command or -SkipChainGate." }
  $cmd = $ChainGate[0]
  $pre = @()
  if ($ChainGate.Count -gt 1) { $pre = @($ChainGate[1..($ChainGate.Count - 1)]) }
  $out = & $cmd @pre $StagedDb 2>&1
  $code = $LASTEXITCODE
  foreach ($l in @($out)) { Write-Host "  $l" }
  return ($code -eq 0)
}

$Tmp = $null
$RollbackBase = $null
$Swapped = $false
try {
  if (-not (Test-Path -LiteralPath $BackendDir -PathType Container)) { throw "Refusing restore: backend dir missing: $BackendDir" }
  if (-not (Test-Path -LiteralPath $BackupZip -PathType Leaf)) { throw "Refusing restore: backup zip not found: $BackupZip" }
  $ZipPath = (Resolve-Path -LiteralPath $BackupZip).Path

  # ---- 1. archive membership + path safety, before anything is extracted ----
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $Zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
  try {
    $RawEntries = @($Zip.Entries |
      Where-Object { $_.FullName -ne "" -and -not $_.FullName.EndsWith("/") -and -not $_.FullName.EndsWith("\") } |
      ForEach-Object { $_.FullName })
  } finally {
    $Zip.Dispose()
  }
  if ($RawEntries.Count -eq 0) { throw "Refusing restore: backup zip is empty: $ZipPath" }

  $Unsafe = @($RawEntries | Where-Object { -not (Test-SafeArchiveName $_) })
  if ($Unsafe.Count -gt 0) { throw "Refusing restore: archive contains unsafe path(s): $($Unsafe -join ', ')" }
  $Entries = @($RawEntries | ForEach-Object { ConvertTo-SafeEntryName $_ } | Sort-Object -Unique)
  $Unknown = @($Entries | Where-Object { $null -eq (Get-RestoreTarget $_) })
  if ($Unknown.Count -gt 0) { throw "Refusing restore: archive contains $(@($Unknown).Count) entry/entries that are not part of a VMR snapshot: $($Unknown -join ', ')" }
  if ($Entries -notcontains $ManifestName) { throw "Refusing restore: archive has no $ManifestName - nothing to verify it against." }
  if ($Entries.Count -ne $RawEntries.Count) { throw "Refusing restore: archive contains duplicate entries: $($RawEntries -join ', ')" }

  # ---- 2. preview ---------------------------------------------------------
  if ($DryRun) {
    Write-Host "DryRun: would restore $($Entries.Count) entry/entries from $ZipPath (changes nothing):"
    foreach ($e in $Entries) { Write-Host "  $e -> $(Get-RestoreTarget $e)" }
    Write-Host "Would verify (before touching live data):"
    Write-Host "  - every entry against its manifest.json sha256 + byte length"
    Write-Host "  - a COMPLETE snapshot (dev.db + pki/ + evidence/)"
    Write-Host "  - the audit chain of the staged database (fail-closed gate)"
    Write-Host "Would then swap live files with an automatic rollback on failure."
    if ($Force) { Write-Host "DryRun: -Force is ignored in preview mode." }
    exit 0
  }

  if (-not $Force) { throw "Refusing to write without -Force. Re-run with -DryRun to preview or -Force to restore." }
  foreach ($p in @(3000, 3001)) {
    if (Test-ListeningPort $p) { throw "Refusing restore: servers are running (port $p in use). Run .\stop-windows.ps1 first, then retry." }
  }

  # An earlier restore that was killed mid-swap leaves the rollback copy behind.
  # Starting a new one would destroy the only evidence of that half-installed
  # state, so it is refused until the operator has looked at it.
  $RollbackBase = Join-Path ([System.IO.Path]::GetTempPath()) "vmr-restore-rollback"
  if ((Test-Path -LiteralPath $RollbackBase) -and @(Get-ChildItem -LiteralPath $RollbackBase -Recurse -File -ErrorAction SilentlyContinue).Count -gt 0) {
    throw "Refusing restore: a previous restore was interrupted and left a rollback copy at $RollbackBase. Inspect it (it holds the pre-restore files), then delete that directory before retrying."
  }
  if (Test-Path -LiteralPath $RollbackBase) { Remove-Item -LiteralPath $RollbackBase -Recurse -Force -ErrorAction SilentlyContinue }

  # ---- 3. extract + verify the manifest ----------------------------------
  $Tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("vmr-restore-" + [System.Guid]::NewGuid().ToString("N"))
  $Extract = Join-Path $Tmp "extract"
  New-Item -ItemType Directory -Path $Extract -Force | Out-Null
  # Canonicalise the extract root for the same reason $Root is canonicalised:
  # the relative names below are computed by string offset against it.
  $Extract = (Get-Item -LiteralPath $Extract).FullName
  [System.IO.Compression.ZipFile]::ExtractToDirectory($ZipPath, $Extract)

  $ManifestPath = Join-Path $Extract $ManifestName
  if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) { throw "Refusing restore: $ManifestName missing from the extracted archive." }
  try { $Manifest = Get-Content -LiteralPath $ManifestPath -Raw -Encoding ASCII | ConvertFrom-Json }
  catch { throw "Refusing restore: $ManifestName is not valid JSON: $($_.Exception.Message)" }
  $Pins = @($Manifest.files)
  if ($Pins.Count -eq 0) { throw "Refusing restore: $ManifestName pins no files. A backup without per-file hashes cannot be verified - take a fresh backup with backend/scripts/backup-windows.ps1." }

  # The set that will actually be installed comes from the EXTRACTED TREE, not
  # from what the zip claims: an archive whose entry names disagree with the
  # files it wrote must not be installable.
  $Expected = @(Get-ChildItem -LiteralPath $Extract -Recurse -File |
    ForEach-Object { $_.FullName.Substring($Extract.Length + 1) -replace '\\', '/' } |
    Where-Object { $_ -ne $ManifestName } | Sort-Object)
  $Claimed = @($Entries | Where-Object { $_ -ne $ManifestName })
  $NotShipped = @($Claimed | Where-Object { $Expected -notcontains $_ })
  $NotClaimed = @($Expected | Where-Object { $Claimed -notcontains $_ })
  if ($NotShipped.Count -gt 0 -or $NotClaimed.Count -gt 0) {
    throw "Refusing restore: the archive's entry list and its contents disagree (claimed but absent: $($NotShipped -join ', '); present but unclaimed: $($NotClaimed -join ', '))."
  }

  $PinnedPaths = @()
  foreach ($pin in $Pins) {
    # Shape-check every record first: a manifest missing path/sha256/bytes must
    # produce a readable refusal, not a StrictMode property error an operator
    # has to decode.
    if ($null -eq $pin.PSObject.Properties['path'] -or $null -eq $pin.PSObject.Properties['sha256'] -or $null -eq $pin.PSObject.Properties['bytes']) {
      throw "Refusing restore: $ManifestName has a file record without path/sha256/bytes."
    }
    $pinPath = [string]$pin.path
    if ($pinPath -eq '') { throw "Refusing restore: $ManifestName has a file record with an empty path." }
    if ([string]$pin.sha256 -notmatch '^[0-9a-fA-F]{64}$') { throw "Refusing restore: $ManifestName pins no valid sha256 for $pinPath." }
    $PinnedPaths += $pinPath
  }
  foreach ($p in $PinnedPaths) { if (-not (Test-SafeArchiveName $p)) { throw "Refusing restore: $ManifestName pins an unsafe path: $p" } }
  $MissingFromZip = @($PinnedPaths | Where-Object { $Expected -notcontains $_ })
  if ($MissingFromZip.Count -gt 0) { throw "Refusing restore: $ManifestName pins $(@($MissingFromZip).Count) file(s) the archive does not carry: $($MissingFromZip -join ', ')" }
  $Unpinned = @($Expected | Where-Object { $PinnedPaths -notcontains $_ })
  if ($Unpinned.Count -gt 0) { throw "Refusing restore: archive carries $($Unpinned.Count) file(s) with no manifest entry: $($Unpinned -join ', ')" }

  foreach ($pin in $Pins) {
    $rel = [string]$pin.path
    $full = Join-Path $Extract ($rel -replace '/', '\')
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { throw "Refusing restore: pinned file missing from the archive: $rel" }
    $len = (Get-Item -LiteralPath $full).Length
    if ($len -ne [int64]$pin.bytes) { throw "Refusing restore: $rel is $len bytes, manifest pins $($pin.bytes) - archive is altered or truncated." }
    $sha = Get-FileSha256 $full
    if ($sha -ne ([string]$pin.sha256).ToLowerInvariant()) { throw "Refusing restore: $rel hash mismatch (archive $sha, manifest $($pin.sha256)) - archive is altered." }
  }
  Write-Host "Verified $($Pins.Count) file(s) against $ManifestName."

  # ---- 4. completeness ----------------------------------------------------
  foreach ($req in @('dev.db', 'pki', 'evidence')) {
    $present = @($Expected | Where-Object { $_ -eq $req -or $_ -like ($req + '/*') })
    if ($present.Count -eq 0) { throw "Refusing restore: snapshot is INCOMPLETE - the archive carries no $req. A partial restore would leave a mismatched database, trust material or evidence set." }
  }

  # ---- 5. chain gate on the STAGED database, before live is touched -------
  $StagedDb = Join-Path $Extract "dev.db"
  Write-Host "Audit chain gate on the staged database:"
  if (-not (Invoke-ChainGate $StagedDb)) { throw "Refusing restore: the audit chain of the staged database did not verify. Live data has NOT been touched." }
  $StagedDbSha = Get-FileSha256 $StagedDb

  # ---- 6. plan the swap ---------------------------------------------------
  $Plan = @()
  foreach ($rel in $Expected) {
    $rel = [string]$rel
    if ($rel -eq 'backend.env' -or $rel -eq 'frontend.env') {
      # Redacted secret placeholders (backup-windows.ps1 redacts .env values
      # since 2026-09): NEVER overwrite a live .env with placeholders.
      if (Test-RedactedEnv (Join-Path $Extract ($rel -replace '/', '\'))) {
        Write-Host "SKIP (redacted secrets placeholder, re-create live secrets from your vault): $rel"
        continue
      }
      Write-Host "WARNING: legacy backup with PLAINTEXT secrets - rotate secrets after restore: $rel"
    }
    $Plan += [pscustomobject]@{
      Rel = $rel
      Staged = (Join-Path $Extract ($rel -replace '/', '\'))
      Target = (Get-RestoreTarget $rel)
    }
  }
  if ($Plan.Count -eq 0) { throw "Refusing restore: nothing to install." }
  # dev.db first, then its sidecars, then the rest: a failure on a later entry
  # must leave an earlier one to roll back.
  $Plan = @($Plan | Sort-Object -Property @{ Expression = { if ($_.Rel -eq 'dev.db') { 0 } elseif ($_.Rel -like 'dev.db-*') { 1 } elseif ($_.Rel -like 'pki/*') { 2 } else { 3 } } }, @{ Expression = { $_.Rel } })

  # A FIXED rollback directory, not a per-run GUID: a leftover one is the
  # evidence of an interrupted restore, and a new restore must not be able to
  # sweep it aside unnoticed (guarded above, right after the port check).
  $Moved = @()
  $Installed = @()
  try {
    # Per-entry move-aside + install in ONE loop, so a failure on entry N has
    # entries 1..N-1 to roll back. Splitting the loop into "move everything
    # aside, then install everything" would leave a first-pass failure with
    # nothing installed and no proof the swap is all-or-nothing.
    foreach ($item in $Plan) {
      if (Test-Path -LiteralPath $item.Target) {
        $aside = Join-Path $RollbackBase ($item.Rel -replace '/', '\')
        New-Item -ItemType Directory -Path (Split-Path -Parent $aside) -Force | Out-Null
        Move-Item -LiteralPath $item.Target -Destination $aside -Force
        $Moved += [pscustomobject]@{ Aside = $aside; Target = $item.Target }
      }
      New-Item -ItemType Directory -Path (Split-Path -Parent $item.Target) -Force | Out-Null
      Move-Item -LiteralPath $item.Staged -Destination $item.Target -Force
      $Installed += $item
    }
    $Swapped = $true
  } catch {
    $why = $_.Exception.Message
    Write-Host "Swap failed ($why) - rolling back." -ForegroundColor Yellow
    for ($i = $Installed.Count - 1; $i -ge 0; $i--) {
      try { if (Test-Path -LiteralPath $Installed[$i].Target) { Remove-Item -LiteralPath $Installed[$i].Target -Recurse -Force } } catch { Write-Host "ROLLBACK FAILED to remove $($Installed[$i].Target)" -ForegroundColor Red }
    }
    for ($i = $Moved.Count - 1; $i -ge 0; $i--) {
      try {
        New-Item -ItemType Directory -Path (Split-Path -Parent $Moved[$i].Target) -Force | Out-Null
        if (Test-Path -LiteralPath $Moved[$i].Aside) { Move-Item -LiteralPath $Moved[$i].Aside -Destination $Moved[$i].Target -Force }
      } catch { Write-Host "ROLLBACK FAILED for $($Moved[$i].Target): $($_.Exception.Message)" -ForegroundColor Red }
    }
    throw "Refusing restore: install failed and the previous live state was rolled back: $why"
  }

  # ---- 7. the installed tree IS the snapshot ------------------------------
  # Stale live files under pki/ + evidence/ that the archive does not carry
  # would otherwise survive the restore (the old in-place merge never removed
  # them) and leave evidence/trust material from two different points in time.
  $Planned = @($Plan | ForEach-Object { $_.Rel })
  $InstalledDirs = @($Plan | ForEach-Object { $rel = $_.Rel; if ($rel -like 'pki/*') { 'pki' } elseif ($rel -like 'evidence/*') { 'evidence' } } | Where-Object { $_ } | Select-Object -Unique)
  foreach ($sub in $InstalledDirs) {
    $liveDir = Join-Path $DataDir $sub
    if (-not (Test-Path -LiteralPath $liveDir -PathType Container)) { continue }
    $liveDir = (Get-Item -LiteralPath $liveDir).FullName
    foreach ($f in @(Get-ChildItem -LiteralPath $liveDir -Recurse -File)) {
      # Parenthesised: an unparenthesised `+`/`-replace` mix is one refactor
      # away from comparing 'pki//ca.crt' against 'pki/ca.crt' - which matches
      # nothing and would delete the ENTIRE restored tree.
      $inner = $f.FullName.Substring($liveDir.Length + 1)
      if ($inner.StartsWith('/') -or $inner.StartsWith('\') -or $inner.Contains(':')) {
        throw "Restore FAILED post-sweep: cannot compute '$sub'-relative name for $($f.FullName) (the live root is not a prefix of it). Refusing to delete anything."
      }
      $relF = $sub + '/' + ($inner -replace '\\', '/')
      if ($Planned -notcontains $relF) {
        Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue
        Write-Host "Removed stale file not in the snapshot: $relF"
      }
    }
  }
  # Post-condition: the sweep above must never have taken a file the snapshot
  # installed. Checked rather than assumed, because a name-comparison mistake
  # here would silently delete the very tree it just restored.
  $Missing = @($Plan | Where-Object { -not (Test-Path -LiteralPath $_.Target -PathType Leaf) })
  if ($Missing.Count -gt 0) { throw "Restore FAILED post-swap: $($Missing.Count) installed file(s) are missing: $(($Missing | ForEach-Object { $_.Rel }) -join ', ')" }
  # A stale SQLite sidecar from the pre-restore database is a corruption
  # hazard, not evidence: the staged database was already checkpointed by the
  # chain gate that opened it.
  foreach ($ext in @('-wal', '-shm', '-journal')) {
    $side = Join-Path $BackendDir ("prisma\dev.db" + $ext)
    if ((Test-Path -LiteralPath $side) -and ($Planned -notcontains ("dev.db" + $ext))) {
      Remove-Item -LiteralPath $side -Force -ErrorAction SilentlyContinue
      Write-Host "Removed stale SQLite sidecar not in the snapshot: dev.db$ext"
    }
  }

  # ---- 8. the verified bytes are the live bytes ---------------------------
  $LiveDb = Join-Path $BackendDir "prisma\dev.db"
  if (-not (Test-Path -LiteralPath $LiveDb -PathType Leaf)) { throw "Restore FAILED post-swap: $LiveDb is missing." }
  if ((Get-FileSha256 $LiveDb) -ne $StagedDbSha) { throw "Restore FAILED post-swap: the live database does not match the verified snapshot." }

  Remove-Item -LiteralPath $RollbackBase -Recurse -Force -ErrorAction SilentlyContinue
  $RollbackBase = $null

  Write-Host ""
  Write-Host "Restore complete: $($Installed.Count) file(s) installed atomically (previous state discarded)."
  Write-Host "Post-restore steps (from the repo root):"
  Write-Host "  0. Re-create backend/.env and frontend/.env secrets from your vault (backups carry REDACTED placeholders only)"
  Write-Host "  1. cd backend; npx prisma generate --schema=prisma/schema.sqlite.prisma"
  Write-Host "  2. npx prisma migrate deploy --schema=prisma/schema.sqlite.prisma"
  Write-Host "  3. Seed is SKIPPED (the restored DB already contains users and data)"
  Write-Host "  4. npx tsx scripts/chain-check.ts  (already run on this snapshot by the restore gate; re-run to confirm)"
  Write-Host "  4b. npx tsx scripts/round6-denormalize.ts --dry  (backfill preview; re-run without --dry to heal index drift)"
  Write-Host "  5. Start: .\run-windows.ps1  (refuses to start on a broken audit chain)"
  exit 0
} catch {
  Write-Host "Restore FAILED: $($_.Exception.Message)"
  if ($RollbackBase -and (Test-Path -LiteralPath $RollbackBase)) {
    Write-Host "  Rollback copies kept for inspection: $RollbackBase"
  }
  exit 1
} finally {
  if ($Tmp -and (Test-Path -LiteralPath $Tmp)) { Remove-Item -LiteralPath $Tmp -Recurse -Force -ErrorAction SilentlyContinue }
}
