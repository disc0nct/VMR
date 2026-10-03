# VMR - backup/restore contract (PowerShell 5.1, ASCII only, no unicode)
#
# Behavioural contract for backend/scripts/backup-windows.ps1,
# backend/scripts/restore-windows.ps1 and the retention they share with
# run-windows.ps1 (P1 Task 36 / OP-015 + OP-016).
#
# WHAT USED TO BE TRUE (the defects this locks down):
#   - restore extracted a zip and copied each file over its live destination in
#     a loop: an altered archive was accepted, a traversal-shaped entry could
#     land outside the tree, a failure after the first file left a mixed
#     old/new live state, and stale destination files survived;
#   - the backup manifest carried descriptive metadata and NO per-file hashes,
#     so nothing was verifiable;
#   - the audit chain was never checked as part of a restore or a start;
#   - `backup-windows.ps1 -WhatIf` tripped the hot-copy guard and FAILED on a
#     normally running stack instead of printing a plan;
#   - run-windows.ps1 and backup-windows.ps1 each implemented retention
#     themselves, so a retained "backup" could be missing its SQLite sidecars.
#
# EVERY fixture here is disposable: a fake repository root in the temp dir.
# The real backend\prisma\dev.db, the real backend\backups and the real
# frontend are never read or written, and no server is started or stopped.
#
# Run:
#   powershell -NoProfile -ExecutionPolicy Bypass -Command "Invoke-Pester -Path backend\scripts\backup-restore.contract.test.ps1 -EnableExit"
# (Written for Pester 3.4/4 `Should` syntax, which is what ships in the
# Windows image; Pester 5 needs `Should -Be`, so pin your runner accordingly.)
#
# IN CI: the `e2e-contract` job in .github/workflows/ci.yml runs this on
# windows-latest with Pester 4.10.1 pinned, in the same job as
# backend\e2e-test.contract.test.ps1. It is a .ps1, so it matched no vitest
# include pattern and was in NO automated runner - which is the wrong direction
# for the suite that covers surviving the loss of the database. It needs no
# server and binds no port. A SKIP is treated as a hard failure there, so a run
# that quietly skipped everything cannot report success.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir '..\..')).Path
$BackupScript = Join-Path $ScriptDir 'backup-windows.ps1'
$RestoreScript = Join-Path $ScriptDir 'restore-windows.ps1'

# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
$script:Scratch = $null

function New-Scratch {
  $script:Scratch = Join-Path ([System.IO.Path]::GetTempPath()) ('vmr-br-contract-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
  New-Item -ItemType Directory -Path $script:Scratch -Force | Out-Null
  # restore-windows.ps1 keeps its rollback copy at a FIXED temp path (so an
  # interrupted restore is detectable) and refuses to start while one is there.
  # A deliberately failed restore in an earlier test leaves exactly that, so the
  # suite owns clearing it - an operator is told to inspect it by hand.
  $stale = Join-Path ([System.IO.Path]::GetTempPath()) 'vmr-restore-rollback'
  if (Test-Path -LiteralPath $stale) { Remove-Item -LiteralPath $stale -Recurse -Force -ErrorAction SilentlyContinue }
  return $script:Scratch
}

function Remove-Scratch {
  if ($script:Scratch -and (Test-Path -LiteralPath $script:Scratch)) {
    Remove-Item -LiteralPath $script:Scratch -Recurse -Force -ErrorAction SilentlyContinue
  }
  $script:Scratch = $null
}

function Write-AsciiFile($Path, [string]$Content) {
  $parent = Split-Path -Parent $Path
  if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
  [System.IO.File]::WriteAllText($Path, $Content, [System.Text.Encoding]::ASCII)
  return $Path
}

# sha256 of a text payload, lower-case hex (what the manifest pins).
function Get-TextSha256([string]$Content) {
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try {
    $bytes = [System.Text.Encoding]::ASCII.GetBytes($Content)
    $hash = $sha.ComputeHash($bytes)
    return ([System.BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
  } finally { $sha.Dispose() }
}

<#
  A disposable VMR repository root. Nothing outside the temp dir is touched.
  $Stale puts an extra file under data\evidence that no snapshot carries, so
  the "installed tree IS the snapshot" behaviour is observable.
#>
function New-FakeRoot([string]$Name, [switch]$Stale) {
  $root = Join-Path $script:Scratch $Name
  New-Item -ItemType Directory -Path (Join-Path $root 'backend\prisma') -Force | Out-Null
  New-Item -ItemType Directory -Path (Join-Path $root 'backend\data\pki') -Force | Out-Null
  New-Item -ItemType Directory -Path (Join-Path $root 'backend\data\evidence') -Force | Out-Null
  New-Item -ItemType Directory -Path (Join-Path $root 'frontend') -Force | Out-Null
  Write-AsciiFile (Join-Path $root 'backend\prisma\dev.db') 'LIVE-DATABASE-BYTES' | Out-Null
  Write-AsciiFile (Join-Path $root 'backend\prisma\dev.db-wal') 'LIVE-WAL-BYTES' | Out-Null
  Write-AsciiFile (Join-Path $root 'backend\data\pki\ca.crt') 'LIVE-CA-CRT' | Out-Null
  Write-AsciiFile (Join-Path $root 'backend\data\pki\ca.key') 'LIVE-CA-KEY' | Out-Null
  Write-AsciiFile (Join-Path $root 'backend\data\pki\commands.ed25519.json') 'LIVE-COMMAND-KEY' | Out-Null
  Write-AsciiFile (Join-Path $root 'backend\data\evidence\live.txt') 'LIVE-EVIDENCE' | Out-Null
  if ($Stale) { Write-AsciiFile (Join-Path $root 'backend\data\evidence\stale.txt') 'STALE-EVIDENCE' | Out-Null }
  Write-AsciiFile (Join-Path $root 'backend\.env') "JWT_SECRET=live-secret-should-never-be-zipped`nDATABASE_URL=file:./dev.db`n" | Out-Null
  Write-AsciiFile (Join-Path $root 'frontend\.env') "NEXT_PUBLIC_API_URL=http://localhost:3001`n" | Out-Null
  return $root
}

# Fingerprints every file under a root (relative path + sha256), so "the live
# tree is untouched" is a byte-level claim, not a file-count one.
function Get-TreeFingerprint($Root) {
  # Canonicalise before doing string-offset arithmetic: Get-ChildItem reports
  # long paths even when handed an 8.3 short one, and the resulting off-by-N
  # would produce a fingerprint that is not comparable with itself.
  $Root = (Get-Item -LiteralPath $Root).FullName
  $parts = @()
  foreach ($f in @(Get-ChildItem -LiteralPath $Root -Recurse -File | Sort-Object FullName)) {
    $rel = $f.FullName.Substring($Root.Length + 1) -replace '\\', '/'
    $parts += ($rel + '=' + (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant())
  }
  return ($parts -join '|')
}

# The default snapshot an archive carries: a complete DB + pki + evidence set.
function New-SnapshotFiles {
  return [ordered]@{
    'dev.db'            = 'SNAPSHOT-DATABASE-BYTES'
    'pki/ca.crt'        = 'SNAPSHOT-CA-CRT'
    'pki/ca.key'        = 'SNAPSHOT-CA-KEY'
    'pki/commands.ed25519.json' = 'SNAPSHOT-COMMAND-KEY'
    'evidence/task-1.log' = 'SNAPSHOT-EVIDENCE-1'
  }
}

# Reads a zip's entry names, normalized to forward slashes (the same
# normalization restore-windows.ps1 does).
function Read-ZipEntryNames($ZipPath) {
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
  try {
    return @($zip.Entries | Where-Object { $_.Length -ge 0 -and $_.FullName -ne '' -and -not $_.FullName.EndsWith('/') -and -not $_.FullName.EndsWith('\') } | ForEach-Object { $_.FullName -replace '\\', '/' })
  } finally { $zip.Dispose() }
}

function Read-ZipEntryBytes($ZipPath, [string]$Name) {
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
  try {
    $entry = @($zip.Entries | Where-Object { ($_.FullName -replace '\\', '/') -eq $Name })[0]
    if ($null -eq $entry) { return $null }
    $stream = $entry.Open()
    try {
      $ms = New-Object System.IO.MemoryStream
      $stream.CopyTo($ms)
      return $ms.ToArray()
    } finally { $stream.Dispose() }
  } finally { $zip.Dispose() }
}

function Read-ZipEntryText($ZipPath, [string]$Name) {
  $bytes = Read-ZipEntryBytes $ZipPath $Name
  if ($null -eq $bytes) { return $null }
  return [System.Text.Encoding]::ASCII.GetString($bytes)
}

function Read-ZipManifest($ZipPath) {
  $text = Read-ZipEntryText $ZipPath 'manifest.json'
  if ($null -eq $text) { return $null }
  return ($text | ConvertFrom-Json)
}

# Injects entries whose names cannot be produced by staging a directory (a
# traversal-shaped name, for instance). Post-build, straight into the zip.
function Add-RawZipEntry($ZipPath, $RawEntries) {
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $zip = [System.IO.Compression.ZipFile]::Open($ZipPath, 'Update')
  try {
    foreach ($k in $RawEntries.Keys) {
      $entry = $zip.CreateEntry($k)
      $stream = $entry.Open()
      $bytes = [System.Text.Encoding]::ASCII.GetBytes([string]$RawEntries[$k])
      $stream.Write($bytes, 0, $bytes.Length)
      $stream.Dispose()
    }
  } finally { $zip.Dispose() }
  return $ZipPath
}

<#
  Builds a real zip plus the manifest that pins it, with switchable defects:
    -Overrides   path -> pin record, replacing the computed pin (an archive
                  whose bytes the manifest does not describe)
    -Omit        paths the manifest PINS but the archive does not carry
    -Unpinned    paths the archive carries with no manifest entry
    -NoManifest  ship no manifest at all
    -Raw         extra raw zip entries added after the build
    -Tamper      path -> bytes written into the archive AFTER the honest pin was
                  computed (a manifest that describes different bytes than the
                  archive ships - use a same-length value)
#>
function New-SnapshotZip {
  param(
    [Parameter(Mandatory = $true)][string]$ZipPath,
    $Files,
    [hashtable]$Overrides = @{},
    [string[]]$Omit = @(),
    [string[]]$Unpinned = @(),
    [switch]$NoManifest,
    [hashtable]$Raw = @{},
    [hashtable]$Tamper = @{}
  )
  if ($null -eq $Files) { $Files = New-SnapshotFiles }
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $stage = Join-Path $script:Scratch ('stage-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
  New-Item -ItemType Directory -Path $stage -Force | Out-Null
  $pins = @()
  foreach ($k in $Files.Keys) {
    $content = [string]$Files[$k]
    $pin = [ordered]@{ path = $k; sha256 = (Get-TextSha256 $content); bytes = ([System.Text.Encoding]::ASCII.GetBytes($content)).Length }
    if ($Overrides.ContainsKey($k)) { $pin = $Overrides[$k] }
    $pins += $pin
    if ($Omit -notcontains $k) { Write-AsciiFile (Join-Path $stage ($k -replace '/', '\')) $content | Out-Null }
  }
  # -Tamper rewrites the ARCHIVED bytes AFTER the honest pin was computed: the
  # manifest describes the original file, the zip carries something else. Use a
  # same-length replacement so the byte-length check cannot mask the hash check.
  foreach ($k in $Tamper.Keys) { Write-AsciiFile (Join-Path $stage ($k -replace '/', '\')) ([string]$Tamper[$k]) | Out-Null }
  foreach ($k in $Unpinned) { Write-AsciiFile (Join-Path $stage ($k -replace '/', '\')) 'UNPINNED-PAYLOAD' | Out-Null }
  if (-not $NoManifest) {
    $manifest = [ordered]@{
      tool = 'backup-windows.ps1'
      createdAt = '2026-09-25T00:00:00.0000000Z'
      host = 'CONTRACT-TEST'
      secrets = 'redacted'
      files = @($pins)
    }
    Write-AsciiFile (Join-Path $stage 'manifest.json') ($manifest | ConvertTo-Json -Depth 5) | Out-Null
  }
  $parent = Split-Path -Parent $ZipPath
  if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
  if (Test-Path -LiteralPath $ZipPath) { Remove-Item -LiteralPath $ZipPath -Force }
  [System.IO.Compression.ZipFile]::CreateFromDirectory($stage, $ZipPath)
  Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
  if ($Raw.Count -gt 0) { $null = Add-RawZipEntry $ZipPath $Raw }
  return $ZipPath
}

# A chain-gate stub: a .cmd so $LASTEXITCODE is a real process exit code.
function New-GateStub([int]$Code) {
  $p = Join-Path $script:Scratch ("gate-$Code.cmd")
  [System.IO.File]::WriteAllText($p, "@echo off`r`necho [gate-stub] exit $Code`r`nexit /b $Code`r`n", [System.Text.Encoding]::ASCII)
  return $p
}

# The full backup mode refuses to run while 3000/3001 listen (a hot WAL copy
# would be corrupt). Tests that need a REAL backup declare themselves
# inconclusive - never silently passing - when a dev stack is up.
function Test-PortsBusy {
  foreach ($p in @(3000, 3001)) {
    try { if (Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue) { return @($p) } } catch {}
  }
  return @()
}

# Runs one of the scripts in a CHILD powershell (so its `exit N` is observed as
# a real exit code, and so $ErrorActionPreference cannot leak between runs).
function Invoke-Script([string]$Script, [string[]]$Arguments) {
  $outFile = Join-Path $script:Scratch ('out-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.txt')
  $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $Script) + $Arguments
  $p = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $argList -NoNewWindow -Wait -PassThru -RedirectStandardOutput $outFile -RedirectStandardError ($outFile + '.err')
  $out = ''
  if (Test-Path -LiteralPath $outFile) { $out = [System.IO.File]::ReadAllText($outFile) }
  if (Test-Path -LiteralPath ($outFile + '.err')) { $out += [System.IO.File]::ReadAllText($outFile + '.err') }
  return [pscustomobject]@{ Code = $p.ExitCode; Out = $out }
}

function Invoke-Restore([string]$Root, [string]$Zip, [switch]$DryRun, [switch]$Force, $Gate, [switch]$SkipGate) {
  $a = @('-BackupZip', $Zip, '-Root', $Root)
  if ($DryRun) { $a += '-DryRun' }
  if ($Force) { $a += '-Force' }
  if ($Gate) { $a += @('-ChainGate', $Gate) }
  if ($SkipGate) { $a += '-SkipChainGate' }
  return Invoke-Script $RestoreScript $a
}

function Invoke-Backup([string]$Root, [switch]$WhatIf, [string]$PruneDir, [switch]$PreMigration) {
  $a = @('-Root', $Root)
  if ($WhatIf) { $a += '-WhatIf' }
  if ($PruneDir) { $a += @('-PruneDir', $PruneDir) }
  if ($PreMigration) { $a += '-PreMigration' }
  return Invoke-Script $BackupScript $a
}

# --------------------------------------------------------------------------
Describe 'restore refuses to install anything it cannot verify' {
  It 'refuses a missing archive and leaves the live tree byte-identical' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'live-missing'
      $before = Get-TreeFingerprint $root
      $r = Invoke-Restore -Root $root -Zip (Join-Path $script:Scratch 'nope.zip') -DryRun
      $r.Code | Should Not Be 0
      $r.Out | Should Match 'backup zip not found'
      (Get-TreeFingerprint $root) | Should Be $before
    } finally { Remove-Scratch }
  }

  It 'refuses an ALTERED archive (manifest hash mismatch) and leaves the live tree byte-identical' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'live-tamper' -Stale
      $before = Get-TreeFingerprint $root
      # The manifest honestly describes the ORIGINAL database; the archive
      # carries different bytes of the same length. This is what an edited or
      # swapped archive looks like, and it is the case the old manifest (no
      # per-file hashes at all) could not see.
      $zip = New-SnapshotZip -ZipPath (Join-Path $script:Scratch 'tamper.zip') -Tamper @{ 'dev.db' = 'TAMPERED-DATABASE-BYTES' }
      $r = Invoke-Restore -Root $root -Zip $zip -Force -Gate (New-GateStub 0)
      $r.Code | Should Not Be 0
      $r.Out | Should Match 'hash mismatch'
      (Get-TreeFingerprint $root) | Should Be $before
    } finally { Remove-Scratch }
  }

  It 'refuses a TRUNCATED archive (byte length mismatch) and leaves the live tree byte-identical' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'live-truncated'
      $before = Get-TreeFingerprint $root
      $shortPin = [ordered]@{ path = 'dev.db'; sha256 = (Get-TextSha256 'SNAPSHOT-DATABASE-BYTES'); bytes = 1 }
      $zip = New-SnapshotZip -ZipPath (Join-Path $script:Scratch 'truncated.zip') -Overrides @{ 'dev.db' = $shortPin }
      $r = Invoke-Restore -Root $root -Zip $zip -Force -Gate (New-GateStub 0)
      $r.Code | Should Not Be 0
      $r.Out | Should Match 'manifest pins'
      (Get-TreeFingerprint $root) | Should Be $before
    } finally { Remove-Scratch }
  }

  It 'refuses a PATH-TRAVERSAL entry and writes nothing outside the tree' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'live-traversal'
      $before = Get-TreeFingerprint $root
      $escape = Join-Path (Split-Path -Parent $root) 'pwned.txt'
      $zip = New-SnapshotZip -ZipPath (Join-Path $script:Scratch 'traversal.zip') -Raw @{ '../pwned.txt' = 'PWNED' }
      $r = Invoke-Restore -Root $root -Zip $zip -Force -Gate (New-GateStub 0)
      $r.Code | Should Not Be 0
      $r.Out | Should Match 'unsafe path'
      (Test-Path -LiteralPath $escape) | Should Be $false
      (Get-TreeFingerprint $root) | Should Be $before
    } finally { Remove-Scratch }
  }

  It 'refuses an archive entry that is not part of a VMR snapshot' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'live-nonmember'
      $before = Get-TreeFingerprint $root
      $zip = New-SnapshotZip -ZipPath (Join-Path $script:Scratch 'nonmember.zip') -Raw @{ 'payload.ps1' = 'IEX' }
      $r = Invoke-Restore -Root $root -Zip $zip -Force -Gate (New-GateStub 0)
      $r.Code | Should Not Be 0
      $r.Out | Should Match 'not part of a VMR snapshot'
      (Get-TreeFingerprint $root) | Should Be $before
    } finally { Remove-Scratch }
  }

  It 'refuses an INCOMPLETE snapshot (no evidence set)' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'live-incomplete'
      $before = Get-TreeFingerprint $root
      $files = [ordered]@{ 'dev.db' = 'SNAPSHOT-DATABASE-BYTES'; 'pki/ca.crt' = 'SNAPSHOT-CA-CRT' }
      $zip = New-SnapshotZip -ZipPath (Join-Path $script:Scratch 'incomplete.zip') -Files $files
      $r = Invoke-Restore -Root $root -Zip $zip -Force -Gate (New-GateStub 0)
      $r.Code | Should Not Be 0
      $r.Out | Should Match 'INCOMPLETE'
      (Get-TreeFingerprint $root) | Should Be $before
    } finally { Remove-Scratch }
  }

  It 'refuses an archive with NO manifest, and one whose manifest pins a file the archive omits' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'live-nomanifest'
      $before = Get-TreeFingerprint $root
      $noManifest = New-SnapshotZip -ZipPath (Join-Path $script:Scratch 'nomanifest.zip') -NoManifest
      $r1 = Invoke-Restore -Root $root -Zip $noManifest -Force -Gate (New-GateStub 0)
      $r1.Code | Should Not Be 0
      $r1.Out | Should Match 'no manifest.json'
      # Manifest present, but a pinned file is not in the archive.
      $missing = New-SnapshotZip -ZipPath (Join-Path $script:Scratch 'missingpinned.zip') -Omit @('evidence/task-1.log')
      $r2 = Invoke-Restore -Root $root -Zip $missing -Force -Gate (New-GateStub 0)
      $r2.Code | Should Not Be 0
      $r2.Out | Should Match 'the archive does not carry'
      (Get-TreeFingerprint $root) | Should Be $before
    } finally { Remove-Scratch }
  }

  It 'refuses an archive carrying a file the manifest does not pin' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'live-unpinned'
      $before = Get-TreeFingerprint $root
      $zip = New-SnapshotZip -ZipPath (Join-Path $script:Scratch 'unpinned.zip') -Unpinned @('evidence/sneaky.txt')
      $r = Invoke-Restore -Root $root -Zip $zip -Force -Gate (New-GateStub 0)
      $r.Code | Should Not Be 0
      $r.Out | Should Match 'no manifest entry'
      (Get-TreeFingerprint $root) | Should Be $before
    } finally { Remove-Scratch }
  }

  It 'refuses to write without -Force' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'live-noforce'
      $before = Get-TreeFingerprint $root
      $zip = New-SnapshotZip -ZipPath (Join-Path $script:Scratch 'noforce.zip')
      $r = Invoke-Restore -Root $root -Zip $zip -Gate (New-GateStub 0)
      $r.Code | Should Not Be 0
      $r.Out | Should Match 'without -Force'
      (Get-TreeFingerprint $root) | Should Be $before
    } finally { Remove-Scratch }
  }
}

Describe 'restore is a validated, atomic snapshot installation' {
  It 'PREVIEW succeeds and writes nothing' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'live-preview' -Stale
      $before = Get-TreeFingerprint $root
      $zip = New-SnapshotZip -ZipPath (Join-Path $script:Scratch 'preview.zip')
      $r = Invoke-Restore -Root $root -Zip $zip -DryRun -Force
      $r.Code | Should Be 0
      $r.Out | Should Match 'DryRun'
      $r.Out | Should Match 'changes nothing'
      (Get-TreeFingerprint $root) | Should Be $before
    } finally { Remove-Scratch }
  }

  It 'installs the snapshot and makes the live tree exactly that snapshot' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'live-install' -Stale
      $zip = New-SnapshotZip -ZipPath (Join-Path $script:Scratch 'install.zip')
      $r = Invoke-Restore -Root $root -Zip $zip -Force -Gate (New-GateStub 0)
      $r.Code | Should Be 0
      $r.Out | Should Match 'Restore complete'
      # The database is the SNAPSHOT's, not the live one.
      [System.IO.File]::ReadAllText((Join-Path $root 'backend\prisma\dev.db')) | Should Be 'SNAPSHOT-DATABASE-BYTES'
      # Trust material and evidence came from the snapshot.
      (Test-Path -LiteralPath (Join-Path $root 'backend\data\pki\commands.ed25519.json')) | Should Be $true
      [System.IO.File]::ReadAllText((Join-Path $root 'backend\data\evidence\task-1.log')) | Should Be 'SNAPSHOT-EVIDENCE-1'
      # Stale live evidence the archive does not carry is GONE (an in-place
      # merge left it behind, mixing two points in time).
      (Test-Path -LiteralPath (Join-Path $root 'backend\data\evidence\stale.txt')) | Should Be $false
      (Test-Path -LiteralPath (Join-Path $root 'backend\data\evidence\live.txt')) | Should Be $false
      # The stale SQLite sidecar is gone too: a -wal from the pre-restore
      # database is a corruption hazard, not evidence.
      (Test-Path -LiteralPath (Join-Path $root 'backend\prisma\dev.db-wal')) | Should Be $false
      # Secrets are never installed from a redacted backup.
      [System.IO.File]::ReadAllText((Join-Path $root 'backend\.env')) | Should Match 'JWT_SECRET=live-secret'
    } finally { Remove-Scratch }
  }

  It 'BLOCKS on a failing audit chain gate before touching live data' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'live-gate-fail' -Stale
      $before = Get-TreeFingerprint $root
      $zip = New-SnapshotZip -ZipPath (Join-Path $script:Scratch 'gatefail.zip')
      $r = Invoke-Restore -Root $root -Zip $zip -Force -Gate (New-GateStub 3)
      $r.Code | Should Not Be 0
      $r.Out | Should Match 'audit chain'
      $r.Out | Should Match 'has NOT been touched'
      (Get-TreeFingerprint $root) | Should Be $before
    } finally { Remove-Scratch }
  }

  It 'ROLLS BACK the previous live state when the install fails part-way' {
    New-Scratch | Out-Null
    $handle = $null
    try {
      $root = New-FakeRoot 'live-midcopy' -Stale
      $before = Get-TreeFingerprint $root
      $zip = New-SnapshotZip -ZipPath (Join-Path $script:Scratch 'midcopy.zip')
      # Natural mid-install failure on Windows: an EXCLUSIVELY open handle on
      # one live file blocks its rename. dev.db and pki/ca.crt are installed
      # before pki/ca.key is reached, so the rollback has real work to do.
      $locked = Join-Path $root 'backend\data\pki\ca.key'
      $handle = [System.IO.File]::Open($locked, 'Open', 'ReadWrite', 'None')
      $r = Invoke-Restore -Root $root -Zip $zip -Force -Gate (New-GateStub 0)
      $r.Code | Should Not Be 0
      $r.Out | Should Match 'rolling back'
      $r.Out | Should Match 'rolled back'
      $handle.Close()
      $handle = $null
      # The pre-restore database, WAL, trust material and evidence are all
      # back: not a mixed old/new live state.
      (Get-TreeFingerprint $root) | Should Be $before
    } finally {
      if ($handle) { try { $handle.Close() } catch {} }
      Remove-Scratch
    }
  }
}

Describe 'backup preview, hashing and shared retention' {
  It 'creates a COMPLETE pre-migration group (database + its SQLite sidecars)' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'live-premigration'
      $r = Invoke-Backup -Root $root -PreMigration
      $r.Code | Should Be 0
      $r.Out | Should Match 'Pre-migrate backup OK'
      $groups = @(Get-ChildItem -LiteralPath (Join-Path $root 'backend\backups') -File)
      ($groups.Name -match '^dev-\d{8}-\d{6}\.db$').Count | Should Be 1
      ($groups.Name -match '^dev-\d{8}-\d{6}\.db-wal$').Count | Should Be 1
      # Secrets never reach a backup group.
      ($groups | Where-Object { $_.Name -like '*.env' }).Count | Should Be 0
    } finally { Remove-Scratch }
  }

  It 'PREVIEW (-WhatIf) succeeds on a RUNNING stack and writes nothing' {
    New-Scratch | Out-Null
    $listener = $null
    try {
      $root = New-FakeRoot 'live-whatif' -Stale
      $before = Get-TreeFingerprint $root
      # A disposable listener on the port the hot-copy guard inspects: the
      # documented preview must still work on a normally running stack. The
      # guard used to run unconditionally, so -WhatIf FAILED here.
      $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 3001)
      $listener.Start()
      $r = Invoke-Backup -Root $root -WhatIf
      $listener.Stop()
      $listener = $null
      $r.Code | Should Be 0
      $r.Out | Should Match 'writes nothing'
      (Get-TreeFingerprint $root) | Should Be $before
      # No backup directory and no zip were created.
      (Test-Path -LiteralPath (Join-Path $root 'backend\backups')) | Should Be $false
    } finally {
      if ($listener) { try { $listener.Stop() } catch {} }
      Remove-Scratch
    }
  }

  It 'writes a manifest that pins every archived file by sha256 + byte length' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'live-manifest'
      $busy = Test-PortsBusy
      if ($busy.Count -gt 0) { Set-TestInconclusive -Message "port(s) $($busy -join ',') in use - the full backup mode refuses a hot copy. Stop the stack to run this." }
      # The REAL full-backup routine against a disposable root. There is no
      # stop-windows.ps1 in the fake root, so nothing is stopped; the archive
      # it produces is the one the operator flow ships.
      $r = Invoke-Backup -Root $root
      $r.Code | Should Be 0
      $r.Out | Should Match 'hash-pinned in manifest.json'
      $zip = @(Get-ChildItem -LiteralPath (Join-Path $root 'backend\backups') -Filter 'vmr-backup-*.zip')[0]
      $zip | Should Not BeNullOrEmpty
      $manifest = Read-ZipManifest $zip.FullName
      # EVERY archived file except manifest.json is pinned, with a real sha256
      # and a byte length. The old manifest carried descriptive metadata only,
      # which is why restore could not verify anything.
      $entries = @(Read-ZipEntryNames $zip.FullName) | Where-Object { $_ -ne 'manifest.json' }
      # dev.db, dev.db-wal, the three pki files, evidence/live.txt, backend.env
      # and frontend.env - and, decisively, the manifest pins EVERY one of them.
      $entries.Count | Should Be 8
      @($manifest.files).Count | Should Be $entries.Count
      foreach ($e in $entries) {
        $pin = @($manifest.files | Where-Object { $_.path -eq $e })
        $pin.Count | Should Be 1
        ([string]$pin[0].sha256) | Should Match '^[0-9a-f]{64}$'
        ([int64]$pin[0].bytes) | Should BeGreaterThan 0
      }
      # Secrets are redacted, never shipped in plaintext.
      $envPin = @($manifest.files | Where-Object { $_.path -eq 'backend.env' })[0]
      $envText = Read-ZipEntryText $zip.FullName 'backend.env'
      $envText | Should Match 'VMR BACKUP COPY - secret values REDACTED'
      $envText | Should Not Match 'live-secret-should-never-be-zipped'
    } finally { Remove-Scratch }
  }

  It 'ROUND TRIP: a zip the real backup writes is accepted by the real restore' {
    New-Scratch | Out-Null
    try {
      $source = New-FakeRoot 'live-rt-source' -Stale
      $busy = Test-PortsBusy
      if ($busy.Count -gt 0) { Set-TestInconclusive -Message "port(s) $($busy -join ',') in use - the full backup mode refuses a hot copy. Stop the stack to run this." }
      $b = Invoke-Backup -Root $source
      $b.Code | Should Be 0
      $zip = @(Get-ChildItem -LiteralPath (Join-Path $source 'backend\backups') -Filter 'vmr-backup-*.zip')[0]

      # Restore into a DIFFERENT disposable root that has its own live state.
      $target = New-FakeRoot 'live-rt-target' -Stale
      $r = Invoke-Restore -Root $target -Zip $zip.FullName -Force -Gate (New-GateStub 0)
      $r.Code | Should Be 0
      $r.Out | Should Match 'Restore complete'
      # The restored database is the SOURCE's bytes, not the target's.
      [System.IO.File]::ReadAllText((Join-Path $target 'backend\prisma\dev.db')) | Should Be 'LIVE-DATABASE-BYTES'
      # PKI + evidence came across whole.
      [System.IO.File]::ReadAllText((Join-Path $target 'backend\data\pki\commands.ed25519.json')) | Should Be 'LIVE-COMMAND-KEY'
      (Test-Path -LiteralPath (Join-Path $target 'backend\data\evidence\stale.txt')) | Should Be $true   # the source HAD it
      # Secrets were NOT installed (redacted in the archive).
      [System.IO.File]::ReadAllText((Join-Path $target 'backend\.env')) | Should Match 'JWT_SECRET=live-secret'
    } finally { Remove-Scratch }
  }

  It 'PREVIEW of retention is non-writing' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'live-prune-whatif'
      $prune = Join-Path $root 'backend\backups'
      New-Item -ItemType Directory -Path $prune -Force | Out-Null
      1..9 | ForEach-Object { Write-AsciiFile (Join-Path $prune ('dev-2026090{0}-101112.db' -f $_)) "x" | Out-Null }
      $before = Get-TreeFingerprint $prune
      $r = Invoke-Backup -Root $root -PruneDir $prune -WhatIf
      $r.Code | Should Be 0
      $r.Out | Should Match 'writes nothing'
      (Get-TreeFingerprint $prune) | Should Be $before
      @(Get-ChildItem -LiteralPath $prune -Filter '*.db').Count | Should Be 9
    } finally { Remove-Scratch }
  }

  It 'retains exactly SEVEN complete timestamp groups (sidecars pruned with their database)' {
    New-Scratch | Out-Null
    try {
      $root = New-FakeRoot 'live-retention'
      $prune = Join-Path $root 'backend\backups'
      New-Item -ItemType Directory -Path $prune -Force | Out-Null
      1..9 | ForEach-Object {
        Write-AsciiFile (Join-Path $prune ('dev-2026090{0}-101112.db' -f $_)) "db$_" | Out-Null
        Write-AsciiFile (Join-Path $prune ('dev-2026090{0}-101112.db-wal' -f $_)) "wal$_" | Out-Null
      }
      $r = Invoke-Backup -Root $root -PruneDir $prune
      $r.Code | Should Be 0
      $r.Out | Should Match 'kept newest 7 complete group'
      $groups = @(Get-ChildItem -LiteralPath $prune -File)
      # Seven GROUPS: two files each (dev.db + dev.db-wal), nothing orphaned.
      $groups.Count | Should Be 14
      $stamps = @($groups | ForEach-Object { ($_.Name -replace '\.db(-wal)?$', '') } | Select-Object -Unique)
      $stamps.Count | Should Be 7
      # The OLDEST two groups are gone WHOLE - the sidecar travelled with its
      # database instead of being left behind as an orphan.
      ($groups | Where-Object { $_.Name -like 'dev-20260901-*' }).Count | Should Be 0
      ($groups | Where-Object { $_.Name -like 'dev-20260902-*' }).Count | Should Be 0
      # The newest seven survive, newest last.
      ($groups | Where-Object { $_.Name -like 'dev-20260909-*' }).Count | Should Be 2
      ($groups | Where-Object { $_.Name -like 'dev-20260903-*' }).Count | Should Be 2
    } finally { Remove-Scratch }
  }

  It 'the launcher and the operator tool share ONE retention routine' {
    # run-windows.ps1 used to inline its own copy+prune. If it stops calling
    # backup-windows.ps1 -PreMigration the two retention implementations can
    # drift apart again, and the docs' "7 complete backups" promise becomes
    # two different numbers.
    $launcher = [System.IO.File]::ReadAllText((Join-Path $RepoRoot 'run-windows.ps1'))
    $launcher | Should Match 'backup-windows\.ps1"\)\s+-PreMigration'
    $launcher | Should Not Match "Get-ChildItem -LiteralPath \`$BackupDir -Filter ""dev-\*\.db\*"""
  }
}
