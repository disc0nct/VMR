<#
  Content fingerprints for skipping unchanged build work at startup, shared by
  run-windows.ps1 (dot-sourced, like vmr-console-env.ps1). scripts/rebuild.ps1
  carries an INLINE TWIN of these helpers on purpose: the lifecycle/e2e
  contract suites copy rebuild.ps1 byte-for-byte into disposable fake roots
  that contain no scripts/lib, so a dot-sourced helper would not exist there
  (see the note at rebuild.ps1's lifecycle section). Keep the two
  implementations behaviorally identical.

  WHY THIS EXISTS. Every cold start used to redo all of the expensive,
  input-identical work: `npm install`, two `prisma generate` runs, seed +
  audit-chain verification, backend `tsc`, the frontend `next build`, and all
  four agent builds. On a warm checkout none of those outputs can differ from
  the previous run, so most of a multi-minute startup was repetition.

  HOW IT STAYS SAFE. A step is skipped only when BOTH hold:
    1. the stamp in .vmr-build-cache matches a fresh fingerprint of the
       step's inputs (file contents, not timestamps - a `git pull` that
       rewrites a file with identical content does not force a rebuild, and
       a touched file with changed content always does), and
    2. every required output artifact still exists.
  A missing stamp, a missing output, or an unreadable input always means
  "run the step". The stamp is an optimization only; it is never evidence
  that anything works - the launcher's readiness gates still decide that.

  The cache directory is per-checkout build state (gitignored), like dist/
  and .next/. Deleting it costs one full build and nothing else.
#>

function Get-VmrBuildCacheDir([string]$RepoRoot) {
  return (Join-Path $RepoRoot '.vmr-build-cache')
}

# SHA-256 over the sorted "path|content-hash" lines of every input file plus
# any caller-supplied extra strings (resolved env values a build bakes in,
# e.g. NEXT_PUBLIC_API_URL). Returns $null when no input exists at all, which
# callers must read as "never current" (build), never as a match.
function Get-VmrFingerprint {
  param(
    [string[]]$Paths = @(),
    [string[]]$ExcludeNamePatterns = @(),
    [string[]]$ExcludeDirNames = @('node_modules', '.next', '.git', 'dist'),
    [string[]]$ExtraStrings = @()
  )
  $entries = New-Object System.Collections.Generic.List[object]
  foreach ($p in $Paths) {
    if ([string]::IsNullOrWhiteSpace($p)) { continue }
    if (-not (Test-Path -LiteralPath $p)) { continue }
    $rootItem = Get-Item -LiteralPath $p
    $files = @()
    if ($rootItem.PSIsContainer) {
      $files = @(Get-ChildItem -LiteralPath $p -Recurse -File -ErrorAction SilentlyContinue)
    } else {
      $files = @($rootItem)
    }
    foreach ($file in $files) {
      $excluded = $false
      foreach ($pat in $ExcludeNamePatterns) {
        if ($file.Name -match $pat) { $excluded = $true; break }
      }
      if ($excluded) { continue }
      if ($rootItem.PSIsContainer) {
        $segments = $file.FullName.Substring($rootItem.FullName.Length) -split '[\\/]'
        foreach ($seg in $segments) {
          if ($ExcludeDirNames -contains $seg) { $excluded = $true; break }
        }
        if ($excluded) { continue }
      }
      $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
      $entries.Add([pscustomobject]@{ Key = $file.FullName; Hash = $hash })
    }
  }
  if ($entries.Count -eq 0 -and $ExtraStrings.Count -eq 0) { return $null }
  $sorted = @($entries | Sort-Object -Property Key)
  $text = (@($sorted | ForEach-Object { "$($_.Key)|$($_.Hash)" }) -join "`n")
  if ($ExtraStrings.Count -gt 0) { $text = $text + "`n--extra--`n" + ($ExtraStrings -join "`n") }
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try {
    $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($text))
    return (($bytes | ForEach-Object { $_.ToString('x2') }) -join '')
  } finally {
    $sha.Dispose()
  }
}

# $true only when the stored stamp equals $Fingerprint AND every required
# output path still exists. Any doubt (no stamp, unreadable stamp, missing
# output, null fingerprint) is $false: run the step.
function Test-VmrBuildStamp {
  param(
    [string]$CacheDir,
    [string]$Name,
    $Fingerprint,
    [string[]]$RequiredPaths = @()
  )
  if ([string]::IsNullOrWhiteSpace([string]$Fingerprint)) { return $false }
  $stamp = Join-Path $CacheDir "$Name.stamp"
  if (-not (Test-Path -LiteralPath $stamp)) { return $false }
  try { $current = ([System.IO.File]::ReadAllText($stamp)).Trim() } catch { return $false }
  if ($current -ne $Fingerprint) { return $false }
  foreach ($r in $RequiredPaths) {
    if (-not (Test-Path -LiteralPath $r)) { return $false }
  }
  return $true
}

function Set-VmrBuildStamp {
  param(
    [string]$CacheDir,
    [string]$Name,
    $Fingerprint
  )
  if ([string]::IsNullOrWhiteSpace([string]$Fingerprint)) { return }
  New-Item -ItemType Directory -Path $CacheDir -Force | Out-Null
  [System.IO.File]::WriteAllText((Join-Path $CacheDir "$Name.stamp"), "$Fingerprint`n", [System.Text.Encoding]::ASCII)
}
