# Sync-Trivy mirror staging script (PS 5.1, ASCII-only)
# Downloads the trivy binaries for every supported platform into
# agent/dist/trivy/, so agents can provision themselves from the VMR server
# (air-gapped-safe; no agent ever needs public internet for trivy).
#
# Usage:  powershell -File scripts\sync-trivy.ps1 [-Version 0.75.0]
#         (omit -Version to use the latest GitHub release)
#
# THIS SCRIPT DOES NOT STAGE THE DB, AND MUST NOT BE GIVEN A DB URL.
#   trivy-db.tar.gz was fetched here from
#     github.com/aquasecurity/trivy-db/releases/latest/download/db.tar.gz
#   which is a hard 404: that repo's newest release is v1-end-of-support
#   (2023-02-09) with ZERO assets. Aquasecurity dropped the GitHub-release
#   tarball distribution; the DB is now an OCI artifact whose tag is the
#   engine's compiled-in schema version (mirror.gcr.io/aquasec/trivy-db:2,
#   then ghcr.io/aquasecurity/trivy-db:2, overridable by TRIVY_DB_REPOSITORY),
#   so there is no tarball URL to point this script at.
#   The DB is owned by the WORKER instead: refreshDbSeed() in
#   backend/src/worker/trivy-release.ts runs the staged engine with
#   `image --download-db-only`, checks <cache>/db/trivy.db exists, tars the
#   cache dir and publishes the archive in one rename. Seeding it through the
#   engine is also the only route that yields an archive the engine's own
#   SchemaVersion matches by construction.
#
# Layout produced (served by GET /agent/trivy/manifest|binary|db):
#   agent/dist/trivy/trivy-windows-amd64.exe
#   agent/dist/trivy/trivy-linux-amd64
#   agent/dist/trivy/trivy-linux-arm64
#   agent/dist/trivy/trivy-meta.json   { version, syncedAt }
#   agent/dist/trivy/trivy-db.tar.gz   <-- NOT written here; worker-managed.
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

# 2. Download platform binaries.
  #    KNOWN GAP (measured 2026-10-04): the assets are NOT checksum-verified
  #    here, contrary to what this comment used to claim. There is no
  #    Get-FileHash and no SHA256SUMS fetch anywhere in this file, while the
  #    sibling staging scripts do both (sync-posture.ps1 fetches SHA256SUMS;
  #    sync-packages.ps1 hashes the payload). The WORKER path got checksum +
  #    signature verification in
  #    docs/decisions/2026-09-29-trivy-asset-signature-verification.md; this
  #    operator-run path did not, and the worker never calls this script. So an
  #    operator running this is trusting TLS plus the release asset list.
  $targets = @(
  @{ os = "windows"; asset = "trivy_${Version}_Windows-64bit.zip";  out = "trivy-windows-amd64.exe"; zip = $true },
  @{ os = "linux";   asset = "trivy_${Version}_Linux-64bit.tar.gz"; out = "trivy-linux-amd64";        zip = $false },
  @{ os = "linux";   asset = "trivy_${Version}_Linux-ARM64.tar.gz"; out = "trivy-linux-arm64";        zip = $false }
)
$base = "https://github.com/aquasecurity/trivy/releases/download/v$Version"
$tmp = Join-Path $env:TEMP ("trivy-sync-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Force -Path $tmp | Out-Null

# Flipped ONLY after trivy-meta.json is written, i.e. only once every engine
# and the meta stamp are on disk. The finally reads it to decide whether the
# run completed, so it is initialised outside the try on purpose.
$staged = $false

# Publish one extracted engine into the mirror ATOMICALLY.
#
# The defect this closes: Copy-Item straight to the final published name means
# a killed or timed-out copy leaves a TRUNCATED trivy-windows-amd64.exe under
# a name that looks complete. The server's only floor is
# MIN_USABLE_TRIVY_ENGINE_BYTES (1 MiB) and artifactFacts hashes whatever is on
# disk, so a 90 MB partial of a 176 MB engine is handed to the agent with a
# sha256 computed over those same partial bytes: the download matches its own
# pin, the agent reports its scanner ready, and the host scans with no scanner.
# That is precisely the capability-reported-as-healthy lie that
# MIN_USABLE_TRIVY_ENGINE_BYTES exists to prevent, and a 1 MiB floor cannot
# catch a 90 MB partial.
#
# So: copy to a sibling .tmp in the SAME directory (same volume, so the
# publish is a rename), verify the byte count, then Move-Item over the final
# name. A failure at any point leaves the previous COMPLETE engine in place,
# and the .tmp is the exact shape the finally-block reap already collects.
function Publish-Engine([string]$Source, [string]$Name) {
  $final = Join-Path $dest $Name
  $part = "$final.tmp"
  $want = (Get-Item -LiteralPath $Source).Length
  if ($want -le 0) { throw "refusing to publish an empty $Name from $Source" }
  Copy-Item -LiteralPath $Source -Destination $part -Force
  # Same-volume copy: the length must match exactly. A mismatch is a partial
  # write, and it is caught HERE while the previous complete engine is still
  # published, rather than by an agent three weeks later.
  $got = (Get-Item -LiteralPath $part).Length
  if ($got -ne $want) { throw "partial copy of $Name : staged $got bytes, expected $want" }
  Move-Item -LiteralPath $part -Destination $final -Force
}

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
      Publish-Engine $exe $t.out
    } else {
      tar -xzf $archive -C $tmp
      $bin = Join-Path $tmp "trivy"
      if (-not (Test-Path $bin)) { throw "trivy binary not found in $($t.asset)" }
      Publish-Engine $bin $t.out
      Remove-Item $bin -Force
    }
    Write-Host "  staged $($t.out)"
  }

  # 3. Meta (version stamp read by the server manifest + release watcher).
  #    LAST, and only reached when every engine above staged cleanly. A run
  #    killed part-way through must leave trivy-meta.json reporting the last
  #    COMPLETE sync, never a version this run did not finish installing.
  #
  #    Written to a sibling .tmp and MOVED, because WriteAllText truncates its
  #    target before writing: a kill in that window used to leave a 0-byte
  #    trivy-meta.json, and trivyMeta() reads that as {} so the manifest
  #    advertised version: null. The invariant above was not enforceable with
  #    an in-place write.
  $meta = @{ version = $Version; syncedAt = (Get-Date).ToUniversalTime().ToString("o") } | ConvertTo-Json
  $metaTmp = Join-Path $dest "trivy-meta.json.tmp"
  [System.IO.File]::WriteAllText($metaTmp, $meta)
  Move-Item $metaTmp (Join-Path $dest "trivy-meta.json") -Force
  $staged = $true
  Write-Host "Done. Mirror contents:"
  Get-ChildItem $dest -Force | ForEach-Object { Write-Host ("  {0}  {1:N0} bytes" -f $_.Name, $_.Length) }
  Write-Host ""
  Write-Host "Agents now provision trivy from this server: /api/v1/agent/trivy/manifest"
} finally {
  Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
  # Reap abandoned partial downloads in the mirror.
  #
  # PROVENANCE, stated because it was previously asserted wrongly: this script
  # does NOT produce these. Its downloads land in $env:TEMP\trivy-sync-<hex>
  # and only ever reach $dest under their FINAL name, and the worker's staging
  # is a `.staging-db` DIRECTORY, which *.tmp does not match. The 50.5 MB
  # .trivy-windows-amd64.exe.zip.tmp found here on 2026-10-04 is therefore
  # debris of unknown origin (a hand-run or out-of-band download), not this
  # script's. It is reaped because it is a half-written 50 MB archive squatting
  # in the directory an operator reads to decide what is installed.
  #
  # It is also the shape this script now uses ITSELF for the meta write above,
  # so the next killed run's debris is covered by the same sweep.
  if (-not $staged) {
    # Say the run failed whether or not there was debris to remove. The
    # operator reads this line, not the exception the finally is running under.
    Write-Host "FAILED before the meta write - trivy-meta.json still reports the last complete sync."
    # -Force for hidden files (a leading dot is NOT special on NTFS, but
    # `attrib +h` is, and -Filter hides those without it). Files only: a
    # DIRECTORY named *.tmp cannot be removed by a non-recursive Remove-Item,
    # so matching one would print a removal that never happened.
    $orphans = @(Get-ChildItem $dest -Filter "*.tmp" -Force -File -ErrorAction SilentlyContinue)
    foreach ($o in $orphans) {
      Remove-Item $o.FullName -Force -ErrorAction SilentlyContinue
      # -ErrorAction SilentlyContinue on the Remove above makes a LOCKED file
      # fail in silence and still print "reaped". Confirm against the
      # filesystem instead of reporting an intention as an outcome.
      if (Test-Path -LiteralPath $o.FullName) {
        Write-Host ("  LOCKED, not reaped: {0} ({1:N0} bytes) - close whatever holds it" -f $o.Name, $o.Length)
      } else {
        Write-Host ("  reaped abandoned partial download {0} ({1:N0} bytes)" -f $o.Name, $o.Length)
      }
    }
  }
}
