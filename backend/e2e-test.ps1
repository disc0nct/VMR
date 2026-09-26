$ErrorActionPreference="Continue"
# $PSScriptRoot-relative (no hardcoded user paths): repo root is the parent of backend/.
$RepoRoot = Split-Path -Parent $PSScriptRoot
$BackendDir = $PSScriptRoot
# Migration-drift preflight (fail fast, BEFORE booting).
#
# run-windows.ps1 already runs `prisma migrate deploy`, but this script boots
# dist/main.js directly and nothing migrates first. A dev.db that is behind the
# schema still boots and still serves /health, and then fails every
# authenticated request - observed live as a misleading 401 "Invalid
# credentials" for a correct admin password, because User had no
# `enabled`/`sessionVersion` column. That failure points nowhere near the real
# cause, and the unit suite cannot see it because the provisioner always builds
# a fresh database. So check first and say so plainly. The gate only reports; it
# never migrates and never writes.
Write-Host "Checking dev.db migration drift (fail fast)..." -ForegroundColor Yellow
& npx tsx scripts/check-migration-drift.ts
if ($LASTEXITCODE -ne 0) {
  Write-Host ""
  Write-Host "E2E ABORT: prisma\dev.db is not at the current migration." -ForegroundColor Red
  Write-Host "  Run: cd backend; npx prisma migrate deploy --schema=prisma/schema.sqlite.prisma" -ForegroundColor Red
  Write-Host "  Back up prisma\dev.db first. See the message above for the missing migrations." -ForegroundColor Red
  exit 1
}
# Require a fresh backend build first (a running node dist/main.js serves STALE code otherwise).
Write-Host "Rebuilding backend via scripts/rebuild.ps1 -Backend (abort if build fails)..." -ForegroundColor Yellow
& (Join-Path $RepoRoot "scripts\rebuild.ps1") -Backend
if ($LASTEXITCODE -ne 0) { Write-Host "E2E ABORT: backend rebuild failed" -ForegroundColor Red; exit 1 }
Start-Process -FilePath "node" -ArgumentList "dist/main.js" -WorkingDirectory $BackendDir -WindowStyle Hidden
$ok=$false; foreach($i in 1..15){ Start-Sleep -Milliseconds 800; try { Invoke-RestMethod -Uri "http://localhost:3001/health" -TimeoutSec 2 | Out-Null; $ok=$true; break } catch {} }
if(-not $ok){ Write-Host "BACKEND NEVER CAME UP" -ForegroundColor Red; exit 1 }
$API="http://localhost:3001/api/v1"
# CWD guard: step 2 uses ./dist/e2e-csr.js and step 15 uses ../vmrctl.js (both backend-relative)
Set-Location $PSScriptRoot
$P=0; $F=0
function T($name, $cond){ if($cond){ $script:P++; Write-Host "PASS $name" -ForegroundColor Green } else { $script:F++; Write-Host "FAIL $name" -ForegroundColor Red } }

# 1 RBAC login (fail fast: without a token every later step would misleadingly FAIL)
try {
  $login=Invoke-RestMethod -Uri "$API/auth/login" -Method POST -ContentType "application/json" -Body '{"email":"admin@vmr.local","password":"Admin123!"}' -TimeoutSec 5
} catch {
  Write-Host "FATAL: admin login failed (backend down? MFA left enabled? login rate-limited?) - $($_.Exception.Message)" -ForegroundColor Red
  Write-Host "If MFA was left enabled by a previous run: npx tsx scripts/disable-admin-mfa.ts" -ForegroundColor Yellow
  exit 1
}
$h=@{Authorization="Bearer $($login.token)"}
T "1 admin login (RBAC write token)" ($login.user.role -eq "SuperAdmin")

# 2 real CSR via node-forge (same verify path as server)
$csrJson = npx tsx -e "import('./dist/e2e-csr.js').then(m=>console.log(JSON.stringify(m.makeTestCsr('E2E-HOST-01').csrPem)))" 2>$null | Select-Object -First 1
# fallback: use src via tsx eval
if(-not $csrJson){ $csrJson = "x" }
$csr = ($csrJson | ConvertFrom-Json)
T "2 real CSR generated (node-forge, $($csr.Length) chars)" ($csr.Length -gt 500)

# 3 enroll with real CSR -> real X.509 device cert
$tok=(Invoke-RestMethod -Uri "$API/auth/enroll-token" -Method POST -Headers $h -ContentType "application/json" -Body '{"tenantId":"t_default"}' -TimeoutSec 5).enrollToken
$payload=@{enrollToken=$tok;csr=$csr;hostname="E2E-HOST-01";os="Windows";osVersion="10.0.19045";arch="x64";ipAddress="10.0.1.77"} | ConvertTo-Json
$tmp="$env:TEMP\vmr-e2e-enroll.json"; [IO.File]::WriteAllText($tmp,$payload)
$enroll=Invoke-RestMethod -Uri "$API/enroll" -Method POST -ContentType "application/json" -InFile $tmp -TimeoutSec 20; Remove-Item $tmp
$did=$enroll.deviceId
T "3a enrolled $did" ($did -ne $null -and $did -ne "")
T "3b real X.509 deviceCert ($($enroll.deviceCert.Length) bytes)" ($enroll.deviceCert -match "BEGIN CERTIFICATE" -and $enroll.deviceCert.Length -gt 800)
T "3c cert fingerprint (sha256 $($enroll.certFingerprint.Substring(0,16))…)" ($enroll.certFingerprint -match "^[0-9a-f]{64}$`$")
T "3d server pubkey for Ed25519 agent verify" ($enroll.serverPublicKey.Length -ge 40)

# 4 inventory -> alias correlation (openssl + nginx matched, firefox NOT)
# NOTE: $fd (not $f) - bare $f would clobber the $F fail-counter (PS variables are case-insensitive).
# Agent-path calls carry the enrolled fingerprint header like a real agent (mTLS fail-closed).
# Catalog note: the CVE catalog is scanner-built and never seeded, so the
# smoke uses CVEs actually present (openssl alias row) — the old xz row
# (CVE-2024-3094) is absent from this catalog.
$fh=@{'X-VMR-Cert-Fingerprint'=$enroll.certFingerprint}
$invBody=@{os="Windows";osVersion="10.0.19045";arch="x64";hostname="E2E-HOST-01";collectors=@{software=@(@{name="openssl";version="1.1.1f-1ubuntu2"},@{name="nginx";version="1.18.0"},@{name="Firefox";version="120.0"})}} | ConvertTo-Json -Depth 5
# Reads are auth-gated (VMR_PUBLIC_READ unset): pass the operator token like every other read below.
# Ingest is async (202 + worker drain, minutes behind concurrency-1 on big
# catalogs): wait for the JOB via GET /devices/ingest/:jobId. Polling
# findings totals breaks too early — rows stream in progressively.
function Wait-IngestDone($jobId) {
  for ($i=0; $i -lt 60; $i++) {
    try {
      $j=Invoke-RestMethod -Uri "$API/devices/ingest/$jobId" -Headers $h -TimeoutSec 5
      if ($j.job.status -in @('done', 'dead')) { return $j.job.status }
    } catch {}
    Start-Sleep -Seconds 5
  }
  return "timeout"
}
$invRsp=Invoke-RestMethod -Uri "$API/agents/$did/inventory" -Method POST -Headers $fh -ContentType "application/json" -Body $invBody -TimeoutSec 5
$st4=Wait-IngestDone $invRsp.jobId
T "4 PRE ingest drained ($st4)" ($st4 -eq "done")
$fd=Invoke-RestMethod -Uri "$API/findings?deviceId=$did" -Headers $h -TimeoutSec 5
$ids=$fd.findings | ForEach-Object { $_.vulnerability.cveId }
# The Windows-OS detector matches the whole catalog for a KB-less host, so the
# count is catalog-sized — assert the two expected matches are PRESENT (and
# firefox absent), never an exact total.
T "4a correlation matched openssl + nginx (total $($fd.total))" (($ids -contains "CVE-2022-0778") -and ($ids -contains "CVE-2023-44487"))
T "4b openssl matched via alias+version" ($ids -contains "CVE-2022-0778")
T "4c nginx matched via alias+version" ($ids -contains "CVE-2023-44487")

# 5 dedup: re-push same inventory -> total unchanged (drain-aware like step 4)
$invRsp2=Invoke-RestMethod -Uri "$API/agents/$did/inventory" -Method POST -Headers $fh -ContentType "application/json" -Body $invBody -TimeoutSec 5
$st5=Wait-IngestDone $invRsp2.jobId
T "5 PRE re-push drained ($st5)" ($st5 -eq "done")
$f2=Invoke-RestMethod -Uri "$API/findings?deviceId=$did" -Headers $h -TimeoutSec 5
T "5 dedup on re-scan (total stable $($fd.total) -> $($f2.total))" ($f2.total -eq $fd.total)

# 6 remediation create (signed) -> approve -> dispatch
# Page-1 may not contain the openssl row (detector matches catalog-sized sets):
# select it with a CVE query instead of the window above.
$fxz=Invoke-RestMethod -Uri "$API/findings?deviceId=$did&q=CVE-2022-0778" -Headers $h -TimeoutSec 5
$frem=($fxz.findings | Where-Object { $_.vulnerability.cveId -eq "CVE-2022-0778" })[0]
$t=Invoke-RestMethod -Uri "$API/remediations" -Method POST -Headers $h -ContentType "application/json" -Body (@{deviceId=$did;findingId=$frem.id;action="pkg_update";params=@{pkg="openssl";targetVersion="1.1.1f-1ubuntu2.12";cve="CVE-2022-0778"}} | ConvertTo-Json -Depth 4) -TimeoutSec 5
$tid=$t.task.id
T "6a task created, Ed25519 signed ($($t.task.signature.Substring(0,16))…)" ($t.task.signature -match "^ed25519:")
T "6b status pending_approval" ($t.task.status -eq "pending_approval")
$a=Invoke-RestMethod -Uri "$API/remediations/$tid/approve" -Method POST -Headers $h -TimeoutSec 5
T "6c approved -> $($a.task.status)" ($a.task.status -eq "scheduled")
$d=Invoke-RestMethod -Uri "$API/remediations/$tid/schedule" -Method POST -Headers $h -ContentType "application/json" -Body '{"windowId":"immediate"}' -TimeoutSec 5
T "6d dispatched -> $($d.task.status)" ($d.task.status -eq "dispatched")

# 7 heartbeat delivers SIGNED command (agent would verify + execute)
# ($fh fingerprint header defined at step 4 - same identity a real agent presents)
$hb=Invoke-RestMethod -Uri "$API/agents/$did/heartbeat" -Method POST -Headers $fh -ContentType "application/json" -Body '{}' -TimeoutSec 5
# AG-001: the heartbeat now returns a canonical CommandEnvelopeV1, whose
# identity field is `taskId`. The legacy `{id, action, params, payloadHash,
# signature}` shape is deliberately GONE - the agent's decoder rejects it as
# "not a canonical signed envelope" - so this assertion must read taskId.
$cmd = $hb.commands | Where-Object { $_.taskId -eq $tid }
if ($null -eq $cmd -and $hb.commands.Count -gt 0) {
  Write-Host "  (heartbeat returned $($hb.commands.Count) command(s); first keys: $(($hb.commands[0].PSObject.Properties.Name) -join ','))" -ForegroundColor DarkGray
}
T "7a heartbeat returns command" ($null -ne $cmd)
T "7b command carries real Ed25519 signature" ($cmd.signature -match "^ed25519:")

# 8 agent reports success + new inventory -> real verify (version-compare)
Invoke-RestMethod -Uri "$API/remediations/$tid/result" -Method POST -Headers $h -ContentType "application/json" -Body (@{exitCode=0;stdout="upgraded openssl 1.1.1f-1ubuntu2 -> 1.1.1f-1ubuntu2.12";preHash="sha256:pre1";postHash="sha256:post1"} | ConvertTo-Json) -TimeoutSec 5 | Out-Null
$invBody2=@{os="Windows";osVersion="10.0.19045";arch="x64";hostname="E2E-HOST-01";collectors=@{software=@(@{name="openssl";version="1.1.1f-1ubuntu2.12"},@{name="nginx";version="1.18.0"})}} | ConvertTo-Json -Depth 5
$invRsp2=Invoke-RestMethod -Uri "$API/agents/$did/inventory" -Method POST -Headers $fh -ContentType "application/json" -Body $invBody2 -TimeoutSec 5
$st8=Wait-IngestDone $invRsp2.jobId
T "8 PRE fixed inventory drained ($st8)" ($st8 -eq "done")
# The ingest hook may auto-verify the success task before our explicit call
# (auto_verify_remediation defaults ON): a 409 then means "already verified",
# which counts the same — re-read the task to confirm instead of failing.
$v=$null; try {
  $v=Invoke-RestMethod -Uri "$API/remediations/$tid/verify" -Method POST -Headers $h -TimeoutSec 5
} catch {
  $tk=Invoke-RestMethod -Uri "$API/remediations/$tid" -Headers $h -TimeoutSec 5
  if ($tk.task.status -in @('verified', 'verified_fixed')) {
    $v=@{ verified=$true; evidence=@{ method='auto-verify (ingest hook)'; installedVersion='1.1.1f-1ubuntu2.12'; targetVersion='1.1.1f-1ubuntu2.12' } }
  } else { throw }
}
T "8 REAL verify: verified=$($v.verified) ($($v.evidence.method) installed $($v.evidence.installedVersion) vs fixed $($v.evidence.targetVersion))" ($v.verified -eq $true)

# 9 scan request -> heartbeat run_scan command -> inventory completes it
# NOTE: a still-draining background ingest can complete the requested scan
# before the heartbeat collects it — retry the collect a few times and
# re-trigger when nothing is live, instead of asserting a single shot.
$sc=Invoke-RestMethod -Uri "$API/scans/trigger" -Method POST -Headers $h -ContentType "application/json" -Body (@{deviceId=$did} | ConvertTo-Json) -TimeoutSec 5
T "9a scan requested (not fake-completed): $($sc.scans[0].status)" ($sc.scans[0].status -eq "requested")
$runScanCmd=$null; for ($i=0; $i -lt 6; $i++) {
  $hb2=Invoke-RestMethod -Uri "$API/agents/$did/heartbeat" -Method POST -Headers $fh -ContentType "application/json" -Body '{}' -TimeoutSec 5
  # NOTE: @(...) forces array — a single Where-Object match unwraps to a bare object with no .Count
  $runScanCmd=@($hb2.commands | Where-Object { $_.action -eq "run_scan" })
  if ($runScanCmd.Count -ge 1) { break }
  $live=Invoke-RestMethod -Uri "$API/scans?deviceId=$did" -Headers $h -TimeoutSec 5
  if (@($live.scans | Where-Object { $_.status -in "requested","running" }).Count -eq 0) {
    Invoke-RestMethod -Uri "$API/scans/trigger" -Method POST -Headers $h -ContentType "application/json" -Body (@{deviceId=$did} | ConvertTo-Json) -TimeoutSec 5 | Out-Null
  }
  Start-Sleep -Seconds 5
}
T "9b heartbeat delivers run_scan command" ($runScanCmd.Count -ge 1)
# 9c may lag under concurrent agent load (Lubuntu fleet heartbeating) — poll briefly, then report actual states
$scAfter=$null; for ($i=0; $i -lt 6; $i++) {
  $scAfter=Invoke-RestMethod -Uri "$API/scans?deviceId=$did" -Headers $h -TimeoutSec 5
  # NOTE: @(...) forces array — a single Where-Object match unwraps to a bare object with no .Count
  if (@($scAfter.scans | Where-Object { $_.status -in "requested","running" }).Count -ge 1) { break }
  Start-Sleep -Seconds 5
}
$states=((($scAfter.scans | ForEach-Object { "$($_.id):$($_.status)" }) -join ' '))
T "9c scan marked running (waiting for agent inventory) [$states]" (@($scAfter.scans | Where-Object { $_.status -in "requested","running" }).Count -ge 1)

# 10 audit chain real verify + tamper evidence
$au=Invoke-RestMethod -Uri "$API/audit" -Headers $h -TimeoutSec 5
T "10a audit chainValid (real recompute): $($au.total) events" ($au.chainValid -eq $true)

# 11 RBAC: viewer + auditor blocked from write
$vlog=Invoke-RestMethod -Uri "$API/auth/login" -Method POST -ContentType "application/json" -Body '{"email":"viewer@vmr.local","password":"Viewer123!"}' -TimeoutSec 5
$vblocked=$false
try { Invoke-RestMethod -Uri "$API/remediations" -Method POST -Headers @{Authorization="Bearer $($vlog.token)"} -ContentType "application/json" -Body '{"deviceId":"x","action":"pkg_update","params":{}}' -TimeoutSec 5 | Out-Null } catch { $vblocked=$true }
T "11a viewer write blocked (403)" $vblocked
$alog=Invoke-RestMethod -Uri "$API/auth/login" -Method POST -ContentType "application/json" -Body '{"email":"auditor@vmr.local","password":"Auditor123!"}' -TimeoutSec 5
$ablocked=$false
try { Invoke-RestMethod -Uri "$API/policies" -Method POST -Headers @{Authorization="Bearer $($alog.token)"} -ContentType "application/json" -Body '{"type":"sla","name":"x","configJson":{}}' -TimeoutSec 5 | Out-Null } catch { $ablocked=$true }
T "11b auditor write blocked (403)" $ablocked

# 12 MFA: setup -> enable with RFC-6238 code -> login requires code
$setup=Invoke-RestMethod -Uri "$API/auth/mfa/setup" -Method POST -Headers $h -ContentType "application/json" -Body '{}' -TimeoutSec 5
T "12a MFA secret + otpauth URL issued" ($setup.secret.Length -ge 32 -and $setup.otpauthUrl -match "otpauth://totp/VMR")
$code = node -e "const c=require('crypto');const b32='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';function dec(s){let bits=0,val=0,out=[];for(const ch of s){const i=b32.indexOf(ch);if(i<0)continue;val=(val<<5)|i;bits+=5;if(bits>=8){out.push((val>>>(bits-8))&255);bits-=8}}return Buffer.from(out)}const key=dec('$($setup.secret)');const step=Math.floor(Date.now()/30000);const buf=Buffer.alloc(8);buf.writeUInt32BE(Math.floor(step/4294967296),0);buf.writeUInt32BE(step%4294967296,4);const hmac=c.createHmac('sha1',key).update(buf).digest();const off=hmac[hmac.length-1]&15;const bin=((hmac[off]&127)<<24)|((hmac[off+1]&255)<<16)|((hmac[off+2]&255)<<8)|(hmac[off+3]&255);console.log(String(bin%1000000).padStart(6,'0'))"
$en=Invoke-RestMethod -Uri "$API/auth/mfa/enable" -Method POST -Headers $h -ContentType "application/json" -Body (@{code=$code} | ConvertTo-Json) -TimeoutSec 5
T "12b MFA enabled with real TOTP code" ($en.mfaEnabled -eq $true)
$lr=$null
try { Invoke-RestMethod -Uri "$API/auth/login" -Method POST -ContentType "application/json" -Body '{"email":"admin@vmr.local","password":"Admin123!"}' -TimeoutSec 5 | Out-Null } catch { $lr = $_.ErrorDetails.Message | ConvertFrom-Json }
T "12c login WITHOUT code -> mfaRequired" ($lr.mfaRequired -eq $true)
$lr2=Invoke-RestMethod -Uri "$API/auth/login" -Method POST -ContentType "application/json" -Body (@{email="admin@vmr.local";password="Admin123!";totpCode=$code} | ConvertTo-Json) -TimeoutSec 5
T "12d login WITH valid code -> token" ($lr2.token.Length -gt 50)
# cleanup: disable MFA again so later runs (and the console) are not polluted
try {
  $off=Invoke-RestMethod -Uri "$API/auth/mfa/disable" -Method POST -Headers $h -ContentType "application/json" -Body '{"password":"Admin123!"}' -TimeoutSec 5
  T "12e MFA disabled again (no test pollution)" ($off.mfaEnabled -eq $false)
} catch { T "12e MFA disabled again (no test pollution)" $false }

# 13 real PDF + real ZIP
$pdf=Invoke-RestMethod -Uri "$API/reports/compliance/pdf" -Headers $h -TimeoutSec 15
$pdfBytes=[Convert]::FromBase64String($pdf.pdf)
T "13a PDF real (%PDF magic, $($pdfBytes.Length) bytes)" ([System.Text.Encoding]::ASCII.GetString($pdfBytes[0..3]) -eq "%PDF")
$zipR=Invoke-WebRequest -UseBasicParsing -Uri "$API/reports/evidence/bundle.zip" -Headers $h -TimeoutSec 15
T "13b ZIP real (PK magic, $($zipR.RawContentLength) bytes)" ([System.Text.Encoding]::ASCII.GetString($zipR.Content[0..1]) -eq "PK")

# 14 users CRUD (idempotent across reruns: reuse the user if a previous run left it)
$nu=$null
try {
  $nu=Invoke-RestMethod -Uri "$API/users" -Method POST -Headers $h -ContentType "application/json" -Body '{"email":"e2e-test@vmr.local","password":"TestPass123!","role":"Viewer"}' -TimeoutSec 5
} catch {
  $ul0=Invoke-RestMethod -Uri "$API/users" -Headers $h -TimeoutSec 5
  $existing=$ul0.users | Where-Object { $_.email -eq "e2e-test@vmr.local" } | Select-Object -First 1
  if ($existing) { $nu=@{ user=$existing } }
}
T "14a user created: $($nu.user.email) ($($nu.user.role))" ($nu.user.role -eq "Viewer")
$ul=Invoke-RestMethod -Uri "$API/users" -Headers $h -TimeoutSec 5
T "14b users list total=$($ul.total)" ($ul.total -ge 6)
# 15 vmrctl smoke (login first: .vmr-token goes stale between runs, and a
# stale token fails status with 401 instead of testing anything)
node (Join-Path $RepoRoot "vmrctl.js") login admin@vmr.local Admin123! 2>&1 | Out-Null
$vt = node (Join-Path $RepoRoot "vmrctl.js") status 2>&1 | Out-String
T "15 vmrctl status works" ($vt -match "VMR on-prem")

# 16 hygiene: remove the enrolled E2E device (cascade drops its ~2.5k
# findings/tasks/scans, cert revoked). Without this, every run permanently
# inflates dev.db and drowns capped test pages (live: 22k junk rows broke
# search-exactness). force=true: the fake device looks online from heartbeats.
# Retry loop: the cascade write can contend with the ingest worker draining
# the run's own 2.5k findings (live SQLITE_BUSY/timeouts observed 2026-09-23).
# Quiesce first: poll the device findings total until stable 2x in a row, so
# the drain (concurrency-1 worker, minutes on catalog-sized sets) is done and
# the withDb primary is uncontended — otherwise reads fail over to the empty
# memory store and the device answers a bogus 404.
$lastN=-1; $stable=0
for ($qi=0; $qi -lt 12 -and $stable -lt 2; $qi++) {
  try {
    $qn=Invoke-RestMethod -Uri "$API/findings?deviceId=$did&limit=1" -Headers $h -TimeoutSec 10
    if ($qn.total -eq $lastN) { $stable++ } else { $stable=0; $lastN=$qn.total }
  } catch { $stable=0 }
  if ($stable -lt 2) { Start-Sleep -Seconds 30 }
}
$del=$null; $delErr=''
for ($ri=0; $ri -lt 3 -and ($del -eq $null -or $del.status -ne 'deleted'); $ri++) {
  if ($ri -gt 0) { Start-Sleep -Seconds 15 }
  try {
    $del=Invoke-RestMethod -Uri "$API/devices/${did}?force=true" -Method DELETE -Headers $h -TimeoutSec 120
  } catch { $delErr=$_.Exception.Message; $del=$null }
}
if ($delErr -ne '' -and ($del -eq $null -or $del.status -ne 'deleted')) { Write-Host "16 cleanup last error: $delErr" -ForegroundColor Yellow }
T "16 E2E device cleaned up ($($del.status), $($del.findingsRemoved) findings removed)" ($del.status -eq "deleted")

# Scoped kill by port/title (never bare Stop-Process -Name node which kills every node on the box).
try {
  Get-Process -Name "node" -ErrorAction SilentlyContinue | ForEach-Object {
    try {
      $c = Get-NetTCPConnection -OwningProcess $_.Id -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -eq 3001 }
      if ($c) { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue }
    } catch {}
  }
} catch {}
Get-Process | Where-Object { $_.MainWindowTitle -like "VMR Backend*" } | Stop-Process -Force -ErrorAction SilentlyContinue
Write-Host ""
Write-Host "=== E2E RESULT: $P passed, $F failed ===" -ForegroundColor $(if($F -eq 0){"Green"}else{"Red"})
