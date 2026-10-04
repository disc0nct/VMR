# Static + behavioral contract check for run-windows.ps1.
#
# Loads ONLY the launcher's configuration prelude (everything above the
# "# Resolve the boot mode" marker) so the REAL production-gate functions can be
# exercised without installing, building, or launching anything. No service,
# process, or live data file is touched; all fixtures live in a temp dir.
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$script = Join-Path $repo 'run-windows.ps1'
$text = [System.IO.File]::ReadAllText($script)
$Failed = $false

function Assert-Match($label, $pattern) {
  if ($text -match $pattern) { Write-Output "  PASS  $label" }
  else { Write-Output "  FAIL  $label"; $script:Failed = $true }
}

# --- Structural contract -----------------------------------------------------
Write-Output '== static structure =='
Assert-Match 'declares a -Production switch'              'param\(\s*\[switch\]\$Production\s*\)'
Assert-Match 'exits non-zero when the gate fails'        'REFUSING TO START[\s\S]*?exit 1'
Assert-Match 'requires an absolute https origin'         "Scheme -ne 'https'"
Assert-Match 'requires a bare origin (no path/query)'    'must be a bare origin'
Assert-Match 'rejects shipped default secrets'           'ForbiddenProductionSecrets -contains \$value'
Assert-Match 'rejects unfilled change_me placeholders'   "change\[_-\]\?me"
Assert-Match 'requires TLS files to exist'               'Test-Path -LiteralPath \$value'
Assert-Match 'requires CA + command key material'        'commands\.ed25519\.json'
Assert-Match 'dev mode warns it is not a boundary'       'DEVELOPMENT MODE - NOT A PRODUCTION SECURITY BOUNDARY'
Assert-Match 'dev mode pins a deterministic origin'      'http://localhost:3001'
Assert-Match 'production sets NODE_ENV=production'       'env:NODE_ENV = "production"'
Assert-Match 'gate runs before install/build/launch'     '(?s)# Resolve the boot mode.*?exit 1.*?npm install'
# The console's API base is BAKED at build time, and it decides two things that
# must agree: the base every fetch() uses (frontend/components/api.ts) and the
# console's own connect-src (frontend/next.config.js apiOrigin()). The launcher
# serves the console on :3000 and the API on :3001 - different origins - so with
# this unset the served policy is `connect-src 'self'`, the browser blocks every
# API call, and login reports "Network error - is the backend running on :3001?"
# against a backend that is up and answering 200. The readiness check cannot see
# it, because it probes the backend directly and never asks the browser.
#
# Two assertions, not one: the pin must EXIST, and it must land BEFORE
# `next build` reads it. An order assertion is the only kind that catches the pin
# drifting below the build, which is the same shape as the gate-order assertion
# above.
Assert-Match 'pins the console API base'                  "Env:NEXT_PUBLIC_API_URL"
Assert-Match 'pins the console API base BEFORE the build' '(?s)Env:NEXT_PUBLIC_API_URL.*?npm run build'

# The development branch must never claim production. Extract the else block and
# prove it does not set NODE_ENV, so the default launcher can never be mistaken
# for a production security boundary.
$elseStart = $text.IndexOf('} else {', $text.IndexOf('if ($Production) {'))
$elseBodyStart = $elseStart + 8   # '}' + ' else ' + '{'
$elseDepth = 0; $elseEnd = -1
for ($i = $elseBodyStart; $i -lt $text.Length; $i++) {
  if ($text[$i] -eq '{') { $elseDepth++ }
  elseif ($text[$i] -eq '}') { if ($elseDepth -eq 0) { $elseEnd = $i; break } else { $elseDepth-- } }
}
if ($elseEnd -gt 0) {
  $elseBlock = $text.Substring($elseBodyStart, $elseEnd - $elseBodyStart)
  # Match a real assignment, not the explanatory comment that says NODE_ENV is
  # deliberately NOT production.
  if ($elseBlock -match '\$env:NODE_ENV\s*=' -or $elseBlock -match '(?m)^\s*NODE_ENV\s*=') {
    Write-Output '  FAIL  dev branch never assigns NODE_ENV=production'; $Failed = $true
  } else { Write-Output '  PASS  dev branch never assigns NODE_ENV=production' }
  if ($elseBlock -match 'Refusing to boot|exit 1') { Write-Output '  FAIL  dev branch does not hard-fail like production'; $Failed = $true }
  else { Write-Output '  PASS  dev branch does not hard-fail like production' }
  $script:DevBlock = $elseBlock
} else { Write-Output '  FAIL  could not locate the development else block'; $Failed = $true }

# PowerShell 5.1 compatibility: no PS7-only operators anywhere in the script.
if ($text -match '\?\?|\|\|=') { Write-Output '  FAIL  no PS7-only operators (found ?? or ||=)'; $Failed = $true }
else { Write-Output '  PASS  no PS7-only operators' }

# --- Load the real gate functions -------------------------------------------
$marker = '# Resolve the boot mode BEFORE anything expensive happens'
$idx = $text.IndexOf($marker)
if ($idx -lt 0) { Write-Output 'CONTRACT_FAIL: boot-mode marker not found'; exit 1 }
$prelude = $text.Substring(0, $idx)
# param() is illegal inside [scriptblock]::Create, and $PSScriptRoot is empty
# there, so the launcher's own plumbing (cd to the repo, seed $DotEnv from
# backend/.env) is stripped. The gate functions themselves are loaded verbatim.
$prelude = [regex]::Replace($prelude, '(?s)\A.*?param\(\s*\[switch\]\$Production\s*\)', '')
$prelude = [regex]::Replace($prelude, '(?m)^\s*Set-Location \$PSScriptRoot\s*$', '')
$prelude = [regex]::Replace($prelude, '(?m)^\s*\$VmrRoot = \$PSScriptRoot\s*$', '')
$prelude = [regex]::Replace($prelude, '(?m)^\s*\$DotEnv = Read-DotEnv .*$', '')
# The shared settings lib is dot-sourced BY PATH, which is empty in a bare
# scriptblock - the same reason as the three lines above. It is loaded from the REAL
# file just below, so the gate functions are exercised against the shipped
# Get-VmrSetting rather than a paraphrase of it.
$prelude = [regex]::Replace($prelude, '(?m)^\s*\. \(Join-Path \$PSScriptRoot .*$', '')
. ([scriptblock]::Create($prelude))
# Stand in for the launcher's own repo-root/bootstrap bindings.
$VmrRoot = $repo
$DotEnv = @{}
. (Join-Path $repo 'scripts\lib\vmr-console-env.ps1')

# --- Behavioral contract -----------------------------------------------------
$ManagedKeys = @('VMR_PUBLIC_URL','SERVER_URL','JWT_SECRET','ENROLL_TOKEN_SECRET','TLS_CERT_PATH','TLS_KEY_PATH','VMR_CA_DIR','NODE_ENV')
$EnvFile = $null
$Scratch = Join-Path ([System.IO.Path]::GetTempPath()) ("vmr-contract-" + [guid]::NewGuid().ToString("N").Substring(0,8))

function Reset-Env {
  foreach ($k in $ManagedKeys) { [Environment]::SetEnvironmentVariable($k, $null) }
  if (Test-Path $Scratch) { Remove-Item $Scratch -Recurse -Force }
  New-Item -ItemType Directory -Path $Scratch -Force | Out-Null
  $script:EnvFile = Join-Path $Scratch '.env'
  [System.IO.File]::WriteAllText($script:EnvFile, '')
  $script:DotEnv = Read-DotEnv $script:EnvFile
}
function Set-Setting([string]$key, [string]$value) {
  [System.IO.File]::AppendAllText($script:EnvFile, "$key=$value`n")
  $script:DotEnv = Read-DotEnv $script:EnvFile
}
function Make-Tls([switch]$MissingKeyFile) {
  $d = Join-Path $Scratch 'tls'
  New-Item -ItemType Directory -Path $d -Force | Out-Null
  $keyPath = Join-Path $d 'vmr.key'
  [System.IO.File]::WriteAllText($keyPath, 'KEY')
  [System.IO.File]::WriteAllText((Join-Path $d 'vmr.crt'), 'CERT')
  if ($MissingKeyFile) { $keyPath = Join-Path $d 'does-not-exist.key' }
  return @{ TLS_KEY_PATH = $keyPath; TLS_CERT_PATH = (Join-Path $d 'vmr.crt') }
}
function Make-Pki {
  $d = Join-Path $Scratch 'pki'
  New-Item -ItemType Directory -Path $d -Force | Out-Null
  foreach ($f in @('ca.crt','ca.key','commands.ed25519.json')) { [System.IO.File]::WriteAllText((Join-Path $d $f), 'x') }
  return $d
}
function Set-ValidSecrets {
  Set-Setting 'JWT_SECRET' 'a-perfectly-fine-random-secret-value'
  Set-Setting 'ENROLL_TOKEN_SECRET' 'another-fine-random-secret-value!!'
}
function Set-ValidTls { $t = Make-Tls; Set-Setting 'TLS_KEY_PATH' $t.TLS_KEY_PATH; Set-Setting 'TLS_CERT_PATH' $t.TLS_CERT_PATH }

function Expect-Block($label, [string[]]$MustMention) {
  $p = @(Get-ProductionProblems)
  if ($p.Count -eq 0) { Write-Output "  FAIL  $label (expected a refusal, got none)"; $script:Failed = $true; return }
  $joined = $p -join ' | '
  $miss = @($MustMention | Where-Object { $joined -notmatch [regex]::Escape($_) })
  if ($miss.Count -gt 0) { Write-Output "  FAIL  $label (message never mentions: $($miss -join ', '))"; $script:Failed = $true; return }
  Write-Output "  PASS  $label ($($p.Count) problem(s))"
}
function Expect-Allow($label) {
  $p = @(Get-ProductionProblems)
  if ($p.Count -ne 0) { Write-Output "  FAIL  $label (expected clean, got: $($p -join ' | '))"; $script:Failed = $true }
  else { Write-Output "  PASS  $label" }
}

Write-Output '== production gate behavior =='

# Behavioural proof of the development branch, run against the REAL gate
# functions loaded above: with no configured origin it must become a
# deterministic loopback pin, NODE_ENV must stay unset, and the warning printed.
$savedPublic = [Environment]::GetEnvironmentVariable('VMR_PUBLIC_URL')
$savedNodeEnv = [Environment]::GetEnvironmentVariable('NODE_ENV')
[Environment]::SetEnvironmentVariable('VMR_PUBLIC_URL', $null)
[Environment]::SetEnvironmentVariable('NODE_ENV', $null)
$DotEnv = @{}
$devOutput = & ([scriptblock]::Create($script:DevBlock)) 6>&1 | Out-String
$devOriginNow = [Environment]::GetEnvironmentVariable('VMR_PUBLIC_URL')
if ($devOriginNow -eq 'http://localhost:3001') { Write-Output '  PASS  dev branch pins VMR_PUBLIC_URL to loopback when unset' }
else { Write-Output "  FAIL  dev branch pins VMR_PUBLIC_URL to loopback when unset (got '$devOriginNow')"; $Failed = $true }
if ([string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable('NODE_ENV'))) { Write-Output '  PASS  dev branch leaves NODE_ENV unset (no production claim)' }
else { Write-Output '  FAIL  dev branch leaves NODE_ENV unset'; $Failed = $true }
if ($devOutput -match 'NOT A PRODUCTION SECURITY BOUNDARY') { Write-Output '  PASS  dev branch prints the not-a-boundary warning' }
else { Write-Output '  FAIL  dev branch prints the not-a-boundary warning'; $Failed = $true }
if ($savedPublic) { [Environment]::SetEnvironmentVariable('VMR_PUBLIC_URL', $savedPublic) } else { [Environment]::SetEnvironmentVariable('VMR_PUBLIC_URL', $null) }
if ($savedNodeEnv) { [Environment]::SetEnvironmentVariable('NODE_ENV', $savedNodeEnv) } else { [Environment]::SetEnvironmentVariable('NODE_ENV', $null) }

Reset-Env
# Point the trust dir at an empty scratch dir so the result does not depend on
# whether this checkout happens to have real trust material in backend/data/pki.
$noPki = Join-Path $Scratch 'no-pki'; New-Item -ItemType Directory -Path $noPki -Force | Out-Null
Set-Setting 'VMR_CA_DIR' $noPki
Expect-Block 'empty configuration is refused' @('VMR_PUBLIC_URL is not set','JWT_SECRET is not set','ENROLL_TOKEN_SECRET is not set','TLS_KEY_PATH is not set','TLS_CERT_PATH is not set',"ca.crt",'commands.ed25519.json')

Reset-Env; Set-Setting 'VMR_PUBLIC_URL' 'http://vmr.example.com'
Expect-Block 'plain http origin is refused' @('absolute https')

Reset-Env; Set-Setting 'VMR_PUBLIC_URL' 'vmr.example.com'
Expect-Block 'relative origin is refused' @('absolute https')

Reset-Env; Set-Setting 'VMR_PUBLIC_URL' 'https://vmr.example.com/some/path'
Expect-Block 'origin carrying a path is refused' @('bare origin')

Reset-Env; Set-Setting 'VMR_PUBLIC_URL' 'https://vmr.example.com/?x=1'
Expect-Block 'origin carrying a query is refused' @('bare origin')

Reset-Env; Set-Setting 'VMR_PUBLIC_URL' 'https://user:pw@vmr.example.com'
Expect-Block 'origin carrying credentials is refused' @('bare origin')

Reset-Env; Set-Setting 'VMR_PUBLIC_URL' 'https://vmr.example.com'; Set-Setting 'JWT_SECRET' 'dev_only_change_me_32_chars_min'
Expect-Block 'backend default JWT secret is refused' @('JWT_SECRET is still a shipped development default')

Reset-Env; Set-Setting 'VMR_PUBLIC_URL' 'https://vmr.example.com'; Set-Setting 'ENROLL_TOKEN_SECRET' 'dev_enroll_secret_change_me'
Expect-Block 'backend default enroll secret is refused' @('ENROLL_TOKEN_SECRET is still a shipped development default')

Reset-Env; Set-Setting 'VMR_PUBLIC_URL' 'https://vmr.example.com'; Set-Setting 'ENROLL_TOKEN_SECRET' 'change_me_enroll_secret_32_chars'
Expect-Block '.env.example placeholder is refused' @('placeholder')

Reset-Env; Set-Setting 'VMR_PUBLIC_URL' 'https://vmr.example.com'; Set-Setting 'JWT_SECRET' 'short'
Expect-Block 'weak JWT secret is refused' @('characters')

Reset-Env
Set-Setting 'VMR_PUBLIC_URL' 'https://vmr.example.com'; Set-ValidSecrets
$t = Make-Tls -MissingKeyFile
Set-Setting 'TLS_KEY_PATH' $t.TLS_KEY_PATH; Set-Setting 'TLS_CERT_PATH' $t.TLS_CERT_PATH; Set-Setting 'VMR_CA_DIR' (Make-Pki)
Expect-Block 'missing TLS key file is refused' @('does not exist')

Reset-Env
Set-Setting 'VMR_PUBLIC_URL' 'https://vmr.example.com'; Set-ValidSecrets; Set-ValidTls
$empty = Join-Path $Scratch 'empty-pki'; New-Item -ItemType Directory -Path $empty -Force | Out-Null
Set-Setting 'VMR_CA_DIR' $empty
Expect-Block 'missing trust material is refused' @('Trust material')

Reset-Env
Set-Setting 'VMR_PUBLIC_URL' 'https://vmr.example.com'; Set-ValidSecrets; Set-ValidTls; Set-Setting 'VMR_CA_DIR' (Make-Pki)
Expect-Allow 'complete https configuration is allowed'

Reset-Env
Set-Setting 'SERVER_URL' 'https://vmr.example.com'; Set-ValidSecrets; Set-ValidTls; Set-Setting 'VMR_CA_DIR' (Make-Pki)
Expect-Allow 'SERVER_URL alias is accepted'

Reset-Env; Set-Setting 'VMR_PUBLIC_URL' 'https://from-dotenv.example.com'
[Environment]::SetEnvironmentVariable('VMR_PUBLIC_URL', 'https://from-env.example.com')
$script:DotEnv = Read-DotEnv $script:EnvFile
if ((Get-VmrSetting 'VMR_PUBLIC_URL') -eq 'https://from-env.example.com') { Write-Output '  PASS  environment overrides backend/.env (dotenv parity)' }
else { Write-Output '  FAIL  environment overrides backend/.env (dotenv parity)'; $Failed = $true }
[Environment]::SetEnvironmentVariable('VMR_PUBLIC_URL', $null)

foreach ($k in $ManagedKeys) { [Environment]::SetEnvironmentVariable($k, $null) }
if (Test-Path $Scratch) { Remove-Item $Scratch -Recurse -Force }

Write-Output ''
if ($Failed) { Write-Output 'CONTRACT_RESULT=FAIL'; exit 1 }
Write-Output 'CONTRACT_RESULT=PASS'
exit 0
