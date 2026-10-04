<#
  ONE derivation of the launcher's effective settings, shared by run-windows.ps1
  and scripts/rebuild.ps1.

  WHY THIS FILE EXISTS. `NEXT_PUBLIC_API_URL` is read at BUILD time and decides
  two things that must agree: the base every fetch() uses
  (frontend/components/api.ts getApiBase()) and the console's own CSP
  `connect-src` (frontend/next.config.js apiOrigin()). run-windows.ps1 worked
  that out and pinned the value before `next build`. rebuild.ps1 did not, so
  every frontend rebuild produced a console whose policy collapsed to
  `connect-src 'self'` - the console on :3000 and the API on :3001 are DIFFERENT
  origins, so the browser blocked every API call while the backend answered 200
  in the background.

  That failure is quiet and it is expensive. Nothing errors: the build succeeds,
  the restart succeeds, the readiness gate passes (it probes the backend
  directly and never asks the browser), and the console simply reports its
  settings as unreadable. It reads as "my change did not take".

  So the value is derived ONCE, here, and both entry points use it. This is not
  tidiness. AGENTS.md records four separate incidents in this repository caused
  by a restated expression that then drifted - the duplicated `resolveTrivyDir`
  probe, the duplicated stop-windows in a .bat, and the cross-language redaction
  vocabularies - and a second copy of this particular expression would be the
  fifth. The duplication is the defect, not the price of avoiding it.

  DOT-SOURCED, not a module: both callers are Windows PowerShell scripts that
  already rely on script-scope visibility (`$DotEnv` and `Get-VmrSetting` are
  read unqualified throughout run-windows.ps1). Dot-sourcing keeps that shape, so
  moving the definitions here changes no call site.

  Semantics are UNCHANGED from the versions this replaces - the environment wins
  over backend/.env, exactly as dotenv behaves for the backend process, and a
  pre-set variable is a decision rather than an oversight.
#>

# Read backend/.env into a hashtable. Used only for configuration the launcher
# itself must validate; the backend still loads that file itself.
function Read-DotEnv($path) {
  $values = @{}
  if (-not (Test-Path -LiteralPath $path)) { return $values }
  foreach ($line in [System.IO.File]::ReadAllLines($path)) {
    $trimmed = $line.Trim()
    if ($trimmed -eq '' -or $trimmed.StartsWith('#')) { continue }
    if ($trimmed.StartsWith('export ')) { $trimmed = $trimmed.Substring(7).Trim() }
    $eq = $trimmed.IndexOf('=')
    if ($eq -lt 1) { continue }
    $key = $trimmed.Substring(0, $eq).Trim()
    $val = $trimmed.Substring($eq + 1).Trim()
    if (($val.StartsWith('"') -and $val.EndsWith('"') -and $val.Length -ge 2) -or
        ($val.StartsWith("'") -and $val.EndsWith("'") -and $val.Length -ge 2)) {
      $val = $val.Substring(1, $val.Length - 2)
    }
    if ($key -ne '') { $values[$key] = $val }
  }
  return $values
}

# Effective value of a setting: the live environment wins over backend/.env.
function Get-VmrSetting($name) {
  $fromEnv = [Environment]::GetEnvironmentVariable($name)
  if (-not [string]::IsNullOrWhiteSpace($fromEnv)) { return $fromEnv.Trim() }
  if ($DotEnv.ContainsKey($name)) {
    $v = [string]$DotEnv[$name]
    if (-not [string]::IsNullOrWhiteSpace($v)) { return $v.Trim() }
  }
  return ''
}

<#
  The console's API base for a build, resolved from the environment, then
  backend/.env, then the deterministic development loopback origin.

  The value MUST carry the /api/v1 path the backend mounts under: it is the full
  base, not an origin. next.config.js strips the path for the CSP via
  new URL(...).origin, so one value satisfies both consumers.

  WHY THE LOOPBACK DEFAULT, and why it is not "return nothing":

  1. run-windows.ps1 pins VMR_PUBLIC_URL to http://localhost:3001 when unset, so
     installer origin pinning is a deterministic loopback value rather than
     something a caller can steer with a Host header or query string. A rebuild
     has to derive from the SAME origin, or it produces a console whose CSP
     disagrees with the server the launcher actually started.

  2. Returning nothing instead makes `rebuild.ps1 -Frontend` REFUSE in a fresh
     shell, where neither variable is set - and that is the normal path. A guard
     that fires on every ordinary rebuild is a guard that gets deleted.

  This CANNOT hand a production boot a loopback API base. The launcher refuses to
  start -Production unless VMR_PUBLIC_URL is an absolute https origin, and that
  gate runs before any build, so by the time this is reached in production the
  origin is already set and the default is unreachable there.
#>
function Resolve-ConsoleApiBase {
  $configured = Get-VmrSetting 'NEXT_PUBLIC_API_URL'
  if (-not [string]::IsNullOrWhiteSpace($configured)) { return $configured.Trim() }
  $origin = Get-VmrSetting 'VMR_PUBLIC_URL'
  if ([string]::IsNullOrWhiteSpace($origin)) { $origin = 'http://localhost:3001' }
  return "$origin/api/v1"
}
