# VMR - Windows Native Stop
#
# The postcondition this script owes the operator is NOT "I issued Stop-Process".
# It is "the ports VMR uses are free, so the next run-windows.ps1 can bind them"
# - and it has to be able to SAY when that is false. The old version killed what
# it could find, printed "Stopped." unconditionally, and exited 0, so a port held
# by something it did not own (an orphaned listener, a port proxy, a leftover
# process under another name) produced a green result and then a confusing
# "Port 3001 already in use" on the next start.
#
#   .\stop-windows.ps1                     stop the stack on 3000/3001
#   .\stop-windows.ps1 -Port 3000,3001     the same, stated explicitly
#   .\stop-windows.ps1 -TimeoutSec 60      how long to wait for real release
#
# Exit 0 means every target port was free when this returned.
# Exit 1 means at least one is still held; the holder's PID is named.
#
# -Port is a STRING array on purpose. PowerShell 5.1's `-File` binder takes only
# the FIRST value of an `[int[]]` parameter and silently drops the rest, so
# `-Port 3000 3001` stopped 3000 alone and then reported "Port(s) 3000 are
# free" - a narrower stop that reads exactly like a complete one. A string
# accepts every form: `-Port 3000,3001`, `-Port 3000 -Port 3001`, and the
# in-process default.
param(
  [string[]]$Port = @('3000', '3001'),
  [int]$TimeoutSec = 30
)

# Accept "a", "a,b", "a b" and the default, and refuse anything that is not a port.
$Ports = @()
foreach ($entry in $Port) {
  foreach ($part in ([string]$entry -split '[,\s]+')) {
    $value = 0
    if ([int]::TryParse($part.Trim(), [ref]$value) -and $value -gt 0 -and $value -le 65535) { $Ports += $value }
  }
}
if ($Ports.Count -eq 0) {
  Write-Host "No usable port in -Port '$($Port -join " ")'. Nothing was stopped." -ForegroundColor Red
  exit 1
}

function Get-PortOwner($port) {
  try {
    $c = @(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue)
    if ($c.Count -gt 0 -and $c[0].OwningProcess) { return [int]$c[0].OwningProcess }
  } catch {}
  return 0
}

function Test-PortFree($port) {
  try {
    if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) { return $false }
  } catch {}
  try {
    $client = New-Object Net.Sockets.TcpClient
    try {
      $iar = $client.BeginConnect("127.0.0.1", $port, $null, $null)
      $connected = $iar.AsyncWaitHandle.WaitOne(400)
      if ($connected -and $client.Connected) { return $false }
    } finally { $client.Close() }
  } catch {}
  return $true
}

Write-Host "Stopping VMR Windows..." -ForegroundColor Yellow

# 1. node processes holding one of the target ports.
#
#    QUERY ONCE PER TARGET PORT, not once per node process.
#    `Get-NetTCPConnection -OwningProcess <pid>` enumerates the WHOLE TCP table, so
#    the old loop cost O(node processes) x O(whole TCP table) - and BOTH factors
#    grow with machine load, because more load means more node processes. Measured
#    here with 30 node processes and five test lanes running: 10.1 s for the
#    per-process form against 0.633 s for the per-port form, a 16x operator-facing
#    wait that widens exactly when the machine is busiest.
#
#    `-LocalPort` uses the indexed lookup, so the count is now fixed by the number
#    of target ports rather than by anything about the machine.
#
#    The node-only restriction is DELIBERATELY PRESERVED. Widening this to "kill
#    whatever holds the port" would kill an unowned listener - an ssh -L, a
#    portproxy, a sibling suite's server - which is precisely the mistake this
#    campaign already made once and had to disclose.
$NodeIds = @{}
Get-Process -Name "node" -ErrorAction SilentlyContinue | ForEach-Object { $NodeIds[[int]$_.Id] = $true }
$PortOwners = @{}
foreach ($p in $Ports) {
  Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
    $PortOwners[[int]$_.OwningProcess] = $p
  }
}
foreach ($procId in $PortOwners.Keys) {
  if (-not $NodeIds.ContainsKey($procId)) { continue }
  try {
    Write-Host "Killing node PID $procId on port $($PortOwners[$procId])" -ForegroundColor Gray
    Stop-Process -Id $procId -Force
  } catch {}
}
# 2. Also kill by window title
Get-Process | Where-Object { $_.MainWindowTitle -like "VMR Backend*" -or $_.MainWindowTitle -like "VMR Frontend*" } | Stop-Process -Force -ErrorAction SilentlyContinue
# 3. Sweep dev-mode watchers that may NOT hold a port (stale `tsx watch` / `next dev`
# from earlier runs would steal 3000/3001 the moment the production server stops)
Get-CimInstance Win32_Process -Filter "Name='node.exe'" | Where-Object {
  $_.CommandLine -match 'tsx.*\s+watch|next\\dist\\bin\\next" dev|next dev'
} | ForEach-Object { Write-Host "Killing stale dev process PID $($_.ProcessId)" -ForegroundColor Gray; Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

# 4. THE POSTCONDITION. Wait for each target port to actually come free instead of
#    returning the instant the kill was issued: a killed process releases its
#    socket as it dies, and a start that races that release loses the bind.
$Deadline = (Get-Date).AddSeconds($TimeoutSec)
$Busy = @()
foreach ($p in $Ports) {
  while ((Get-Date) -lt $Deadline -and -not (Test-PortFree $p)) { Start-Sleep -Milliseconds 250 }
  if (-not (Test-PortFree $p)) { $Busy += $p }
}

if ($Busy.Count -eq 0) {
  Write-Host "Stopped. Port(s) $($Ports -join ', ') are free." -ForegroundColor Green
  exit 0
}

# 5. A port that is still held is a FAILURE to report, not a footnote. Say which
#    process, so the operator does not have to go to Task Manager to find out why
#    the next start refuses to bind.
Write-Host "" -ForegroundColor Red
Write-Host "STOP INCOMPLETE: port(s) $($Busy -join ', ') are still in use when this returned." -ForegroundColor Red
foreach ($p in $Busy) {
  $owner = Get-PortOwner $p
  $who = "<unknown>"
  if ($owner -ne 0) {
    $proc = Get-Process -Id $owner -ErrorAction SilentlyContinue
    if ($proc) { $who = "$($proc.ProcessName) (PID $owner)" } else { $who = "PID $owner" }
  }
  Write-Host "  :$p is held by $who" -ForegroundColor Red
  if ($owner -ne 0 -and -not (Get-Process -Id $owner -ErrorAction SilentlyContinue)) {
    Write-Host "    (the owning process no longer exists - this is a lingering socket; it clears when the handle does)" -ForegroundColor Yellow
  }
}
Write-Host "VMR itself was stopped where it could be. Close whatever holds the port(s) above" -ForegroundColor Yellow
Write-Host "(or run this again once it is gone) and re-run .\run-windows.ps1." -ForegroundColor Yellow
exit 1
