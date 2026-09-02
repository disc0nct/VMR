# lab/vulnerable/provision-win11.ps1 — intentionally vulnerable fixtures on Windows (ISOLATED LAB ONLY)
# WARNING: Installs known-vulnerable old versions for detection demo.
# Network: 192.168.56.0/24 private — never run on prod.
# Requires: choco or winget available (Vagrant Win11 image has choco).
# Idempotent: safe to re-run.

Write-Host "[lab] Provisioning vulnerable fixtures on Windows (isolated 192.168.56.0/24) — intentionally vulnerable" -ForegroundColor Yellow
Write-Host "[lab] WARNING: Intentionally vulnerable — lab only, do not expose to internet" -ForegroundColor Red

$ErrorActionPreference = "Continue"

# Detect choco / winget
$hasChoco = $null -ne (Get-Command choco -ErrorAction SilentlyContinue)
$hasWinget = $null -ne (Get-Command winget -ErrorAction SilentlyContinue)
Write-Host "[lab] choco=$hasChoco winget=$hasWinget"

# Ensure choco is available (install if missing)
if (-not $hasChoco) {
  Write-Host "[lab] Installing Chocolatey..."
  Set-ExecutionPolicy Bypass -Scope Process -Force
  try {
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor 3072
    Invoke-Expression ((New-Object System.Net.WebClient).DownloadString('https://community.chocolatey.org/install.ps1'))
    $hasChoco = $true
  } catch {
    Write-Host "[lab] warn: choco install failed $_" -ForegroundColor Yellow
  }
}

# --- 7zip 22.01 (old, vulnerable) ---
Write-Host "[lab] Installing 7zip 22.01 (vulnerable fixture)..."
if ($hasChoco) {
  try {
    # Uninstall newer first if present
    choco uninstall 7zip -y --remove-dependencies 2>$null
    choco install 7zip --version 22.01 -y --allow-downgrade --force 2>&1 | Out-Host
    # Pin to prevent auto-update
    choco pin add -n=7zip --version 22.01 2>$null
  } catch { Write-Host "[lab] warn: 7zip 22.01 via choco failed $_" -ForegroundColor Yellow }
} elseif ($hasWinget) {
  try { winget install --id 7zip.7zip --version 22.01 --force 2>&1 | Out-Host } catch {}
}
# Verify
try { 7z i 2>&1 | Select-Object -First 3 | Out-Host } catch {}

# --- Google Chrome 120.0.0.0 (old, vulnerable — CVE-2024-xxxx) ---
Write-Host "[lab] Installing Google Chrome 120.0.6099.71 (vulnerable fixture)..."
if ($hasChoco) {
  try {
    choco uninstall googlechrome -y 2>$null
    # choco has googlechrome 120.0.6099.71
    choco install googlechrome --version 120.0.6099.71 -y --allow-downgrade --force 2>&1 | Out-Host
  } catch { Write-Host "[lab] warn: chrome 120 via choco failed $_" -ForegroundColor Yellow }
} elseif ($hasWinget) {
  try { winget install --id Google.Chrome --version 120.0.6099.71 --force 2>&1 | Out-Host } catch {}
}

# --- Additional fixture: old Notepad++ or Firefox for demo ---
Write-Host "[lab] Installing Firefox 120 (vulnerable fixture, optional)..."
if ($hasChoco) {
  try { choco install firefox --version 120.0.1 -y --allow-downgrade --force 2>&1 | Out-Host } catch { Write-Host "[lab] firefox fixture skipped" -ForegroundColor DarkGray }
}

# Create lab marker for VMR agent collector override
$labDir = "C:\opt\vmr-lab"
New-Item -ItemType Directory -Force -Path $labDir | Out-Null
$fixtures = @{
  hostname = $env:COMPUTERNAME
  isolated_network = "192.168.56.0/24"
  warning = "INTENTIONALLY VULNERABLE — LAB ONLY"
  software = @(
    @{ name="7zip"; version="22.01"; cpe="cpe:2.3:a:7-zip:7zip:22.01:*:*:*:*:*:*:*"; vuln="CVE-2023-31102" },
    @{ name="Chrome"; version="120.0.6099.71"; cpe="cpe:2.3:a:google:chrome:120.0.6099.71:*:*:*:*:*:*:*"; vuln="CVE-2024-0519" },
    @{ name="openssl"; version="3.0.2"; cpe="cpe:2.3:a:openssl:openssl:3.0.2:*:*:*:*:*:*:*"; vuln="CVE-2024-4603" }
  )
} | ConvertTo-Json -Depth 4
Set-Content -Path "$labDir\fixtures.json" -Value $fixtures -Encoding utf8
Write-Host "[lab] Fixtures marker at $labDir\fixtures.json"
Get-Content "$labDir\fixtures.json" | Out-Host

# Disable auto-update for lab stability (Chrome, 7zip)
try {
  # Chrome auto-update service
  Set-Service -Name gupdate -StartupType Disabled -ErrorAction SilentlyContinue
  Set-Service -Name gupdatem -StartupType Disabled -ErrorAction SilentlyContinue
  Write-Host "[lab] Disabled Chrome auto-update services (lab stability)" -ForegroundColor DarkGray
} catch {}

Write-Host "[lab] Windows vulnerable provisioning complete — $($env:COMPUTERNAME) on 192.168.56.0/24 (isolated)" -ForegroundColor Green
try {
  Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* | Where-Object DisplayName -match "7-Zip|Chrome|Firefox" | Select-Object DisplayName, DisplayVersion | Format-Table | Out-Host
} catch {}
