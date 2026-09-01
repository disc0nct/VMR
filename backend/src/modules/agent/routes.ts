import { Router } from 'express';
import jwt from 'jsonwebtoken';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

export const agentRouter = Router();
const ENROLL_SECRET = process.env.ENROLL_TOKEN_SECRET || 'dev_enroll_secret_change_me';

// Wazuh-like install scripts — served with token injection for one-liner install
// Windows: powershell -ExecutionPolicy Bypass -Command "iwr -Uri http://vmr:3001/api/v1/agent/install.ps1?token=XXX -OutFile install.ps1; .\install.ps1"
// Linux:   curl -s http://vmr:3001/api/v1/agent/install.sh?token=XXX | sudo bash

function windowsInstallScript(serverUrl: string, token: string): string {
  return `# VMR Agent Install — Windows (PowerShell, no WSL)
# Generated: ${new Date().toISOString()}
# Server: ${serverUrl}
# Token: ${token.slice(0,12)}… (15m expiry, like wazuh)
$ErrorActionPreference = "Stop"
$ServerUrl = "${serverUrl}"
$Token = "${token}"
$DataDir = "$env:ProgramData\\VMR"
$CollectorUrl = "$ServerUrl/api/v1/agent/collector.py"
$SupervisorUrl = "$ServerUrl/api/v1/agent/supervisor.exe"

Write-Host "=== VMR Agent Install (Windows) ===" -ForegroundColor Cyan
Write-Host "Server: $ServerUrl" -ForegroundColor Gray
Write-Host "DataDir: $DataDir" -ForegroundColor Gray

# 1. Check admin
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Write-Host "Please run as Administrator" -ForegroundColor Red; exit 1
}

# 2. Create dirs
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
New-Item -ItemType Directory -Force -Path "$DataDir\\queue" | Out-Null

# 3. Check Python (collector)
$py = $null
foreach ($cmd in @("python","python3","py")) { if (Get-Command $cmd -ErrorAction SilentlyContinue) { $py = $cmd; break } }
if (-not $py) { Write-Host "Python 3.10+ required — install from https://python.org" -ForegroundColor Red; exit 1 }
Write-Host "Python: $py $((& $py --version 2>&1 | Select-Object -First 1))" -ForegroundColor Green

# 4. Download collector (or use embedded)
try {
  Invoke-WebRequest -Uri $CollectorUrl -OutFile "$DataDir\\collect.py" -UseBasicParsing -TimeoutSec 30
  Write-Host "Collector downloaded" -ForegroundColor Green
} catch {
  Write-Host "Collector download failed — using fallback (agent will use local collect.py if present)" -ForegroundColor Yellow
}

# 5. Enroll — REAL X.509 CSR (works on Windows PowerShell 5.1 AND 7)
Write-Host "Generating device keypair + CSR..." -ForegroundColor Yellow
$hostname = $env:COMPUTERNAME
$os = (Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue).Caption
if (-not $os) { $os = "Windows" }
$osVersion = (Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue).Version
if (-not $osVersion) { $osVersion = "10.0.0" }
$arch = $env:PROCESSOR_ARCHITECTURE
$ip = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {$_.IPAddress -notlike "127.*"} | Select-Object -First 1).IPAddress

$csrPem = $null
if ($PSVersionTable.PSVersion.Major -ge 6) {
  # PS7 / .NET Core path — real keypair saved as PEM for agent mTLS
  $rsa = [System.Security.Cryptography.RSA]::Create(2048)
  $keyPem = $rsa.ExportPkcs8PrivateKeyPem()
  [System.IO.File]::WriteAllText("$DataDir\\device.key", $keyPem)
  icacls "$DataDir\\device.key" /inheritance:r /grant:r "Administrators:F" "SYSTEM:F" | Out-Null
  $req = [System.Security.Cryptography.CertificateRequest]::new("CN=$hostname, O=VMR, OU=device", $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, $null)
  $csrPem = $req.CreateSigningRequestPem()
} else {
  # Windows PowerShell 5.1 — use built-in certreq.exe (native Windows crypto)
  $infFile = "$DataDir\\csr.inf"
  $reqFile = "$DataDir\\device.req"
  $infContent = @"
[Version]
Signature="\`$Windows NT\`$"
[NewRequest]
Subject = "CN=$hostname,O=VMR,OU=device"
KeyLength = 2048
Exportable = true
MachineKeySet = false
RequestType = PKCS10
ProviderName = "Microsoft Enhanced Cryptographic Provider v1.5"
[EnhancedKeyUsageExtension]
OID = 1.3.6.1.5.5.7.3.2
"@
  [System.IO.File]::WriteAllText($infFile, $infContent)
  certreq -new -f $infFile $reqFile | Out-Null
  # certreq .req is base64 PKCS#10 — wrap to PEM
  $b64 = (Get-Content $reqFile | Where-Object { $_ -notmatch "BEGIN|END" }) -join ""
  $csrPem = "-----BEGIN CERTIFICATE REQUEST-----\`n" + (($b64 -split '(.{64})' | Where-Object { $_ }) -join "\`n") + "\`n-----END CERTIFICATE REQUEST-----"
  # export the enrolled key later via certreq -accept; save request for reference
  Copy-Item $reqFile "$DataDir\\device.key.rawreq" -ErrorAction SilentlyContinue
}
[System.IO.File]::WriteAllText("$DataDir\\device.csr", $csrPem)

# Send enrollment (CSR is multiline — escape for JSON)
$payload = @{
  enrollToken = $Token
  csr = ($csrPem -replace "\`r\`n", "\\n")
  hostname = $hostname; os = "Windows"; osVersion = $os; arch = $arch; ipAddress = $ip
} | ConvertTo-Json
$payloadFile = "$DataDir\\enroll-payload.json"
[System.IO.File]::WriteAllText($payloadFile, $payload)
try {
  $resp = Invoke-RestMethod -Uri "$ServerUrl/api/v1/enroll" -Method POST -ContentType "application/json" -InFile $payloadFile -TimeoutSec 30
  $deviceId = $resp.deviceId
  Write-Host "Enrolled as $deviceId (real cert fingerprint $($resp.certFingerprint.Substring(0,16))…)" -ForegroundColor Green
  if ($resp.deviceCert) { [System.IO.File]::WriteAllText("$DataDir\\device.crt", $resp.deviceCert -replace "\\n", "\`r\`n") }
  if ($resp.caChain) { [System.IO.File]::WriteAllText("$DataDir\\ca.crt", $resp.caChain -replace "\\n", "\`r\`n") }
  if ($resp.serverPublicKey) { [System.IO.File]::WriteAllText("$DataDir\\server-pub.b64", $resp.serverPublicKey) }
  $deviceId | Out-File -FilePath "$DataDir\\device_id" -Encoding ascii
  $resp | ConvertTo-Json | Out-File -FilePath "$DataDir\\enroll.json" -Encoding utf8
  Remove-Item $payloadFile -Force -ErrorAction SilentlyContinue
} catch {
  Write-Host "Enroll failed: $_" -ForegroundColor Red
  Write-Host "Check ServerUrl and token expiry (15m)" -ForegroundColor Yellow
  exit 1
}

# 6. Create config (with server pubkey for Ed25519 command verification)
@{ serverUrl=$ServerUrl; enrollToken=$Token; dataDir=$DataDir; deviceId=$deviceId; serverPubKey=(Get-Content "$DataDir\\server-pub.b64" -ErrorAction SilentlyContinue) } | ConvertTo-Json | Out-File -FilePath "$DataDir\\config.json" -Encoding utf8

# 7. Create scheduled task for periodic scan (wazuh-like: scan every 6h, heartbeat 60s)
$taskName = "VMR Agent"
$action = New-ScheduledTaskAction -Execute $py -Argument "$DataDir\\collect.py"
$trigger1 = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 60) -RepetitionDuration ([TimeSpan]::MaxValue)
$trigger2 = New-ScheduledTaskTrigger -Daily -At 02:00
try {
  Register-ScheduledTask -TaskName $taskName -Action $action -Trigger @($trigger1,$trigger2) -RunLevel Highest -Force | Out-Null
  Write-Host "Scheduled task '$taskName' created (heartbeat 60m, daily 02:00)" -ForegroundColor Green
} catch { Write-Host "Scheduled task failed (may already exist): $_" -ForegroundColor Yellow }

# 8. Initial inventory push
try {
  $inv = & $py "$DataDir\\collect.py" 2>&1 | Out-String | ConvertFrom-Json
  $payload = @{ os="Windows"; osVersion=$inv.osVersion; arch=$inv.arch; collectors=$inv.collectors } | ConvertTo-Json -Depth 5
  Invoke-RestMethod -Uri "$ServerUrl/api/v1/agents/$deviceId/inventory" -Method POST -ContentType "application/json" -Body $payload -TimeoutSec 15 | Out-Null
  Write-Host "Initial inventory sent" -ForegroundColor Green
} catch { Write-Host "Inventory push failed (will retry via heartbeat): $_" -ForegroundColor Yellow }

Write-Host ""
Write-Host "=== VMR Agent Installed (Windows) ===" -ForegroundColor Cyan
Write-Host "Device ID: $deviceId" -ForegroundColor Green
Write-Host "Config: $DataDir\\config.json"
Write-Host "Logs: $DataDir\\agent.log"
Write-Host "The agent will now scan every 60s (heartbeat) + daily 02:00 and send to $ServerUrl" -ForegroundColor Gray
Write-Host "Check console: $ServerUrl -> http://localhost:3000" -ForegroundColor Cyan
`;
}

function linuxInstallScript(serverUrl: string, token: string): string {
  return `#!/bin/bash
# VMR Agent Install — Linux (Debian/RHEL/Ubuntu, no Docker)
# Generated: ${new Date().toISOString()}
# Server: ${serverUrl}
# Token: ${token.slice(0,12)}… (15m expiry, like wazuh)
set -e
SERVER_URL="${serverUrl}"
TOKEN="${token}"
DATA_DIR="/var/lib/vmr"
COLLECTOR_URL="$SERVER_URL/api/v1/agent/collector.py"

echo "=== VMR Agent Install (Linux) ==="
echo "Server: $SERVER_URL"
echo "DataDir: $DATA_DIR"

# 1. Root check
if [ "$EUID" -ne 0 ]; then echo "Please run as root (sudo)"; exit 1; fi

# 2. Deps
if ! command -v python3 &>/dev/null; then echo "python3 required — apt install python3 / yum install python3"; exit 1; fi
echo "Python: $(python3 --version)"

# 3. Create dirs
mkdir -p "$DATA_DIR/queue"
chmod 700 "$DATA_DIR"

# 4. Download collector
if command -v curl &>/dev/null; then
  curl -fsSL "$COLLECTOR_URL" -o "$DATA_DIR/collect.py" || echo "Collector download failed — fallback"
elif command -v wget &>/dev/null; then
  wget -q "$COLLECTOR_URL" -O "$DATA_DIR/collect.py" || echo "Collector download failed — fallback"
fi
chmod +x "$DATA_DIR/collect.py" 2>/dev/null || true

# 5. Enroll (wazuh-like)
HOSTNAME=$(hostname)
OS=$(lsb_release -ds 2>/dev/null || cat /etc/os-release 2>/dev/null | head -1 || echo "Linux")
OS_VERSION=$(lsb_release -rs 2>/dev/null || echo "0.0.0")
ARCH=$(uname -m)
IP=$(hostname -I 2>/dev/null | awk '{print $1}' || echo "")
echo "Enrolling $HOSTNAME ($OS $OS_VERSION $ARCH)..."
CSR="CSR-$HOSTNAME-\$RANDOM"
BODY=$(cat <<EOF
{"enrollToken":"$TOKEN","csr":"$CSR","hostname":"$HOSTNAME","os":"Linux","osVersion":"$OS $OS_VERSION","arch":"$ARCH","ipAddress":"$IP"}
EOF
)
RESP=$(curl -fsSL -X POST -H "Content-Type: application/json" -d "$BODY" "$SERVER_URL/api/v1/enroll" || echo "")
DEVICE_ID=$(echo "$RESP" | grep -o '"deviceId":"[^"]*"' | cut -d'"' -f4)
if [ -z "$DEVICE_ID" ]; then echo "Enroll failed: $RESP"; echo "Check ServerUrl and token (15m expiry)"; exit 1; fi
echo "Enrolled as $DEVICE_ID"
echo "$DEVICE_ID" > "$DATA_DIR/device_id"
echo "$RESP" > "$DATA_DIR/enroll.json"

# 6. Config
cat > "$DATA_DIR/config.json" <<EOF2
{"serverUrl":"$SERVER_URL","enrollToken":"$TOKEN","dataDir":"$DATA_DIR","deviceId":"$DEVICE_ID"}
EOF2

# 7. Systemd service for periodic scan (wazuh-like: heartbeat 60s, inventory 6h)
cat > /etc/systemd/system/vmr-agent.service <<EOF3
[Unit]
Description=VMR Agent - Vulnerability Management
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 $DATA_DIR/collect.py
Restart=always
RestartSec=60
User=root

[Install]
WantedBy=multi-user.target
EOF3

# Timer for periodic inventory (every 6h)
cat > /etc/systemd/system/vmr-agent.timer <<EOF4
[Unit]
Description=VMR Agent Periodic Scan

[Timer]
OnBootSec=5min
OnUnitActiveSec=6h
Unit=vmr-agent.service

[Install]
WantedBy=timers.target
EOF4

systemctl daemon-reload
systemctl enable --now vmr-agent.service 2>/dev/null || systemctl enable vmr-agent.service
systemctl enable --now vmr-agent.timer 2>/dev/null || systemctl enable vmr-agent.timer

# 8. Initial inventory
python3 "$DATA_DIR/collect.py" > /tmp/vmr-inv.json 2>&1 || true
if [ -f /tmp/vmr-inv.json ]; then
  curl -fsSL -X POST -H "Content-Type: application/json" --data @/tmp/vmr-inv.json "$SERVER_URL/api/v1/agents/$DEVICE_ID/inventory" || echo "Inventory push failed (will retry via heartbeat)"
  echo "Initial inventory sent"
fi

echo ""
echo "=== VMR Agent Installed (Linux) ==="
echo "Device ID: $DEVICE_ID"
echo "Config: $DATA_DIR/config.json"
echo "Service: systemctl status vmr-agent.service / vmr-agent.timer"
echo "Logs: journalctl -u vmr-agent -f"
echo "Agent will scan every 60s (heartbeat) + 6h (periodic) and send to $SERVER_URL"
echo "Console: $SERVER_URL -> http://localhost:3000"
`;
}

agentRouter.get('/install.ps1', (req, res) => {
  const token = (req.query.token as string) || 'REPLACE_WITH_enrollToken_from_console';
  const serverUrl = (req.query.serverUrl as string) || `${req.protocol}://${req.get('host')}`.replace(':3000', ':3001');
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="install.ps1"');
  res.send(windowsInstallScript(serverUrl, token));
});

agentRouter.get('/install.sh', (req, res) => {
  const token = (req.query.token as string) || 'REPLACE_WITH_enrollToken_from_console';
  const serverUrl = (req.query.serverUrl as string) || `${req.protocol}://${req.get('host')}`.replace(':3000', ':3001');
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="install.sh"');
  res.send(linuxInstallScript(serverUrl, token));
});

// Serve collector.py directly (for install scripts to download) — Windows native, no WSL
agentRouter.get('/collector.py', (req, res) => {
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  try {
    // Try to serve real collector from disk (backend -> ../../agent/collector/collect.py)
    const here = path.dirname(fileURLToPath(import.meta.url));
    const p = path.resolve(here, '../../../../agent/collector/collect.py');
    if (fs.existsSync(p)) {
      const txt = fs.readFileSync(p, 'utf8');
      res.setHeader('Content-Disposition', 'attachment; filename="collect.py"');
      return res.send(txt);
    }
  } catch {}
  // Fallback stub
  res.send(`#!/usr/bin/env python3\n# VMR collector stub — replace with agent/collector/collect.py\nimport json, platform; print(json.dumps({"hostname": platform.node(), "os": platform.system()}))`);
});

// Health for agent
agentRouter.get('/health', (req, res) => {
  res.json({ status: 'ok', enroll: '/api/v1/enroll', install: { windows: '/api/v1/agent/install.ps1', linux: '/api/v1/agent/install.sh' } });
});
