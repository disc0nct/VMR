# VMR Agent — On-Prem

Single Go binary — **zero dependencies** (no Python, no runtime). Auto-enrolls, auto-collects, auto-starts.

## Quick Start (Linux)
```bash
# One-liner from VMR console (Add Hosts → Copy Linux command):
curl -s http://YOUR_VMR_HOST:3001/api/v1/agent/install.sh?token=ENROLL_TOKEN | sudo bash

# Or manually:
sudo ./vmr-agent -server http://YOUR_VMR_HOST:3001 -token ENROLL_TOKEN
# Agent auto-enrolls, installs as systemd service, auto-starts on boot
```

## Quick Start (Windows)
```powershell
# One-liner from VMR console (Add Hosts → Copy Windows command), run as Administrator:
iwr -Uri http://YOUR_VMR_HOST:3001/api/v1/agent/install.ps1?token=ENROLL_TOKEN -OutFile install.ps1; .\install.ps1

# Or manually:
.\vmr-agent.exe -server http://YOUR_VMR_HOST:3001 -token ENROLL_TOKEN
# Agent auto-enrolls, installs as Windows SCM service, auto-starts on boot
```

## Build from Source
```bash
cd agent/supervisor
go build -o vmr-agent .
# Cross-compile:
GOOS=linux GOARCH=amd64 go build -o vmr-agent-linux-amd64 .
GOOS=linux GOARCH=arm64 go build -o vmr-agent-linux-arm64 .
GOOS=windows GOARCH=amd64 go build -o vmr-agent.exe .
```

## What it does (zero manual steps)
1. **Auto-enrolls** on first boot (generates real RSA-2048 keypair + CSR → gets X.509 cert from VMR CA)
2. **Collects inventory** natively in Go: OS, packages (dpkg/rpm/registry), ports, services
3. **Auto-installs** trivy + osquery silently in background (Linux: apt/dnf/yum or GitHub Releases; Windows: winget/choco or direct download)
4. **Runs trivy scans** every 6h — full filesystem scan, pushes ALL vulnerabilities to manager
5. **Executes remediations** when approved: apt upgrade, winget upgrade, wusa, reg add, netsh firewall
6. **Reports results** with pre/post SHA-256 hash attestation
7. **Persists**: systemd service (Linux) or SCM service (Windows), auto-restart on crash, offline file-queue

## Service Management
```bash
# Linux
systemctl status vmr-agent
journalctl -u vmr-agent -f

# Windows
vmr-agent.exe -svc start|stop|remove
# Or: Get-Service "VMR Agent"
```

## Configuration
`config.json` (auto-generated after enrollment):
```json
{
  "serverUrl": "http://vmr-host:3001",
  "serverUrls": ["http://vmr-host:3001", "http://vmr-host2:3001"],
  "enrollToken": "eyJ...",
  "dataDir": "/var/lib/vmr",
  "deviceId": "cmtj...",
  "serverPubKey": "uHhEVgFA0dmu..."
}
```
`serverUrls` is the ordered failover list: if `serverUrl` stops answering
(DHCP renumber, dead NIC), the agent rotates through it automatically,
promotes the winner, and persists the order — no re-enrollment needed.

## Security
- Real X.509 device cert from VMR CA (SHA-256 fingerprint stored on server)
- Ed25519 fail-closed command signature verification (commands without valid sig are dropped)
- Allow-list only: `patch_install`, `pkg_update`, `software_remove`, `service_disable`, `registry_set`, `firewall_rule`, `config_hardening`, `script_run_sandboxed`
- Binary SHA-256 logged on startup (debug aid only — not tamper protection; no pinned baseline is verified)
- Offline file-queue (inventory/results stored locally when server unreachable, drained on reconnection)
- TLS 1.2+ with optional CA pin (`caPin` in config)

## Environment Variables
| Variable | Default | Description |
|---|---|---|
| `VMR_TRIVY_PATH` | `trivy` | Custom trivy binary path |
| `VMR_OSQUERY_PATH` | `osqueryi` | Custom osquery binary path |
| `VMR_DEVICE_ID` | auto | Pre-set device ID (skip enrollment) |
