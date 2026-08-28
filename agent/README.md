# VMR Agent — On-Prem

Lightweight agent: Go supervisor (service) + Python collectors.

## Install (Linux)
```bash
sudo dpkg -i vmr-agent_0.1.0_amd64.deb
# enroll token from console: Settings → Enrollment → Generate token
sudo vmr-agent --config /etc/vmr/config.json
# or
VMR_DEVICE_ID=dev_001 ./vmr-agent --config ./config.json
```

## Install (Windows) — Native, no WSL
```powershell
# No MSI needed for dev — run collector directly (Windows-native)
python agent/collector/collect.py > inventory.json
# Supervisor (Go) is optional on Windows dev; if Go is installed:
# go run ./agent/supervisor --config agent/supervisor/config.json
# Or build: go build -o vmr-agent.exe ./agent/supervisor
# Then enroll:
# msiexec /i vmr-agent.msi ENROLL_TOKEN=xxx SERVER_URL=https://vmr.local:3001
# Start-Service vmr-agent
```

## Collectors (Windows-native, no Linux)
- OS, software (Windows `Uninstall` registry + `dpkg/rpm` on Linux), ports (`netstat`/`ss`), services (`sc`/`systemctl`), certs, CIS checks
- Run manually on **Windows** (no WSL):
```powershell
python agent/collector/collect.py
# or
py agent/collector/collect.py
```
- Run on Linux/macOS: `python3 agent/collector/collect.py | jq .`

## Security
- Enrollment: OTK JWT (15m) → CSR → device cert (mTLS)
- All payloads Ed25519 signed, server cert pinned
- Allow-list actions only, no raw shell unless signed
- Local SQLite cache + hash-chained logs, watchdog

## Self-update
Server publishes `agent/<version>/manifest.json.sig` + delta. Supervisor verifies sig before staging.
