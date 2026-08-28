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

## Install (Windows)
```powershell
msiexec /i vmr-agent.msi ENROLL_TOKEN=xxx SERVER_URL=https://vmr.local:3001
Start-Service vmr-agent
```

## Collectors
- OS, software (dpkg/rpm or registry), ports (ss/netstat), services (systemctl/sc), certs, CIS checks
- Run manually: `python3 collector/collect.py | jq .`

## Security
- Enrollment: OTK JWT (15m) → CSR → device cert (mTLS)
- All payloads Ed25519 signed, server cert pinned
- Allow-list actions only, no raw shell unless signed
- Local SQLite cache + hash-chained logs, watchdog

## Self-update
Server publishes `agent/<version>/manifest.json.sig` + delta. Supervisor verifies sig before staging.
