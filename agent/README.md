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
Preferred: `powershell -File scripts\build-agents.ps1` from the repo root —
builds all 4 flavors (incl. the pinned Win7 toolchain), verifies headers +
toolchain markers, and stages to `agent/dist` (add `-RunTests` to gate on
the full suite).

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

## Windows 7 builds (IMPORTANT - toolchain pinning)

Windows 7 is only supported by Go up to **1.20**. Go 1.21+ produces binaries
that Windows 7 cannot load ("not a valid Win32 application" at install/run).

The win7 flavor MUST be built with the pinned Go 1.20 toolchain in an
isolated module dir - never with the modern toolchain, even though the
build succeeds there. **Do not hand-roll that module.** `scripts/build-agents.ps1`
is the ONE implementation; it makes the isolated dir (own `go.mod`: `go 1.20`,
`x/sys v0.17.0`), builds, then **verifies the artifact**:

    powershell -ExecutionPolicy Bypass -File .\scripts\build-agents.ps1

`run-windows.ps1` calls the same script, so there is one recipe rather than two
that can drift. See `agent/supervisor/LEGACY-BUILD.md` for the pins, the allowed
`x/sys` surface, and why `decode_windows.go` must reach kernel32 through
`LazyProc`.

**Why the verification is not optional.** An exit code says the compiler *ran*;
it does not say **which** compiler. The launcher once printed
`Win7 agent OK (..., Go 1.20 build)` on a zero exit code alone, so pointing it at
a modern Go made it print that line **in green for a Go 1.27 binary** - which
Windows 7 cannot load, and which `agentBinaryFile()` would still hand to every
host below build 10240. `build-agents.ps1` therefore checks each artifact's
magic bytes, its size, and its **embedded toolchain marker**, with the expected
marker derived from the installed compiler rather than hardcoded.

It also reports three outcomes, and **none of them is gray**: `ok`, `declined`
(legacy toolchain absent - nothing was attempted), and `failed` (a build, or a
verification that rejected an artifact). A declined or failed Win7 build
**quarantines any stale `vmr-agent-windows-amd64-win7.exe`** to `*.stale`, so the
mirror can never keep serving a Windows 7 host a binary nobody just built.

Deployment gotcha: after `sc delete`, Windows keeps the service
"marked for deletion" while any process holds an SCM handle - a reboot
clears it before re-creating the service.

## Posture auditing (Lynis / Apotrope)

The agent runs READ-ONLY configuration-hardening audits and pushes
machine-readable reports to the platform (POST /api/v1/agents/:id/posture):

- **Lynis** (Linux/macOS): `lynis audit system --quick --no-colors --no-log
  --report-file <dat>` - parses hardening_index + warning[]/suggestion[] rows
  (warnings = high/fail, suggestions = medium/warn).
- **Apotrope** (Windows): `apotrope.exe --json <path> --no-color` - parses
  the 0-100 score, grade and CIS-mapped findings. Requires Windows 10 21H2+
  (build 19044+); older builds skip with an explicit log line BEFORE any
  download.

Provisioning: both tools come from the server mirror
(GET /agent/posture/manifest|lynis|apotrope, sha-pinned - never the public
internet). provisioned.json tracks the staged artifact sha; a mirror version
bump re-provisions. Schedule: first audit concurrent with startup, then
every 24h (postureTicker), plus the on-demand `posture_audit` command.

The tools' own remediation commands are NEVER executed - audit data only.

## Built-in package managers (winget / Chocolatey)

Windows `pkg_update` needs winget or choco, but fleet hosts (Win10 1507,
Win7) often have neither (`dism` alone does not count). Instead of failing
with `MANAGER_MISSING`, the agent silently provisions the build-appropriate
manager from the server mirror:

- **Adaptive:** build 19044+ (21H2) prefers winget with choco fallback;
  older builds get Chocolatey only (winget can never run there).
- **Mirror-first hybrid:** `GET /api/v1/agent/managers/manifest|winget|choco`
  (sha-pinned, staged by `scripts/sync-managers.ps1`); falls back to public
  internet only when the mirror has nothing.
- **Silent:** provisioned in the background at most hourly
  (`DataDir/managers/provisioned.json` tracks mirror sha + last attempt)
  and right before `pkg_update` execution; every failure is a log line and
  the original gate refusal is preserved as fallback.

## On-demand app packages

Nothing is pre-staged. When an app is first needed, the operator stages it
(`scripts/sync-packages.ps1 -App <name> -Version <ver> -Url <msi>` or
`POST /api/v1/settings/packages/stage`), and agents fetch it sha-verified
via `GET /api/v1/agent/packages/:app`, install with `msiexec /quiet`, then
delete the transient copy after verified success. The server keeps staged
MSIs iff the `package_mirror_retain_server` toggle is ON (default);
otherwise it is a pass-through cache (fetch upstream, stream, delete).
