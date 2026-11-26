# VMR Agent — Architecture (Startup, Main Loop, Collectors)

`agent/supervisor/main.go` (entry `main()`, line 10797; runtime loop `runAgent`,
line 10656).

## Startup sequence (`main`)

1. Flags: `-config`, `-svc` (Windows service control), `-server`, `-token`, `-tokenEnv`.
2. `loadConfig(cfgPath)` — reads `config.json` (default `config.json` next to the binary).
3. `os.MkdirAll(DataDir, 0700)` and `os.MkdirAll(queueDir, 0700)`; `openLogFile` writes the
   rolling log `<DataDir>/vmr-agent.log` (0-mode rotation every 10 min).
4. `tamperCheck()` — early tamper detection of the binary/identity files.
5. Windows service path: if launched by the SCM without a console, `runAsWindowsService`
   (`service_windows.go`) re-execs the agent via the SCM and returns.
6. Device ID resolution:
   - `VMR_DEVICE_ID` env wins, then the `device_id` file in `DataDir`.
   - If neither and `EnrollToken` is set: **auto-enroll** (`enroll(cfg)`), then persist
     `device_id` and update `config.json` with the server public key. A stub/failed
     identity exits 1 so the supervisor restarts with backoff and retries
     (`enrollRetryDelay`).
   - Else: exit 1 with "no device_id and no enroll token".
7. `runAgent(cfg, deviceID)`.

## Main loop (`runAgent`, line 10656)

```
1. reconcileAttemptJournal(cfg, deviceID)      // AG-022: report unresolved attempts from disk (first, before network)
2. go ensureTools(cfg)                          // trivy/osquery provisioning in background
3. go func() { ensureTrivyDBFresh(cfg); doInventory() }()   // initial inventory (concurrent with heartbeats)
4. go func() { runPostureAuditAndPush(cfg, deviceID) }()     // initial posture audit (Lynis/Apotrope, minutes)
5. scanTicker   := time.NewTicker(6h); doInventory()+ensureTrivyDBFresh on fire   // scheduled security scan
6. postureTicker := time.NewTicker(24h); runPostureAuditAndPush on fire           // daily posture audit
7. armStopSignals(cfg, deviceID)               // AG-028: POSIX stop handling; inert under the SCM
8. for {
     cfg, ok = heartbeat(cfg, deviceID)        // long-poll (≤25s server hold); processes pushed commands
     maybeRenewDeviceCert(cfg, deviceID)       // advisory: renewal must never break the loop
     if !ok { hbFails++; sleep(heartbeatBackoff(hbFails) + jitter≤5s) }   // 30s → 480s ladder
     else   { hbFails = 0; sleep(5s + jitter≤5s) }
     select { scanTicker.C / postureTicker.C / default }
   }
```

Notes:

- Self-updates are push-driven (`self_update` command) — no ticker in the loop.
- The heartbeat IS the command channel: `heartbeat()` (line 7331) long-polls
  `POST /api/v1/agents/:id/heartbeat?wait=25000` via `tryPostPoll` (45s client
  timeout), then decodes and verifies every pushed `CommandEnvelopeV1`
  (verify order in `docs/agent/command-verification.md`), marking dedup state,
  and `go runSignedEnvelope(...)` per command.
- Heartbeat also advertises `serverUrls` (AG-007: fail-safe merge — only
  operator-configured origins) and self-heals a missing/stale server public key
  when the installer fingerprint matches (TOFU adoption).

## `doInventory()` (in `runAgent`)

- `collectInventory(cfg)` — builds the inventory map (os, osVersion, osBuild,
  arch, hostname, ipAddress, collectors: software, ports, services, pendingReboot).
- `setLastInventoryHash(...)` — heartbeat advertises this until the next push.
- `POST /api/v1/agents/:id/inventory` via `tryPostBulk` (10-minute first attempt);
  on failure `enqueueTo(invPath, b)` — durably queued (see
  [offline-durability.md](offline-durability.md)).
- Scheduled scans reuse the same payload shape (`os/osVersion/osBuild/arch/hostname/ipAddress/collectors`).

## Collectors (`collectors.go`)

Per-platform collectors, each returning `map[string]interface{}` rows:

- **Software**: Windows — Choco (nuspec parsing), WinGet, OneGet, CBS/MSI hotfix
  (`wmic`/`Get-HotFix`/`Get-CimInstance` paths); Linux — dpkg (`dpkg-query`),
  pacman, apk, rpm/yum/dnf/zypper/dnf (`versiondialect.go` for EPOCH/VERSION/RELEASE
  compare), pip (`pip freeze`), npm (`npm ls --json`), os-release parsing for
  Mint/Ubuntu (`mintUbuntuBase`), rolling-distro handling (openSUSE), `dpkg-status`
  parsing, `rpmQueryFormat` output parsing.
- **Ports**: Windows (`netstat -ano`-style via `netstat` + WMI enrichment),
  Linux (`/proc/net/tcp*`, `ss` fallback); enrichment with process names.
- **Services**: Windows (`sc query`), Linux (`systemctl`/`service`).
- **Pending reboot**: `pendingRebootCollector` — Windows (reboot-required hotfix
  reasons), Linux (kernel-state probes via `/proc/version`, boot artifacts).
- `collectInventoryNative()` — the native entry (dispatches by GOOS).

Collectors are read-only; the only host-mutating actions run as signed commands
(`execute()`), never from the collectors.

## Execution path (`execute`, main.go:4088)

1. Refuse if signed dry run (double-layer: `executeSignedEnvelope` never calls
   this; `execute` re-checks).
2. `inflightCommands.begin(taskID, action)` — in-flight registry; refuse if a
   stop has been requested (AG-028).
3. Package-family actions acquire `hostExecutionLease` (AG-020, `hostlease.go`)
   — serializes apt/dpkg, rpm family, WUSA/TrustedInstaller, pip/npm.
4. Dispatch per action: `run_scan` (collect + push, verdict returned),
   `precheck`/`postcheck`/`rollback`/`self_update`/`posture_audit`, else the
   pkg-manager handlers (`execWindows`/Linux equivalents).
5. `reportCommandResult` → `postResult` (`POST /api/v1/remediations/:id/result`)
   + `markAttemptCompleted` (AG-022).

## Posture (`posture.go`)

- `runPostureAuditAndPush` → `runLynisAudit`/`runApotropeAudit` → `POST` push to
  the platform; failures are queued (`posturePushShouldQueue`).
- Last-audit state persisted to `posture-last-audit` (tool, version, at, queued)
  and surfaced in the heartbeat (`postureLastAuditAt` etc.).

## Managers (`managers.go`)

- `selectManagerForBuild` (Win7 legacy-aware), `ensureManagersFromServer` —
  installs winget (or the legacy manager) from the server mirror in the background
  when the host reports none usable; tracked in `managers-provisioned` +
  `managers-streak` files and surfaced in the heartbeat (`manager.provision_failed`).

## Timeouts (quick reference)

| Operation | Budget |
|---|---|
| `tryPost` (general) | 120s first attempt |
| `tryPostPoll` (heartbeat) | 45s client (server holds ≤25s) |
| `tryPostBulk` (inventory) | 10 min |
| `collectorQueryTimeout` | 60s |
| `scriptRunTimeout` | 9 min (script_run_sandboxed) |
| `newAgentHTTPClient` | 120s default; 15s for failover rotation |
