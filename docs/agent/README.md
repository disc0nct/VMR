# VMR Agent — Overview

The **agent** (`agent/supervisor/`, Go, zero-dep module `vmr-agent`) runs on
each Windows/Linux host in the fleet and reports inventory to the VMR platform.
It is the component that lets the platform *act on the host*: a signed
command delivered over the heartbeat can install/update packages, change
config, run scripts (sandboxed), reboot, remove kernels, and so on.

## Where it lives

```
agent/supervisor/          Go module (go 1.27). Entry: main.go
  main.go                  auto-enroll, heartbeat loop, command execution, result reporting
  command_envelope.go      AG-001: signed command wire contract (server signs, agent verifies)
  result_proof.go          AG-003: device-signed result proofs + enrollment proof of possession
  enrollment flows         auto-enroll (main.go), EST (est.go)
  managers.go              built-in package managers (winget/choco/winget-legacy; winget)
  collectors.go            inventory + software/port/service/pending-reboot collectors
  posture.go               Lynis / Apotrope posture audits, provisioning, report push
  versiondialect.go        RPM/DEB version-compare dialects (rpmvercmp vs Debian-style)
  failover.go              server URL pool (failover list), origin pinning rules
  hostlease.go             AG-020: host-execution lease for the package family (mutual exclusion)
  stopscope.go             AG-028: stop-cancels-work scope (child-process trees)
  attempt_journal.go       AG-022: durable in-flight/completed attempt records
  service_windows.go / service_other.go  Windows SCM + POSIX signal handling (armStopSignals)
  queue_replay_test.go etc. behavioral contracts
```

Shared contracts and their mirrors: `shared/command-envelope.ts` (agent reads
`command_envelope.go`), `shared/result-proof.ts` (agent reads `result_proof.go`),
`shared/remediation-contract.ts` (server + console). See [../api/contracts.md](../api/contracts.md).

## Startup at a glance

See [architecture.md](architecture.md).

## Identity

- **Device identity**: RSA keypair + CSR + TLS cert issued by the platform,
  stored in `DataDir` (`device.key`, `device.crt`, `ca.crt`, `device_fingerprint`).
  Requests pin it with `X-VMR-Cert-Fingerprint` (colon/case-blind compare).
- **Result identity**: Ed25519 keypair, generated on-device *before* the first
  enrollment request (AG-003). The server never generates or transports a
  result private key. See [command-verification.md](command-verification.md).

## Data and durability

- `DataDir` (`config.json`, `device_id`, identity files, `queue/`) — 0700/0600.
- Offline queue: JSON envelopes in `queue/` (AG-022, see [offline-durability.md](offline-durability.md)).

## Builds

Modern: `cd agent/supervisor; go build -o vmr-agent.exe .`
Legacy Win7: `scripts/build-agents.ps1` (see [legacy-build.md](legacy-build.md)).

## Related docs

- [architecture.md](architecture.md) — startup, main loop, collectors
- [enrollment.md](enrollment.md) — enrollment flow (auto + EST)
- [command-verification.md](command-verification.md) — envelope verify, allow-list, nonce, timeouts
- [offline-durability.md](offline-durability.md) — disk queue
- [hardening.md](hardening.md) — service lifecycle, stop scope, AG-028
- [../api/auth.md](../api/auth.md) — server-side enrollment, heartbeat, identity
- `agent/supervisor/LEGACY-BUILD.md` — copy at [legacy-build.md](legacy-build.md)
