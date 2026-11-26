# VMR Agent — Hardening (Service Lifecycle, Stop Scope, AG-020/AG-022)

## 1. Service lifecycle

**Windows (SCM)** — `service_windows.go`:

- Install: `-svc install` creates the service `vmr-agent` (`StartAutomatic`) with
  the exe, `-svc run -config <path>`; `remove` deletes it; `start`/`stop` control it.
- `runAsWindowsService` (main.go) — when launched by the SCM without a console,
  re-execs the agent under the SCM.
- The SCM **is the lifecycle authority**: `armStopSignals` is deliberately inert
  under the SCM.

**POSIX (Linux)** — `service_other.go` + `armStopSignals` (called in
`runAgent`, main.go:10749):

- Handles SIGINT + SIGTERM via `armConsoleSignals`: runs the same stop protocol
  as the SCM, then `os.Exit(0)`.

**Shared stop protocol (`runStopProtocol`)** — the SAME protocol both paths run,
deliberately. See §2.

## 2. Stop scope (AG-028) — `stopscope.go`

Two halves:

1. **Cancellation**: `hostStopScope` (stopscope.go:100) holds a handle on every
   child process TREE the agent has running. `inflightCommands.requestStop` marks
   the scope stopped, which closes its channel and terminates those trees — a
   command blocked in `runCmdFullEnv`'s select wakes within milliseconds instead
   of running out a 45-minute budget while the operator waits for a service that
   never returns.
2. **Reporting**: commands that cannot finish are abandoned and REPORTED —
   `runStopProtocol` (stopscope.go:213) posts one result per unfinished command
   via `abandonInFlight` ("stopped by agent: this host is stopping for
   maintenance and could not finish …, so it was abandoned. Its outcome is
   UNKNOWN - re-check the host before retrying.").

- **Shared protocol**: `runStopProtocol` runs on BOTH the SCM path and the POSIX
  signal path (deliberate: `sc stop` and `systemctl stop` must not be two
  different protocols).
- A command arriving AFTER the stop is also refused and reported
  (`reportShutdownRefusal`).

## 3. Host execution lease (AG-020) — `hostlease.go`

- Serializes the **host-mutating package family** (apt/dpkg, rpm family,
  WUSA/TrustedInstaller, pip/npm) — the operations where the row's blast radius
  is concrete ("apt/dpkg/WUSA/manager locks, interleaved package database
  writes").
- Non-package actions (precheck, postcheck, run_scan, posture_audit,
  snapshot_create, registry_set) skip the lease so they never queue behind a
  45-minute patch install.
- Taken in `execute()` AFTER in-flight registration and before any host mutation
  (`acquire(taskID, action, effectiveLeaseWait())`). Refusals are reported.

## 4. Attempt journal (AG-022) — `attempt_journal.go`

- `markAttemptStarted` writes `<DataDir>/attempts.json` AFTER signature verify,
  BEFORE the executor (a record written after the work began cannot distinguish a
  crash mid-command from a crash before anything ran).
- Dispositions: `attemptDone` (completed), `attemptUncertain` (started, no
  outcome); on re-delivery `attemptDone` → skip, `attemptUncertain` → report
  (`reportUncertainAttempt`) unless the action is read-only (`attemptReRunnable`).
- `reconcileAttemptJournal` runs at boot, BEFORE anything else network-bound.
- Heartbeat carries `unresolvedAttempts` (count + sample, max 8) so the platform
  can see when a host cannot say how a command ended.

## 5. Misuse guards elsewhere

- **Tamper check** (`tamperCheck`): binary/identity tampering detection at startup.
- **Uninstall** (`handleUninstall`): device-removal commands are signed, reported,
  and self-terminate.
- **Kernel purges**: only authorized, provably-running (or honestly-unknown →
  refused) kernel-family removals (`kernelPurgeAuthorized`, `kernelStateForRemoval`).
- **Quiesce on uninstall**: package/result posts use short `tryPost` budgets so
  removal completes fast.
