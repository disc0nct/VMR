# Flow: remediation → signed result

The CVE/KB remediation lifecycle: a `RemediationTask` is created, dispatched via
`dispatchTaskCore` (`modules/remediation/routes.ts`), delivered to the agent as a
signed envelope, executed on the host, and its result is posted to the
device-authenticated route `POST /remediations/:id/result`
(`remediationRouter.post('/:id/result')` in `backend/src/modules/remediation/routes.ts`),
where the server verifies the device's signature and records the outcome.

Cross-cutting primitives (shared with posture, scan, agent commands):

- `lib/command-envelope.ts` — `CommandEnvelopeV1` shape + canonical signing bytes
  (fixed field order, sorted nested keys; mirrors `shared/command-envelope.ts` and
  `agent/supervisor/command_envelope.go`).
- `lib/command-store.ts` — the command-store: `CommandNonce` reservations,
  `commitSignedEnvelope`, `acceptCommandResult`, `DeviceResultKey` registration.
- `worker/command-bus.ts` — local long-poll delivery: `pushCommands` resolving
  a waiter is the delivery; Redis is an optional second hop only.
- `lib/result-proof.ts` — Ed25519 device-signed result proofs.
- `lib/audit-chain.ts` — the audit hash chain (see [`audit-chain.md`](audit-chain.md)).

## 1. Task creation

`POST /remediations` (manual): creates `RemediationTask` with
`action` ∈ `{patch_install, pkg_update, pip_update, npm_update, software_remove,
service_disable, registry_set, firewall_rule, config_hardening, script_run_sandboxed,
rollback, precheck, postcheck, offline_pkg_install}`, `paramsJson`, `payloadHash`,
`signature` (stamped later at dispatch). Statuses (see `lib/statuses.ts`):
`pending_approval` → `scheduled` → `dispatched` → `executing` → `success|failed|verified|verify_failed`,
plus terminal `rejected`, `cancelled`, `rolled_back`.

Auto-create: `maybeAutoRemediate` (inventory module) → `dispatchTaskCore` (AG-001 shared gate).

## 2. Dispatch: `dispatchTaskCore(req, res)`

The single core shared by the manual `POST /remediations/:id/schedule` route and
`worker/auto-dispatch.ts`. Gate stack, in order:

1. `validateBody`, `loadTask`, `assertTaskInTenant`.
2. Terminal-task guard (409 CONFLICT).
3. `offline_pkg_install` pin check + Track-D opt-in gate (403 FALLBACK_BLOCKED).
4. Pre-dispatch KB gate (`checkKbInstallable`, 409 KB_NOT_CATALOGUED).
5. Package-manager capability gate (`checkPkgManagerCapable`, 409 MANAGER_MISSING).
6. **Package-operation mutex** (AG-020): one in-flight package op per device across
   `{pkg_update, pip_update, npm_update, software_remove, offline_pkg_install,
   patch_install, wua_update, rollback}`; advisory read + CAS in the SAME Serializable
   transaction as the claim (409 PACKAGE_OP_BUSY); `ignoreMutex` break-glass is
   admin-only and always audited.
7. Precheck (`runPrecheck`): free-disk resolution order — request claim → host
   `Agent.diskJson` (<30 min) → stored `paramsJson.freeDiskMb` (floor) → legacy 2048
   default (flagged `precheck_unverified`); `runPrecheck` then gates disk ≥500MB and
   connectivity.
8. Maintenance-window enforcement (423 WINDOW_BLOCKED; enforcement is default-on via
   `maintenance_windows` setting, `force` is break-glass).
9. Freeze gate (423 FROZEN) and **blast-radius cap** (429 BLAST_RADIUS via
   `blastRadiusExceeded`).
10. Rollback snapshot: `task.rollbackJson` is preserved on re-dispatch; otherwise
    `preState` = observed inventory state read from the device.
11. **Orchestrator routing**: permissive per-tenant AWX policy → `triggerAwxJob`
    (playbook + limit hostname + merged extraVars; `awx-receipt.ts` classifies
    launch outcome: simulated / refused / positive job id).
12. **CAS claim**: `remediationTask.updateMany({ where: { id, status ∈
    DISPATCH_NON_TERMINAL }, data: { status: 'dispatched', windowId, rollbackJson } })`
    — mutex decided inside the same Serializable transaction (P2034 → 409).
13. Envelope: task-attempt path (`issueTaskCommand` with persistence 'task-attempt')
    or delivery path; stamps `task.signature`/`payloadHash`.
14. Dry-run decision read back from the signed envelope (`signedDryRun`).
15. Finding promoted to `in_progress` (skipped for signed dry runs).
16. Delivery:
    - **Agent path**: `publishCommand` via the command bus — local-first
      (`local-delivered` = a long-poll waiter took it) or `local-queued`.
    - **AWX path**: receipt on success; `awx_launch_refused` releases the row back to
      `scheduled` (no dispatch claim), with `agentFallbackAuthorized` policy.

## 3. Command store (`lib/command-store.ts`)

The wire nonce never persists; only `nonceHash` (SHA-256). Flow:

- `beginCommandAttempt`: reserves a `CommandNonce` row (`state: 'reserved'`,
  `attempt = max(attempt)+1`), expires stale rows (`reserved|ready` past `expiresAt`),
  refuses live ones (`COMMAND_ATTEMPT_ACTIVE`), returns the wire nonce transiently.
- `commitSignedEnvelope` (in one tx): asserts task/identity/nonce binding, re-derives
  the canonical wire bytes, checks `envelopeHash`/`payloadHash`/`envelopeJson`
  equality, CASes the task `pending_approval|scheduled → dispatched`, flips the nonce
  to `ready` with the redacted `envelopeJson` (`dispatchable: false`).
- The agent long-polls `collectCommands`; delivery is `collectCommands`/`pushCommands`.

## 4. Agent result: `POST /remediations/:id/result`

Validated shape: `exitCode` (finite number), `stdout`, `preHash`, `postHash`,
`resultProof`, device fingerprint header (`X-VMR-Cert-Fingerprint`).

1. Posture fallback first (`handlePostureCommandResult`) — see [`posture.md`](posture.md).
2. `acceptCommandResult` (AG-003): resolve by `nonceHash`. An existing receipt is
   returned before nonce expiry/state checks; otherwise require an unconsumed,
   unexpired `ready` attempt whose task/device/tenant/action match. Verify the
   v1/v2 Ed25519 proof with the enrolled result key. The HTTP route independently
   compares top-level `exitCode` with the signed value. When supplied, optional
   top-level `resultKind`, `simulated`, `kernelState`, `rawExitCode`, and
   `rebootRequired` must exactly match `resultProof` at the route precheck;
   omitted optional fields are derived from the proof. The route passes the
   supplied or derived values to the store, which independently compares them
   with the signed body and requires the signed `pkgPreflightHash` to equal the
   server-computed digest; blank and null `kernelState` normalize identically.
   Then insert the unique `CommandResultReceipt` + `consumedAt` CAS under the shared task-result lock in
   one transaction. Structured `pkgPreflight` requires v2; its signed hash must
   equal SHA-256 of canonical UTF-8 JSON of the submitted fact. A replay returns
   the original receipt (409 `RESULT_REPLAY`) with no second transition unless
   the route reauthenticates an exact stored match on an open task and resumes
   that already-authenticated result.
3. Terminal/late guards: `cancelled`, other terminal statuses — keep result for
   forensics, audit `remediation.result_after_cancel|result_after_terminal`.
4. `attestation = device | none | operator-claimed`; resultJson gains
   `resultReceiptId`, `proofVerifiedAt`, and (for a verified receipt)
   `resultProof`.
5. Status: `success` (exit 0 or 3010) or `failed`; server-side guards coerce
   `TOOL_MISSING` (exit 127 / "command not found" stdout) and `NOT_APPLICABLE`
   (wusa 0x80240017 / DISM 50; auto-dismisses the linked open finding).
6. CAS claim: `updateMany({ where: { id, status ∈ OPEN_TASK_STATUSES }, data:
   { resultJson, status } })` — races with operator cancel/timeout lose and get a
   409 with forensics.
7. Failed → finding demoted to `failed` (reopenable).
8. Audits: `remediation.succeeded|failed`; webhook dispatch (`modules/integration/dispatcher.js`).
9. Circuit breaker feed (`breaker-instance`), manager facts reconcile, SLA timing
   recomputation on findings.

### Candidate preflight provenance (`pkgPreflight`)

A structured apt candidate fact is host evidence only when the task is a
non-dry-run device execution and a durable, non-simulated `device` receipt stores
the exact same preflight, signature, and exit code. The task result must also
carry a v2 proof whose `pkgPreflightHash` matches the independently computed
canonical-JSON SHA-256. Operator-claimed, dry-run, simulated, copied-metadata,
and receipt-only facts are ignored at ingest, dispatch, manual verify, and
auto-verify. The dispatch scan skips newer unauthenticated results within the
six-hour TTL so they cannot mask an older genuine block; a completed inventory
scan after `observedAt` retires the fact, while a heartbeat does not.

New receipts persist the public key that authenticated them. Receipts created
before migration `20261126090000_result_receipt_key` do not: replay falls back
to the current device key and may be unverifiable after result-key rotation.
The migration does not repair those historical rows.

## 5. Workers that drive the lifecycle

- **`worker/task-timeouts.ts`** — first 90s, then 60s. `sweepTimedOutTasks`:
  for each `dispatched|executing` task past `actionTimeoutMs`, fail it
  (`status: 'failed'`, overlay `timeout: true, errorClass: 'timeout'`) and, if under
  the 24h-chain `MAX_AUTO_RETRIES`, create a new `scheduled` retry; feed the breaker.
  Race-safe claim: result acceptance and the sweeper share `withTaskResultLock`;
  PostgreSQL also takes `lockTaskRow` inside the transaction. On SQLite the
  process lock covers the deferred-transaction window; multi-process SQLite is
  not supported. The sweeper checks for a durable receipt **before** its
  `(id, updatedAt, status)` claim. Timeout first means the task is failed and a
  later result is refused without a receipt; receipt first means the timeout is
  vetoed and authenticated replay can recover the open task. No retry/audit/breaker
  fire for a lost row. AG-022 defer: skip fail+retry while an unresolved attempt
  exists and the device is still heartbeating; at budget+15min it fails anyway
  (`remediation.attempt_lease_expired`). WK-007 demotion: the finding demotion to
  `failed` is a CAS requiring NO live remediation work
  (`remediationTasks: { none: { status ∈ open } }`), withheld rows counted in
  `demotionSkipped`.
- **`worker/auto-dispatch.ts`** — 45s first, then 60s. `autoDispatchScheduled`:
  `status='scheduled'` tasks older than `SETTLE_MS` (30s) via `dispatchTaskCore`;
  classify response → `dispatched`, `blocked` (window/mutex/freeze retry, audit
  once), terminal (PRECHECK_FAILED), doomed (MANAGER_MISSING / KB_NOT_CATALOGUED /
  FALLBACK_BLOCKED → fail once, breaker feed, `needs_attention`), unclassified, or
  WORKER_CORE_THREW (fault class, backoff, 5-attempt ceiling then fail). The worker
  also runs the backlog sweep `sweepBacklogAutoRem` (see below) once per tick.
- **`worker/scan-scheduler.ts`** — 5-min cadence.
- **`worker/abandoned-runs-sweep.ts`** — 5-min cadence.

### Backlog sweep (`sweepBacklogAutoRem`, auto-dispatch.ts)

Walks open `finding`s (`status ∈ {open, triaged}`, `riskScore ≥ minThreshold`,
`evidenceKind ∈ {correlation, trivy}`) on a keyset traversal (`SWEEP_WINDOW` = 25,
`SWEEP_MAX_PASS_PAGES` = 200, traversal in-process), per-tenant override policies
(`overridePoliciesByTenant` — permissive per-device, R6-4). Per finding:
per-tenant threshold re-check, real software name only (targets of lockfiles
excluded), vendor-routed action (`pip→pip_update`, `npm→npm_update`, else
`pkg_update`; kernel-pinned → `software_remove`), allowActions gate, permanent-
rejection check, open-task dedup (`targetCve`/`findingId`), 24h terminal-task
recency guard, `maybeAutoRemediate` trigger. Log line per tick:
`read/queued/blocked/repeats/deferred/contended/pass`.

### Reconciliation (WK-006, `reconcileOrphanedFindings`)

Boot/periodic pass in auto-dispatch: demotes findings left `in_progress` /
`remediation_approved` whose task chain is dead to `failed` (reopenable).

## 6. Key invariants

- **One dispatch claim per task**: re-dispatch of `dispatched` is allowed but re-signs
  (fresh nonce at delivery; never a replay).
- **Signed dry-runs never promote findings and never fall back to agent execution.**
- **Results are device-proof-verified; the server never signs a result.**
- **Structured candidate facts are v2-content-bound and receipt-matched**;
  unsigned or copied metadata is never host evidence.
- **Receipt and timeout claims are serialized**; a committed receipt vetoes a
  timeout, while a timeout that wins refuses a later new receipt.
- **Pre-migration receipt replay has an explicit upgrade limitation** after
  device result-key rotation; old rows do not carry their authenticating key.
- **Terminal tasks stay terminal**; retries are new rows.
- **All state transitions are compare-and-sets** — no unconditional writes over
  concurrently-moving rows.
