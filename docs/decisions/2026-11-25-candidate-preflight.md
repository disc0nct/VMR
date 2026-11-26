# The agent reports the distro candidate; the backend decides reachability

Date: 2026-11-25
Status: Accepted — final-QA proof binding and receipt/timeout serialization applied; pre-migration receipt replay after key rotation remains limited
Finding: F-02 — `agent/supervisor/main.go`,
`backend/src/lib/auto-verify.ts`, `backend/src/modules/remediation/routes.ts`
Decision shape: see `docs/decisions/README.md`
Implemented by: `shared/result-proof.ts`, `agent/supervisor/result_proof.go`,
`agent/supervisor/main.go`, `backend/src/lib/result-proof.ts`,
`backend/src/lib/command-store.ts`, `backend/src/lib/task-result-lock.ts`,
`backend/src/lib/auto-verify.ts`, `backend/src/modules/remediation/routes.ts`,
`backend/src/worker/task-timeouts.ts`
Pinned by: `agent/supervisor/pkg_candidate_test.go`,
`agent/supervisor/result_attestation_test.go`,
`backend/src/lib/result-proof.test.ts`,
`backend/src/lib/auto-verify-candidate.test.ts`,
`backend/src/modules/remediation/candidate-gate.test.ts`,
`backend/src/modules/remediation/result-candidate.test.ts`,
`backend/src/lib/task-result-lock.test.ts`,
`backend/src/worker/task-timeouts.test.ts`

```json
{
  "id": "candidate-preflight",
  "date": "2026-11-25",
  "probe": {
    "action": "pkg_update",
    "manager": "apt",
    "command": ["apt-cache", "policy", "<package>"],
    "locale": ["LC_ALL=C", "LANG=C"],
    "when": "after the install attempt, so the fact describes the same instant as the result",
    "resultField": "pkgPreflight",
    "shape": { "source": "apt-cache-policy", "package": "string", "installed": "string", "candidate": "string", "status": "ok|unreachable", "observedAt": "ISO instant", "detail": "optional" },
    "signed": false,
    "boundByProof": "result proof v2 pkgPreflightHash"
  },
  "resultProof": {
    "version": 2,
    "domain": "vmr-result-proof-v2",
    "binding": "V2 appends pkgPreflightHash as one additional final field to the V1 signed field list",
    "hash": "lowercase SHA-256 over canonical UTF-8 JSON: object keys recursively sorted by UTF-8 byte order, JSON string escaping, no whitespace, array order preserved, safe integers only, -0 normalized to 0",
    "absent": "empty string when pkgPreflight is absent or null",
    "independentTopLevelEquality": "the HTTP route independently compares top-level exitCode with the signed exitCode",
    "optionalTopLevelEquality": "when supplied, resultKind, simulated, kernelState, rawExitCode, and rebootRequired must exactly match resultProof at the route precheck; blank and null kernelState normalize identically",
    "omittedOptionalFields": "omitted optional top-level fields are derived from resultProof before the store comparison",
    "storeComparison": "the command store independently compares the received values with the signed proof body",
    "digestEquality": "signed pkgPreflightHash equals the server-computed canonical JSON SHA-256 of the submitted fact",
    "structuredPreflightWithoutV2": "refused with PKG_PREFLIGHT_UNSIGNED"
  },
  "verdictOwner": "backend",
  "blockingRule": "candidate < targetVersion AND installed == candidate",
  "nonBlocking": ["no fact", "invalid fact", "stale fact", "future fact", "package mismatch", "candidate meets target", "installed below candidate", "installed moved", "reboot required"],
  "factTtlMs": 21600000,
  "dispatchRefusal": { "status": 409, "code": "CANDIDATE_BELOW_TARGET", "forceBypass": false },
  "resultIngest": { "taskStatus": "verify_failed", "errorCode": "CANDIDATE_BELOW_TARGET", "findingStatus": "failed" },
  "provenance": {
    "required": "non-dry-run device execution with a durable receipt whose stored preflight, signature and exit code match the task result",
    "operatorClaimed": "ignored",
    "simulated": "ignored",
    "heartbeatRefresh": "ignored",
    "inventoryRefresh": "a completed scan finished after observedAt retires the fact before the TTL",
    "newerUnauthenticatedResult": "skipped within the TTL window so it cannot mask an older genuine candidate block"
  },
  "resultTimeoutRace": {
    "serialization": "result acceptance and timeout claiming share a per-task process lock; PostgreSQL also takes a row lock inside each transaction",
    "sqliteTopology": "the process lock covers SQLite's deferred-transaction window; multi-process SQLite is not a supported topology",
    "timeoutFirst": "the task is failed; later result acceptance rechecks the non-open task and refuses without creating a receipt",
    "receiptFirst": "the receipt commits; the timeout transaction checks for a receipt before its claim and vetoes, preserving authenticated replay recovery",
    "replayLookup": "an existing receipt is returned before nonce expiry/state checks; the route reauthenticates it and resumes only an exact match on an open task"
  },
  "replayKeyRotation": {
    "newReceipts": "persist resultKeyId and resultPublicKeyB64 from the key that authenticated the original result",
    "preMigrationLimitation": "receipts created before 20261126090000_result_receipt_key have neither field; replay falls back to the current device key and may be unverifiable after result-key rotation"
  },
  "oldAgentBehavior": "fail open; the existing stdout prose no-op matcher remains the fallback",
  "rollout": "separate approval; never publish a dirty-tree fleet binary without explicit consent"
}
```

## What was decided

**The host reports a fact; it does not own the vulnerability policy.** The Go
agent already has a dpkg-parity comparator, but the required fix version is a
finding/advisory concept. A second comparator in Go would be a restated
derivation. The agent therefore runs a read-only, argv-only `apt-cache policy`
probe and attaches the installed/candidate versions to the `pkg_update` result.
The backend's existing dialect-aware `compareVersions` makes the verdict.

**Probe after the install, not before.** A successful upgrade changes both
`Installed` and `Candidate`; probing before would report the old candidate and
could falsely park a real fix. The post-install fact describes the same instant
as the command outcome.

**Only a terminal no-op blocks.** The candidate must be below the required
version AND the installed version must already equal that candidate. If a newer
candidate exists, the upgrade simply did not take and remains retryable. Missing,
stale, future, mismatched or unreadable facts fail open so an old agent or a
transient probe failure cannot block legitimate work.

**The fact must be device-provenanced and content-bound.** A write-role JWT can
post an operator-claimed result, and a dry run can carry arbitrary metadata.
Structured `pkgPreflight` therefore requires result proof v2. V2 appends
`pkgPreflightHash` as one additional final field to the V1 signed field list.
The digest is SHA-256 over canonical UTF-8 JSON of the fact: object keys are
recursively sorted by UTF-8 byte order, strings use JSON escaping, there is no
whitespace, arrays preserve order, numbers are safe integers, and `-0`
normalizes to `0`. It is the empty string when the fact is absent. The server
independently computes the submitted fact's digest and requires it to equal the
signed value.

The HTTP route independently compares the top-level `exitCode` with the signed
`exitCode`, so a valid signed failure cannot be posted as top-level exit 0. When
supplied, optional top-level `resultKind`, `simulated`, `kernelState`,
`rawExitCode`, and `rebootRequired` must exactly match `resultProof` at the
route precheck. Omitted optional fields are derived from `resultProof`. The
route passes the supplied or derived values to `acceptCommandResult`, and the
command store independently compares those received values with the signed
proof body.

**Blank and null `kernelState` normalize identically.** The current Go agent always
includes top-level `kernelState`, using `""` for ordinary non-kernel actions.
The route normalizes that blank value to `null` before the command-store
comparison, matching proof normalization. A non-empty mismatch is still refused.

The backend then accepts the fact only from a non-dry-run device execution with
a durable receipt whose stored preflight, signature, and exit code match the
task result. Receipt presence by itself is not enough. The same rule applies to
immediate result ingest, the later dispatch gate, manual verification, and
auto-verify.

**Receipt and timeout claims have one order.** Result acceptance and the timeout
sweeper share a per-task process lock; PostgreSQL additionally takes a row lock
inside each transaction. On SQLite the process lock covers the deferred
transaction window, and multi-process SQLite is not a supported topology. If the
timeout wins, it fails the task and later result acceptance refuses because the
task is no longer open. If the receipt wins, the timeout transaction checks for
a receipt before claiming and vetoes the timeout, so an exact authenticated
replay can still resume the open task. Replay lookup returns an existing receipt
before nonce expiry/state checks; the route then reverifies the proof and stored
projection rather than trusting the replay body.

**New receipts remember their signing key; old receipts do not.** New
`CommandResultReceipt` rows persist `resultKeyId` and `resultPublicKeyB64` from
the key that authenticated the original result, so replay survives device result
key rotation. Receipts created before migration
`20261126090000_result_receipt_key` have neither field. Replay of those old rows
falls back to the device's current key and may be unverifiable after rotation.
The migration adds nullable columns only; it does not reconstruct historical key
material, and this upgrade limitation is not fixed.

**A completed inventory scan is the repository-repair signal.** A heartbeat only
proves contact and never retires a candidate fact. Once a completed scan finishes
after the fact's `observedAt`, the operator has refreshed inventory and the old
fact stops blocking before its six-hour TTL. The dispatch lookup walks newest
first but skips dry-run, simulated, operator-claimed, no-fact, and otherwise
unauthenticated results within the TTL window, so a newer unauthenticated result
cannot mask an older genuine candidate block.

**A blocked result is terminal on the task.** The result ingest writes
`verify_failed` + `CANDIDATE_BELOW_TARGET` immediately, fails the linked finding,
and audits both. A later dispatch of the same package is refused with a 409 and
a concrete fix path. `force` does not bypass this gate because it already means
"bypass maintenance windows", not "ignore package-source reality".

## What was rejected

- A new `pkg_preflight` action: it would touch the action vocabulary, envelope
  gate, simulation plan, host lease, journal and backend enum for no additional
  truth.
- Comparing in Go: the backend already owns the dialect-aware comparator.
- Reusing `postcheck`: it needs an extra dispatch/task row and does not help
  unless the UI waits for it.
- Treating the unsigned probe as proof: like stdout, it is evidence. Its verdict
  can only lower a task to `verify_failed`; it can never verify, close or promote
  one.
- Accepting `pkgPreflight` without a v2 proof or trusting a digest the device did
  not sign: **reject**.
- Trusting receipt presence, copied proof metadata, or a top-level exit code that
  disagrees with the signed result: **reject**.
- Letting a newer unauthenticated result hide an older genuine candidate block:
  **reject**.
- Claiming pre-migration receipts are replay-safe after result-key rotation:
  **reject**; their authenticating public key was never persisted.

## Check a change against this

- A change makes the agent compare against `targetVersion`: **reject**.
- A change blocks when `installed < candidate`: **reject** (the upgrade is still
  available).
- A change lets `force` bypass `CANDIDATE_BELOW_TARGET`: **reject**.
- A change treats a missing probe as a block: **reject** (old agents must fail
  open).
- A change probes before the install: **reject** (it can misclassify a real fix).
- Structured `pkgPreflight` is accepted without result proof v2: **reject**.
- The signed `pkgPreflightHash` is not SHA-256 of canonical UTF-8 JSON, or the
  submitted top-level `exitCode` differs from the signed one: **reject**.
- A supplied optional top-level `resultKind`, `simulated`, `kernelState`,
  `rawExitCode`, or `rebootRequired` disagrees with `resultProof`: **reject**;
  omission remains backward-compatible.
- A candidate fact is accepted without an exact durable receipt match:
  **reject**.
- A timeout can fail a task after its receipt commits, or a result can create a
  receipt after a timeout has already closed the task: **reject**.
- A replay is trusted without reauthenticating the stored receipt and exact
  stored projection: **reject**.
- A change publishes the artifact to `agent/dist` without rollout approval:
  **reject**.

## Out of scope

First-contact prediction before a device has ever produced a fact, non-apt
managers, and fleet rollout. Those are separate changes; the prose fallback
still covers non-apt hosts.
