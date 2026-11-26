# VMR Agent — Command Verification (Envelopes, Allow-list, Nonce, Timeouts)

Agent half of AG-001 (envelope verify) and AG-003 (result proofs). Contract
statement: [shared/command-envelope.ts](../../shared/command-envelope.ts),
[shared/result-proof.ts](../../shared/result-proof.ts); Go mirrors:
`command_envelope.go`, `result_proof.go`.

## 1. The verification order (AG-001)

From `heartbeat()` (`main.go:7720-7986`) and `executeSignedEnvelope`
(`main.go:4000`):

```
1. decode        decodeCommandEnvelope(raw)          — strict wire decode (see §2)
2. device        env.DeviceID == this device        — refusal silent
3. gate          commandRequiresServerKey(action)   — only pre-enrollment inventory may pass
4. prove         verifyCommandEnvelopeAt(env, pub, now)   — shape + hash + signature + window
                 (BEFORE dedup: an unverified envelope must not burn the task id)
5. dedup         inFlightOrDone(env.TaskID) / durableAttemptDisposition(env.TaskID)
6. execute       go runSignedEnvelope(...)          — re-verifies, then executes or reports dry run
```

`executeSignedEnvelope` re-runs `verifyCommandEnvelopeAt` first, then branches:
`env.DryRun` → `ActionResult{Simulated: true, DryRun: true, ExitCode: 0}` +
`reportDryRunResult`; otherwise `execute(...)`.

Nothing before step 4 may touch the filesystem, a download, posture-tool
provisioning, or the executor.

## 2. Strict decoding — `decodeCommandEnvelope` (command_envelope.go:409)

Refuses (before any signature check, so probes get no feedback):

- legacy shapes (`{id, action, params, payloadHash, signature}`), unknown fields,
  duplicate keys, non-version-1 commands, bad types.
- field-shape rules (`validateCommandEnvelopeFields`): bare-token regexes for
  taskId/deviceId/tenantId/nonce; ≤32 artifacts; `expiresAt.After(issuedAt)`;
  artifact kind regex, http(s) URLs ≤2048 chars, non-negative sizeBytes,
  64-hex sha256, keyId regex, `payloadHash`/`signature` regexes.

`ErrCommandActionNotAllowed` is the one refusal that is REPORTABLE: the gate
runs inside decode before the signature is verified, so the caller must first
run `proveServerSignedCommand` (shape + hash + signature + window, without the
action gate) to prove the envelope is server-signed before acting on the sentinel.

## 3. Signature verification — `verifyCommandEnvelopeAt` (command_envelope.go:799)

1. `validateCommandEnvelopeShape` (fields + action gate).
2. Recompute the canonical bytes: `canonicalEnvelopeBytes(env)` — top-level keys
   in `COMMAND_ENVELOPE_V1_FIELDS` order (version, taskId, deviceId, tenantId,
   action, params, dryRun, nonce, issuedAt, expiresAt, artifacts), nested
   objects sorted lexicographically.
3. `payloadHash` must equal `sha256(canonical bytes)` (hex).
4. Ed25519 signature must verify against the **pinned server public key**
   (`ServerPubKey` in config, set at enrollment; fingerprint check via
   `serverKeyFingerprintMatches`).
5. Issue window: `issuedAt` not after `now + commandClockSkew` (5 min,
   UTC-normalized) and `expiresAt` after now.

`verifyCommandEnvelope` is a no-freshness wrapper around
`verifyCommandEnvelopeAt(env, key, time.Time{})`. It is currently exercised by
tests, not by a production caller. Production acceptance uses
`verifyCommandEnvelopeAt` with the current time.

## 4. Action allow-list

- **Agent**: `commandAllowedActions` (command_envelope.go:104) — 23 actions:
  patch_install, pkg_update, pip_update, npm_update, software_remove,
  service_disable, registry_set, firewall_rule, config_hardening,
  script_run_sandboxed, run_scan, wua_update, precheck, postcheck, rollback,
  uninstall_agent, self_update, self_update_windows, self_update_linux,
  system_reboot, snapshot_create, posture_audit, offline_pkg_install.
- **Server**: `createSchema.action` enum in `modules/remediation/routes.ts` —
  20 actions (aliases self_update_windows/self_update_linux + posture_audit are
  declared asymmetries; see [../api/contracts.md](../api/contracts.md)).
- `validateCommandEnvelopeAction` — the gate used by both decode and
  `proveServerSignedCommand`.

Reporting of the not-allowed refusal: `handleRefusedCommand` →
`classifyRefusal` → `reportActionNotAllowed` (exitCode 1, `errorClass:
action_not_allowed`) — only for `errors.Is(derr, ErrCommandActionNotAllowed)`
AND a verified server signature (proveServerSignedCommand). Other decode
failures are silent (heartbeat is unauthenticated on the LAN — answering probes
is a probe).

## 5. Nonce

- The envelope carries one `nonce`; `deliveryFor(env, deviceID)` builds the
  `commandDelivery` `{TaskID, DeviceID, TenantID, Action, Nonce}`. Signed task,
  device, tenant, action, and nonce fields come from that delivery identity.
  Result kind, simulation flag, kernel state, exit codes, reboot flag, completion
  time, and preflight hash come from the execution/signing inputs
  (`mergeSignedResult`, `signResultForDelivery`), not from `delivery`.
- The agent signs `ResultProofV2` under `vmr-result-proof-v2`. It keeps every v1
  field, including the authoritative nonce, and appends `pkgPreflightHash` as one
  additional final signed field: lowercase SHA-256 over canonical UTF-8 JSON of
  `pkgPreflight` (object keys recursively sorted by UTF-8 byte order, JSON string
  escaping, no whitespace, array order preserved, safe integers only, and `-0`
  normalized to `0`), or empty when absent. The server re-derives those bytes,
  independently compares the signed exit code with the top-level result, and
  requires any supplied optional top-level `resultKind`, `simulated`,
  `kernelState`, `rawExitCode`, and `rebootRequired` to match the proof at the
  route precheck; blank and null `kernelState` normalize identically. Omitted
  optional fields are derived from the proof. The nonce is consumed exactly once.
- Artifacts: a URL not present in the signed `artifacts` array is never fetched
  (packages.go gate) — a signed command cannot be turned into "download whatever
  the param says".

## 6. Timeouts (quick reference)

| Operation | Budget |
|---|---|
| `tryPost` (general posts, e.g. inventory) | 120s first attempt |
| `tryPostPoll` (heartbeat long-poll) | 45s client (server holds ≤25s, `?wait=25000`) |
| `tryPostBulk` (inventory uploads) | 10 min |
| `collectorQueryTimeout` (read-only collectors) | 60s |
| `scriptRunTimeout` (script_run_sandboxed) | 9 min |
| Collector command timeouts | `runCmdFullEnv` budget (per action) |
| AG-020 host lease wait | `effectiveLeaseWait()` (defaults; overrides in tests) |

Failover rotation (`failover.go tryDoTimeout`): on transport error, move to the
next origin in the operator/configured list (`defaultPool.order()`); the first
origin gets `firstTimeout`, rotations use `httpClientShort` (15s). `noteSuccess`
promotes the healthy origin on later calls.

## 7. Refusal reporting summary

- `ErrCommandActionNotAllowed` (well-formed, signed, action outside the build's
  allow-list) → `reportActionNotAllowed` (exitCode 1).
- Any other decode failure → silent log line.
- Shutdown refusals during execute → `reportShutdownRefusal` (AG-028).
- Host-lease refusals → `reportHostLeaseRefusal` (AG-020).
