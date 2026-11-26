# Wire contracts

Byte-level contracts between server, agent (Go), and console. Every producer
signs with the helpers here and the agent re-derives the same bytes.

## `command-envelope.ts`

Purpose: AG-001 — the ONE canonical command envelope (mirror of
`shared/command-envelope.ts` and `agent/supervisor/command_envelope.go`;
cross-language golden hash/signature fixtures guard the agreement).

Key exports:

- Types: `CommandEnvelopeV1` (version, taskId, deviceId, tenantId, action,
  params, dryRun, nonce, issuedAt, expiresAt, artifacts, payloadHash,
  signature), `CommandArtifactV1` (kind, url, sizeBytes, sha256, keyId).
- `COMMAND_ENVELOPE_V1_FIELDS` (declared signed-field order) and
  `COMMAND_ENVELOPE_V1_METADATA_FIELDS` (`payloadHash`, `signature` —
  carried, never signed).
- `COMMAND_ENVELOPE_ACTIONS` — the agent allow-list of 23 actions
  (producer-invented actions get signed envelopes the agent refuses —
  a typo must not become an unsigned command).
- `canonicalEnvelopeText/Bytes(envelope)` — top-level fields in declared
  order, nested keys sorted, dense arrays only, finite numbers only,
  cycles refused. `normalizeCommandEnvelope(envelope)` — full structural
  validation shared by signer and verifier (bare tokens, ISO-8601 instants,
  artifacts ≤ 32, each with exact key set).
- `signCommandEnvelope(envelope, privateKeyB64?)` — signs AFTER artifact
  enrichment; returns `{...body, payloadHash, signature}`.
- `verifyCommandEnvelope(envelope, publicKeyB64, options?)` — recompute
  bytes, compare `payloadHash`, verify Ed25519; returns false for every
  failure (never throws at a trust boundary).
- `isCommandEnvelopeFresh(envelope, now)` /
  `assertCommandEnvelopeFresh` — issue window (default 5 min skew
  `COMMAND_ENVELOPE_CLOCK_SKEW_MS`); separate from signature verification
  so a persisted envelope stays verifiable after expiry while execution
  stops.
- Artifact enrichment: `ARTIFACT_PARAM_PAIRS` (agent-binary/msu/package/
  bundle), `deriveCommandArtifacts(params, {keyId, origin})` — a pair is
  included only when BOTH URL and well-formed digest are present.
- AG-002 signed dry-run: `MAX_SIMULATION_PLAN_STEPS = 8`,
  `SIMULATION_PLANS` (allow-listed, fixed literals — no param values
  echoed), `isSignedDryRun`, `simulateEnvelope` (the mutating seam
  `onCall` is deliberately never invoked).

## `result-proof.ts`

Purpose: AG-003 — the ONE canonical result proof (mirror of
`shared/result-proof.ts` + `agent/supervisor/result_proof.go`).

Key exports:

- `RESULT_PROOF_DOMAIN = 'vmr-result-proof-v1'`, `RESULT_PROOF_V2_DOMAIN =
  'vmr-result-proof-v2'`, `RESULT_PROOF_V1_FIELDS` (taskId, deviceId, tenantId,
  action, nonce, resultKind, simulated, kernelState, exitCode, rawExitCode,
  rebootRequired, completedAt), `RESULT_PROOF_V2_FIELDS` (all v1 fields plus
  pkgPreflightHash), and `RESULT_PROOF_V1_METADATA_FIELDS =
  ['version','signature']`.
- `RESULT_PROOF_RESULT_KINDS` = `{execution, dry_run}`;
  `RESULT_PROOF_KERNEL_STATES` = `{not-running, running, unknown, refused}`.
- `ResultProofV1`, `ResultProofV2`, their unsigned body types, and
  `ResultProofCommandBinding`.
- `computePkgPreflightHash(value)` — empty when absent/null; otherwise SHA-256
  over canonical UTF-8 JSON with object keys recursively sorted by UTF-8 byte
  order, JSON string escaping, no whitespace, preserved array order, safe
  integers only, and `-0` normalized to `0`.
- `normalizeResultProofBody` / `normalizeResultProofV2Body` — structural
  validation (bare tokens, safe integers, UTC ISO-8601 with ms, allow-lists;
  unknown fields refused; v2 digest must be empty or lowercase SHA-256).
- `canonicalResultProofText/Bytes` and `canonicalResultProofV2Text/Bytes` — the
  exact domain-separated, LF-terminated `field=value` bytes the device signs and
  the server re-derives.
- `signResultProof` / `signResultProofV2` and
  `verifyResultProof(proof, binding, publicKeyB64)` — verify accepts v1 or v2,
  compares identity to the authoritative binding, then verifies the signature;
  returns false on every failure.
- Enrollment: `enrollmentResultKeyProofText`, `verifyEnrollmentResultKeyProof`
  (shape, key id, fingerprint, possession over the server-issued challenge),
  `RESULT_PROOF_ENROLLMENT_PREFIX = 'enroll-result-key-v1'`;
  `issueResultKeyChallenge` / `verifyResultKeyChallenge` (stateless,
  device- and tenant-bound JWT, 15 min TTL, scope `result-key`);
  `enrollmentResultKeyChallenge(tokenPayload)` /
  `rotationResultKeyChallenge(certFingerprint)` helpers.

## `artifact-manifest.ts`

Purpose: versioned, fixed-order manifest for bootstrap artifacts (the
only bootstrap trust contract shared by installer routes).

Key exports:

- `ARTIFACT_MANIFEST_VERSION = 1`; `ArtifactManifestV1`
  (version, origin, file, sizeBytes, sha256, keyId, keyFingerprint,
  signature).
- `artifactKeyFingerprint(publicKeyB64)` (sha256 of decoded bytes).
- `canonicalArtifactManifestBytes` — fixed insertion order, deliberate
  (JSON.stringify key order is part of the signed bytes).
- `signArtifactManifest(input, privateKeyB64)` — validates input, stamps
  the fingerprint, signs; refuses on fingerprint mismatch.
- `verifyArtifactManifestMetadata(manifest, publicKeyB64)` — shape +
  canonical origin + fingerprint + timing-safe signature check.
- `verifyArtifactManifest(manifest, bytes, publicKeyB64, expectedOrigin?)`
  — shape/origin, size, sha256, then signature, in that fixed order
  ("no mismatch is a partial success").

## `command-store.ts`

Purpose: the only persistence owner for command attempts and result
receipts; callers get the wire nonce transiently.

Key exports:

- `beginCommandAttempt(input, options)` — reserve a `CommandNonce` row
  (state `reserved`) inside a transaction; expires stale reservations;
  `COMMAND_ATTEMPT_ACTIVE` if an unexpired attempt exists; allocates the
  attempt counter and returns `{...row, nonce}` (the nonce is never
  persisted — `hashCommandNonce(nonce)` is the stored digest).
- `commitSignedEnvelope(input, options)` — persist the enriched signed
  envelope as a redacted, non-dispatchable projection and CAS the task
  into `dispatched`; asserts envelope/reservation/claimToken identity,
  envelope issuedAt == reservation issuedAt, expiresAt ≤ reservation
  expiresAt; atomic; asserts the persisted envelope does not contain the
  plaintext wire nonce.
- `expireCommandAttempt({nonce, now?})` — mark a reserved attempt
  `expired` without deleting.
- `issueCommandEnvelope(input, options)` — THE single producer sequence:
  `beginCommandAttempt → signCommandEnvelope (after enrichment) →
  commitSignedEnvelope`; two modes: `persistence: 'task-attempt'`
  (default, claims the task) and `'delivery'` (heartbeat re-delivery,
  scans, posture, self-update — fresh nonce per delivery, attempt row
  recorded, nothing claimed); `claimTask: false` for already-dispatched.
- `acceptCommandResult(input, options)` — AG-003 receipt path: resolve the
  nonce row by hash, return an existing receipt before expiry/state checks,
  otherwise require an unconsumed/unexpired ready attempt, verify identity and
  the v1/v2 device proof, require signed outcome fields to equal the store inputs
  and the signed `pkgPreflightHash` to equal the server-computed digest, then
  insert the unique `CommandResultReceipt` + `consumedAt` under the shared
  task-result lock in one transaction. At the HTTP route, top-level `exitCode`
  is independently compared; supplied optional `resultKind`, `simulated`,
  `kernelState`, `rawExitCode`, and `rebootRequired` must exactly match
  `resultProof` at the route precheck. Omitted optional fields are derived from
  the proof before the store compares the received values with the signed body;
  blank and null `kernelState` normalize identically. New receipts persist the
  authenticating `resultKeyId`
  and `resultPublicKeyB64`. Replays return the ORIGINAL receipt (`replay: true`)
  without a second transition; pre-`20261126090000_result_receipt_key` receipts
  lack the stored key and may not replay after device key rotation.
- `registerDeviceResultKey(input, options)` — enrollment-time key
  registration with proof-of-possession; `P2002` collision on a DIFFERENT
  device is a hard refusal (`RESULT_KEY_ALREADY_BOUND`) because the
  fingerprint is unique by design.
- `findDeviceResultKey({deviceId, keyId?})` — active (non-revoked),
  public half only.
- Error codes: `COMMAND_INPUT_INVALID|COMMAND_TASK_IDENTITY|
  COMMAND_ATTEMPT_ACTIVE|COMMAND_RESERVATION_INVALID|
  COMMAND_RESERVATION_EXPIRED|COMMAND_TASK_CONFLICT|COMMAND_RESULT_INVALID|
  COMMAND_RESULT_PROOF_INVALID|COMMAND_RESULT_UNKNOWN_NONCE|
  COMMAND_RESULT_CONSUMED|COMMAND_RESULT_REPLAY|COMMAND_RESULT_CONFLICT|
  RESULT_KEY_ALREADY_BOUND`.

## `remediation-contract.ts`

Purpose: AG-002/AG-003 — SERVER mirror of `shared/remediation-contract.ts`
(mirrored, not imported: the backend tsconfig pins `rootDir: src`).

Key exports:

- `REMEDIATION_CONTRACT_VERSION = 1`; `DISPATCH_RESULT_KINDS`
  `['execution','dry_run']`; `RESULT_ATTESTATIONS`
  `['device','none','operator-claimed']`; `attestationFor({deviceProven,
  deviceIdentity})` — `device` requires a VERIFIED proof, else
  `operator-claimed` (or `none`).
- `SIGNED_DRY_RUN_RESPONSE_FIELDS`; `DRY_RUN_ORCHESTRATOR = 'awx'`;
  `DRY_RUN_AWX_JOB_ID = null`.
- `RESULT_PROOF_EVIDENCE_FIELDS = ['attestation','resultReceiptId',
  'proofVerifiedAt']`; `RESULT_PROOF_FIELD = 'resultProof'`.
- `OPEN_TASK_STATUSES` (`pending_approval|scheduled|dispatched|executing`)
  + `isOpenTaskStatus`; `CREATE_REFUSAL_DUPLICATE` /
  `CREATE_REFUSAL_NOT_REMEDIABLE` + `CREATE_REFUSAL_CODES`
  (statuses come from `VmrError.CODE_STATUS`).
- `signedDryRunDispatchResponse`, `dryRunUnavailableResponse`
  (`DRY_RUN_UNAVAILABLE`/503, `simulated: true`, `dispatched: false` —
  never falls back to an agent command), `agentDispatchResponse`.

Related: `lib/command-envelope.ts`, `lib/result-proof.ts`,
`shared/remediation-contract.ts` (the readable statement),
`frontend/lib/remediation-contract.contract.test.ts` (the mirror is
set-compared against the shared declaration).
