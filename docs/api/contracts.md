# VMR API — Cross-Language Contracts and Their Guards

Three shared contracts are the single source of truth for the cross-language
system: `shared/` (the readable statement both languages mirror), the Go
mirrors in `agent/supervisor/`, and the server mirrors in `backend/src/lib/`.
Contract tests in both languages set-compare the mirrors against the shared
declaration so drift fails the build instead of shipping.

The HTTP surface has its own generated contract: `docs/api/openapi.json` is
built from the live Express tree (`npm --prefix backend run openapi:generate`,
drift-checked by `openapi:check`), with mount identity checks, per-operation
auth metadata, and cross-language path/action parity tests in
`backend/tests/openapi.contract.test.ts`, `frontend/lib/openapi-paths.contract.test.ts`,
`backend/tests/vmrctl-openapi.contract.test.ts`, and
`agent/supervisor/openapi_contract_test.go`.

## 1. Shared contracts (`shared/`)

### `shared/command-envelope.ts` — AG-001 (command wire contract)

The **only** representation of a mutating agent command. `CommandEnvelopeV1`:

```ts
{
  version: 1;
  taskId: string;
  deviceId: string;
  tenantId: string | null;
  action: string;
  params: Record<string, unknown>;
  dryRun: boolean;
  nonce: string;
  issuedAt: string;
  expiresAt: string;
  artifacts: CommandArtifactV1[];   // {kind, url, sizeBytes, sha256, keyId}
  payloadHash: string;             // metadata: not signed
  signature: string;               // metadata: not signed, `ed25519:<base64url>`
}
```

- **Canonical form (byte-identical requirement)**: top-level keys in
  `COMMAND_ENVELOPE_V1_FIELDS` order; nested objects emit keys lexicographically
  sorted; arrays keep order and must be dense; numbers must be finite and
  render as ECMAScript `Number::toString` (plain decimal down to 1e-6, up to
  1e21, shortest round-tripping digits, `-0` → `0`, never padded exponents).
- `payloadHash = sha256(canonical bytes)`; `signature = ed25519:<base64url>`
  over the same canonical bytes. Both are excluded from the signed bytes.
- `COMMAND_ENVELOPE_V1_ACTIONS` (23 actions): the action vocabulary both sides
  enforce. Server create-schema accepts a 20-subset (`self_update_windows`/
  `self_update_linux` are aliases no server caller sends; `posture_audit` flows
  through `/posture/*` rather than `/remediations` — both are declared
  asymmetries).

### `shared/result-proof.ts` — AG-003 (device result proof)

What a device signs when it reports a command result. `ResultProofV1` binds, in
canonical `field=value` order over the `vmr-result-proof-v1` domain separator
(LF-terminated, no JSON escaping): `taskId, deviceId, tenantId, action, nonce,
resultKind, simulated, kernelState, exitCode, rawExitCode, rebootRequired,
completedAt`.

`ResultProofV2` keeps every v1 field and appends `pkgPreflightHash` as one
additional final signed field under the `vmr-result-proof-v2` domain. The hash
is lowercase SHA-256 over canonical UTF-8 JSON of `pkgPreflight`: object keys
are recursively sorted by UTF-8 byte order, strings use JSON escaping, there is
no whitespace, arrays preserve order, numbers are safe integers, and `-0`
normalizes to `0`. It is empty when the fact is absent or null. Structured
`pkgPreflight` without a v2 proof is refused (`PKG_PREFLIGHT_UNSIGNED`).

- The server independently computes the submitted fact's digest and requires
  equality with the signed hash. The HTTP route independently compares top-level
  `exitCode` with the signed `exitCode`; a signed failure cannot be posted as
  top-level exit 0. When supplied, optional top-level `resultKind`, `simulated`,
  `kernelState`, `rawExitCode`, and `rebootRequired` must exactly match
  `resultProof` at the route precheck; blank and null `kernelState` normalize
  identically. Omitted optional fields are derived from `resultProof`. The route
  passes the supplied or derived values to the command store, which independently
  compares them with the signed proof body.
- Closed vocabularies: `resultKind ∈ {execution, dry_run}`; kernel states
  `not-running | running | unknown | refused` (`unknown` is a real state — an
  unknown-kernel purge success is refused).
- Enrollment proof of possession: the device signs
  `enroll-result-key-v1|<challenge>|<deviceId>|<tenantId>`; the server verifies
  and stores `{keyId, publicKeyB64, fingerprint, proofAlgorithm, proof}` only.
  The server never returns a result private key on any enrollment path.
- `fingerprint` = sha256 over the raw 32 public-key bytes; `resultKeyId` is the
  device-generated stable label (the agent uses `rk-` + fingerprint hex[:16]).
- New `CommandResultReceipt` rows persist the authenticating `resultKeyId` and
  `resultPublicKeyB64`, so replay survives device result-key rotation. Receipts
  created before migration `20261126090000_result_receipt_key` lack both fields;
  replay falls back to the current key and may be unverifiable after rotation.
  The migration does not backfill historical key material.

### `shared/remediation-contract.ts` — AG-002/AG-003 (dispatch result contract)

The server's vocabulary for what a remediation RESULT means:

- **Attestation** is a closed 3-value vocabulary:
  - `device` — fresh, command-bound, device-signed Ed25519 proof verified
    against the enrolled result key, with a `CommandResultReceipt` recorded
    (the only "device evidence" value).
  - `none` — a real device posted it unsigned (a failure, or a device that
    could not produce one) — honest, not evidence.
  - `operator-claimed` — a write-role human typed it; a claim, never evidence.
  - Derived via `attestationFor({ deviceProven, deviceIdentity })`; there is
    deliberately no "server" attestation.
- **Signed dry runs dispatch nothing**: `dispatched:false, simulated:true,
  dryRun:true, resultKind:'dry_run'` with no AWX job id; a dry run that cannot
  even be evaluated answers `503 DRY_RUN_UNAVAILABLE` (still `simulated:true`,
  nothing launched).
- **Proof evidence on the task row**: `attestation` + `resultReceiptId` +
  `proofVerifiedAt`.

### `shared/types.ts`

Shared TS types (`Device`, `Vulnerability`, `Finding`, `RemediationTask`,
`Policy`, `AuditEvent`, `Summary`) plus the `CommandEnvelopeV1`/`CommandArtifactV1`
shapes, and the canonical action union (the type that calls itself canonical is
kept honest by `action_vocabulary_contract_test.go`).

## 2. Go mirrors (`agent/supervisor/`)

- `command_envelope.go` — `CommandEnvelopeV1`, `canonicalEnvelopeBytes`,
  `verifyCommandEnvelopeAt`, `decodeCommandEnvelope` (strict), `allowList`.
- `result_proof.go` — `ResultProofV1`/`ResultProofV2`,
  `canonicalResultProofBytes`/`canonicalResultProofV2Bytes`,
  `canonicalPkgPreflightValue`, `pkgPreflightHashForPayload`,
  `signResultProof`/`signResultProofV2`,
  `verifyResultProof`/`verifyResultProofV2`, `enrollmentResultKeyProofText`,
  `loadResultIdentity`.

Go-specific notes (encoding traps the mirrors must not import from each other):

- `canonicalNumber` implements ECMA-262 `Number::toString` directly from
  strconv round-trip `'e'` output — NOT `FormatInt` (overflows int64 above
  ~9.2e18; rendered 1e20 as a negative) and NOT `FormatFloat(f,'g',-1,64)`
  (exponent switch-over points and zero-padded exponents disagree with ECMAScript).
- The Go decoder is **strict wire decoding**: duplicate keys, unknown fields,
  legacy `{id, action, params, payloadHash, signature}` shapes, and non-version-1
  commands are refused at decode time, before any signature check.

## 3. Guards — tests that fail the build on drift

- `agent/supervisor/command_envelope_number_test.go` — cross-language number
  vector pins; `backend/src/lib/command-envelope-number.test.ts` mirrors it.
- `agent/supervisor/command_envelope_test.go` — published dry-run hash/signature
  fixture pair agreed with the server.
- `agent/supervisor/action_vocabulary_contract_test.go` — the Go `allowList`
  and the server create-schema enum are set-compared.
- `agent/supervisor/result_attestation_test.go` + `result_proof.go`/
  `backend/src/lib/result-proof.ts` — the AG-003 proof vectors.
- `agent/supervisor/redaction_contract_test.go` — the Go redactor and the TS
  `lib/diagnostic-redaction.ts` are set-compared by executing both sides.
- `agent/supervisor/packages_envelope_test.go` — artifact download rules
  (only signed URLs are fetched).
- `agent/supervisor/hardening_fixes_test.go` — `TestLegacySyscallAllowlist`:
  the `golang.org/x/sys` surface for the Win7 build is enforced in CI.
