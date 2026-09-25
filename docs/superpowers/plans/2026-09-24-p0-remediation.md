# P0 Production Remediation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close all six canonical P0 unsafe-action and command-channel findings before any P1 implementation begins.

**Architecture:** Execute origin and artifact containment first, then replace the mutable command boundary with one versioned signed envelope, enforce its dry-run and result-attestation semantics, pin agent failover origins, and make kernel-purge safety fail closed. Server and Go protocol changes are paired and versioned; no compatibility path may silently accept an unsigned, origin-unbound, or unattested command.

**Tech Stack:** Express 4, TypeScript 5, Prisma 5, Node.js cryptography, Go 1.27, Ed25519, SHA-256, PowerShell 5.1, Bash, Vitest 4.

**Spec:** `docs/superpowers/specs/2026-09-24-production-readiness-campaign-design.md`

## Global Constraints

- Treat `docs/audits/2026-09-24-production-readiness-findings.md` as the canonical authority; this plan owns only the six P0 rows named by its task headings.
- Execute P0 in task order. Do not begin P1 while any P0 row is open or lacks its required regression evidence.
- Preserve live `dev.db`, backups, enrolled identities, certificates, seed data, host package state, and the current product visual identity.
- Safe live reads and scan requests are allowed only after the complete disposable P0 verification gate passes. Real remediation, destructive cleanup, live migrations, identity replacement, reboot, service stop, and package changes require separate user approval.
- Sources are UTF-8. Never rewrite `.ts`, `.tsx`, `.go`, `.ps1`, or `.sh` with PowerShell `Get-Content`/`Set-Content`.
- Keep `fileParallelism: false` in root, backend, and frontend Vitest configuration.
- Tests must use `backend/prisma/test.db` or a disposable database; they must never write `backend/prisma/dev.db`.
- Finding statuses come only from `backend/src/lib/statuses.ts`.
- Package identity comes only from the shared `finding-package` derivations.
- Risk and SLA values come only from `backend/src/lib/finding-risk.ts`.
- Version comparison remains dialect-aware through the canonical version helpers.
- Policy access remains behind `policyScoped` and `policiesScoped`.
- Evidence/task queries use the indexed denormalized fields maintained by `finding-index.ts` and `denormalize.ts`.
- Do not introduce a second package-status, task-status, policy-scope, tenant-scope, version-comparison, or artifact-trust implementation.
- Frontend changes, if a consumer must display a new protocol state, preserve HeroUI v3 compound-component and Tailwind v4 conventions.
- Every confirmed source defect has a regression test before its production fix. A test that is impossible must be replaced by an explicit audit/verification task; it must not be treated as silently fixed.
- Every commit passes its targeted tests, the affected typecheck/build gate, and leaves the Git working tree clean.
- Do not add an unsigned, unsigned-result, cross-origin redirect, or unknown-kernel fallback while rolling out a fix.

## Canonical Ownership

| Task | Canonical IDs |
| ---: | --- |
| 1 | `BE-003` |
| 2 | `AG-001` |
| 3 | `AG-002` |
| 4 | `AG-003` |
| 5 | `AG-007` |
| 6 | `AG-030` |

---

### Task 1: Pin anonymous bootstrap origin and verify installer artifacts

**Files:**
- Modify: `backend/src/lib/net.ts:92-115,121-131`
- Modify: `backend/src/modules/agent/routes.ts:13-57,125-166,298-307,417-432`
- Modify: `backend/src/modules/remediation/routes.ts:900-930,1563-1619`
- Modify: `backend/.env.example:1-40`
- Create: `backend/src/lib/artifact-manifest.ts`
- Create: `backend/src/modules/agent/bootstrap-integrity.test.ts`
- Modify: `backend/src/modules/agent/routes.test.ts`

**Interfaces:**
- Consumes: configured validated public origin, the existing Ed25519 command key through `serverPublicKeyB64()`, and the fixed artifact allow-list.
- Produces: `resolveBootstrapOrigin(req): string`, `signArtifactManifest(input): ArtifactManifest`, and installers that execute bytes only after manifest signature, origin, size, and SHA-256 verification.

- [ ] **Step 1: Write the failing bootstrap trust tests**

Create table-driven tests for all three installer routes:

```ts
it.each(["/api/v1/agent/install.ps1", "/api/v1/agent/install-win7.ps1", "/api/v1/agent/install.sh"])(
  "%s never emits a caller-selected production origin",
  async (route) => {
    process.env.NODE_ENV = "production";
    process.env.VMR_PUBLIC_URL = "https://vmr.example";
    const res = await request(app).get(route).query({ serverUrl: "https://attacker.example/evil" });
    expect([200, 400]).toContain(res.status);
    expect(res.text).not.toContain("attacker.example");
    expect(res.text).toContain("manifest");
  },
);

it("rejects a hashless MSU catalog entry before dispatch", async () => {
  // Seed a catalog row with a file but no sha256; POST /remediations must fail
  // with the stable artifact-integrity code and create no task.
  expect(res.status).toBe(422);
  expect(res.body.code).toBe("ARTIFACT_DIGEST_REQUIRED");
});
```

- [ ] **Step 2: Run the test and verify RED**

Run from `backend/`:

```powershell
npx vitest run src/modules/agent/bootstrap-integrity.test.ts src/modules/agent/routes.test.ts --fileParallelism false
```

Expected: FAIL because a valid query `serverUrl` is copied into each generated installer, installer bytes are checked by size rather than a signed manifest, and a catalog row without a digest is installable.

- [ ] **Step 3: Implement the minimal origin and artifact boundary**

1. In production, make `resolveBootstrapOrigin()` ignore query input and return only the normalized origin derived from validated `VMR_PUBLIC_URL`/`SERVER_URL`; return a controlled 400 for a conflicting query in every environment.
2. Define `ArtifactManifest` as `{version:1, origin, file, sizeBytes, sha256, keyId, signature}`. Canonical bytes use fixed field order and no optional fields. Sign them with the existing durable Ed25519 command key; do not generate an ephemeral bootstrap key.
3. Embed the configured origin, manifest URL, expected key fingerprint, and manifest verifier in each generated installer. Download to a private temporary file, verify the signature and exact size/hash, then atomically rename before execution. A mismatch must delete the bytes and exit nonzero.
4. Make the MSU installability gate require a valid catalog SHA-256 bound to the same URL. Remove the legacy non-installing fallback rather than disguising it as success.
5. In production, require a separately provisioned expected server-key fingerprint; when absent, fail before the installer downloads or executes any binary.

- [ ] **Step 4: Run targeted GREEN and affected builds**

```powershell
npx vitest run src/modules/agent/bootstrap-integrity.test.ts src/modules/agent/routes.test.ts src/modules/agent/msu-catalog-write.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
npx tsc -p tsconfig.json
```

Expected: all targeted tests pass; production-origin tests never contain the foreign host; tampered/oversized/hashless artifacts fail before execution or task creation; typecheck and production emit pass.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/lib/net.ts backend/src/lib/artifact-manifest.ts backend/src/modules/agent/routes.ts backend/src/modules/agent/routes.test.ts backend/src/modules/agent/bootstrap-integrity.test.ts backend/src/modules/remediation/routes.ts backend/.env.example
git commit -m "fix(agent): pin bootstrap origin and verify artifacts"
```

**Dependencies/order:** This is the first P0 task. It does not depend on the command-envelope change.

**Rollback/verification:** Revert this commit as one unit. Before any disposable deployment, test all installer variants with the configured origin, a conflicting foreign origin, a modified artifact, a wrong size, a wrong key fingerprint, and a valid signed manifest. No live installer execution is part of this task.

---

### Task 2: Sign one canonical command envelope on both sides

**Files:**
- Create: `shared/command-envelope.ts`
- Create: `backend/src/lib/command-envelope.ts`
- Create: `agent/supervisor/command_envelope.go`
- Modify: `shared/types.ts:15-36`
- Modify: `backend/src/modules/remediation/routes.ts:892-930,2059-2069`
- Modify: `backend/src/modules/inventory/routes.ts:2073-2092`
- Modify: `agent/supervisor/main.go:1497-1513,4665-4688`
- Create: `backend/src/modules/remediation/command-envelope.test.ts`
- Create: `agent/supervisor/command_envelope_test.go`

**Interfaces:**
- Consumes: Task 1's durable signing key and the current remediation, scan, posture, and self-update command producers.
- Produces: `CommandEnvelopeV1` with `version`, `taskId`, `deviceId`, `tenantId`, `action`, normalized `params`, `dryRun`, `nonce`, `issuedAt`, `expiresAt`, `artifacts`, `payloadHash`, and `signature`; both implementations produce identical canonical bytes.

- [ ] **Step 1: Write cross-boundary mutation regressions**

```ts
it("signs the enriched command rather than the pre-enrichment parameter hash", async () => {
  const task = await createSignedRemediation({ action: "patch_install", msu: validFixture });
  const envelope = collectEnvelope(task.id);
  expect(envelope.params).toEqual(task.params);
  expect(envelope.artifacts).toEqual(task.params.artifacts);
  expect(verifyEnvelope(envelope, serverPublicKeyB64())).toBe(true);
  expect(verifyEnvelope({ ...envelope, params: { ...envelope.params, kb: "9999999" } }, serverPublicKeyB64())).toBe(false);
});
```

```go
func TestEnvelopeRejectsIndependentFieldMutation(t *testing.T) {
    env := signedTestEnvelope(t)
    mutations := []CommandEnvelopeV1{
        mutate(env, func(e *CommandEnvelopeV1) { e.Action = "software_remove" }),
        mutate(env, func(e *CommandEnvelopeV1) { e.DeviceID = "dev-other" }),
        mutate(env, func(e *CommandEnvelopeV1) { e.TaskID = "task-other" }),
        mutate(env, func(e *CommandEnvelopeV1) { e.DryRun = !e.DryRun }),
        mutate(env, func(e *CommandEnvelopeV1) { e.Artifacts[0].SHA256 = strings.Repeat("0", 64) }),
    }
    for _, got := range mutations {
        if verifyEnvelope(got, publicKey) == nil { t.Fatalf("mutated envelope verified") }
    }
}
```

- [ ] **Step 2: Run both tests and verify RED**

From `backend/`:

```powershell
npx vitest run src/modules/remediation/command-envelope.test.ts --fileParallelism false
```

From `agent/supervisor/`:

```powershell
go test . -run TestEnvelopeRejectsIndependentFieldMutation -count=1
```

Expected: FAIL because the server signs `payloadHash` before artifact enrichment and the agent verifies only the supplied hash string.

- [ ] **Step 3: Implement the versioned canonical envelope**

1. Define fixed-order canonical bytes for every envelope field. Hash nested `params` and `artifacts` with deterministic JSON serialization; reject non-finite numbers, duplicate keys, unsupported action names, expired timestamps, and unknown envelope versions.
2. Move all server-side MSU/MSI enrichment before `signCommandEnvelope()`. Replace the old `payloadHash`/free-standing `params` transport for remediation, scan, posture, and self-update producers with the envelope.
3. Recompute the canonical bytes in Go from received fields, compare them byte-for-byte with `payloadHash`, verify Ed25519 against the pinned key, and only then pass the envelope to the action dispatcher.
4. Retain task ID, device ID, action, dry-run flag, nonce, issue/expiry times, and artifact references in the signed bytes. Do not provide a legacy unsigned branch outside explicitly unsigned inventory collection.

- [ ] **Step 4: Run targeted GREEN and full affected gates**

```powershell
# backend/
npx vitest run src/modules/remediation/command-envelope.test.ts src/modules/remediation/routes.test.ts src/modules/remediation/self-update.test.ts src/modules/agent/routes.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
npx tsc -p tsconfig.json
# agent/supervisor/
go vet ./...
go test ./... -count=1
```

Expected: every mutated field is rejected, valid commands execute, all backend/Go tests pass, and both production builds succeed.

- [ ] **Step 5: Commit**

```powershell
git add shared/command-envelope.ts shared/types.ts backend/src/lib/command-envelope.ts backend/src/modules/remediation/routes.ts backend/src/modules/remediation/command-envelope.test.ts backend/src/modules/inventory/routes.ts agent/supervisor/command_envelope.go agent/supervisor/command_envelope_test.go agent/supervisor/main.go
git commit -m "fix(agent): sign canonical command envelopes"
```

**Dependencies/order:** Requires Task 1's durable key behavior. It is the prerequisite for Tasks 3 and 4.

**Rollback/verification:** Server and Go envelope code must be reverted together. Verify the TypeScript and Go canonical-byte fixtures match before integration. A mixed old/new fleet is not accepted as verified; the new agent returns an explicit unsupported-protocol result for an old envelope.

---

### Task 3: Enforce signed dry-run semantics before every mutating action

**Files:**
- Modify: `backend/src/modules/remediation/routes.ts:58-69,932-956,2030-2035,2065-2069`
- Modify: `agent/supervisor/main.go:2442-2556`
- Modify: `agent/supervisor/main.go:2695-2723,3843-4400`
- Modify: `backend/src/modules/remediation/command-envelope.test.ts`
- Create: `agent/supervisor/dry_run_test.go`

**Interfaces:**
- Consumes: Task 2's signed `dryRun` field and canonical command dispatcher.
- Produces: a pre-dispatch simulation branch and a distinct `dry_run` result that no adapter, downloader, service call, or filesystem mutator can override.

- [ ] **Step 1: Write one red test per mutating action family**

```go
func TestSignedDryRunNeverInvokesMutatingExecutor(t *testing.T) {
    families := []string{
        "patch_install", "pkg_update", "software_remove", "service_disable",
        "registry_set", "firewall_rule", "config_hardening",
        "script_run_sandboxed", "wua_update", "system_reboot",
        "snapshot_create", "uninstall_agent", "self_update",
    }
    for _, action := range families {
        t.Run(action, func(t *testing.T) {
            sink := &fakeMutationSink{}
            got := executeEnvelope(t, signedEnvelope(action, true), sink)
            if got.ResultKind != "dry_run" || sink.Calls != 0 {
                t.Fatalf("dry run invoked mutation: kind=%q calls=%d", got.ResultKind, sink.Calls)
            }
        })
    }
}
```

Add a backend assertion that a parameter named `dryRun:false` cannot replace the signed outer `dryRun:true` value.

- [ ] **Step 2: Run and verify RED**

```powershell
go test . -run TestSignedDryRunNeverInvokesMutatingExecutor -count=1
npx vitest run src/modules/remediation/command-envelope.test.ts --fileParallelism false
```

Expected: FAIL because the agent currently receives no signed dry-run field and unconditionally dispatches platform handlers.

- [ ] **Step 3: Implement the pre-dispatch branch**

1. Branch on the verified outer envelope before action lookup, download, precheck mutation, or executor invocation.
2. Return `resultKind:"dry_run"`, `exitCode:0`, `simulated:true`, and an allow-listed plan derived from normalized parameters. Do not contact package services or write task/evidence state as if the action ran.
3. Make the AWX adapter consume the same verified field and refuse to launch a live job for a dry run.
4. Preserve `dryRun` across retry and rollback records; a rollback of a simulated task remains simulated.

- [ ] **Step 4: Run GREEN**

```powershell
# agent/supervisor/
go test . -run 'TestSignedDryRunNeverInvokesMutatingExecutor|TestEnvelope' -count=1
go vet ./...
# backend/
npx vitest run src/modules/remediation/command-envelope.test.ts src/modules/remediation/awx.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: every listed family reports a simulation with zero mutation sink calls; malicious parameter override is rejected; targeted gates pass.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/modules/remediation/routes.ts backend/src/modules/remediation/command-envelope.test.ts agent/supervisor/main.go agent/supervisor/dry_run_test.go
git commit -m "fix(agent): enforce signed dry-run execution"
```

**Dependencies/order:** Requires Task 2. Must be complete before Task 4 so result simulation has the same envelope identity.

**Rollback/verification:** Revert with Task 2 if the protocol is withdrawn. Verify each action family on Linux and Windows test seams; no host package, service, firewall, registry, reboot, or uninstall action is used.

---

### Task 4: Require command-bound device result signatures

**Files:**
- Modify: `backend/src/main.ts:361-433`
- Modify: `backend/src/modules/auth/routes.ts:353-429`
- Modify: `backend/src/modules/remediation/routes.ts:2078-2088,2115-2179,2361-2377`
- Modify: `agent/supervisor/main.go:2523-2539`
- Modify: `backend/src/lib/pki.ts:81-115`
- Create: `backend/src/modules/remediation/result-attestation.test.ts`
- Create: `agent/supervisor/result_attestation_test.go`

**Interfaces:**
- Consumes: Task 2's envelope nonce/task/device/action identity and an enrollment-time device Ed25519 result key.
- Produces: `signResultProof(result, nonce, deviceKey)` and `verifyResultProof(input, enrolledDeviceKey)`; terminal transitions accept only `attestation:"device"` with a valid, unexpired, unused proof.

- [ ] **Step 1: Write valid, forged, replay, and wrong-task regressions**

```ts
it.each(["unsigned", "wrong-key", "wrong-task", "replayed", "wrong-nonce"])(
  "refuses %s result before terminal transition or uninstall deletion",
  async (caseName) => {
    const task = await createLiveUninstallTask();
    const res = await postResult(buildResult(caseName, task));
    expect(res.status).toBe(401);
    expect(await taskStatus(task.id)).toBe("dispatched");
    expect(await deviceExists(task.deviceId)).toBe(true);
  },
);
```

```go
func TestResultProofBindsTaskDeviceActionAndNonce(t *testing.T) {
    env := signedTestEnvelope(t)
    valid := signResultProof(validResultFor(env), env.Nonce, deviceKey)
    if err := verifyResultProof(valid, env, devicePublicKey); err != nil { t.Fatal(err) }
    for _, mutate := range []func(*ResultProof){changeTask, changeDevice, changeAction, changeNonce, replay} {
        bad := clone(valid); mutate(&bad)
        if verifyResultProof(bad, env, devicePublicKey) == nil { t.Fatal("forged proof accepted") }
    }
}
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/modules/remediation/result-attestation.test.ts --fileParallelism false
go test . -run TestResultProofBindsTaskDeviceActionAndNonce -count=1
```

Expected: FAIL because the server accepts an empty or Ed25519-shaped string, signs caller-supplied success with the server key, and can delete a device from that result.

- [ ] **Step 3: Implement device-held result attestation**

1. Generate an Ed25519 result key during enrollment, persist its public key with the device/agent record, and return the private key only through the protected enrollment response. Agent persistence must write key and fingerprint as one identity set.
2. Sign canonical result bytes containing task ID, device ID, action, envelope nonce, exit code, bounded stdout/stderr, pre/post hashes, and completion timestamp.
3. Verify the device public key, signature, nonce, task/action/device binding, completion time, and one-time proof receipt before any task, finding, evidence, breaker, or device-deletion transition.
4. Reject unsigned success and retain an explicit `unverified` diagnostic. Never relabel a server signature as device attestation.

- [ ] **Step 4: Run GREEN and complete P0 backend/agent gates**

```powershell
# backend/
npx vitest run src/modules/remediation/result-attestation.test.ts src/modules/remediation/routes.test.ts src/modules/remediation/rollback.test.ts src/modules/auth/enroll-online.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
npx tsc -p tsconfig.json
# agent/supervisor/
go test . -run 'TestResultProof|TestEnvelope|TestSignedDryRun' -count=1
go vet ./...
go test ./... -count=1
```

Expected: only a valid, fresh, command-bound device proof reaches terminal state; forged/replayed proofs leave the task and device unchanged; all affected gates pass.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/main.ts backend/src/modules/auth/routes.ts backend/src/modules/remediation/routes.ts backend/src/lib/pki.ts backend/src/modules/remediation/result-attestation.test.ts agent/supervisor/main.go agent/supervisor/result_attestation_test.go
git commit -m "fix(agent): require signed result attestation"
```

**Dependencies/order:** Requires Tasks 2 and 3. Sequence server and agent deployment as one reviewed protocol change.

**Rollback/verification:** Revert the result-proof commit only with its matching server/agent pair. Verify forged uninstall success against a disposable device only; it must not delete state. Record mixed-version behavior as unsupported rather than weakening verification.

---

### Task 5: Confine redirects and failover to pinned HTTPS origins

**Files:**
- Modify: `agent/supervisor/main.go:302-306,372-445,4646-4658`
- Modify: `agent/supervisor/failover.go:41-50,152-193,298-325`
- Modify: `backend/src/lib/net.ts:41-66`
- Modify: `backend/src/modules/inventory/routes.ts:22-29,2229`
- Modify: `backend/src/modules/agent/routes.ts:289-307,426-432`
- Modify: `agent/supervisor/failover_test.go`
- Modify: `backend/src/modules/agent/routes.test.ts`
- Modify: `backend/src/lib/net.test.ts`

**Interfaces:**
- Consumes: operator-configured primary/failover origins, Task 1's validated bootstrap origin, and Task 2's certificate fingerprint/pinning data.
- Produces: `isAllowedServerOrigin(candidate, configuredSet, primaryScheme): boolean` and a transport that never forwards identity headers or bodies across origins.

- [ ] **Step 1: Write redirect and TLS-downgrade regressions**

```go
func TestRedirectNeverLeaksIdentityOrBody(t *testing.T) {
    for _, code := range []int{301, 302, 307, 308} {
        second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
            if got := r.Header.Get("X-VMR-Cert-Fingerprint"); got != "" { t.Fatalf("fingerprint leaked: %s", got) }
            body, _ := io.ReadAll(r.Body)
            if len(body) != 0 { t.Fatalf("body leaked across origin: %q", body) }
        }))
        defer second.Close()
        first := redirectServer(t, code, second.URL)
        client := pinnedClient(t, first.URL)
        _, _ = client.Post(context.Background(), "/api/v1/devices/dev/1/result", "application/json", strings.NewReader(`{"exitCode":0}`))
    }
}

func TestTLSPrimaryNeverAcceptsOrAdvertisesHTTPFallback(t *testing.T) {
    urls := advertisedURLsFor("https", "https://primary.example")
    for _, url := range urls {
        if strings.HasPrefix(url, "http://") { t.Fatalf("HTTP fallback advertised: %s", url) }
    }
    if acceptsFailover("http://lan.example:3001") { t.Fatal("HTTP failover accepted") }
}
```

- [ ] **Step 2: Run and verify RED**

```powershell
go test . -run 'TestRedirectNeverLeaksIdentityOrBody|TestTLSPrimaryNeverAcceptsOrAdvertisesHTTPFallback' -count=1
npx vitest run src/lib/net.test.ts src/modules/agent/routes.test.ts --fileParallelism false
```

Expected: FAIL because Go's default redirect client can replay fingerprint/body data cross-origin, any syntactically valid server list is merged, and LAN URLs are emitted over HTTP even for a TLS primary.

- [ ] **Step 3: Implement pinned-origin transport and list authorization**

1. Disable redirects by default. If an operator explicitly enables a redirect, require exact same origin and re-run the private-target check for the destination.
2. Build all agent requests with an allow-listed origin set supplied at enrollment. Reject a heartbeat-advertised origin not already operator-configured or signed by an authorized configuration transition.
3. Strip `X-VMR-Cert-Fingerprint` and all body bytes before any cross-origin request; never follow 307/308 with a privileged payload.
4. Derive LAN failover URLs with the primary TLS scheme and port. A TLS deployment must not advertise, accept, or persist an HTTP fallback.

- [ ] **Step 4: Run GREEN**

```powershell
# agent/supervisor/
go test . -run 'TestRedirect|TestFailover|TestMerge|TestTLSPrimary' -count=1
go vet ./...
# backend/
npx vitest run src/lib/net.test.ts src/modules/agent/routes.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: 301/302/307/308 cross-origin tests send no fingerprint or body; unauthorized advertised origins are ignored; TLS pools contain no HTTP URL; affected tests pass.

- [ ] **Step 5: Commit**

```powershell
git add agent/supervisor/main.go agent/supervisor/failover.go agent/supervisor/failover_test.go backend/src/lib/net.ts backend/src/lib/net.test.ts backend/src/modules/inventory/routes.ts backend/src/modules/agent/routes.ts backend/src/modules/agent/routes.test.ts
git commit -m "fix(agent): pin failover origins and redirects"
```

**Dependencies/order:** Requires Task 1's validated origin and may execute in parallel with Tasks 3-4 only if its files remain conflict-free.

**Rollback/verification:** Revert transport and server advertisement together. Verify with 301/302/307/308, cross-scheme redirects, malicious advertised lists, and a TLS-to-HTTP LAN candidate using loopback test servers only.

---

### Task 6: Refuse kernel purge when the running kernel is unknown

**Files:**
- Modify: `agent/supervisor/main.go:917-1027,4281-4289`
- Modify: `agent/supervisor/kernel_purge_test.go`
- Modify: `backend/src/modules/inventory/routes.ts:2073-2092`
- Modify: `backend/src/modules/remediation/routes.ts:1809-1831`

**Interfaces:**
- Consumes: kernel identity probes and the signed envelope from Task 2.
- Produces: `kernelRunningState(): {state:"running"|"not-running"|"unknown", release:string, source:string}` and a server-visible purge refusal when state is unknown.

- [ ] **Step 1: Write the unknown-state regression**

```go
func TestKernelPurgeRefusesUnknownRunningKernel(t *testing.T) {
    cases := []struct{name string; unameErr error; output string}{
        {"failure", errors.New("denied"), ""},
        {"empty", nil, ""},
        {"timeout", context.DeadlineExceeded, ""},
    }
    for _, tc := range cases {
        t.Run(tc.name, func(t *testing.T) {
            state := kernelRunningStateWithProbe(probeStub{err: tc.unameErr, output: tc.output})
            if state.State != kernelUnknown { t.Fatalf("state=%q", state.State) }
            if execLinuxWithProbe(kernelProbeStub, linuxExecStub{}, signedSoftwareRemovePurge()) != nil {
                t.Fatal("unknown kernel state reached purge")
            }
        })
    }
}
```

Retain positive controls proving a running kernel is refused and a clearly superseded kernel can be purged.

- [ ] **Step 2: Run and verify RED**

```powershell
go test . -run 'TestKernelPurgeRefusesUnknownRunningKernel|TestKernel' -count=1
```

Expected: FAIL because empty/unavailable `uname -r` is represented as an empty release and `kernelPkgIsRunning()` returns false.

- [ ] **Step 3: Implement the fail-closed tri-state**

1. Return the explicit three-state result and include the probe source/error class without treating unknown as false.
2. Require two independent identity signals for a destructive kernel-family decision: normalized `uname -r` and a boot/initramfs or package-manager signal. Disagreement is unknown.
3. Refuse purge/kernel-family mutation when state is unknown. Return a stable `KERNEL_STATE_UNKNOWN` result and preserve it through the signed result path.
4. On the server, block a purge task from being considered successful unless the result contains a non-unknown kernel-state proof.

- [ ] **Step 4: Run GREEN and full P0 verification**

```powershell
# agent/supervisor/
go test . -run 'TestKernel|TestEnvelope|TestResultProof|TestSignedDryRun|TestRedirect' -count=1
go vet ./...
go test ./... -count=1
$env:GOOS='linux'; $env:GOARCH='amd64'; $env:CGO_ENABLED='0'
go build -trimpath -o ..\dist\vmr-agent-linux-amd64 .
Remove-Item Env:GOOS; Remove-Item Env:GOARCH; Remove-Item Env:CGO_ENABLED
# backend/
npx vitest run src/modules/agent/bootstrap-integrity.test.ts src/modules/remediation/command-envelope.test.ts src/modules/remediation/result-attestation.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
npx tsc -p tsconfig.json
```

Expected: unknown never reaches package removal, running is refused, superseded removal succeeds, all P0 targeted tests pass, Go vet/test/build and backend typecheck/build pass.

- [ ] **Step 5: Commit**

```powershell
git add agent/supervisor/main.go agent/supervisor/kernel_purge_test.go backend/src/modules/inventory/routes.ts backend/src/modules/remediation/routes.ts
git commit -m "fix(agent): fail closed on unknown kernel state"
```

**Dependencies/order:** Requires Task 2's signed result path. It is the final P0 implementation task.

**Rollback/verification:** Reverting restores a known unsafe default and is permitted only on a disposable host; production promotion must not roll back to boolean unknown-as-not-running. Verify injected `uname` failure, empty output, timeout, disagreement, normal running, and superseded-kernel fixtures before closing the wave.

---

## P0 Wave Completion Gate

Run only after all six task commits are present:

```powershell
# repository
git diff --check
git status --short

# backend
npx prisma generate --schema=prisma/schema.sqlite.prisma
npx vitest run --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
npx tsc -p tsconfig.json

# agent/supervisor
go vet ./...
go test ./... -count=1
$env:GOOS='windows'; $env:GOARCH='amd64'; $env:CGO_ENABLED='0'
go build -trimpath -o ..\dist\vmr-agent-windows-amd64.exe .
$env:GOOS='linux'; $env:GOARCH='amd64'
go build -trimpath -o ..\dist\vmr-agent-linux-amd64 .
Remove-Item Env:GOOS; Remove-Item Env:GOARCH; Remove-Item Env:CGO_ENABLED
```

Then run disposable loopback probes for foreign installer origin, artifact tampering, command mutation, dry-run mutation, forged/replayed result, cross-origin redirect, and unknown-kernel purge. Record the exact commands and outputs. Do not begin the P1 plan until all six canonical P0 rows have a fix commit, GREEN evidence, and no unexplained residual.

**P0 rollback rule:** Revert by task commit, with Tasks 2-4 reverted as one server/agent protocol unit when necessary. A failed P0 gate stops all lower-severity work.
