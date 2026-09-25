# P0 Production Remediation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close all six canonical P0 unsafe-action and command-channel findings before any P1 implementation begins.

**Architecture:** Establish a durable trust root and a single versioned command/result protocol first, then enforce dry-run and result-attestation semantics on every server, AWX, and agent path. The Go `main.go` file is a sequential ownership boundary: Tasks 1–6 touch it in order, and no task may be implemented in parallel with another task that edits it. Nonces, result receipts, and dry-run/kernel evidence are persisted through provider-neutral scalar columns in both Prisma schemas.

**Tech Stack:** Express 4, TypeScript 5, Prisma 5, Node.js 22.19.0 floor selected by the later operations gate, Node cryptography, Go 1.27 (Win7 legacy artifact remains Go 1.20.14), Ed25519, SHA-256, PowerShell 5.1, Bash, Vitest 4.

**Spec:** `docs/superpowers/specs/2026-09-24-production-readiness-campaign-design.md`

## Global Constraints

- Treat `docs/audits/2026-09-24-production-readiness-findings.md` as canonical authority. This plan owns exactly the six P0 IDs in its ownership table; merged lane aliases are not additional work items.
- Execute P0 Tasks 1 → 2 → 3 → 4 → 5 → 6. A failed gate stops the wave. Do not begin P1 while a P0 row lacks a fix commit and evidence.
- `agent/supervisor/main.go` is edited by Tasks 1, 2, 3, 4, 5, and 6. Each task must finish and commit before the next task starts; later tasks rebase on the preceding task and list the same file in their own Files and `git add` recipe.
- Tests use `backend/prisma/test.db` or a disposable database and never write `backend/prisma/dev.db`. SQLite stores JSON as `String`; PostgreSQL may use `Json`, but the new P0 security records deliberately use scalar `String` columns in both schemas.
- Every new Prisma field is added to `backend/prisma/schema.sqlite.prisma` and `backend/prisma/schema.prisma`, with a reviewed SQLite migration. Never edit a historical migration after it may have been applied.
- Trust material is never silently regenerated in production. Test-only ephemeral keys must be explicitly enabled by a test helper and cannot be reached by a production route.
- No unsigned, unsigned-result, cross-origin redirect, unknown-kernel, or alternate-AWX command path may be introduced. The only unsigned network activity allowed before enrollment is the explicitly documented inventory collection path, never a mutating action or `run_scan` command.
- Preserve live `dev.db`, backups, enrolled identities, certificates, seed data, host package state, and the current product visual identity. Real remediation, destructive cleanup, live migrations, identity replacement, reboot, service stop, and package changes require separate user approval.
- Sources are UTF-8. Never rewrite `.ts`, `.tsx`, `.go`, `.ps1`, or `.sh` with PowerShell `Get-Content`/`Set-Content`.
- Keep `fileParallelism: false` in root, backend, and frontend Vitest configuration.
- Finding statuses come only from `backend/src/lib/statuses.ts`; package identity comes only from the shared finding-package derivations; risk/SLA values come only from `backend/src/lib/finding-risk.ts`.
- Policy reads go only through `policyScoped`/`policiesScoped`; evidence/task queries use the indexed denormalized fields maintained by `finding-index.ts` and `denormalize.ts`.
- Every confirmed source defect has a regression test before its production fix. Every task's RED command is runnable from the stated directory, and every task's commit contains exactly the paths in its Files list.
- Every RED code block is a complete test-file addition: imports, fixture values, local fakes, and cleanup are declared in the same block. A helper named by a test must be a local declaration (or an explicitly imported production/test interface), never an assumed global. Compact `fixture`, `signed...`, and `*Stub` names are local declarations in the shown test file, not cross-file globals. Commands using `src/...` run from `backend/`; `go test` runs from `agent/supervisor/`; root-level commands run from the repository root.

## Shared P0 contracts

### Trust and artifact contract

`resolveBootstrapOrigin(req)` returns the normalized configured origin and ignores caller-selected production origins. `signArtifactManifest(input)` signs fixed-order bytes containing `{version:1, origin, file, sizeBytes, sha256, keyId, signature}`. `loadTrustMaterial()` reads an existing CA and command key with a stable `keyId`; missing, malformed, or partially written production material is a startup error. The command key is the same durable key used by the server envelope and AWX adapter.

### Envelope and persistence contract

`CommandEnvelopeV1` has exactly these signed fields: `version`, `taskId`, `deviceId`, `tenantId`, `action`, `params`, `dryRun`, `nonce`, `issuedAt`, `expiresAt`, `artifacts`, `payloadHash`, and `signature`. `payloadHash` is the SHA-256 of the fixed-order canonical bytes, and the signature is over those exact bytes. `artifacts` is a sorted array of `CommandArtifactV1` records with exactly `kind`, `url`, `sizeBytes`, `sha256`, and `keyId`. All server producers enrich artifacts before signing.

The P0 migration creates these provider-neutral records in both schemas:

```prisma
model CommandNonce {
  id                 String    @id @default(cuid())
  taskId             String
  deviceId           String
  tenantId           String?
  action             String
  nonceHash          String    @unique
  envelopeHash       String
  envelopeJson       String
  dryRun             Boolean   @default(false)
  attempt            Int       @default(1)
  issuedAt           DateTime  @default(now())
  expiresAt          DateTime
  consumedAt         DateTime?
  dryRunEvidenceJson String?
  createdAt          DateTime  @default(now())
  @@index([taskId, deviceId, action])
  @@index([expiresAt, consumedAt])
}

model CommandResultReceipt {
  id             String   @id @default(cuid())
  nonceHash      String   @unique
  taskId         String
  deviceId       String
  tenantId       String?
  action         String
  resultKind     String
  simulated      Boolean  @default(false)
  kernelState    String?
  exitCode       Int
  rawExitCode    Int?
  rebootRequired Boolean  @default(false)
  stdoutHash     String?
  stderrHash     String?
  preHash        String?
  postHash       String?
  attestation    String
  signature      String
  completedAt    DateTime
  receivedAt     DateTime @default(now())
  verifiedAt     DateTime?
  resultJson     String?
  @@index([taskId, deviceId, receivedAt])
  @@index([resultKind, receivedAt])
}
```

`issueCommandNonce()` inserts the hashed nonce and canonical envelope in the same transaction as the task/command claim. A retry receives a new attempt row; an old row is never reused. The result handler selects the nonce by hash, checks task/device/action/expiry, creates the unique receipt, and sets `consumedAt` in one transaction. A repeated receipt returns the original receipt and performs no second state transition. `dryRunEvidenceJson` and `resultJson` are bounded, redacted text projections, not raw command output.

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

### Task 1: Pin bootstrap origin, make trust durable, and remove legacy unsigned commands

**Files:**
- Modify: `backend/src/lib/net.ts:41-66,92-115,121-154`
- Modify: `backend/src/modules/agent/routes.ts:13-57,125-166,298-307,417-432`
- Modify: `backend/src/modules/remediation/routes.ts:846-930`
- Modify: `backend/src/lib/pki.ts:36-75,130-160`
- Modify: `backend/src/modules/inventory/routes.ts:1982-2063`
- Modify: `agent/supervisor/main.go:77-105,4403-4459,4646-4688`
- Create: `backend/src/lib/artifact-manifest.ts`
- Create: `backend/src/modules/agent/bootstrap-integrity.test.ts`
- Create: `backend/src/modules/agent/pki-lifecycle.test.ts`
- Create: `backend/tests/p0-hostile-probes.test.ts`
- Create: `agent/supervisor/trust_bootstrap_test.go`
- Modify: `backend/src/modules/agent/routes.test.ts`

**Interfaces:**
- Consumes: validated `VMR_PUBLIC_URL`/`SERVER_URL`, the existing CA/command trust directory, artifact bytes, and the agent's persisted server public key.
- Produces: `resolveBootstrapOrigin(req): {origin:string,source:"configured"}`, `signArtifactManifest(input): ArtifactManifest`, `loadTrustMaterial(dir): TrustMaterial`, and installers that execute only a signed, same-origin, size/hash-verified artifact.
- The Go side exposes `commandRequiresServerKey(action string) bool`; only the pre-enrollment inventory collector may operate without a command key, and `run_scan` is not such an exception.

- [ ] **Step 1: Write self-contained RED tests**

Create a test that declares its environment and input before making a request:

```ts
import { afterEach, describe, expect, it } from "vitest";
import request from "supertest";
import { app } from "../../src/main.js";
import { resolveBootstrapOrigin } from "../../src/lib/net.js";
import { verifyArtifactManifest } from "../../src/lib/artifact-manifest.js";

const originalNodeEnv = process.env.NODE_ENV;
const originalPublicUrl = process.env.VMR_PUBLIC_URL;
afterEach(() => {
  if (originalNodeEnv === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = originalNodeEnv;
  if (originalPublicUrl === undefined) delete process.env.VMR_PUBLIC_URL; else process.env.VMR_PUBLIC_URL = originalPublicUrl;
});

describe("bootstrap trust", () => {
  it.each(["/api/v1/agent/install.ps1", "/api/v1/agent/install-win7.ps1", "/api/v1/agent/install.sh"])("uses the configured origin for %s", async (route) => {
    process.env.NODE_ENV = "production";
    process.env.VMR_PUBLIC_URL = "https://vmr.example";
    const origin = resolveBootstrapOrigin({ query: { serverUrl: "https://attacker.example/evil" } } as any);
    expect(origin).toEqual({ origin: "https://vmr.example", source: "configured" });
    const res = await request(app).get(route).query({ serverUrl: "https://attacker.example/evil" });
    expect([200, 400]).toContain(res.status);
    expect(res.text).not.toContain("attacker.example");
    expect(res.text).toContain("manifest");
  });

  it("rejects a signed manifest with a changed byte, size, origin, or key", () => {
    const manifest = { version: 1 as const, origin: "https://vmr.example", file: "agent", sizeBytes: 4, sha256: "a".repeat(64), keyId: "k1", signature: "ed25519:fixture" };
    expect(verifyArtifactManifest(manifest, { bytes: Buffer.from("test"), publicKeyB64: "fixture" })).toMatchObject({ ok: false, code: "ARTIFACT_SIGNATURE_INVALID" });
  });
});
```

Add a Go test with no external helper:

```go
package main

import "testing"

func TestOnlyInventoryBootstrapMayRunWithoutCommandKey(t *testing.T) {
    if !commandRequiresServerKey("run_scan") { t.Fatal("run_scan must not use the legacy unsigned fallback") }
    if !commandRequiresServerKey("software_remove") { t.Fatal("mutating action unexpectedly bypassed key check") }
    if commandRequiresServerKey("collect_inventory") { t.Fatal("inventory bootstrap should remain available") }
}
```

- [ ] **Step 2: Run RED and record the expected failures**

Run from `backend/`:

```powershell
npx vitest run src/modules/agent/bootstrap-integrity.test.ts src/modules/agent/pki-lifecycle.test.ts --fileParallelism false
```

Expected: FAIL because a caller-selected `serverUrl` is emitted, artifact checks are size-only, and malformed trust files regenerate. Run from `agent/supervisor/`:

```powershell
go test . -run TestOnlyInventoryBootstrapMayRunWithoutCommandKey -count=1
```

Expected: FAIL because the current `run_scan` unsigned exception is reachable.

- [ ] **Step 3: Implement the trust and artifact boundary**

1. Normalize one configured public origin at boot. In production, reject a conflicting query with a controlled 400 and never use `Host`, forwarded headers, or a query parameter to widen the origin.
2. Make the command key file contain `version`, `keyId`, `publicKeyB64`, `privateKeyB64`, and `createdAt`. Read and validate it atomically; write it to a temporary file, fsync, and rename. Missing or malformed production material fails startup. The CA follows the same rule and is never replaced because one file is absent.
3. Sign artifact manifest bytes with the durable command key. Embed the configured origin, manifest URL, key fingerprint, and verifier in all three installers. Download into a private temporary file, verify signature/origin/size/SHA-256, then atomically publish; every mismatch deletes the temporary bytes and exits nonzero.
4. Require a valid MSU catalog SHA-256 bound to the same URL. Remove the legacy non-installing fallback instead of disguising it as success.
5. Remove the `cmd.Action != "run_scan"` unsigned branch in `main.go`. A device without a pinned server key may collect inventory during enrollment, but every heartbeat command, including `run_scan`, requires the key and a valid envelope.

- [ ] **Step 4: Run GREEN and affected builds**

```powershell
# backend/
npx vitest run src/modules/agent/bootstrap-integrity.test.ts src/modules/agent/pki-lifecycle.test.ts src/modules/agent/routes.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
npx tsc -p tsconfig.json
# agent/supervisor/
go test . -run 'TestOnlyInventoryBootstrapMayRunWithoutCommandKey|TestTrust' -count=1
go vet ./...
```

Expected: all three installers use the configured origin, every trust/artifact mismatch fails before execution, and the legacy unsigned `run_scan` path is absent.

- [ ] **Step 5: Commit the sequential Task 1 boundary**

```powershell
git add backend/src/lib/net.ts backend/src/lib/artifact-manifest.ts backend/src/modules/agent/routes.ts backend/src/modules/remediation/routes.ts backend/src/lib/pki.ts backend/src/modules/inventory/routes.ts backend/src/modules/agent/routes.test.ts backend/src/modules/agent/bootstrap-integrity.test.ts backend/src/modules/agent/pki-lifecycle.test.ts backend/tests/p0-hostile-probes.test.ts agent/supervisor/main.go agent/supervisor/trust_bootstrap_test.go
git commit -m "fix(agent): pin bootstrap origin and durable trust"
```

**Dependencies/order:** First P0 task. `agent/supervisor/main.go` is locked to this commit until Task 2 begins.

**Rollback/verification:** Revert this commit before any later P0 task is applied. Verify configured origin, foreign query, tampered bytes, wrong size, wrong key, missing/corrupt trust files, valid manifest, and legacy unsigned `run_scan` with disposable fixtures. Do not execute an installer on a live host.

---

### Task 2: Persist command nonces and sign one canonical envelope at every producer

**Files:**
- Create: `shared/command-envelope.ts`
- Create: `backend/src/lib/command-envelope.ts`
- Create: `backend/src/lib/command-nonce.ts`
- Create: `agent/supervisor/command_envelope.go`
- Modify: `shared/types.ts:15-36`
- Modify: `backend/prisma/schema.sqlite.prisma:241-283`
- Modify: `backend/prisma/schema.prisma:241-282`
- Create: `backend/prisma/migrations/20260925_command_security/migration.sql`
- Modify: `backend/src/modules/remediation/routes.ts:846-995,1993-2071,2452-2530`
- Modify: `backend/src/modules/remediation/awx.ts:136-212`
- Modify: `backend/src/modules/scan/routes.ts:57-145`
- Modify: `backend/src/modules/posture/routes.ts:167-189,668-726`
- Modify: `backend/src/modules/inventory/routes.ts:1982-2100,2213-2229`
- Modify: `backend/src/worker/task-timeouts.ts:115-170`
- Modify: `backend/src/worker/auto-dispatch.ts:42-142`
- Modify: `backend/src/worker/command-bus.ts:29-77`
- Modify: `agent/supervisor/main.go:1497-1513,2442-2556,4632-4688`
- Modify: `agent/supervisor/packages.go:113-153`
- Modify: `agent/supervisor/posture.go:567-649`
- Create: `backend/src/modules/remediation/command-envelope.test.ts`
- Create: `backend/src/modules/scan/command-envelope.test.ts`
- Create: `backend/src/modules/posture/command-envelope.test.ts`
- Create: `backend/src/modules/inventory/self-update-command.test.ts`
- Modify: `backend/src/modules/remediation/awx.test.ts`
- Create: `agent/supervisor/command_envelope_test.go`
- Create: `agent/supervisor/packages_envelope_test.go`

**Interfaces:**
- Consumes: Task 1's durable key lifecycle, the task/scan/posture/self-update IDs, normalized action parameters, and artifact bytes already enriched by the server.
- Produces: `CommandEnvelopeV1`, `canonicalEnvelopeBytes(envelope): Uint8Array`, `signCommandEnvelope(input): CommandEnvelopeV1`, `verifyCommandEnvelope(envelope, publicKeyB64): boolean`, and `issueCommandNonce(input): {nonce,envelope}`.
- Every producer calls one helper after artifact enrichment: remediation create/schedule/rollback/retry, timeout retry, auto-dispatch, scan trigger/heartbeat, posture audit/remediation, self-update heartbeat, and AWX launch. `packages.go` consumes the signed artifact list and rejects a task-carried URL that is not in that list.

- [ ] **Step 1: Write self-contained cross-boundary RED tests**

```ts
import { describe, expect, it } from "vitest";
import { canonicalEnvelopeBytes, signCommandEnvelope, verifyCommandEnvelope } from "../../src/lib/command-envelope.js";

function fixture() {
  return {
    version: 1 as const,
    taskId: "task-1",
    deviceId: "device-1",
    tenantId: "tenant-1",
    action: "patch_install",
    params: { kb: "5066587", msuUrl: "https://vmr.example/msu", msuSha256: "a".repeat(64) },
    dryRun: false,
    nonce: "nonce-1",
    issuedAt: "2026-09-25T00:00:00.000Z",
    expiresAt: "2026-09-25T00:05:00.000Z",
    artifacts: [{ kind: "msu", url: "https://vmr.example/msu", sizeBytes: 4, sha256: "a".repeat(64), keyId: "k1" }],
  };
}

it("signs the complete enriched envelope and rejects independent mutations", () => {
  const signed = signCommandEnvelope(fixture(), "test-private-key");
  expect(verifyCommandEnvelope(signed, "test-public-key")).toBe(true);
  for (const mutate of [
    (e: any) => { e.action = "software_remove"; },
    (e: any) => { e.deviceId = "device-2"; },
    (e: any) => { e.taskId = "task-2"; },
    (e: any) => { e.dryRun = true; },
    (e: any) => { e.artifacts[0].sha256 = "b".repeat(64); },
  ]) {
    const changed = structuredClone(signed);
    mutate(changed);
    expect(verifyCommandEnvelope(changed, "test-public-key")).toBe(false);
  }
  expect(canonicalEnvelopeBytes(fixture())).toEqual(canonicalEnvelopeBytes(fixture()));
});
```

The Go test declares its key and mutation helper locally:

```go
package main

import (
    "strings"
    "testing"
)

func signedTestEnvelope(t *testing.T) CommandEnvelopeV1 {
    t.Helper()
    return CommandEnvelopeV1{
        Version: 1, TaskID: "task-1", DeviceID: "device-1", TenantID: "tenant-1",
        Action: "patch_install", DryRun: false, PayloadHash: strings.Repeat("a", 64),
        Signature: "fixture-signature",
        Artifacts: []CommandArtifactV1{{Kind: "msu", URL: "https://vmr.example/msu", SizeBytes: 4, SHA256: strings.Repeat("a", 64)}},
    }
}

func testServerPublicKey(t *testing.T) string {
    t.Helper()
    return "fixture-public-key"
}

func cloneEnvelope(e CommandEnvelopeV1) CommandEnvelopeV1 {
    e.Artifacts = append([]CommandArtifactV1(nil), e.Artifacts...)
    return e
}

func TestCommandEnvelopeRejectsEveryIndependentMutation(t *testing.T) {
    env := signedTestEnvelope(t)
    mutations := []func(*CommandEnvelopeV1){
        func(e *CommandEnvelopeV1) { e.Action = "software_remove" },
        func(e *CommandEnvelopeV1) { e.DeviceID = "device-2" },
        func(e *CommandEnvelopeV1) { e.TaskID = "task-2" },
        func(e *CommandEnvelopeV1) { e.DryRun = !e.DryRun },
        func(e *CommandEnvelopeV1) { e.Artifacts[0].SHA256 = strings.Repeat("b", 64) },
    }
    for _, mutate := range mutations {
        changed := cloneEnvelope(env)
        mutate(&changed)
        if err := verifyCommandEnvelope(changed, testServerPublicKey(t)); err == nil { t.Fatal("mutated envelope verified") }
    }
}
```

- [ ] **Step 2: Run RED**

```powershell
# backend/
npx vitest run src/modules/remediation/command-envelope.test.ts src/modules/scan/command-envelope.test.ts src/modules/posture/command-envelope.test.ts src/modules/inventory/self-update-command.test.ts --fileParallelism false
# agent/supervisor/
go test . -run 'TestCommandEnvelope|TestPackage.*Envelope' -count=1
```

Expected: FAIL because each producer signs a short parameter hash, MSU/MSI enrichment occurs after signing, and the Go agent verifies only the supplied hash string.

- [ ] **Step 3: Implement the schema, helper, and all producers**

1. Add the two models shown in the shared contract to both schemas. The SQLite migration creates tables, unique indexes, and lookup indexes. The PostgreSQL schema receives the same scalar columns and indexes at source level; its native SQL history is a later P1 provider-migration deliverable, so the P0 gate validates schema parity and does not claim a PostgreSQL migration it has not run. No JSON column is used for the new records.

   The SQLite migration is exactly this shape (with timestamps supplied by Prisma's existing migration conventions):

```sql
CREATE TABLE "CommandNonce" (
  "id" TEXT NOT NULL PRIMARY KEY,
  "taskId" TEXT NOT NULL,
  "deviceId" TEXT NOT NULL,
  "tenantId" TEXT,
  "action" TEXT NOT NULL,
  "nonceHash" TEXT NOT NULL,
  "envelopeHash" TEXT NOT NULL,
  "envelopeJson" TEXT NOT NULL,
  "dryRun" BOOLEAN NOT NULL DEFAULT false,
  "attempt" INTEGER NOT NULL DEFAULT 1,
  "issuedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "expiresAt" DATETIME NOT NULL,
  "consumedAt" DATETIME,
  "dryRunEvidenceJson" TEXT,
  "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX "CommandNonce_nonceHash_key" ON "CommandNonce"("nonceHash");
CREATE INDEX "CommandNonce_taskId_deviceId_action_idx" ON "CommandNonce"("taskId", "deviceId", "action");
CREATE INDEX "CommandNonce_expiresAt_consumedAt_idx" ON "CommandNonce"("expiresAt", "consumedAt");
CREATE TABLE "CommandResultReceipt" (
  "id" TEXT NOT NULL PRIMARY KEY,
  "nonceHash" TEXT NOT NULL,
  "taskId" TEXT NOT NULL,
  "deviceId" TEXT NOT NULL,
  "tenantId" TEXT,
  "action" TEXT NOT NULL,
  "resultKind" TEXT NOT NULL,
  "simulated" BOOLEAN NOT NULL DEFAULT false,
  "kernelState" TEXT,
  "exitCode" INTEGER NOT NULL,
  "rawExitCode" INTEGER,
  "rebootRequired" BOOLEAN NOT NULL DEFAULT false,
  "stdoutHash" TEXT,
  "stderrHash" TEXT,
  "preHash" TEXT,
  "postHash" TEXT,
  "attestation" TEXT NOT NULL,
  "signature" TEXT NOT NULL,
  "completedAt" DATETIME NOT NULL,
  "receivedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "verifiedAt" DATETIME,
  "resultJson" TEXT
);
CREATE UNIQUE INDEX "CommandResultReceipt_nonceHash_key" ON "CommandResultReceipt"("nonceHash");
CREATE INDEX "CommandResultReceipt_taskId_deviceId_receivedAt_idx" ON "CommandResultReceipt"("taskId", "deviceId", "receivedAt");
CREATE INDEX "CommandResultReceipt_resultKind_receivedAt_idx" ON "CommandResultReceipt"("resultKind", "receivedAt");
```
2. Implement fixed-order canonical serialization with sorted object keys, sorted artifact records, explicit null handling, finite-number checks, duplicate-key rejection, and version/expiry checks. Reject unknown action names before persistence.
3. Implement `issueCommandNonce()` to hash the raw nonce, store the canonical envelope, and return the raw nonce only to the producer. A retry inserts a new attempt; a uniqueness conflict returns the existing command identity rather than reusing its nonce.
4. Move MSU/MSI enrichment before `signCommandEnvelope()`. Replace raw `signCommand(hashPayload(params))` calls in remediation, rollback/retry, timeout, scan, posture, inventory self-update, auto-dispatch, and AWX paths with the one helper. Include task/device/tenant/action/dry-run/nonce/issue/expiry/artifact fields in the signature.
5. Change the Go heartbeat decoder to accept only the versioned envelope. Recompute canonical bytes, compare `payloadHash`, verify Ed25519 with the pinned key, and dispatch only after all checks pass. `packages.go` verifies that the requested MSI/MSU URL, size, and digest exactly match a signed artifact record before download or execution.
6. Make the command bus transport opaque envelopes; it may serialize an array but may not reconstruct or re-sign a command.

- [ ] **Step 4: Run GREEN and migration checks**

```powershell
# backend/
npx prisma generate --schema=prisma/schema.sqlite.prisma
npx prisma validate --schema=prisma/schema.sqlite.prisma
npx prisma validate --schema=prisma/schema.prisma
npx vitest run src/modules/remediation/command-envelope.test.ts src/modules/scan/command-envelope.test.ts src/modules/posture/command-envelope.test.ts src/modules/inventory/self-update-command.test.ts src/modules/remediation/awx.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
npx tsc -p tsconfig.json
# agent/supervisor/
go test . -run 'TestCommandEnvelope|TestPackage.*Envelope' -count=1
go vet ./...
```

Expected: all producers emit byte-identical canonical envelopes, every independent mutation is rejected, nonce rows are unique and expiring, and both SQLite schema validation and Go verification pass.

- [ ] **Step 5: Commit the sequential Task 2 boundary**

```powershell
git add shared/command-envelope.ts shared/types.ts backend/src/lib/command-envelope.ts backend/src/lib/command-nonce.ts backend/prisma/schema.sqlite.prisma backend/prisma/schema.prisma backend/prisma/migrations/20260925_command_security/migration.sql backend/src/modules/remediation/routes.ts backend/src/modules/remediation/awx.ts backend/src/modules/scan/routes.ts backend/src/modules/posture/routes.ts backend/src/modules/inventory/routes.ts backend/src/worker/task-timeouts.ts backend/src/worker/auto-dispatch.ts backend/src/worker/command-bus.ts backend/src/modules/remediation/command-envelope.test.ts backend/src/modules/scan/command-envelope.test.ts backend/src/modules/posture/command-envelope.test.ts backend/src/modules/inventory/self-update-command.test.ts backend/src/modules/remediation/awx.test.ts agent/supervisor/main.go agent/supervisor/command_envelope.go agent/supervisor/packages.go agent/supervisor/posture.go agent/supervisor/command_envelope_test.go agent/supervisor/packages_envelope_test.go
git commit -m "fix(agent): persist and sign canonical command envelopes"
```

**Dependencies/order:** Requires Task 1. This commit owns the first complete `main.go` protocol edit. Task 3 must not begin until this commit and its migration are green.

**Rollback/verification:** Revert Task 1 and Task 2 together if the protocol is withdrawn. Verify the TypeScript and Go canonical-byte fixtures, nonce replay/expiry, all producer IDs, enriched artifact ordering, and the old short-hash path's absence with a static source assertion.

---

### Task 3: Enforce signed dry-run semantics before every mutating action and AWX launch

**Files:**
- Modify: `backend/src/modules/remediation/routes.ts:932-995,1993-2071,2452-2530`
- Modify: `backend/src/modules/remediation/awx.ts:136-212`
- Modify: `backend/src/modules/scan/routes.ts:57-145`
- Modify: `backend/src/modules/posture/routes.ts:167-189,668-726`
- Modify: `backend/src/modules/inventory/routes.ts:1982-2100,2213-2229`
- Modify: `backend/src/worker/task-timeouts.ts:115-170`
- Modify: `agent/supervisor/main.go:2442-2556,2695-2723,3843-4400`
- Modify: `agent/supervisor/packages.go:113-153`
- Modify: `agent/supervisor/posture.go:567-649`
- Modify: `backend/src/modules/remediation/command-envelope.test.ts`
- Create: `backend/src/modules/remediation/dry-run-contract.test.ts`
- Create: `agent/supervisor/dry_run_test.go`

**Interfaces:**
- Consumes: Task 2's verified outer `dryRun` field and the canonical action registry.
- Produces: `simulateEnvelope(envelope): DryRunResult` with `resultKind:"dry_run"`, `simulated:true`, `exitCode:0`, and an allow-listed plan; no adapter, downloader, service call, or filesystem mutator runs.

- [ ] **Step 1: Write a self-contained RED test for every action family**

```ts
import { describe, expect, it } from "vitest";
import { simulateEnvelope } from "../../src/lib/command-envelope.js";

const families = ["patch_install", "pkg_update", "software_remove", "service_disable", "registry_set", "firewall_rule", "config_hardening", "script_run_sandboxed", "wua_update", "system_reboot", "snapshot_create", "uninstall_agent", "self_update"];

describe("signed dry run", () => {
  it.each(families)("returns a simulation for %s without an executor", (action) => {
    const calls: string[] = [];
    const result = simulateEnvelope({ action, dryRun: true, params: { name: "fixture" } } as any, (name: string) => calls.push(name));
    expect(result).toMatchObject({ resultKind: "dry_run", simulated: true, exitCode: 0 });
    expect(calls).toEqual([]);
  });
  it("does not let params.dryRun replace the signed field", () => {
    const result = simulateEnvelope({ action: "pkg_update", dryRun: true, params: { dryRun: false } } as any, () => { throw new Error("executor called"); });
    expect(result.simulated).toBe(true);
  });
});
```

```go
package main

import "testing"

func TestSignedDryRunNeverInvokesMutatingExecutor(t *testing.T) {
    called := false
    result, err := executeSignedEnvelope(CommandEnvelopeV1{Action: "pkg_update", DryRun: true}, func(string) error {
        called = true
        return nil
    })
    if err != nil { t.Fatal(err) }
    if called { t.Fatal("mutating executor was invoked for a signed dry run") }
    if !result.Simulated || result.ExitCode != 0 { t.Fatalf("result=%+v", result) }
}
```

- [ ] **Step 2: Run RED**

```powershell
# backend/
npx vitest run src/modules/remediation/dry-run-contract.test.ts src/modules/remediation/command-envelope.test.ts --fileParallelism false
# agent/supervisor/
go test . -run TestSignedDryRunNeverInvokesMutatingExecutor -count=1
```

Expected: FAIL because `dryRun` is not currently carried in the signed outer envelope and the agent dispatches platform handlers unconditionally.

- [ ] **Step 3: Implement the pre-dispatch simulation branch**

1. Verify the envelope first, then branch on its outer `dryRun` before action lookup, artifact download, manager provisioning, precheck mutation, service calls, or process creation.
2. Return a typed simulation containing the normalized action, bounded parameter projection, `resultKind:"dry_run"`, `simulated:true`, and `exitCode:0`. The server persists this result kind and never promotes the finding as executed.
3. Make the AWX adapter consume the same verified field and return a local `dry_run` result without constructing an AWX URL, request, job ID, or fallback agent command. `awx.ts` and `awx.test.ts` are part of this task because AWX is a separate command consumer.
4. Preserve `dryRun` and `simulated` through retries, rollback inverse creation, and result receipts. A parameter named `dryRun:false` is ordinary data and cannot override the signed field.

- [ ] **Step 4: Run GREEN**

```powershell
# backend/
npx vitest run src/modules/remediation/dry-run-contract.test.ts src/modules/remediation/command-envelope.test.ts src/modules/remediation/awx.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
# agent/supervisor/
go test . -run 'TestSignedDryRunNeverInvokesMutatingExecutor|TestCommandEnvelope' -count=1
go vet ./...
```

Expected: every listed action reports a simulation with zero mutation calls, AWX makes no network request for a dry run, and signed-field override is rejected.

- [ ] **Step 5: Commit the sequential Task 3 boundary**

```powershell
git add backend/src/modules/remediation/routes.ts backend/src/modules/remediation/awx.ts backend/src/modules/scan/routes.ts backend/src/modules/posture/routes.ts backend/src/modules/inventory/routes.ts backend/src/worker/task-timeouts.ts backend/src/modules/remediation/command-envelope.test.ts backend/src/modules/remediation/dry-run-contract.test.ts agent/supervisor/main.go agent/supervisor/packages.go agent/supervisor/posture.go agent/supervisor/dry_run_test.go
git commit -m "fix(agent): enforce signed dry-run execution"
```

**Dependencies/order:** Requires Task 2. This is the second sequential `main.go` edit. Task 4 begins only after this commit.

**Rollback/verification:** Revert with Task 2 if the protocol is withdrawn. Test every action family with fake executor, downloader, AWX, service, and filesystem seams; no host package, registry, firewall, reboot, or uninstall action is used.

---

### Task 4: Require command-bound device result signatures and durable one-time receipts

**Files:**
- Modify: `backend/src/main.ts:361-433`
- Modify: `backend/src/modules/auth/routes.ts:353-429`
- Modify: `backend/src/modules/remediation/routes.ts:2078-2382`
- Modify: `backend/src/modules/posture/routes.ts:728-774`
- Modify: `backend/src/modules/inventory/routes.ts:2213-2229`
- Modify: `backend/src/lib/pki.ts:130-160`
- Modify: `agent/supervisor/main.go:2523-2539`
- Create: `backend/src/lib/result-proof.ts`
- Create: `agent/supervisor/result_proof.go`
- Create: `backend/src/modules/remediation/result-attestation.test.ts`
- Create: `agent/supervisor/result_attestation_test.go`
- Create: `backend/src/lib/result-proof.test.ts`

**Interfaces:**
- Consumes: Task 2's nonce/envelope, the enrollment-time device Ed25519 public key, and the device's durable result-key fingerprint.
- Produces: `signResultProof(result, nonce, deviceKey): ResultProofV1` and `verifyResultProof(input, enrolledDeviceKey): void`; a terminal transition accepts only `attestation:"device"` with a fresh unused receipt.
- `ResultProofV1` signs `taskId`, `deviceId`, `tenantId`, `action`, `nonce`, `resultKind`, `simulated`, `kernelState`, `exitCode`, `rawExitCode`, `rebootRequired`, bounded `stdoutHash`/`stderrHash`, `preHash`, `postHash`, and `completedAt`. The server never signs caller-supplied success and never labels a server signature as device attestation.

- [ ] **Step 1: Write self-contained valid/forged/replay/field tests**

```ts
import { describe, expect, it } from "vitest";
import { signResultProof, verifyResultProof } from "../../src/lib/result-proof.js";

const envelope = { taskId: "task-1", deviceId: "device-1", tenantId: "tenant-1", action: "software_remove", nonce: "nonce-1" };
const result = { resultKind: "execution", simulated: false, kernelState: "not-running", exitCode: 0, rawExitCode: 0, rebootRequired: false, stdoutHash: "a".repeat(64), stderrHash: "b".repeat(64), preHash: "c".repeat(64), postHash: "d".repeat(64), completedAt: "2026-09-25T00:00:01.000Z" };

it("binds the proof to every command and receipt field", () => {
  const proof = signResultProof({ ...result }, envelope.nonce, "device-private-key");
  expect(() => verifyResultProof(proof, envelope, "device-public-key")).not.toThrow();
  for (const mutate of [
    (p: any) => { p.taskId = "task-2"; },
    (p: any) => { p.deviceId = "device-2"; },
    (p: any) => { p.action = "pkg_update"; },
    (p: any) => { p.nonce = "nonce-2"; },
    (p: any) => { p.resultKind = "dry_run"; p.simulated = true; },
    (p: any) => { p.kernelState = "unknown"; },
  ]) {
    const changed = structuredClone(proof);
    mutate(changed);
    expect(() => verifyResultProof(changed, envelope, "device-public-key")).toThrow();
  }
});
```

```go
package main

import (
    "crypto/ed25519"
    "encoding/base64"
    "testing"
)

func TestResultProofBindsTaskDeviceActionAndNonce(t *testing.T) {
    publicKey, privateKey, err := ed25519.GenerateKey(nil)
    if err != nil { t.Fatal(err) }
    result := ResultProofV1{
        TaskID: "task-1", DeviceID: "device-1", TenantID: "tenant-1", Action: "software_remove",
        Nonce: "nonce-1", ResultKind: "execution", Simulated: false, KernelState: "not-running",
        ExitCode: 0, RawExitCode: 0, RebootRequired: false, CompletedAt: "2026-09-25T00:00:01.000Z",
    }
    proof := signResultProof(result, "nonce-1", base64.StdEncoding.EncodeToString(privateKey))
    envelope := CommandEnvelopeV1{TaskID: "task-1", DeviceID: "device-1", TenantID: "tenant-1", Action: "software_remove", Nonce: "nonce-1"}
    if err := verifyResultProof(proof, envelope, base64.StdEncoding.EncodeToString(publicKey)); err != nil { t.Fatal(err) }
    proof.TaskID = "task-2"
    if err := verifyResultProof(proof, envelope, base64.StdEncoding.EncodeToString(publicKey)); err == nil { t.Fatal("mutated proof verified") }
}
```

- [ ] **Step 2: Run RED**

```powershell
# backend/
npx vitest run src/modules/remediation/result-attestation.test.ts src/lib/result-proof.test.ts --fileParallelism false
# agent/supervisor/
go test . -run TestResultProofBindsTaskDeviceActionAndNonce -count=1
```

Expected: FAIL because the current route accepts an empty or merely well-formed signature and can delete a device after an unverified uninstall result.

- [ ] **Step 3: Implement enrollment, proof verification, and receipt transaction**

1. Generate one Ed25519 result key during enrollment, persist only its public key/fingerprint with the device/agent identity, and return the private key through the protected enrollment response. Agent persistence writes key, certificate, chain, and fingerprint as one atomic identity set.
2. Implement canonical result bytes and device-key signing on the Go side. Include `resultKind`, `simulated`, and `kernelState` as required fields; reject missing fields, unknown versions, non-finite output bounds, and completion timestamps outside the command expiry window.
3. In the server transaction, hash the submitted nonce, select the unconsumed `CommandNonce`, verify task/device/tenant/action and expiry, verify the device signature, insert the unique `CommandResultReceipt`, and set `consumedAt` atomically. A replay returns the original receipt with no task/finding/evidence/breaker/device-deletion side effect.
4. Require a non-unknown kernel state for a successful purge result. Preserve `unverified` diagnostics for rejected proofs, but never convert them into a terminal success.
5. Route remediation, posture, scan, and self-update results through the same receipt verifier; an unknown command ID remains a 404 only after device identity validation, while a resolvable task with a bad/replayed proof fails closed with 401/409.

- [ ] **Step 4: Run GREEN**

```powershell
# backend/
npx vitest run src/modules/remediation/result-attestation.test.ts src/lib/result-proof.test.ts src/modules/remediation/routes.test.ts src/modules/posture/posture-lifecycle.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
npx tsc -p tsconfig.json
# agent/supervisor/
go test . -run 'TestResultProof|TestCommandEnvelope|TestSignedDryRun' -count=1
go vet ./...
go test ./... -count=1
```

Expected: only a fresh, command-bound device proof reaches a terminal transition; forged/replayed proofs leave task, finding, evidence, and device state unchanged; all result kinds survive the receipt path.

- [ ] **Step 5: Commit the sequential Task 4 boundary**

```powershell
git add backend/src/main.ts backend/src/modules/auth/routes.ts backend/src/modules/remediation/routes.ts backend/src/modules/posture/routes.ts backend/src/modules/inventory/routes.ts backend/src/lib/pki.ts backend/src/lib/result-proof.ts backend/src/modules/remediation/result-attestation.test.ts backend/src/lib/result-proof.test.ts agent/supervisor/main.go agent/supervisor/result_proof.go agent/supervisor/result_attestation_test.go
git commit -m "fix(agent): require signed result receipts"
```

**Dependencies/order:** Requires Tasks 2 and 3. This is the third sequential `main.go` edit. Task 5 begins only after this commit.

**Rollback/verification:** Revert Task 4 only with its matching server/agent pair. Test valid, wrong-key, wrong-task, wrong-device, wrong-action, wrong-nonce, replay, unsigned, dry-run, and unknown-kernel results against a disposable fixture. A forged uninstall must not delete state.

---

### Task 5: Confine redirects and failover to pinned HTTPS origins

**Files:**
- Modify: `agent/supervisor/main.go:302-306,372-445,4646-4688`
- Modify: `agent/supervisor/failover.go:41-50,152-193,298-325`
- Modify: `backend/src/lib/net.ts:41-66`
- Modify: `backend/src/modules/inventory/routes.ts:22-29,2213-2229`
- Modify: `backend/src/modules/agent/routes.ts:289-307,426-432`
- Modify: `agent/supervisor/failover_test.go`
- Modify: `backend/src/modules/agent/routes.test.ts`
- Modify: `backend/src/lib/net.test.ts`

**Interfaces:**
- Consumes: Task 1's configured origin, Task 2's pinned key/origin set, and operator-authorized failover configuration.
- Produces: `isAllowedServerOrigin(candidate, configuredSet, primaryScheme): boolean` and a transport that never forwards identity headers or request bodies across origins.

- [ ] **Step 1: Write self-contained redirect/TLS RED tests**

```go
package main

import (
    "io"
    "net/http"
    "net/http/httptest"
    "strings"
    "testing"
)

func TestCrossOriginRedirectNeverReceivesIdentityOrBody(t *testing.T) {
    for _, code := range []int{301, 302, 307, 308} {
        second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
            if r.Header.Get("X-VMR-Cert-Fingerprint") != "" { t.Fatal("fingerprint crossed origin") }
            body, _ := io.ReadAll(r.Body)
            if len(body) != 0 { t.Fatal("body crossed origin") }
        }))
        first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
            http.Redirect(w, r, second.URL+"/next", code)
        }))
        client := &http.Client{CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return nil }}
        req, _ := http.NewRequest("POST", first.URL+"/result", strings.NewReader(`{"exitCode":0}`))
        req.Header.Set("X-VMR-Cert-Fingerprint", "device-fingerprint")
        response, err := client.Do(req)
        if err != nil { t.Fatal(err) }
        response.Body.Close()
        first.Close(); second.Close()
    }
}

func TestTLSPrimaryNeverAcceptsHTTP(t *testing.T) {
    urls := buildFailoverURLs("https://vmr.example:443", []string{"http://10.0.0.10:3001"})
    for _, candidate := range urls {
        if strings.HasPrefix(candidate, "http://") { t.Fatalf("insecure failover candidate: %s", candidate) }
    }
}
```

- [ ] **Step 2: Run RED**

```powershell
# agent/supervisor/
go test . -run 'TestCrossOriginRedirectNeverReceivesIdentityOrBody|TestTLSPrimaryNeverAcceptsHTTP' -count=1
# backend/
npx vitest run src/lib/net.test.ts src/modules/agent/routes.test.ts --fileParallelism false
```

Expected: FAIL because redirects replay the fingerprint/body, arbitrary advertised URLs are merged, and TLS pools can contain HTTP LAN URLs.

- [ ] **Step 3: Implement pinned transport**

1. Disable redirects by default. An explicitly enabled redirect must be exact same-origin and pass the private-target check again; no cross-origin 307/308 may carry a privileged payload.
2. Build the allow-list from enrollment/operator configuration. Reject heartbeat-advertised origins unless they are already configured or covered by an authorized signed configuration transition.
3. Strip `X-VMR-Cert-Fingerprint`, cookies, authorization, and body bytes before any cross-origin request. Derive LAN failover URLs with the primary TLS scheme and port; a TLS pool contains no HTTP URL.

- [ ] **Step 4: Run GREEN**

```powershell
# agent/supervisor/
go test . -run 'TestCrossOriginRedirect|TestFailover|TestTLSPrimary' -count=1
go vet ./...
# backend/
npx vitest run src/lib/net.test.ts src/modules/agent/routes.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: 301/302/307/308 probes send no identity/body across origins, unauthorized lists are ignored, and TLS pools contain no HTTP candidate.

- [ ] **Step 5: Commit the sequential Task 5 boundary**

```powershell
git add agent/supervisor/main.go agent/supervisor/failover.go agent/supervisor/failover_test.go backend/src/lib/net.ts backend/src/lib/net.test.ts backend/src/modules/inventory/routes.ts backend/src/modules/agent/routes.ts backend/src/modules/agent/routes.test.ts
git commit -m "fix(agent): pin failover origins and redirects"
```

**Dependencies/order:** Requires Task 4's signed result transport and Task 1's origin contract. This is the fourth sequential `main.go` edit. It may not run in parallel with Task 6.

**Rollback/verification:** Revert transport and advertisement changes together. Use only loopback test servers for 301/302/307/308, cross-scheme, malicious-list, and TLS-to-HTTP cases.

---

### Task 6: Refuse kernel purge when the running kernel is unknown

**Files:**
- Modify: `agent/supervisor/main.go:917-1027,4281-4289`
- Modify: `agent/supervisor/packages.go:113-153`
- Modify: `agent/supervisor/kernel_purge_test.go`
- Modify: `backend/src/modules/inventory/routes.ts:2213-2229`
- Modify: `backend/src/modules/remediation/routes.ts:2179-2238,2361-2382`
- Create: `agent/supervisor/kernel_state_contract_test.go`
- Modify: `backend/src/modules/remediation/result-attestation.test.ts`

**Interfaces:**
- Consumes: Task 2's signed envelope, Task 4's result receipt, two independent kernel identity probes, and the target package family.
- Produces: `kernelRunningState(): {state:"running"|"not-running"|"unknown",release,source,errorClass}`, the testable seams `kernelStateFromProbe(err,errorOutput)` and `purgeKernelWithState(state,packageName)`, and a server refusal for a purge result with missing or unknown kernel state.

- [ ] **Step 1: Write a self-contained RED test**

```go
package main

import (
    "context"
    "errors"
    "testing"
)

func TestKernelPurgeRefusesUnknownRunningState(t *testing.T) {
    cases := []struct{ name string; err error; output string }{
        {"failure", errors.New("denied"), ""},
        {"empty", nil, ""},
        {"timeout", context.DeadlineExceeded, ""},
    }
    for _, tc := range cases {
        t.Run(tc.name, func(t *testing.T) {
            state := kernelStateFromProbe(tc.err, tc.output)
            if state.State != kernelUnknown { t.Fatalf("state=%q", state.State) }
            if err := purgeKernelWithState(state, "kernel-pkg"); err == nil {
                t.Fatal("unknown kernel state reached purge")
            }
        })
    }
}
```

- [ ] **Step 2: Run RED**

```powershell
# agent/supervisor/
go test . -run 'TestKernelPurgeRefusesUnknownRunningState|TestKernel' -count=1
# backend/
npx vitest run src/modules/remediation/result-attestation.test.ts --fileParallelism false
```

Expected: FAIL because an empty/failed `uname -r` is represented as not-running and the server can accept a successful purge without kernel evidence.

- [ ] **Step 3: Implement the tri-state safety gate**

1. Return `running`, `not-running`, or `unknown` with release, source, and error class. Empty output, command failure, timeout, and disagreement are unknown.
2. Require normalized `uname -r` plus a boot/initramfs or package-manager signal for a destructive kernel-family decision. Disagreement is unknown.
3. Refuse purge and kernel-family mutation when state is unknown. Return `KERNEL_STATE_UNKNOWN` through the signed result path with `kernelState:"unknown"` and `resultKind:"failed"`.
4. The server accepts purge success only when the receipt contains `kernelState:"not-running"` and a valid signed proof. A running kernel is refused; a clearly superseded kernel may be purged only after the two-signal check.

- [ ] **Step 4: Run GREEN and full P0 gates**

```powershell
# agent/supervisor/
go test . -run 'TestKernel|TestCommandEnvelope|TestResultProof|TestSignedDryRun|TestCrossOriginRedirect' -count=1
go vet ./...
go test ./... -count=1
$env:GOOS='linux'; $env:GOARCH='amd64'; $env:CGO_ENABLED='0'
go build -trimpath -o ..\dist\vmr-agent-linux-amd64 .
Remove-Item Env:GOOS; Remove-Item Env:GOARCH; Remove-Item Env:CGO_ENABLED
# backend/
npx prisma generate --schema=prisma/schema.sqlite.prisma
npx vitest run src/modules/agent/bootstrap-integrity.test.ts src/modules/remediation/command-envelope.test.ts src/modules/remediation/result-attestation.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
npx tsc -p tsconfig.json
```

Expected: unknown never reaches package removal, running is refused, superseded removal succeeds, and the complete P0 backend/Go gates pass.

- [ ] **Step 5: Commit the sequential Task 6 boundary**

```powershell
git add agent/supervisor/main.go agent/supervisor/packages.go agent/supervisor/kernel_purge_test.go agent/supervisor/kernel_state_contract_test.go backend/src/modules/inventory/routes.ts backend/src/modules/remediation/routes.ts backend/src/modules/remediation/result-attestation.test.ts
git commit -m "fix(agent): fail closed on unknown kernel state"
```

**Dependencies/order:** Requires Tasks 2 and 4 and follows Task 5's final `main.go` commit. It is the last P0 implementation task.

**Rollback/verification:** Reverting restores an unsafe boolean default and is allowed only on a disposable host. Verify injected `uname` failure, empty output, timeout, disagreement, running, and superseded fixtures before closing the wave.

---

## P0 hostile-probe gate

The following is the exact disposable probe procedure. It uses only loopback fixtures, never the live database, enrolled device, or host package manager. The test file owns its temporary directory and removes it in `afterAll`; the PowerShell wrapper removes the directory again in `finally`.

```powershell
$probeRoot = Join-Path $env:TEMP ("vmr-p0-probe-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $probeRoot -Force | Out-Null
$env:VMR_P0_PROBE_ROOT = $probeRoot
try {
  npx vitest run backend/tests/p0-hostile-probes.test.ts --fileParallelism false
  if ($LASTEXITCODE -ne 0) { throw "P0 hostile probe failed with exit $LASTEXITCODE" }
} finally {
  Remove-Item Env:VMR_P0_PROBE_ROOT -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath $probeRoot -Recurse -Force -ErrorAction SilentlyContinue
}
```

`backend/tests/p0-hostile-probes.test.ts` is an explicit Create target in Task 1. It starts `127.0.0.1` ephemeral HTTP servers, serves a signed valid manifest plus tampered/wrong-size/wrong-key variants, submits a foreign installer query, replays a nonce, submits unsigned/wrong-task/replayed result proofs, exercises 301/302/307/308 with an identity header and body, and uses the Go fake kernel seam. Expected responses are: foreign origin never appears in installer text; tampered artifacts return a controlled verification error; a replayed nonce/result returns the original receipt without a second mutation; forged results leave the task and device unchanged; cross-origin probes receive no fingerprint/body; unknown kernel state returns `KERNEL_STATE_UNKNOWN` and never calls the fake mutator.

## P0 Wave Completion Gate

Run only after all six focused commits are present:

```powershell
# repository
 git diff --check
 git status --short
# backend
 npx prisma generate --schema=prisma/schema.sqlite.prisma
 npx prisma validate --schema=prisma/schema.sqlite.prisma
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

Do not begin P1 until every P0 row has a fix commit, migration/schema evidence, targeted GREEN output, hostile-probe output, and a clean task-specific scope. A failed gate stops promotion.

**P0 rollback rule:** Revert Task 1, then Tasks 2–4 as one server/agent protocol unit, then Tasks 5 and 6. Never restore unsigned commands, unknown-as-not-running kernel logic, or silent trust regeneration.
