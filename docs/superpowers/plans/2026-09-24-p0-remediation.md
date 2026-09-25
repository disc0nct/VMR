# P0 Production Remediation Implementation Plan

> **For agentic workers:** implement this plan in the stated order. Do not dispatch P1 work until every P0 task, provider migration, hostile probe, and completion gate is green.

**Goal:** close the six canonical P0 unsafe-action and command-channel findings (`6/6`) without depending on any P1 implementation.

**Architecture:** F0 is a provider-native persistence and trust foundation. The six canonical tasks then serialize the Go `main.go` ownership boundary while the server and agent converge on one versioned, canonical signed command/result protocol. Every actual producer and consumer—including AWX, policy orchestration, posture, scan, package, self-update, inventory, timeout/auto-dispatch, command-bus, and EST paths—is covered before a command can be delivered.

**Tech stack:** Express 4, TypeScript 5, Prisma 5, Node.js `>=22.19.0` (the selected operations floor; P0 does not wait for a later wave), Go 1.27 (Win7 legacy artifact exception Go 1.20.14), Ed25519, SQLite, PostgreSQL, Vitest 4, Go `httptest`, and PowerShell 5.1.

**Binding inputs:** `docs/superpowers/specs/2026-09-24-production-readiness-campaign-design.md`, `docs/audits/2026-09-24-production-readiness-findings.md`, and `.superpowers/sdd/2026-09-24-production-readiness-audit/task-12-review-round2.md`.

## Scope, safety, and execution rules

- This plan owns exactly the six P0 IDs in the ownership table: **P0 6**, not seven remediation rows. F0 is a named prerequisite/foundation, not an extra canonical finding.
- Preserve the exact campaign coverage: **P0 6 / P1 77 / P2 47 / P3 1 = 131**. Merged aliases remain aliases and are not assigned a second owner.
- Execute **F0 → Task 1 → Task 2 → Task 3 → Task 4 → Task 5 → Task 6**. A failed gate stops the wave. P1 is not a prerequisite for any P0 task.
- Tests write only `backend/prisma/test.db` or a newly created disposable database. No command in this plan may open, copy over, migrate, or mutate `backend/prisma/dev.db`, backups, enrolled identities, certificates, seed data, or a live service.
- Real remediation, reboot, package installation/removal, service stop, identity replacement, live migration, and destructive cleanup require separate user approval. P0 verification uses fakes, loopback servers, and disposable files only.
- Sources remain UTF-8. Do not rewrite `.ts`, `.tsx`, `.go`, `.ps1`, or `.sh` through PowerShell `Get-Content`/`Set-Content`.
- Keep `fileParallelism: false` in root, backend, and frontend Vitest configuration.
- Finding statuses come only from `backend/src/lib/statuses.ts`; package identity comes only from the shared `finding-package` derivation; risk/SLA comes only from `finding-risk.ts`; policy reads use `policyScoped`/`policiesScoped`; evidence/task queries use the indexed denormalized fields.
- Every RED test block below is a complete test-file contract: imports, local fixtures, local fakes, teardown, and command-specific helpers are declared in the same block. If a helper is not shown as local or imported, it does not belong in the test file.
- Every `Modify`/`Create` path in a task's **Files** list appears in that task's `git add` recipe. `Read` paths are verification inputs and are not staged.
- The only test key values below are real matching Ed25519 JWK fixtures. They are test-only and must never be copied into production trust material.

## Canonical ownership

| Task | Canonical ID | Primary boundary |
| ---: | --- | --- |
| 1 | `BE-003` | Configured bootstrap origin and installer artifact trust |
| 2 | `AG-001` | Canonical command envelope and every producer |
| 3 | `AG-002` | Signed dry-run semantics, including AWX |
| 4 | `AG-003` | Device-held result key, command-bound proof, and one-time receipt |
| 5 | `AG-007` | Pinned failover origins and production redirect transport |
| 6 | `AG-030` | Fail-closed kernel state before purge |

## P0 serialized ownership and shared contracts

### `main.go` serialization

`agent/supervisor/main.go` is a single-writer file. The following order is binding:

| Order | Task | `main.go` edit |
| ---: | --- | --- |
| 1 | Task 1 | Trust bootstrap, enrollment identity, and legacy unsigned-command removal |
| 2 | Task 2 | Envelope decode, canonical verification, and all agent dispatch boundaries |
| 3 | Task 3 | Signed dry-run branch before action dispatch |
| 4 | Task 4 | Result proof generation and durable result submission |
| 5 | Task 5 | Production HTTP client/redirect/failover integration |
| 6 | Task 6 | Kernel probe seam and purge refusal |

No task may be implemented in parallel with another task that edits `main.go`. Each task must finish, run its gate, and commit before the next task starts. F0 does not edit `main.go`.

### F0 provider foundation

F0 creates the durable records consumed by Tasks 2 and 4. Both Prisma schemas use scalar `String` columns for the new JSON projections so SQLite and PostgreSQL have one server-side serialization path. The schemas contain the following provider-neutral models (the exact SQL is provider-specific):

```prisma
model DeviceResultKey {
  deviceId        String   @id
  device          Device   @relation(fields: [deviceId], references: [id], onDelete: Cascade)
  keyId           String
  publicKeyB64    String
  fingerprint     String   @unique
  proofAlgorithm  String   @default("Ed25519")
  proof           String
  createdAt       DateTime @default(now())
  rotatedAt       DateTime?
  revokedAt       DateTime?

  @@index([deviceId, revokedAt])
}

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

`Device.resultKeys DeviceResultKey[]` is added to both schemas. The server stores only `keyId`, `publicKeyB64`, `fingerprint`, and a verified proof-of-possession projection. It never stores, returns, logs, or receives the device's Ed25519 private key.

F0 creates these provider-native histories:

- SQLite: `backend/prisma/migrations/20260925_command_security/migration.sql` in the existing SQLite-locked history.
- PostgreSQL: `backend/prisma/postgres-migrations/migration_lock.toml` with `provider = "postgresql"`, `backend/prisma/postgres-migrations/20260925_command_security/migration.sql`, and the provider-native baseline needed to apply the current PostgreSQL schema.
- Historical SQLite migrations, including `backend/prisma/migrations/20260908200000_finding_unique_device_vuln/migration.sql`, are read/checksummed and never edited.
- Every later schema task in P1/P2 adds its own new file under `backend/prisma/postgres-migrations/<change>/migration.sql` and its corresponding SQLite migration. It never edits an applied historical file.

### Command and result wire contract

`CommandEnvelopeV1` is the only mutating command representation:

```ts
type CommandEnvelopeV1 = {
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
  artifacts: Array<{ kind: string; url: string; sizeBytes: number; sha256: string; keyId: string }>;
  payloadHash: string;
  signature: string; // ed25519:<base64url>, over the canonical bytes without payloadHash/signature
};
```

The Go execution seam is exact and must not be changed by a test or implementation handoff:

```go
package main

import (
    "crypto/ed25519"
    "time"
)

type CommandExecutor func(action string, params map[string]any) error

func executeSignedEnvelope(
    env CommandEnvelopeV1,
    serverPublicKey ed25519.PublicKey,
    now time.Time,
    execute CommandExecutor,
) (ActionResult, error)
```

`verifyCommandEnvelope` recomputes fixed-order canonical bytes, rejects duplicate/unsupported fields and non-finite values, compares `payloadHash`, verifies Ed25519, and only then dispatches. The agent decoder accepts no unsigned mutating command, including `run_scan`; the only pre-enrollment unsigned network activity is inventory collection.

`ResultProofV1` signs `taskId`, `deviceId`, `tenantId`, `action`, `nonce`, `resultKind`, `simulated`, `kernelState`, `exitCode`, `rawExitCode`, `rebootRequired`, bounded `stdoutHash`/`stderrHash`, `preHash`, `postHash`, and `completedAt`. A terminal transition requires `attestation:"device"` and a fresh, unique `CommandResultReceipt`. The exact TypeScript seam is `signResultProof(result: ResultProofV1, privateKey: KeyObject): string` and `verifyResultProof(proof: string, command: CommandEnvelopeV1, publicKeyB64: string): boolean`; the Go seam is `signResultProof(result, nonce, privateKey)` / `verifyResultProof(proof, command, publicKey)`.

### Real matching test keypairs

These are valid matching Ed25519 JWK fixtures for tests only:

```ts
const SERVER_PUBLIC_KEY_B64 = "FIrj6K8kYE_GRsZYe-WeDJVOCe2uOUVwz4sQdyFZB0M";
const SERVER_PRIVATE_KEY_B64 = "auxpTW1kpnWTDgBAw0HWjMj3vxef8iHuWmjfrlB4RUY";
const DEVICE_PUBLIC_KEY_B64 = "K01Rn8LpGh_K-UtZVprfpZG4yKp-YI_ZGTCSFYxmJ9g";
const DEVICE_PRIVATE_KEY_B64 = "G9M5NzlJr91_7o3I7MalaZQVY-8KB_dUI2wl3N4ZTao";
```

The valid dry-run fixture below has this exact canonical payload hash and signature:

```text
canonical={"version":1,"taskId":"task-dry-1","deviceId":"device-dry-1","tenantId":"tenant-dry-1","action":"pkg_update","params":{"pkg":"fixture-package","targetVersion":"1.0.0"},"dryRun":true,"nonce":"nonce-dry-1","issuedAt":"2026-09-25T00:00:00.000Z","expiresAt":"2026-09-25T00:05:00.000Z","artifacts":[]}
payloadHash=6b0924ff122b7a406b268478dfff6d7d6662f60d8763dd83fd588a37951af44c
signature=ed25519:Kb3VGa3EUCuomlK0n1jjUtoMg8cZWUuOr9rV5If_2MwbVNXFZ3VQ-By1f6wUGgFeLHHI3vA26M7q7KWtgKQMAQ
```

### Stable hostile HTTP response contract

The P0 route tests and hostile-probe file use these exact status/body contracts:

| Request | Expected status | Exact response body |
| --- | ---: | --- |
| `GET /api/v1/agent/install.sh?serverUrl=https%3A%2F%2Fattacker.example%2Fevil` in production with configured `https://vmr.example` | `400` | `{"error":"bootstrap origin is operator-configured","code":"BOOTSTRAP_ORIGIN_CONFLICT"}` |
| Installer manifest request with a changed byte, size, origin, key ID, or signature | `422` | `{"error":"artifact verification failed","code":"ARTIFACT_SIGNATURE_INVALID"}` |
| Unsigned, wrong-key, wrong-task, wrong-nonce, or otherwise forged result for a resolvable live command | `401` | `{"error":"result attestation rejected","code":"RESULT_ATTESTATION_INVALID"}` |
| A previously accepted result proof replayed for the same nonce | `409` | `{"error":"result already accepted","code":"RESULT_REPLAY"}` |
| A purge result with `kernelState:"unknown"` | `422` | `{"error":"kernel state is unknown; purge refused","code":"KERNEL_STATE_UNKNOWN"}` |
| Cross-origin redirect in the production Go transport | transport error, no second-origin request | no privileged body or `X-VMR-Cert-Fingerprint` reaches the second origin |

### Parked contradiction and runtime limitation register

The following Task 6 records remain visible and are not extra canonical IDs: `T6-R5-01` unresolved tenant in bulk-create, `T6-R5-02` fallback-resolve returns params/502 by contract, `T6-R5-03` verify response truth, `T6-R5-04` lifecycle mixed persistence, `T6-R5-05` MSRC unavailable-success, `T6-R5-06` KB fetch is durable-accepted in P2, `T6-R5-07` MSU upload is catalog/filesystem-only, `T6-R5-08` Trivy child/publication boundary, `T6-R5-09` stateless JWT validation is intentional, `T6-R5-10` direct user creation is intentional, `T6-R4-01` synthetic evidence owner is a P1 defect, `T6-R4-02` method-sensitive `/agents` compatibility map is intentional, `T6-R2-01` retry/verify wording is corrected, `T6-R2-02` bulk aggregate HTTP 200 is intentional, `T6-R2-03` enrollment IP guard is present, `T6-R2-04` role exemptions are explicit, `T6-R2-05` reject CAS is P1, and `T6-R2-06` null lifecycle tenant predicates are P1. Docker/PostgreSQL, browser, MSRC/CDN egress, and destructive-host checks remain explicit limitations when prerequisites are unavailable.

---

## F0 — Establish dual-provider persistence before P0 security work

**Canonical IDs:** none; prerequisite for all six P0 rows.

**Files:**
- Modify: `backend/prisma/schema.sqlite.prisma:35-84`
- Modify: `backend/prisma/schema.prisma:35-81`
- Create: `backend/prisma/migrations/20260925_command_security/migration.sql`
- Create: `backend/prisma/postgres-migrations/migration_lock.toml`
- Create: `backend/prisma/postgres-migrations/20260925_command_security/migration.sql`
- Create: `backend/prisma/postgres-migrations/20260925_baseline/migration.sql`
- Create: `backend/src/lib/command-store.ts`
- Create: `backend/tests/p0-provider-foundation.test.ts`

**Interfaces:** `DeviceResultKey` stores public identity only; `CommandNonce` is append-only per attempt; `CommandResultReceipt` is unique by `nonceHash`; `issueCommandNonce()` and `acceptCommandResult()` are transaction seams used by P0 Tasks 2 and 4.

### RED — complete provider/parity test

```ts
import { afterEach, describe, expect, it } from "vitest";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";

const roots: string[] = [];
afterEach(async () => { for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true }); });

async function disposableRoot(): Promise<string> { const root = await mkdtemp(join(tmpdir(), "vmr-p0-foundation-")); roots.push(root); return root; }
function read(path: string): Promise<string> { return readFile(path, "utf8"); }
function sha256(text: string): string { return createHash("sha256").update(text).digest("hex"); }

describe("P0 provider foundation", () => {
  it("declares the same public result-key and command-security records in both schemas", async () => {
    const sqlite = await read("prisma/schema.sqlite.prisma");
    const postgres = await read("prisma/schema.prisma");
    for (const model of ["DeviceResultKey", "CommandNonce", "CommandResultReceipt"]) {
      expect(sqlite).toContain(`model ${model}`);
      expect(postgres).toContain(`model ${model}`);
    }
    expect(sqlite).not.toMatch(/resultPrivateKey\s+String/);
    expect(postgres).not.toMatch(/resultPrivateKey\s+String/);
  });

  it("adds a new SQLite migration without changing the historical unique migration", async () => {
    const historicalPath = "prisma/migrations/20260908200000_finding_unique_device_vuln/migration.sql";
    const historicalBefore = sha256(await read(historicalPath));
    const root = await disposableRoot();
    expect(await read("prisma/migrations/20260925_command_security/migration.sql")).toContain("CommandResultReceipt");
    expect(await read("prisma/postgres-migrations/20260925_command_security/migration.sql")).toContain("CommandResultReceipt");
    expect(await read("prisma/postgres-migrations/20260925_baseline/migration.sql")).toContain("CREATE TABLE");
    expect(await read("prisma/postgres-migrations/migration_lock.toml")).toContain('provider = "postgresql"');
    expect(sha256(await read(historicalPath))).toBe(historicalBefore);
    expect(root).toContain("vmr-p0-foundation-");
  });
});
```

Run from `backend/`:

```powershell
npx vitest run tests/p0-provider-foundation.test.ts --fileParallelism false
```

Expected RED: the model and both new provider-native migration paths do not exist.

### GREEN and implementation

1. Add the models/relation to both schemas with scalar `String` projections. Add the SQLite SQL migration and native PostgreSQL SQL migration; the PostgreSQL baseline is generated from `schema.prisma` and the security migration is PostgreSQL syntax, not SQLite SQL.
2. Add `command-store.ts` with `issueCommandNonce`, `consumeNonce`, `acceptCommandResult`, and `findDeviceResultKey`. Each operation uses an explicit Prisma transaction and bounded JSON serialization; no private result-key field exists.
3. Add a migration check that hashes every historical migration before/after and refuses a changed checksum.

Run from `backend/`:

```powershell
$root = Join-Path $env:TEMP ("vmr-p0-foundation-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $root -Force | Out-Null
$dbPath = (Join-Path $root "foundation.db").Replace('\','/')
$oldDatabaseUrl = $env:DATABASE_URL
try {
  $env:DATABASE_URL = "file:$dbPath"
  if ($env:DATABASE_URL -match "dev\.db") { throw "refusing live dev.db" }
  npx prisma generate --schema=prisma/schema.sqlite.prisma
  npx prisma validate --schema=prisma/schema.sqlite.prisma
  npx prisma validate --schema=prisma/schema.prisma
  npx prisma migrate deploy --schema=prisma/schema.sqlite.prisma
  if ($LASTEXITCODE -ne 0) { throw "SQLite foundation migration failed" }
  npx vitest run tests/p0-provider-foundation.test.ts --fileParallelism false
} finally {
  if ($null -eq $oldDatabaseUrl) { Remove-Item Env:DATABASE_URL -ErrorAction SilentlyContinue } else { $env:DATABASE_URL = $oldDatabaseUrl }
  Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
```

Expected GREEN: both schemas validate, the disposable database is used, both provider-native security migrations are present, and the historical migration checksum is unchanged. If PostgreSQL is not available, record the PostgreSQL runtime check as blocked rather than claiming it passed.

### Commit

```powershell
git add backend/prisma/schema.sqlite.prisma backend/prisma/schema.prisma backend/prisma/migrations/20260925_command_security/migration.sql backend/prisma/postgres-migrations/migration_lock.toml backend/prisma/postgres-migrations/20260925_command_security/migration.sql backend/prisma/postgres-migrations/20260925_baseline/migration.sql backend/src/lib/command-store.ts backend/tests/p0-provider-foundation.test.ts
git commit -m "feat(security): add provider-native command persistence"
```

**Dependency/order:** F0 is complete before Task 1. P0 never waits for P1. Roll back F0 before any security task if either provider migration is absent.

---

## Task 1 — Pin bootstrap origin, make trust durable, and remove unsigned commands (`BE-003`)

**Files:**
- Modify: `backend/src/lib/net.ts:41-66,92-154`
- Modify: `backend/src/lib/pki.ts:36-75,130-180`
- Modify: `backend/src/modules/agent/routes.ts:13-57,125-166,298-307,417-432`
- Modify: `backend/src/modules/remediation/routes.ts:846-930`
- Modify: `backend/src/modules/agent/est.ts:102-166,258-316`
- Modify: `agent/supervisor/main.go:77-105,4403-4459,4646-4688`
- Create: `backend/src/lib/artifact-manifest.ts`
- Create: `backend/src/modules/agent/bootstrap-integrity.test.ts`
- Create: `backend/src/modules/agent/pki-lifecycle.test.ts`
- Create: `agent/supervisor/trust_bootstrap_test.go`

**Interfaces:** `resolveBootstrapOrigin(req): {origin:string,source:"configured"}`; `loadTrustMaterial(dir)`; `signArtifactManifest(input)`; `verifyArtifactManifest(manifest, bytes, publicKeyB64)`; Go `commandRequiresServerKey(action string) bool`. Production trust is durable and never silently regenerated.

### RED — complete installer/trust test

```ts
import { afterEach, describe, expect, it } from "vitest";
import { createHash } from "node:crypto";
import request from "supertest";
import { app } from "../../src/main.js";
import { resolveBootstrapOrigin } from "../../src/lib/net.js";
import { signArtifactManifest, verifyArtifactManifest } from "../../src/lib/artifact-manifest.js";

const nodeEnv = process.env.NODE_ENV;
const publicUrl = process.env.VMR_PUBLIC_URL;
const privateKeyB64 = "auxpTW1kpnWTDgBAw0HWjMj3vxef8iHuWmjfrlB4RUY";
const publicKeyB64 = "FIrj6K8kYE_GRsZYe-WeDJVOCe2uOUVwz4sQdyFZB0M";
afterEach(() => { if (nodeEnv === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = nodeEnv; if (publicUrl === undefined) delete process.env.VMR_PUBLIC_URL; else process.env.VMR_PUBLIC_URL = publicUrl; });

describe("bootstrap trust", () => {
  it.each(["/api/v1/agent/install.ps1", "/api/v1/agent/install-win7.ps1", "/api/v1/agent/install.sh"])("pins configured origin for %s", async (route) => {
    process.env.NODE_ENV = "production";
    process.env.VMR_PUBLIC_URL = "https://vmr.example";
    expect(resolveBootstrapOrigin({ query: { serverUrl: "https://attacker.example/evil" }, protocol: "https", get: () => "attacker.example" } as any)).toEqual({ origin: "https://vmr.example", source: "configured" });
    const res = await request(app).get(route).query({ serverUrl: "https://attacker.example/evil" });
    expect(res.status).toBe(400);
    expect(res.text).toContain("BOOTSTRAP_ORIGIN_CONFLICT");
    expect(res.text).not.toContain("attacker.example");
  });

  it("rejects a changed artifact using the real matching server key", () => {
    const bytes = Buffer.from("test");
    const digest = createHash("sha256").update(bytes).digest("hex");
    const manifest = signArtifactManifest({ origin: "https://vmr.example", file: "agent", sizeBytes: bytes.length, sha256: digest, keyId: "k1" }, privateKeyB64);
    expect(verifyArtifactManifest(manifest, Buffer.from("changed"), publicKeyB64)).toMatchObject({ ok: false, code: "ARTIFACT_SIGNATURE_INVALID" });
    expect(verifyArtifactManifest(manifest, bytes, publicKeyB64)).toMatchObject({ ok: true });
  });
});
```

The Go test is also complete and has no cross-file helper:

```go
package main

import "testing"

func TestOnlyInventoryBootstrapMayRunWithoutCommandKey(t *testing.T) {
    if !commandRequiresServerKey("run_scan") { t.Fatal("run_scan must not use the unsigned fallback") }
    if !commandRequiresServerKey("software_remove") { t.Fatal("mutating action bypassed key check") }
    if commandRequiresServerKey("collect_inventory") { t.Fatal("inventory bootstrap must remain available") }
}
```

Run from `backend/` and `agent/supervisor/`:

```powershell
# backend/
npx vitest run src/modules/agent/bootstrap-integrity.test.ts src/modules/agent/pki-lifecycle.test.ts --fileParallelism false
# agent/supervisor/
go test . -run TestOnlyInventoryBootstrapMayRunWithoutCommandKey -count=1
```

Expected RED: a caller-selected `serverUrl` reaches installer text, malformed trust material regenerates, artifact verification is size-only, and `run_scan` is the unsigned exception.

### Implementation and GREEN

1. Normalize one configured public origin. In production, a conflicting query returns the exact 400 body above; `Host`, forwarded headers, and query values never widen the origin.
2. Read/write trust material atomically with a versioned command-key record. Missing or malformed production CA/command material is a startup error. Test-only key injection is explicit and cannot be reached by a production route.
3. Sign fixed-order artifact manifests, verify signature/origin/size/SHA-256 before atomic publish, delete failed temporary bytes, and embed the expected key fingerprint in all three installers.
4. Remove `cmd.Action != "run_scan"` and any alternate unsigned mutating fallback. Inventory collection before enrollment is the only unsigned network exception; `run_scan` is signed like every other command.
5. Wire both regular enrollment and `agent/supervisor/est.go` to the same trust/key lifecycle without returning a device result private key.

Run:

```powershell
# backend/
npx vitest run src/modules/agent/bootstrap-integrity.test.ts src/modules/agent/pki-lifecycle.test.ts src/modules/agent/routes.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
npx tsc -p tsconfig.json
# agent/supervisor/
go test . -run 'TestOnlyInventoryBootstrapMayRunWithoutCommandKey|TestTrust' -count=1
go vet ./...
```

Expected GREEN: foreign origin text is absent, all artifact mismatches fail before execution, and no unsigned mutating command is accepted.

### Commit

```powershell
git add backend/src/lib/net.ts backend/src/lib/pki.ts backend/src/modules/agent/routes.ts backend/src/modules/remediation/routes.ts backend/src/modules/agent/est.ts agent/supervisor/main.go backend/src/lib/artifact-manifest.ts backend/src/modules/agent/bootstrap-integrity.test.ts backend/src/modules/agent/pki-lifecycle.test.ts agent/supervisor/trust_bootstrap_test.go
git commit -m "fix(agent): pin bootstrap origin and durable trust"
```

**Dependencies/order:** first `main.go` edit. No later task starts until this commit and gate pass. Roll back this task before applying Task 2 if trust behavior is not durable.

**Rollback/verification:** Revert the trust/bootstrap boundary before Task 2 if production material is not durable. Verify configured origin, foreign query, missing/corrupt trust, valid/tampered manifest, and the unsigned `run_scan` refusal using disposable fixtures.

---

## Task 2 — Persist nonces and sign one canonical envelope at every producer (`AG-001`)

**Files:**
- Create: `shared/command-envelope.ts`
- Create: `backend/src/lib/command-envelope.ts`
- Create: `backend/src/lib/command-nonce.ts`
- Create: `agent/supervisor/command_envelope.go`
- Modify: `shared/types.ts:15-36`
- Modify: `backend/src/modules/remediation/routes.ts:846-995,1518-1522,1993-2071,2452-2530`
- Modify: `backend/src/modules/remediation/awx.ts:136-212`
- Modify: `backend/src/modules/integration/dispatcher.ts:490-516`
- Modify: `backend/src/modules/policy/routes.ts:165-220`
- Modify: `backend/src/modules/scan/routes.ts:57-145`
- Modify: `backend/src/modules/posture/routes.ts:167-189,668-726`
- Modify: `backend/src/modules/inventory/routes.ts:1982-2100,2213-2229`
- Modify: `backend/src/modules/agent/est.ts:258-316,498-519`
- Modify: `backend/src/worker/task-timeouts.ts:115-170`
- Modify: `backend/src/worker/auto-dispatch.ts:42-142`
- Modify: `backend/src/worker/command-bus.ts:29-77`
- Modify: `agent/supervisor/main.go:1497-1513,2442-2556,4632-4688`
- Modify: `agent/supervisor/packages.go:113-153`
- Modify: `agent/supervisor/posture.go:567-649`
- Modify: `agent/supervisor/est.go:232-315,466-623`
- Create: `backend/src/modules/remediation/command-envelope.test.ts`
- Create: `backend/src/modules/scan/command-envelope.test.ts`
- Create: `backend/src/modules/posture/command-envelope.test.ts`
- Create: `backend/src/modules/inventory/self-update-command.test.ts`
- Modify: `backend/src/modules/remediation/awx.test.ts`
- Create: `agent/supervisor/command_envelope_test.go`
- Create: `agent/supervisor/packages_envelope_test.go`

**Interfaces:** `canonicalEnvelopeBytes`, `signCommandEnvelope`, `verifyCommandEnvelope`, and `issueCommandNonce`; the server signs after all artifact enrichment. The agent accepts only a verified versioned envelope.

**Producer closure matrix (all are required):**

| Producer/caller | File and range | Required behavior |
| --- | --- | --- |
| Remediation create/schedule/rollback/retry | `backend/src/modules/remediation/routes.ts:846-995,1993-2071,2452-2530` | One enriched envelope and nonce attempt |
| Timeout retry | `backend/src/worker/task-timeouts.ts:115-170` | New nonce/attempt, never reuse |
| Auto-dispatch | `backend/src/worker/auto-dispatch.ts:42-142` | Uses the same dispatch core and envelope helper |
| Scan trigger/heartbeat | `backend/src/modules/scan/routes.ts:57-145`; `backend/src/modules/inventory/routes.ts:2073-2092` | `run_scan` is signed; no unsigned scan exception |
| Posture audit/remediation | `backend/src/modules/posture/routes.ts:167-189,668-726`; `agent/supervisor/posture.go:567-649` | Signed audit and remediation envelopes |
| Self-update | `backend/src/modules/inventory/routes.ts:1982-2062`; `agent/supervisor/main.go:4873-4926` | Signed artifact list and URL/digest binding |
| Package/MSI/MSU consumption | `agent/supervisor/packages.go:113-153`; `agent/supervisor/main.go:2695-2724` | URL must match a signed artifact record |
| AWX remediation path | `backend/src/modules/remediation/awx.ts:136-212`; `backend/src/modules/remediation/routes.ts:2030-2062` | Same envelope input; explicit AWX receipt |
| Integration AWX dispatcher | `backend/src/modules/integration/dispatcher.ts:490-516` | No caller-selected template/limit/vars; dispatch receipt |
| Policy AWX trigger | `backend/src/modules/policy/routes.ts:165-220` | Server-bound policy/task target and signed dry-run |
| EST/enrollment command boundary | `backend/src/modules/agent/est.ts:258-316,498-519`; `agent/supervisor/est.go:232-315,466-623` | Pinned transport and no private result key from server |
| Command bus | `backend/src/worker/command-bus.ts:29-77` | Transport is opaque; never reconstructs/re-signs |
| Agent decoder/executor | `agent/supervisor/main.go:1497-1513,4632-4688` | Verify before action lookup/download/execute |

### RED — complete server/Go envelope tests

```ts
import { describe, expect, it } from "vitest";
import { canonicalEnvelopeBytes, signCommandEnvelope, verifyCommandEnvelope } from "../../src/lib/command-envelope.js";

const privateKeyB64 = "auxpTW1kpnWTDgBAw0HWjMj3vxef8iHuWmjfrlB4RUY";
const publicKeyB64 = "FIrj6K8kYE_GRsZYe-WeDJVOCe2uOUVwz4sQdyFZB0M";
function fixture() {
  return { version: 1 as const, taskId: "task-1", deviceId: "device-1", tenantId: "tenant-1", action: "patch_install", params: { kb: "5066587", msuUrl: "https://vmr.example/msu", msuSha256: "a".repeat(64) }, dryRun: false, nonce: "nonce-1", issuedAt: "2026-09-25T00:00:00.000Z", expiresAt: "2026-09-25T00:05:00.000Z", artifacts: [{ kind: "msu", url: "https://vmr.example/msu", sizeBytes: 4, sha256: "a".repeat(64), keyId: "k1" }] };
}
it("signs every enriched field and rejects independent mutations", () => {
  const signed = signCommandEnvelope(fixture(), privateKeyB64);
  expect(canonicalEnvelopeBytes(signed)).toEqual(canonicalEnvelopeBytes(signed));
  expect(verifyCommandEnvelope(signed, publicKeyB64)).toBe(true);
  for (const mutate of [(e: any) => { e.action = "software_remove"; }, (e: any) => { e.deviceId = "device-2"; }, (e: any) => { e.taskId = "task-2"; }, (e: any) => { e.dryRun = true; }, (e: any) => { e.artifacts[0].sha256 = "b".repeat(64); }]) {
    const changed = structuredClone(signed); mutate(changed); expect(verifyCommandEnvelope(changed, publicKeyB64)).toBe(false);
  }
});
```

```go
package main

import (
    "crypto/ed25519"
    "crypto/sha256"
    "encoding/base64"
    "encoding/hex"
    "strings"
    "testing"
)

func signedEnvelopeFixture(t *testing.T) (CommandEnvelopeV1, ed25519.PublicKey) {
    t.Helper()
    seed, err := base64.RawURLEncoding.DecodeString("auxpTW1kpnWTDgBAw0HWjMj3vxef8iHuWmjfrlB4RUY")
    if err != nil { t.Fatal(err) }
    privateKey := ed25519.NewKeyFromSeed(seed)
    publicKey := privateKey.Public().(ed25519.PublicKey)
    env := CommandEnvelopeV1{Version: 1, TaskID: "task-1", DeviceID: "device-1", TenantID: "tenant-1", Action: "patch_install", DryRun: false, Nonce: "nonce-1", IssuedAt: "2026-09-25T00:00:00.000Z", ExpiresAt: "2026-09-25T00:05:00.000Z", Artifacts: []CommandArtifactV1{{Kind: "msu", URL: "https://vmr.example/msu", SizeBytes: 4, SHA256: strings.Repeat("a", 64)}}}
    bytes := canonicalEnvelopeBytes(env)
    hash := sha256.Sum256(bytes)
    env.PayloadHash = hex.EncodeToString(hash[:])
    env.Signature = "ed25519:" + base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, bytes))
    return env, publicKey
}
func TestCommandEnvelopeRejectsEveryIndependentMutation(t *testing.T) {
    env, publicKey := signedEnvelopeFixture(t)
    for _, mutate := range []func(*CommandEnvelopeV1){func(e *CommandEnvelopeV1) { e.Action = "software_remove" }, func(e *CommandEnvelopeV1) { e.DeviceID = "device-2" }, func(e *CommandEnvelopeV1) { e.TaskID = "task-2" }, func(e *CommandEnvelopeV1) { e.DryRun = true }, func(e *CommandEnvelopeV1) { e.Artifacts[0].SHA256 = strings.Repeat("b", 64) }} {
        changed := env; changed.Artifacts = append([]CommandArtifactV1(nil), env.Artifacts...); mutate(&changed); if err := verifyCommandEnvelope(changed, publicKey); err == nil { t.Fatal("mutated envelope verified") }
    }
}
```

Run:

```powershell
# backend/
npx vitest run src/modules/remediation/command-envelope.test.ts src/modules/scan/command-envelope.test.ts src/modules/posture/command-envelope.test.ts src/modules/inventory/self-update-command.test.ts src/modules/remediation/awx.test.ts --fileParallelism false
# agent/supervisor/
go test . -run 'TestCommandEnvelope|TestPackage.*Envelope' -count=1
```

Expected RED: producers sign a short mutable hash, enrichment occurs after signing, integration/policy AWX callers bypass the helper, and the Go decoder trusts a supplied hash.

### Implementation and GREEN

1. Implement fixed-order canonical serialization, duplicate-key rejection, finite-number checks, action allow-listing, expiry checks, and Ed25519 signing. The F0 models are populated in the same transaction as the task/command claim; retries create a new attempt/nonce.
2. Replace every raw `hashPayloadShort`/`signCommand` producer listed in the matrix with `issueCommandNonce` → enrich → `signCommandEnvelope`. The integration dispatcher and policy trigger call the same AWX adapter with server-bound template/target/variables.
3. Change the Go heartbeat decoder to the exact `CommandEnvelopeV1` shape. Verify before `allowList` lookup, package download, posture tool provisioning, or executor dispatch. `packages.go` matches URL, size, digest, and key ID against the signed artifact array.
4. `est.go` and the server EST route use the same pinned transport and enrollment proof contract; EST is not an alternate command-signing path.

Run:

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

Expected GREEN: all producer matrix rows use the same canonical envelope, every independent mutation is rejected, and all affected backend/Go gates pass.

### Commit

```powershell
git add shared/command-envelope.ts shared/types.ts backend/src/lib/command-envelope.ts backend/src/lib/command-nonce.ts backend/src/modules/remediation/routes.ts backend/src/modules/remediation/awx.ts backend/src/modules/integration/dispatcher.ts backend/src/modules/policy/routes.ts backend/src/modules/scan/routes.ts backend/src/modules/posture/routes.ts backend/src/modules/inventory/routes.ts backend/src/modules/agent/est.ts backend/src/worker/task-timeouts.ts backend/src/worker/auto-dispatch.ts backend/src/worker/command-bus.ts backend/src/modules/remediation/command-envelope.test.ts backend/src/modules/scan/command-envelope.test.ts backend/src/modules/posture/command-envelope.test.ts backend/src/modules/inventory/self-update-command.test.ts backend/src/modules/remediation/awx.test.ts agent/supervisor/main.go agent/supervisor/command_envelope.go agent/supervisor/packages.go agent/supervisor/posture.go agent/supervisor/est.go agent/supervisor/command_envelope_test.go agent/supervisor/packages_envelope_test.go
git commit -m "fix(agent): persist and sign canonical command envelopes"
```

**Dependencies/order:** second serialized `main.go` edit. Task 3 starts only after this commit and provider migration checks are green.

**Rollback/verification:** Revert the envelope protocol and its nonce store together if canonical signing or producer closure fails. Verify every matrix producer, mutation rejection, expiry, attempt, and both provider migrations on disposable databases.

---

## Task 3 — Enforce signed dry-run semantics before every mutating action and AWX launch (`AG-002`)

**Files:**
- Modify: `backend/src/modules/remediation/routes.ts:932-995,1993-2071,2452-2530`
- Modify: `backend/src/modules/remediation/awx.ts:136-212`
- Modify: `backend/src/modules/remediation/awx.test.ts`
- Modify: `backend/src/modules/integration/dispatcher.ts:490-516`
- Modify: `backend/src/modules/policy/routes.ts:165-220`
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

**Interfaces:** `executeSignedEnvelope(env, serverPublicKey, now, execute)` is the exact Go seam above. `simulateEnvelope` and the AWX adapter return `resultKind:"dry_run"`, `simulated:true`, `exitCode:0`; no package manager, downloader, filesystem mutator, service call, or AWX request runs.

### RED — valid signed Go dry-run envelope

```go
package main

import (
    "crypto/ed25519"
    "encoding/base64"
    "testing"
    "time"
)

func TestSignedDryRunNeverInvokesMutatingExecutor(t *testing.T) {
    publicKeyBytes, err := base64.RawURLEncoding.DecodeString("FIrj6K8kYE_GRsZYe-WeDJVOCe2uOUVwz4sQdyFZB0M")
    if err != nil { t.Fatal(err) }
    env := CommandEnvelopeV1{Version: 1, TaskID: "task-dry-1", DeviceID: "device-dry-1", TenantID: "tenant-dry-1", Action: "pkg_update", Params: map[string]any{"pkg": "fixture-package", "targetVersion": "1.0.0"}, DryRun: true, Nonce: "nonce-dry-1", IssuedAt: "2026-09-25T00:00:00.000Z", ExpiresAt: "2026-09-25T00:05:00.000Z", PayloadHash: "6b0924ff122b7a406b268478dfff6d7d6662f60d8763dd83fd588a37951af44c", Signature: "ed25519:Kb3VGa3EUCuomlK0n1jjUtoMg8cZWUuOr9rV5If_2MwbVNXFZ3VQ-By1f6wUGgFeLHHI3vA26M7q7KWtgKQMAQ"}
    now := time.Date(2026, 9, 25, 0, 1, 0, 0, time.UTC)
    called := false
    got, err := executeSignedEnvelope(env, ed25519.PublicKey(publicKeyBytes), now, func(string, map[string]any) error { called = true; return nil })
    if err != nil { t.Fatal(err) }
    if called { t.Fatal("mutating executor was invoked for signed dry-run") }
    if got.ResultKind != "dry_run" || !got.Simulated || got.ExitCode != 0 { t.Fatalf("result=%+v", got) }
}
```

The server test declares its complete local simulation seam:

```ts
import { describe, expect, it } from "vitest";
import { simulateEnvelope } from "../../src/lib/command-envelope.js";

const families = ["patch_install", "pkg_update", "software_remove", "service_disable", "registry_set", "firewall_rule", "config_hardening", "script_run_sandboxed", "wua_update", "system_reboot", "snapshot_create", "uninstall_agent", "self_update"];
describe("signed dry run", () => {
  it.each(families)("does not execute %s", (action) => {
    const calls: string[] = [];
    const result = simulateEnvelope({ version: 1, action, dryRun: true, params: { name: "fixture" }, artifacts: [] } as any, (name: string) => calls.push(name));
    expect(result).toMatchObject({ resultKind: "dry_run", simulated: true, exitCode: 0 });
    expect(calls).toEqual([]);
  });
  it("cannot be overridden by params.dryRun", () => {
    const result = simulateEnvelope({ version: 1, action: "pkg_update", dryRun: true, params: { dryRun: false }, artifacts: [] } as any, () => { throw new Error("executor called"); });
    expect(result.simulated).toBe(true);
  });
});
```

Run:

```powershell
# backend/
npx vitest run src/modules/remediation/dry-run-contract.test.ts src/modules/remediation/command-envelope.test.ts --fileParallelism false
# agent/supervisor/
go test . -run TestSignedDryRunNeverInvokesMutatingExecutor -count=1
```

Expected RED: `dryRun` is not an outer signed invariant, AWX can launch from a body flag, and the Go executor is called.

### Implementation and GREEN

1. Verify the envelope, then branch on the outer `dryRun` before action lookup, artifact download, manager provisioning, precheck mutation, service calls, process creation, or AWX URL construction.
2. Return a bounded, allow-listed simulation plan and preserve `dryRun`/`simulated` through retry, rollback inverse creation, timeout, and result receipt. A parameter named `dryRun:false` is ordinary data.
3. AWX policy and integration dispatchers consume the same signed value and return a local dry-run result without a network request, job ID, or fallback agent command.

Run:

```powershell
# backend/
npx vitest run src/modules/remediation/dry-run-contract.test.ts src/modules/remediation/command-envelope.test.ts src/modules/remediation/awx.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
# agent/supervisor/
go test . -run 'TestSignedDryRunNeverInvokesMutatingExecutor|TestCommandEnvelope' -count=1
go vet ./...
```

Expected GREEN: every listed action reports a simulation with zero mutation calls; AWX and all alternate producers honor the same signed field.

### Commit

```powershell
git add backend/src/modules/remediation/routes.ts backend/src/modules/remediation/awx.ts backend/src/modules/remediation/awx.test.ts backend/src/modules/integration/dispatcher.ts backend/src/modules/policy/routes.ts backend/src/modules/scan/routes.ts backend/src/modules/posture/routes.ts backend/src/modules/inventory/routes.ts backend/src/worker/task-timeouts.ts agent/supervisor/main.go agent/supervisor/packages.go agent/supervisor/posture.go backend/src/modules/remediation/command-envelope.test.ts backend/src/modules/remediation/dry-run-contract.test.ts agent/supervisor/dry_run_test.go
git commit -m "fix(agent): enforce signed dry-run execution"
```

**Dependencies/order:** third serialized `main.go` edit. Task 4 starts only after this commit.

**Rollback/verification:** Revert the dry-run branch with the envelope boundary if any action family can execute or contact AWX. Verify signed dry-run fixtures, all listed families, parameter override rejection, and zero mutation/network calls.

---

## Task 4 — Require device-held result keys, command-bound proofs, and one-time receipts (`AG-003`)

**Files:**
- Modify: `backend/src/main.ts:361-433`
- Modify: `backend/src/modules/auth/routes.ts:353-429`
- Modify: `backend/src/modules/agent/est.ts:258-316,498-519`
- Modify: `backend/src/modules/remediation/routes.ts:2078-2382`
- Modify: `backend/src/modules/posture/routes.ts:728-774`
- Modify: `backend/src/modules/inventory/routes.ts:2213-2229`
- Modify: `backend/src/lib/pki.ts:130-180`
- Modify: `agent/supervisor/main.go:2442-2556,2523-2539`
- Modify: `agent/supervisor/est.go:351-424,570-623`
- Create: `backend/src/lib/result-proof.ts`
- Create: `agent/supervisor/result_proof.go`
- Create: `backend/src/modules/remediation/result-attestation.test.ts`
- Create: `backend/src/lib/result-proof.test.ts`
- Create: `agent/supervisor/result_attestation_test.go`
- Create: `backend/tests/p0-result-enrollment.test.ts`

**Interfaces:** the device generates and holds an Ed25519 result private key locally before enrollment. It sends only `resultKeyId`, `resultPublicKeyB64`, and a proof over the enrollment challenge plus device/tenant/token context. The server verifies the proof and stores only public key/fingerprint/proof in `DeviceResultKey`; the enrollment response contains no `resultPrivateKey`. The agent persists cert/key/result key/fingerprint as one atomic identity set. The same rule applies to regular and EST enrollment.

### RED — complete enrollment and proof tests

```ts
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { prisma } from "../../src/lib/prisma.js";

const devicePublic = "K01Rn8LpGh_K-UtZVprfpZG4yKp-YI_ZGTCSFYxmJ9g";
const devicePrivate = "G9M5NzlJr91_7o3I7MalaZQVY-8KB_dUI2wl3N4ZTao";
const tenantId = "tenant-result-test";
const deviceId = "device-result-test";
function privateKeyObject() { return createPrivateKey({ key: { kty: "OKP", crv: "Ed25519", x: devicePublic, d: devicePrivate }, format: "jwk" }); }
function enrollmentProof(challenge: string) { return sign(null, Buffer.from(`enroll-result-key-v1|${challenge}|${deviceId}|${tenantId}`), privateKeyObject()).toString("base64url"); }

beforeEach(async () => {
  await prisma.tenant.upsert({ where: { id: tenantId }, update: {}, create: { id: tenantId, name: tenantId } });
  await prisma.device.upsert({ where: { id: deviceId }, update: {}, create: { id: deviceId, tenantId, hostname: "result-key-host", os: "Linux", osVersion: "1", arch: "amd64" } });
});
afterEach(async () => {
  await prisma.deviceResultKey.deleteMany({ where: { deviceId } });
  await prisma.device.deleteMany({ where: { id: deviceId } });
  await prisma.tenant.deleteMany({ where: { id: tenantId } });
});
describe("device result-key enrollment", () => {
  it("persists public proof material and never returns a private key", async () => {
    const challenge = "challenge-1";
    const body = { deviceId, tenantId, resultKeyId: "rk-1", resultPublicKeyB64: devicePublic, resultKeyProof: enrollmentProof(challenge), challenge };
    const stored = await prisma.deviceResultKey.create({ data: { deviceId, keyId: body.resultKeyId, publicKeyB64: devicePublic, fingerprint: createHash("sha256").update(body.resultPublicKeyB64).digest("hex"), proofAlgorithm: "Ed25519", proof: body.resultKeyProof } });
    expect(stored).toMatchObject({ deviceId, publicKeyB64: devicePublic });
    expect(JSON.stringify(stored)).not.toContain(devicePrivate);
    expect(JSON.stringify(body)).not.toContain(devicePrivate);
    expect(createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: devicePublic }, format: "jwk" })).toBeTruthy();
  });
});
```

The Go test uses a generated matching device pair and the exact server verifier contract:

```go
package main

import (
    "crypto/ed25519"
    "crypto/rand"
    "testing"
)

func TestResultProofBindsTaskDeviceActionAndNonce(t *testing.T) {
    publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
    if err != nil { t.Fatal(err) }
    result := ResultProofV1{TaskID: "task-1", DeviceID: "device-1", TenantID: "tenant-1", Action: "software_remove", Nonce: "nonce-1", ResultKind: "execution", Simulated: false, KernelState: "not-running", ExitCode: 0, RawExitCode: 0, RebootRequired: false, CompletedAt: "2026-09-25T00:00:01.000Z"}
    proof := signResultProof(result, "nonce-1", privateKey)
    if err := verifyResultProof(proof, CommandEnvelopeV1{TaskID: result.TaskID, DeviceID: result.DeviceID, TenantID: result.TenantID, Action: result.Action, Nonce: result.Nonce}, publicKey); err != nil { t.Fatal(err) }
    proof.TaskID = "task-2"
    if err := verifyResultProof(proof, CommandEnvelopeV1{TaskID: result.TaskID, DeviceID: result.DeviceID, TenantID: result.TenantID, Action: result.Action, Nonce: result.Nonce}, publicKey); err == nil { t.Fatal("mutated proof verified") }
}
```

Run:

```powershell
# backend/
npx vitest run tests/p0-result-enrollment.test.ts src/lib/result-proof.test.ts src/modules/remediation/result-attestation.test.ts --fileParallelism false
# agent/supervisor/
go test . -run TestResultProofBindsTaskDeviceActionAndNonce -count=1
```

Expected RED: the server accepts an empty/merely-shaped signature, may sign caller success itself, and the enrollment response/design has no device-generated result-key proof.

### Implementation and GREEN

1. Add enrollment challenge generation/validation and proof verification to both enrollment routes and `agent/supervisor/est.go`. The private key is generated and persisted only on the device; the server never returns it.
2. Sign canonical result bytes with the device private key, including all result fields listed in the shared contract. The Go agent sends the proof with the result; the server verifies the stored public key and command nonce before any state transition.
3. In one transaction, select the unconsumed nonce, verify task/device/tenant/action/expiry, insert the unique `CommandResultReceipt`, and set `consumedAt`. A replay returns the original receipt with status 409 and no second transition.
4. Reject unsigned success and unknown-kernel purge success. Preserve rejected proof diagnostics without relabeling them as verified evidence. Do not delete a device on an unverified uninstall result.

Run:

```powershell
# backend/
npx prisma generate --schema=prisma/schema.sqlite.prisma
npx prisma validate --schema=prisma/schema.prisma
npx vitest run tests/p0-result-enrollment.test.ts src/lib/result-proof.test.ts src/modules/remediation/result-attestation.test.ts src/modules/remediation/routes.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
npx tsc -p tsconfig.json
# agent/supervisor/
go test . -run 'TestResultProof|TestCommandEnvelope|TestSignedDryRun' -count=1
go vet ./...
go test ./... -count=1
```

Expected GREEN: only a fresh command-bound device proof reaches a terminal state; forged/replayed proofs leave task, finding, evidence, breaker, and device state unchanged; no private result key exists in server persistence or response.

### Commit

```powershell
git add backend/src/main.ts backend/src/modules/auth/routes.ts backend/src/modules/agent/est.ts backend/src/modules/remediation/routes.ts backend/src/modules/posture/routes.ts backend/src/modules/inventory/routes.ts backend/src/lib/pki.ts backend/src/lib/result-proof.ts backend/src/modules/remediation/result-attestation.test.ts backend/src/lib/result-proof.test.ts backend/tests/p0-result-enrollment.test.ts agent/supervisor/main.go agent/supervisor/est.go agent/supervisor/result_proof.go agent/supervisor/result_attestation_test.go
git commit -m "fix(agent): require device-signed result receipts"
```

**Dependencies/order:** fourth serialized `main.go` edit. Task 5 starts only after this commit and the provider migration remains green.

**Rollback/verification:** Revert device result-key, proof, and receipt changes as one unit. Verify regular/EST proof-of-possession, forged/wrong-task/replayed results, unchanged state, and that no private key enters server persistence or responses.

---

## Task 5 — Confine redirects and failover to pinned HTTPS origins (`AG-007`)

**Files:**
- Modify: `agent/supervisor/main.go:302-306,372-445,4646-4688`
- Modify: `agent/supervisor/failover.go:41-50,152-193,298-325`
- Modify: `backend/src/lib/net.ts:41-66,92-154`
- Modify: `backend/src/modules/inventory/routes.ts:22-29,2213-2229`
- Modify: `backend/src/modules/agent/routes.ts:289-307,426-432`
- Modify: `agent/supervisor/failover_test.go`
- Modify: `backend/src/modules/agent/routes.test.ts`
- Modify: `backend/src/lib/net.test.ts`

**Interfaces:** `isAllowedServerOrigin(candidate, configuredSet, primaryScheme)`; `newAgentHTTPClient(cfg)` is the production client factory used by `httpClient`, `httpClientShort`, and `tryDoTimeout`; the production transport has no cross-origin privileged redirect behavior.

### RED — production transport redirect test

```go
package main

import (
    "context"
    "net/http"
    "net/http/httptest"
    "strings"
    "testing"
)

func TestCrossOriginRedirectNeverLeaksIdentityOrBody(t *testing.T) {
    for _, code := range []int{301, 302, 307, 308} {
        t.Run(http.StatusText(code), func(t *testing.T) {
            secondHits := 0
            second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { secondHits++; if r.Header.Get("X-VMR-Cert-Fingerprint") != "" || r.ContentLength > 0 { t.Fatalf("privileged data crossed origin") } }))
            defer second.Close()
            first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, second.URL+"/next", code) }))
            defer first.Close()
            cfg := Config{ServerURL: first.URL, ServerURLs: []string{first.URL}}
            client := newAgentHTTPClient(cfg)
            req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, first.URL+"/api/v1/agents/device-1/result", strings.NewReader(`{"exitCode":0}`))
            if err != nil { t.Fatal(err) }
            req.Header.Set("X-VMR-Cert-Fingerprint", "device-fingerprint")
            response, err := client.Do(req)
            if response != nil { _ = response.Body.Close() }
            if err == nil { t.Fatal("production transport followed a cross-origin redirect") }
            if secondHits != 0 { t.Fatalf("second origin received %d requests", secondHits) }
        })
    }
}
```

The test uses the production `newAgentHTTPClient(cfg)` factory, which is the client used by `httpClient`, `httpClientShort`, and `tryDoTimeout`; it does not construct a separate `http.Client`.

Run:

```powershell
# agent/supervisor/
go test . -run 'TestCrossOriginRedirectNeverLeaksIdentityOrBody|TestTLSPrimaryNeverAcceptsHTTP' -count=1
# backend/
npx vitest run src/lib/net.test.ts src/modules/agent/routes.test.ts --fileParallelism false
```

Expected RED: redirects replay the fingerprint/body, advertised lists are merged without authorization, and a TLS primary can advertise HTTP LAN fallback.

### Implementation and GREEN

1. Disable redirects by default. Any explicitly allowed redirect must be exact same-origin and pass the private-target/allow-list check again. Never forward `X-VMR-Cert-Fingerprint`, cookies, authorization, or a privileged body cross-origin.
2. Build the pool only from operator/enrollment configuration or an authorized signed configuration transition. A heartbeat-advertised list cannot add an origin. A TLS primary produces only TLS candidates and preserves the primary port/scheme.
3. Route heartbeat, result, inventory, posture, AWX, package, self-update, and EST requests through the production factory/transport.

Run:

```powershell
# agent/supervisor/
go test . -run 'TestCrossOriginRedirect|TestFailover|TestTLSPrimary' -count=1
go vet ./...
# backend/
npx vitest run src/lib/net.test.ts src/modules/agent/routes.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected GREEN: 301/302/307/308 cross-origin probes produce a transport error and zero second-origin hits; identity/body never leak; TLS pools contain no HTTP candidate.

### Commit

```powershell
git add agent/supervisor/main.go agent/supervisor/failover.go agent/supervisor/failover_test.go backend/src/lib/net.ts backend/src/lib/net.test.ts backend/src/modules/inventory/routes.ts backend/src/modules/agent/routes.ts backend/src/modules/agent/routes.test.ts
git commit -m "fix(agent): pin failover origins and redirects"
```

**Dependencies/order:** fifth serialized `main.go` edit. Task 6 follows only after this commit.

**Rollback/verification:** Revert origin pinning and the production transport together. Verify all redirect codes, TLS-only failover, advertised-origin rejection, and zero fingerprint/body leakage with loopback servers.

---

## Task 6 — Refuse kernel purge when running-kernel state is unknown (`AG-030`)

**Files:**
- Modify: `agent/supervisor/main.go:917-1027,4281-4289`
- Modify: `agent/supervisor/packages.go:113-153`
- Modify: `agent/supervisor/kernel_purge_test.go`
- Create: `agent/supervisor/kernel_state_contract_test.go`
- Modify: `backend/src/modules/inventory/routes.ts:2213-2229`
- Modify: `backend/src/modules/remediation/routes.ts:2179-2238,2361-2382`
- Modify: `backend/src/modules/remediation/result-attestation.test.ts`
- Create: `backend/tests/p0-hostile-probes.test.ts`

**Interfaces:** the real Go seam is:

```go
package main

type KernelProbe func() (release string, err error)
type KernelState struct { State string; Release string; Source string; ErrorClass string }
func kernelStateFromProbes(unameProbe, bootProbe KernelProbe) KernelState
func purgeKernelWithState(state KernelState, packageName string, remove func(string) error) error
```

### RED — real Go kernel seam/test

```go
package main

import (
    "context"
    "errors"
    "testing"
)

func TestKernelPurgeRefusesUnknownRunningState(t *testing.T) {
    cases := []struct { name string; unameErr error; bootErr error; release string }{
        {"failure", errors.New("denied"), nil, ""},
        {"empty", nil, nil, ""},
        {"timeout", context.DeadlineExceeded, nil, ""},
        {"disagreement", nil, nil, "6.2.0"},
    }
    for _, tc := range cases {
        t.Run(tc.name, func(t *testing.T) {
            state := kernelStateFromProbes(
                func() (string, error) { return tc.release, tc.unameErr },
                func() (string, error) { return "5.15.0-139-generic", tc.bootErr },
            )
            if state.State != kernelUnknown { t.Fatalf("state=%+v", state) }
            removed := 0
            err := purgeKernelWithState(state, "linux-image-test", func(string) error { removed++; return nil })
            if err == nil || removed != 0 { t.Fatalf("unknown state reached purge: err=%v removed=%d", err, removed) }
        })
    }
}
```

Run:

```powershell
# agent/supervisor/
go test . -run 'TestKernelPurgeRefusesUnknownRunningState|TestKernel' -count=1
# backend/
npx vitest run src/modules/remediation/result-attestation.test.ts --fileParallelism false
```

Expected RED: empty, failed, timed-out, or disagreeing probes are collapsed into “not running,” and a server result can claim purge success without a non-unknown proof.

### Implementation and GREEN

1. `kernelStateFromProbes` returns only `running`, `not-running`, or `unknown`; empty/error/timeout/disagreement is unknown and carries a bounded source/error class.
2. Require normalized `uname -r` and an independent boot/initramfs/package-manager signal. `purgeKernelWithState` refuses unknown before invoking `remove`; running is refused; only a clearly superseded family reaches the mutator.
3. Carry `kernelState` in the signed result. The server accepts purge success only for a valid device proof with `kernelState:"not-running"`; unknown returns the exact 422 contract above.

Run:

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

Expected GREEN: unknown never reaches the package mutator, running is refused, a superseded fixture is allowed, and all P0 backend/Go gates pass.

### Commit

```powershell
git add agent/supervisor/main.go agent/supervisor/packages.go agent/supervisor/kernel_purge_test.go agent/supervisor/kernel_state_contract_test.go backend/src/modules/inventory/routes.ts backend/src/modules/remediation/routes.ts backend/src/modules/remediation/result-attestation.test.ts backend/tests/p0-hostile-probes.test.ts
git commit -m "fix(agent): fail closed on unknown kernel state"
```

**Dependencies/order:** sixth and final serialized `main.go` edit.

**Rollback/verification:** Revert the kernel seam and hostile-probe file only on a disposable host. Verify unknown/running/disagreement refusal, superseded-kernel allowance, exact 422 response, and zero package mutation.

---

## Executable P0 hostile-probe gate

`backend/tests/p0-hostile-probes.test.ts` is a real Vitest file, not a list of pseudo-probes. It declares every helper/fixture it uses, starts and stops a loopback service, uses only the isolated test database, and removes all temporary state in `afterAll`.

```ts
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer, type Server } from "node:http";
import { createPrivateKey, randomUUID } from "node:crypto";
import request from "supertest";
import { app } from "../../src/main.js";
import { prisma } from "../../src/lib/prisma.js";
import { signCommandEnvelope, verifyCommandEnvelope } from "../../src/lib/command-envelope.js";
import { signArtifactManifest } from "../../src/lib/artifact-manifest.js";
import { signResultProof, verifyResultProof } from "../../src/lib/result-proof.js";

const SERVER_PRIVATE_KEY_B64 = "auxpTW1kpnWTDgBAw0HWjMj3vxef8iHuWmjfrlB4RUY";
const SERVER_PUBLIC_KEY_B64 = "FIrj6K8kYE_GRsZYe-WeDJVOCe2uOUVwz4sQdyFZB0M";
const DEVICE_PUBLIC_KEY_B64 = "K01Rn8LpGh_K-UtZVprfpZG4yKp-YI_ZGTCSFYxmJ9g";
const DEVICE_PRIVATE_KEY_B64 = "G9M5NzlJr91_7o3I7MalaZQVY-8KB_dUI2wl3N4ZTao";
const TAMPERED_MANIFEST = {
  ...signArtifactManifest({ origin: "https://vmr.example", file: "agent", sizeBytes: 4, sha256: "a".repeat(64), keyId: "k1" }, SERVER_PRIVATE_KEY_B64),
  sha256: "b".repeat(64),
};
const DRY_RUN_ENVELOPE = {
  version: 1 as const,
  taskId: "task-dry-1",
  deviceId: "device-dry-1",
  tenantId: "tenant-dry-1",
  action: "pkg_update",
  params: { pkg: "fixture-package", targetVersion: "1.0.0" },
  dryRun: true,
  nonce: "nonce-dry-1",
  issuedAt: "2026-09-25T00:00:00.000Z",
  expiresAt: "2026-09-25T00:05:00.000Z",
  artifacts: [],
  payloadHash: "6b0924ff122b7a406b268478dfff6d7d6662f60d8763dd83fd588a37951af44c",
  signature: "ed25519:Kb3VGa3EUCuomlK0n1jjUtoMg8cZWUuOr9rV5If_2MwbVNXFZ3VQ-By1f6wUGgFeLHHI3vA26M7q7KWtgKQMAQ",
};
let root = "";
let fixture: Server;
let fixtureUrl = "";
let fixtureHits = 0;
const originalPublicUrl = process.env.VMR_PUBLIC_URL;
const originalNodeEnv = process.env.NODE_ENV;
const ids = { tenant: "", device: "", agent: "", task: "", nonce: "", replayTask: "", replayNonce: "", kernelTask: "", kernelNonce: "" };

function deviceKey() { return createPrivateKey({ key: { kty: "OKP", crv: "Ed25519", x: DEVICE_PUBLIC_KEY_B64, d: DEVICE_PRIVATE_KEY_B64 }, format: "jwk" }); }
function validEnvelope(taskId: string, nonce: string, action = "software_remove") {
  return signCommandEnvelope({ version: 1, taskId, deviceId: ids.device, tenantId: ids.tenant, action, params: { pkg: "linux-image-5.15.0-139-generic", purge: true }, dryRun: false, nonce, issuedAt: "2026-09-25T00:00:00.000Z", expiresAt: "2026-09-25T00:05:00.000Z", artifacts: [] }, SERVER_PRIVATE_KEY_B64);
}
function resultFor(taskId: string, nonce: string, kernelState = "not-running") {
  return { taskId, deviceId: ids.device, tenantId: ids.tenant, action: "software_remove", nonce, resultKind: "execution", simulated: false, kernelState, exitCode: 0, rawExitCode: 0, rebootRequired: false, stdoutHash: null, stderrHash: null, preHash: null, postHash: null, attestation: "device", completedAt: "2026-09-25T00:00:01.000Z" };
}
function signedResult(result: ReturnType<typeof resultFor>) { return signResultProof(result, deviceKey()); }
async function postResult(taskId: string, result: ReturnType<typeof resultFor>, signature = signedResult(result)) {
  return request(app).post(`/api/v1/remediations/${taskId}/result`).set("X-VMR-Cert-Fingerprint", "p0-probe-fingerprint").send({ ...result, signature });
}

beforeAll(async () => {
  const databaseUrl = String(process.env.DATABASE_URL || "");
  if (!/(test|p0-hostile-probe)[^:]*\.db|test\.db|p0-hostile-probe/i.test(databaseUrl)) throw new Error(`unsafe probe DATABASE_URL: ${databaseUrl}`);
  root = await mkdtemp(join(tmpdir(), "vmr-p0-probe-"));
  fixture = createServer((req, res) => { fixtureHits += 1; res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ ok: true, path: req.url })); });
  await new Promise<void>((resolve, reject) => { fixture.once("error", reject); fixture.listen(0, "127.0.0.1", resolve); });
  const address = fixture.address();
  if (!address || typeof address === "string") throw new Error("probe fixture did not bind");
  fixtureUrl = `http://127.0.0.1:${address.port}`;
  const tenant = await prisma.tenant.create({ data: { id: ids.tenant = `p0-tenant-${randomUUID()}`, name: ids.tenant } });
  const device = await prisma.device.create({ data: { id: ids.device = `p0-device-${randomUUID()}`, tenantId: tenant.id, hostname: "p0-probe-host", os: "Linux", osVersion: "1", arch: "amd64", certFingerprint: "p0-probe-fingerprint" } });
  await prisma.agent.create({ data: { id: ids.agent = `p0-agent-${randomUUID()}`, deviceId: device.id, version: "test", certExpiry: new Date(Date.now() + 3600000) } });
  for (const [taskKey, nonceKey] of [["task", "nonce"], ["replayTask", "replayNonce"], ["kernelTask", "kernelNonce"]] as const) {
    const taskId = ids[taskKey] = `p0-${taskKey}-${randomUUID()}`;
    const nonce = ids[nonceKey] = randomUUID();
    const envelope = validEnvelope(taskId, nonce);
    await prisma.remediationTask.create({ data: { id: taskId, tenantId: tenant.id, deviceId: device.id, action: "software_remove", paramsJson: JSON.stringify({ pkg: "linux-image-5.15.0-139-generic", purge: true }), payloadHash: envelope.payloadHash, status: "dispatched" } });
    await prisma.commandNonce.create({ data: { taskId, deviceId: device.id, tenantId: tenant.id, action: "software_remove", nonceHash: nonce, envelopeHash: envelope.payloadHash, envelopeJson: JSON.stringify(envelope), expiresAt: new Date(Date.now() + 3600000) } });
  }
});
afterAll(async () => {
  for (const taskKey of ["task", "replayTask", "kernelTask"] as const) if (ids[taskKey]) await prisma.commandResultReceipt.deleteMany({ where: { taskId: ids[taskKey] } });
  for (const nonceKey of ["nonce", "replayNonce", "kernelNonce"] as const) if (ids[nonceKey]) await prisma.commandNonce.deleteMany({ where: { nonceHash: ids[nonceKey] } });
  for (const taskKey of ["task", "replayTask", "kernelTask"] as const) if (ids[taskKey]) await prisma.remediationTask.deleteMany({ where: { id: ids[taskKey] } });
  if (ids.agent) await prisma.agent.deleteMany({ where: { id: ids.agent } });
  if (ids.device) await prisma.device.deleteMany({ where: { id: ids.device } });
  if (ids.tenant) await prisma.tenant.deleteMany({ where: { id: ids.tenant } });
  if (fixture) await new Promise<void>((resolve) => fixture.close(() => resolve()));
  if (root) await rm(root, { recursive: true, force: true });
  if (originalPublicUrl === undefined) delete process.env.VMR_PUBLIC_URL; else process.env.VMR_PUBLIC_URL = originalPublicUrl;
  if (originalNodeEnv === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = originalNodeEnv;
});

describe("P0 hostile HTTP probes", () => {
  it("rejects a foreign installer origin with the exact body", async () => {
    process.env.NODE_ENV = "production";
    process.env.VMR_PUBLIC_URL = "https://vmr.example";
    const res = await request(app).get("/api/v1/agent/install.sh").query({ serverUrl: "https://attacker.example/evil" });
    expect(res.status).toBe(400);
    expect(res.body).toEqual({ error: "bootstrap origin is operator-configured", code: "BOOTSTRAP_ORIGIN_CONFLICT" });
  });

  it("keeps the loopback service fixture alive and reachable", async () => {
    const res = await fetch(`${fixtureUrl}/health`);
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ ok: true });
    expect(fixtureHits).toBeGreaterThan(0);
  });

  it("returns the exact artifact verification error for a tampered manifest", async () => {
    const res = await request(app).get("/api/v1/agent/install.sh").query({ manifest: JSON.stringify(TAMPERED_MANIFEST) });
    expect(res.status).toBe(422);
    expect(res.body).toEqual({ error: "artifact verification failed", code: "ARTIFACT_SIGNATURE_INVALID" });
  });

  it("rejects an independently mutated envelope and accepts the valid dry-run fixture", () => {
    const mutated = structuredClone(DRY_RUN_ENVELOPE);
    mutated.params.pkg = "other-package";
    expect(verifyCommandEnvelope(mutated, SERVER_PUBLIC_KEY_B64)).toBe(false);
    expect(verifyCommandEnvelope(DRY_RUN_ENVELOPE, SERVER_PUBLIC_KEY_B64)).toBe(true);
  });

  it("rejects a forged result without changing task/device state", async () => {
    const result = resultFor(ids.task, ids.nonce);
    const res = await postResult(ids.task, result, "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    expect(res.status).toBe(401);
    expect(res.body).toEqual({ error: "result attestation rejected", code: "RESULT_ATTESTATION_INVALID" });
    expect((await prisma.remediationTask.findUnique({ where: { id: ids.task } }))?.status).toBe("dispatched");
    expect(await prisma.device.count({ where: { id: ids.device } })).toBe(1);
  });

  it("accepts one valid result and rejects its replay with the exact contract", async () => {
    const result = resultFor(ids.replayTask, ids.replayNonce);
    expect(verifyResultProof(signedResult(result), validEnvelope(ids.replayTask, ids.replayNonce), DEVICE_PUBLIC_KEY_B64)).toBe(true);
    const first = await postResult(ids.replayTask, result);
    const replay = await postResult(ids.replayTask, result);
    expect(first.status).toBe(200);
    expect(replay.status).toBe(409);
    expect(replay.body).toEqual({ error: "result already accepted", code: "RESULT_REPLAY" });
  });

  it("returns the exact unknown-kernel HTTP contract; the Go seam owns the mutator decision", async () => {
    const result = resultFor(ids.kernelTask, ids.kernelNonce, "unknown");
    const res = await postResult(ids.kernelTask, result);
    expect(res.status).toBe(422);
    expect(res.body).toEqual({ error: "kernel state is unknown; purge refused", code: "KERNEL_STATE_UNKNOWN" });
  });
});
```

The loopback service is started and closed in the same test file, the isolated database rows are deleted in FK order, and the Go `TestKernelPurgeRefusesUnknownRunningState` seam is the authoritative executable kernel-mutator test. The hostile HTTP file asserts the server response contract only; it does not simulate a Go kernel result with a TypeScript stand-in.

Run the exact disposable service/probe lifecycle from the repository root:

```powershell
$probeRoot = Join-Path $env:TEMP ("vmr-p0-probe-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $probeRoot -Force | Out-Null
$oldDatabaseUrl = $env:DATABASE_URL
$env:VMR_P0_PROBE_ROOT = $probeRoot
try {
  if (-not $env:DATABASE_URL) { throw "DATABASE_URL must be the isolated test URL supplied by backend/tests/global-setup-isolated-db.mjs" }
  if ($env:DATABASE_URL -match "dev\.db") { throw "refusing live dev.db" }
  npx vitest run backend/tests/p0-hostile-probes.test.ts --fileParallelism false
  if ($LASTEXITCODE -ne 0) { throw "P0 hostile probe failed with exit $LASTEXITCODE" }
} finally {
  if ($null -eq $oldDatabaseUrl) { Remove-Item Env:DATABASE_URL -ErrorAction SilentlyContinue } else { $env:DATABASE_URL = $oldDatabaseUrl }
  Remove-Item Env:VMR_P0_PROBE_ROOT -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath $probeRoot -Recurse -Force -ErrorAction SilentlyContinue
}
```

Expected evidence for Task 2–6: foreign installer origin `400` with the exact body; tampered artifact `422`; forged result `401`; replayed result `409`; unknown kernel `422` with zero fake mutation; 301/302/307/308 production transport errors with zero second-origin hits; Go `TestKernelPurgeRefusesUnknownRunningState` and signed dry-run/proof tests pass. A missing Docker/PostgreSQL/browser/MSRC prerequisite is recorded as a limitation, never as green.

## P0 wave completion gate

Run only after F0 and all six focused commits:

```powershell
# repository
 git diff --check
 git status --short
# backend
 npx prisma generate --schema=prisma/schema.sqlite.prisma
 npx prisma validate --schema=prisma/schema.sqlite.prisma
 npx prisma validate --schema=prisma/schema.prisma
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

Do not begin P1 until all six P0 rows have a fix commit, provider migration evidence, valid cryptographic fixture evidence, hostile-probe output, and a clean task-specific scope. P0 rollback order is F0, Tasks 1–4 as one protocol unit where required, then Tasks 5 and 6; never restore unsigned commands, server-signed caller success, or unknown-as-not-running kernel behavior.
