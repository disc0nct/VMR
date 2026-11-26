# Flow: inventory → findings

The inventory pipeline turns a device's reported package state into `Software`
rows, `Vulnerability` findings, and the audit/webhook trail. Two delivery paths:

- **Sync** (default): `POST /api/v1/agents/:id/inventory` runs `processInventoryJob` inline.
- **Async**: the route zod-validates, cheap-checks device existence, persists the
  payload to `backend/data/ingest-queue/<jobId>.json` + journals `enqueued`,
  answers `202`, and `worker/ingest-queue.ts` drains the backlog. Set
  `VMR_INGEST_WORKER=off` for a dedicated-worker topology.

## 1. Entry points

- `modules/inventory/routes.ts` — `POST /:id/inventory` (sync, zod-validated:
  `collectors.software[]`, `collectors.trivy[]`, `collectors.ports/services/managers/
  pendingReboot/osquery`, `osBuild`, `arch`, `criticality`, `hostname`...),
  `GET /:id/posture`, heartbeat-driven command collection.
- `worker/ingest-queue.ts` — `enqueueIngestJob`/`runIngestTick`/`replayJournal`.

## 2. Sync entry: `processInventoryJob(deviceId, body)`

Runs through `lib/operation-run.ts` `runRecorded` — a *recorded* run
(`kind: 'inventory_ingest'`, idempotent: `inventory_ingest:<deviceId>:<sha256(body)[0:16]>`),
not one transaction (see `docs/database.md`). Steps, all inside the `withDbWrite`
boundary of the ingest body:

1. **Device update** — `Device.lastSeen = now`, plus `hostname/os/osVersion/osBuild/arch/criticality`
   when present.
2. **Managers merge** — `Agent.managersJson` merges agent-reported package-manager
   facts (`{winget, choco, apt, ...}`); partial maps merge, explicit `false` clears.
3. **Pending-reboot snapshot** — agent-reported OS-level reboot signal persisted on `Device`.
4. **Ports/services snapshots** — latest-only `Device.portsJson`/`servicesJson`
   (plus osquery enrichment), overwritten by cycles that carry them.
5. **Software upsert** (per collector row, ecosystem rows lowercased/normalized)
   - Lookup by `(deviceId, name[, vendor-aware-lowercase])`; newest-version wins,
     historical duplicates deduped (healing historic casing); updates merge
     vendor/cpe/arch, vendor never downgrades.
   - Absent-list pruning (R8): a present-scope list prunes stored rows absent from
     the cycle — scoped per vendor (`keyOf`), so partial reporters can't wipe other scopes;
     empty/absent lists carry no information and never prune.
   - Changed packages feed `changedPkgs` → the single-pass batch verifier
     (`autoVerifySuccessTasks`) before auto-remediation is queued.
6. **Auto-correlation** — every stored `Vulnerability` is fetched once, an alias
   index (`buildAliasIndex`, O(1) per package) is built; per package/vuln pairs:
   - Multi-feed validation: when the host's trivy reported this CVE, an alias-only
     finding is created only if trivy **did** report it; when trivy **didn't**,
     creation is suppressed unless no `fixedVersion` is known (the proven FP class,
     e.g. `python3-urllib3 1.25.8-2ubuntu0.4` vs upstream `1.26.17`).
   - Unique-index race guard (`P2002` → skip).
   - Findings created on the **device's tenant**, `status: 'open'`, `riskScore/slaDue`
     from `lib/finding-risk.ts findingRiskFor`, evidence `{software, matchedAlias: true,
     cpe, fixedVersion}` + `findingIndexFields` (evidenceKind/evidencePkg/evidenceKb).
   - Findings on open/triaged/remediation_approved rows with still-matching versions
     reopen (`reopenCorrelationFinding`); dismissed stays dismissed.
7. **Trivy ingest** (`collectors.trivy[]`)
   - Dedupe by CVE (highest CVSS wins; extra package names accumulate as `alsoPkgs`).
   - Batch-upsert `Vulnerability` in chunks of 500 (`create`/`update` split, alias
     accumulation, `kev` and `description` upgrade-only, `fixedVersion` upgrade-only).
   - KEV-flip recompute: on new KEV=true rows, recompute risk/SLA on all open findings.
   - Batch-create findings (same statuses; `createMany` with per-row `P2002` fallback).
   - **Scanner-absence resolution**: open trivy findings whose CVE no longer appears
     in the scan are set to `verified_fixed` (method `scanner-absent`) + evidence +
     `storeEvidence` — skipped on an anomalously small scan (relative 10% rule,
     with `<50` total as the floor).
8. **Version-compare resolution** (correlation findings): open findings whose
   package version still matches an upgraded/removed package resolve to
   `verified_fixed`. Same pool discipline as (7); runs outside the trivy wrapper.
9. **Auto-verify + auto-remediation** — deferred trigger stack from (6)/(7)/(8):
   `maybeAutoRemediate` (inventory module) → `dispatchTaskCore` gates (see
   [`remediation.md`](remediation.md)) → finding promoted to `remediation_approved`.

The pipeline deliberately is NOT one transaction — see `docs/database.md`.

## 3. Async path: `worker/ingest-queue.ts`

- **Enqueue**: `enqueueIngestJob` writes `<jobId>.json` (`status: 'pending'`) then
  journals `enqueued`. Job files are ~23 MB payloads; writes are async so the request
  path never blocks the event loop on serialization.
- **Tick** (`runIngestTick`): scan the directory once (`scanQueue`), run
  `requeueStrandedJobs` first, then for each pending job with backoff elapsed:
  per-device fast filter (`tryClaimIngestDevice`), cross-process claim
  (`acquireIngestLease` — exclusive-create lease files `<jobId>.lease`, heartbeat
  TTL 120s, renewal every TTL/4), then `processOneJob`.
- **`processOneJob`**: journal `claimed` BEFORE publishing `processing`; start the
  lease heartbeat; call `processInventoryJob`; on success journal `done` then unlink
  the payload; on failure journal `failed` and retry with
  `min(30s, baseMs * 2^(attempts-1))` backoff up to `INGEST_MAX_ATTEMPTS = 3`,
  then journal `dead` + `status: 'dead'`.
- **Ownership checks**: a worker whose lease was lost (heartbeat failure or
  `ownsIngestLease` false) publishes NOTHING after its outcome — its job belongs to
  the new owner.
- **Crash recovery**: `replayJournal()` at start requeues `processing` jobs with no
  live lease (journals first). `gcIngestQueue` hourly: purges terminal payloads
  >7d, rotates journal >10MB (`journal.jsonl.<date>.bak`, WK-003 — a rotated reader
  reads all files oldest-first), sweeps orphan leases (`sweepOrphanLeases`, 3×TTL).

## 4. Result fields on `processInventoryJob`

The `OperationRunResult` (`runRecorded`): `runId`, `state` (`succeeded` when the
pipeline returns), `attempt`, `step`, `value`, `durable: true`, `transactional: false`.

## 5. Outputs

- `Finding` (status, riskScore, slaDue, evidenceJson + index columns), `Vulnerability` (upserts).
- Audits: `finding.discovered`, `finding.batch_discovered`, `finding.batch_verified`,
  `remediation.auto_suppressed_recent` (lockfile/ecosystem suppression).
- Auto-remediation tasks → `RemediationTask` rows → [`remediation.md`](remediation.md).
