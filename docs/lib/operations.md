# Operations

Background/operational machinery: runs, audit chain, agent mirror, MSU
store, offline package sources, liveness, and the small utility modules
(encoding, hash, cache, file-digest, connectors, redis-shared, playbooks).

## `operation-run.ts`

Purpose: P1 Task 13 — multi-step operations are RESUMABLE RUNS, not
half-done truth (measured: four operations in the codebase committed their
steps one statement at a time).

Key exports:

- `OperationRunKind` — `'fleet_reset' | 'inventory_ingest' |
  'lifecycle_sync' | 'evidence_publish'` (open, extensible).
- `OperationRunState` — `'running' | 'succeeded' | 'failed' | 'abandoned'`;
  `COMPLETE_RUN_STATE = 'succeeded'` (the ONLY state that may be read as
  done — `runIsComplete` / `runRowIsComplete`);
  `RECOVERABLE_RUN_STATES = ['failed','abandoned']`;
  `RESUMABLE_RUN_STATES = ['failed','abandoned']`.
- `runInTransaction(spec, work, opts)` — the transaction boundary: claim
  the run row (P2002 → `OPERATION_RUN_BUSY`, second refusal rule: losing
  the PRIMARY KEY on create is a CONCURRENT duplicate — never resumes),
  open one interactive transaction (Serializable on Postgres via
  `serializableTxOptions()`, `{}` on sqlite — Prisma rejects levels it
  doesn't implement), work + checkpoints + outbox rows commit together,
  and the `succeeded` marker commits WITH the work. On throw: rollback +
  `markRunFailed` in a separate write (P2034 → `OPERATION_RUN_BUSY`;
  deliberate `VmrError` passes through with its own code).
- `runRecorded(spec, work, opts)` — recorded-but-not-transactional twin
  for long non-transactional work (inventory ingest: ~100 writes through
  the module client, 80–330 s real scans; wrapping it in a transaction
  deadlocks on SQLite). Trade-off stated honestly: over-reports
  incompleteness (safe direction).
- `RunContext` — `{runId, attempt, checkpoint(step, detail?),
  enqueue(kind, payload?), tx}`.
- `claimRun` — refusal rule: `running` with a LIVE lease is another
  owner (409); everything else is claimable (resume).
- `abandonExpiredRuns(now?)` — flips expired-lease `running` rows to
  `abandoned` (predicate in the UPDATE, so a live owner is not abandoned).
- `drainOutbox({limit=200, now?, handler?, traversal?})` — delivers pending
  rows in `(createdAt, id)` order via `worker/keyset-cursor.ts`. Refusals:
  row's run not `succeeded` → `notComplete`; kind without a registered
  handler → `unhandled`; handler throws → stays `pending` with
  exponential backoff (`nextAttemptAt`) → `failed`. Result:
  `{delivered, failed, unhandled, notComplete, deferred, passes}`.
- `registerOutboxHandler(kind, handler)` — idempotent per kind; handlers
  are per-process, not persisted.
- `serializableTxOptions(databaseUrl?)` — pure PURE export: `file:` → `{}`,
  else `{isolationLevel: 'Serializable'}`.
- `getRun`, `listRuns(kind?, take=50)`, `errorCodeFor(err)` (stable
  non-stack codes; subclass names allowed, bare `Error` → `RUN_FAILED`).

Invariants:

- No memory arm in `runInTransaction` (a "resumable run" whose state lives
  in a process-local Map is a fabricated outcome); `allowMemoryRun` exists
  for the inventory demo arm and yields `durable:false`.
- Concurrency guard: `claimRun`'s create-loses-P2002 → `concurrent:true`
  → caller refuses regardless of the row state.

## `audit-chain.ts`

Purpose: THE canonical audit hash-chain payload + verifier. One derivation,
three consumers (`modules/audit/routes.ts`, `scripts/chain-check.ts`,
`tests/chain-check.contract.test.ts`).

Key exports:

- `AUDIT_CHAIN_VERSION = '2'`, `CHAIN_GENESIS = 'genesis'`.
- `chainPayload(e, prev)` — canonical payload `{id, tenantId, actorId,
  action, targetType, targetId, beforeJson, afterJson, createdAt,
  prevHash}` (both JSON-stringified or null).
- `chainPayloadVariants(e, prev)` — canonical + legacy shapes; legacy
  tolerance: drop-variant (null/undefined scalar IDENTITY keys omitted).
- `eventMatches(e, prev)` — `'canonical' | 'legacy' | null` (version-aware).
- `verifyChainReport(events)` — full-chain verification returning
  `ChainReport {valid, legacyTolerated, mismatches[], linkBreaks[], events,
  durationMs, budgetMs, withinBudget, msPerEvent}`. Checks BOTH halves:
  content (`hashChain` == sha256 of the payload with `prevHash`) and link
  (`prevHash` == the preceding row's `hashChain`).
- `verifyChainDetailed`, `verifyChain`, `verifyChainWindow(events)` —
  windowed verification for paginated pages (anchors at the page's oldest
  `prevHash`; NOT a full-chain check).
- Budgets (BE-001/BE-050): `CHAIN_VERIFY_BUDGET_MS = 15000` (wall-clock
  ceiling), plus deterministic op constants
  `CHAIN_VERIFY_SERIALIZATIONS_PER_EVENT = 1`,
  `CHAIN_VERIFY_SHA256_PER_EVENT = 1`,
  `CHAIN_VERIFY_TIMESTAMP_PARSES_PER_EVENT = 1` (per-event cost gates;
  `chain-budget.test.ts` asserts the counts as exact integers).

Invariants:

- The verifier is strict: both content AND link must verify; nothing
  short-circuits ("a partial scan that reports `valid: true` is exactly
  the weakened tamper detection").
- Legacy payload shapes are tolerated explicitly and reported as
  `legacyTolerated`, never silently.
- Events must be in chain shape (JSON columns parsed, `createdAt` as ISO
  string) — callers map rows before verifying.

## `agent-mirror.ts`

Purpose: ONE owner of every directory under the operator's staged agent
mirror (`agent/dist`): managers, packages, posture, trivy, the MSU store,
bootstrap binaries. (The same expression used to be written four times;
AGENTS.md: "ONE derivation, never restate".)

Key exports:

- `REPO_AGENT_DIST_DIR` — the real mirror, resolved from this file so
  src/dist agree.
- `AGENT_MIRROR_TEST_ROOT_ENV = 'VMR_TEST_AGENT_MIRROR'`;
  `agentMirrorRoot()` — honors the seam ONLY under `NODE_ENV=test`/
  `VITEST`; resolved per call, never cached in a module constant.
- `managersDir()`, `packagesDir()`, `postureDir()`, `trivyDir()`,
  `agentBinaryDir()` — plain joins off the one root (`agentBinaryDir`
  keeps `VMR_P0_PROBE_ROOT` as its own narrower seam).
- Re-exports `msuStoreRoot, msuDir, msuCatalogPath, msuUrlMapPath` from
  `msu-store.ts`.

Invariants:

- The mirror seam redirects MIRROR CONTENT only; agent BINARIES stay pinned
  to the real `agent/dist` (so nothing can change what
  `/agent/download` or `/agent/install-manifest` SIGNS).

## MSU files (`msu-store.ts`, `msu-urls.ts`, `msu-job.ts`, `msu-fetch.ts`,
`msu-egress.ts`)

Purpose: the on-disk MSU store (Microsoft Update .msu download/verify)
and the durable fetch jobs beside it.

`msu-store.ts`:

- `msuStoreRoot()` — ONE resolver (`agent/dist` in production, per-run
  mirror under `VMR_TEST_MSU_ROOT` in tests); `msuDir()`,
  `msuCatalogPath()` (`msu-catalog.json`: `{<kb>: {file, sha256}}`),
  `msuUrlMapPath()` (`msu-urls.json`), `agentDistDir()`.

`msu-urls.ts`:

- `loadMsuUrlMap()` (tolerates hand-edits: keeps only well-formed entries),
  `saveMsuUrlMapAtomic` (tmp+fsync+rename), `recordMsuUrl(kb, url, source)`
  — teaches the server the direct .msu link for a KB (bounded to
  `MAX_ENTRIES = 500`, oldest by `addedAt` dropped); `forgetMsuUrl(kb)`.
  `MsuUrlSource = 'msrc' | 'override' | 'learned' | 'scrape'`.

`msu-fetch.ts`:

- Constants: `MAX_CONCURRENT_FETCHES = 2`, `FETCH_TIMEOUT_MS = 30 min`,
  `VERIFY_TIMEOUT_MS = 5 min`, `UNKNOWN_SIZE_RESERVE = 2_000_000_000`.
- `startFetchJob(kb, opts)` / `getFetchStatus(kb)` / `activeFetchCount()` /
  `getDiskStats()` / `sanitizeMsuFilename`.
- `streamToFileWithHash` — manual redirects re-validated hop-by-hop,
  `redirect:'manual'` everywhere (a 302 off the allowlist fails closed),
  disk-reservation ledger (`reservedBytes`, released in finally).
- `ingestMsu` — Authenticode verify (`verifyMsuSignature` via
  `osslsigncode verify -CAfile <pinned microsoft-root.pem>`; missing
  verifier → `MsuUploadRejected`; no skip flag exists) then atomic rename
  into `msuDir()` + catalog write. `MsuUploadRejected` is the ONE typed
  way to say "not acceptable" (BE-025 — never substring-match the error
  text).
- `runFetch` resolution order: MSRC direct file → operator override →
  learned (evict + fall-through on rot) → catalog scrape; explicit
  sources fail loud, learned fails soft.
- `sweepMsuTempFiles()` — boot-time orphan sweep of `.part` files (runs
  at import).

`msu-job.ts`:

- `MSU_JOB_STORE_FILE = 'msu-fetch-jobs.json'` (file-backed for
  durability — the store is already a file subsystem), `MSU_JOB_MAX_RECORDS
  = 200` (bounded; non-terminal records never dropped).
- `MsuJobStatus` = queued/downloading/verifying/ready/error;
  `MsuJobErrorCode` — the machine-readable durable reason
  (`KB_REQUIRED|BAD_DOWNLOAD_URL|POOL_FULL|INTERRUPTED|TIMEOUT|DISK_RESERVED|
  UPSTREAM_HTTP|ALLOWLIST|VERIFY_FAILED|NO_DOWNLOAD|DOWNLOAD_FAILED|
  INTERNAL`), with the ONE mapping `classifyMsuJobError` from downloader
  text.
- `submitMsuFetchJob` (synchronous on purpose — answers 202 without a
  held request), `getMsuJob`, `latestMsuJobForKb`, `activeMsuJobCount`,
  `forgetMsuJob`, `reconcileMsuJobs` (boot: `downloading`/`verifying`
  → `error:INTERRUPTED` with part reclaimed; `queued` re-admitted).
- Queue: `pump()` admits while `max(pumpActive, activeFetchCount()) <
  MAX_CONCURRENT_FETCHES`; `settle()` clears the part file via
  `reclaimPartFile` (path containment enforced).

`msu-egress.ts`:

- `MS_CDN_HOSTS` — the six Microsoft CDN hosts.
- `isAllowedMsuUrl(raw)` — https + hostname allowlist (http only under the
  vitest-only `__setAllowlistForTests` hatch).
- `isDirectMsuFileUrl` — allowlist AND pathname ends with `.msu` (MSRC
  data: 113/113 sampled `downloadUrl`s were search pages, not files).
- `buildDispatcher()` — undici `ProxyAgent` from `HTTPS_PROXY`/`HTTP_PROXY`
  (Node fetch does not honor env proxies).
- `scrapeCatalogCdnUrl(kb)` — best-effort static-HTML regex for a direct
  .msu on an allowlisted host (15 s timeout).

## `offline-pkg-sources.ts`

Purpose: Track C server-side offline package fallback sources (the agent
`offline_pkg_install` consumes the produced `{url, sha256, size, origin}`;
the module pins it into content-addressed storage and serves a bundle url).

Key exports:

- `OfflinePkgKind` (`deb|rpm|apk|arch`), `DistroToken` (14 tokens),
  `OFFLINE_PKG_MAX_BYTES = 512 MiB`.
- `OFFLINE_PKG_ALLOWED_HOSTS` (18 distro hosts; pkgs.org and
  api.launchpad.net are ABSENT — discovery-only, listed separately in
  `OFFLINE_PKG_DISCOVERY_HOSTS`).
- `isAllowedDownloadUrl` (https + credentials-free + allowlisted;
  `pkgs.org` always false even if allowlisted).
- `normalizeDistroToken`, `distroBaseFor` (linuxmint → ubuntu),
  `kindForDistro`, `deviceDistroFromOs`, `normalizeArchForKind`
  (per-kind maps; arch refuses non-x86_64), `normalizeAlpineBranch`
  (default v3.20), `ALPINE_SUPPORTED_BRANCHES` (v3.18–v3.21).
- `OFFLINE_PKG_ORIGINS` — per-distro origin tables (labels, kind, notes,
  `discoveryOnly`/`requiresScc`).
- `buildOfflinePkgCandidates(input)` — deterministic, most-preferred-first
  https URLs per distro (ubuntu archive/security/old-releases, launchpad
  librarian; debian pool/security/archive; centos/almalinux/rocky/oracle/
  fedora vaults; opensuse leap/tumbleweed; rhel koji/redhat-cdn; arch
  archive; apk main/community on the pinned branch).
- `resolveOfflinePkg(input, opts?)` — resolver (network via injected
  `fetchImpl`); returns `OfflinePkgResult` — honest refusals with
  `PACKAGE_NOT_MIRRORED` (invalid name, no pinned `targetVersion` —
  `'latest'` refused, unknown distro, Alpine-pruned, arch ≠ x86_64) or
  `UPSTREAM_UNAVAILABLE` (mirrors unreachable / SLES-SCC-gated /
  oversize / mid-stream oversize with `bytesRead` reported).
  `digestResBody` — BE-026: streams the response body in one pass with
  the byte cap enforced MID-STREAM (reader cancelled at first crossing
  chunk, `over: true` + `bytesRead` reported); `FetchResponseLike`/
  `FetchImpl` seams exist so callers may hand plain objects.

## `liveness.ts`

Purpose: real-time agent liveness tracking.

Key exports:

- `HEARTBEAT_INTERVAL_MS = 30_000`; `OFFLINE_AFTER_MS` — tunable via
  `VMR_LIVENESS_MS`, floor 45 s, ceiling 10 min.
- `markAlive(deviceId)` — refresh the in-memory registry (cap
  `LAST_SEEN_CAP = 50000`, oldest evicted).
- `markOfflineNow(deviceId)` — socket-drop hook: deletes from registry,
  batches DB writes (coalesce 5 s/2 s drain) and publishes to
  `vmr:liveness` on Redis.
- `isLive(deviceId, dbLastHeartbeat, nowMs?)` — live when registry entry
  fresh OR DB `lastHeartbeat` within the window (restart fallback).
- `sweepLiveness()` — flips `Agent.status` both directions with two
  `updateMany` queries (offline+fresh heartbeat → active; else → offline),
  plus registry-override for live ids; never throws.
- `startLivenessSweeper(intervalMs=15_000)` — idempotent interval timer.

## `encoding.ts`

Purpose: mojibake detection + repair (encoding-pipeline hardening). Pure
ASCII by construction (numeric tables).

Key exports:

- `suspiciousCount(s)` — cp1252-0x80–0x9F + high-Latin code points
  suspicious chars.
- `reverseOnce(s)` — one reverse round (strict UTF-8 decode must succeed).
- `repairMojibakeRun` / `repairMojibakeText` — up to 3 rounds, strictly
  decreasing suspicious count (legitimate Unicode passes through).
- `repairFileBytes(buf)` — byte-level pass: valid sequences untouched
  (overlong/surrogate/out-of-range rejected), stray legacy bytes mapped
  through the cp1252 table, then the text-level repair; returns
  `{text, fixedInvalid}`.

## `hash.ts`

Purpose: canonical sha256-of-JSON helpers (single copy).

Key exports:

- `sha256Json(v)` — `'sha256:' + sha256(JSON.stringify(v)).hex`.
- `hashPayloadShort(params)` — `'sha256:' + first 16 hex`.
- `sha256Hex(data: string|Buffer)` — raw hex.

## `cache.ts`

Purpose: Redis-optional cache layer: token blacklist + rate limiting.

Key exports:

- `getCache()` — returns the backend (Redis or memory), one shared init
  with negative caching (30 s); `cacheKind()`.
- Backend interface: `blacklistAdd/blacklistHas/incrWithTtl`.
- Redis keys: `vmr:revoked:<token>`, `vmr:rl:<key>`.
- Memory mode warns once after 5 min when `REDIS_URL` is set but unused.
- Note: dual-client debt is INTENTIONAL with a module note (consolidating
  `cache.ts`'s client and `redis-shared`'s is too risky; left untouched).

## `file-digest.ts`

Purpose: ONE derivation of "digest a file on disk" returning digest AND
size from the same pass.

Key exports:

- `FileDigest {sha256, size}`; `streamedFileDigest(filePath): Promise<FileDigest>`
  — async, streamed, one pass; `size` is the sum of hashed chunk lengths
  (no second `stat`); errors reject (an absent digest is an error, never
  `null`); empty file is a real digest.

## `connectors.ts`

Purpose: Task 6 Phase D — SIEM CEF + Jira/ServiceNow connectors behind env
flags (façade over `modules/integration/dispatcher.ts`).

Key exports:

- `siemEndpoint()` — `SIEM_CEF_URL || WAZUH_URL`.
- `deliverSIEM(event, data)` → `SiemResult {stub, delivered, cef?,
  endpoint, error?}` — stub-delivers when unconfigured; never throws.
- `deliverTicket(finding)` → `TicketResult {provider, stub, key?, number?,
  url, real, reason}` — Jira preferred when both configured; BE-047: never
  fabricates a ticket key, `key`/`number` are null when there is no
  upstream ticket.

## `redis-shared.ts`

Purpose: ONE shared lazy Redis client for the backend process.

Key exports:

- `getSharedRedis()` — resolves a READY client or null when
  absent/unreachable; negative-cached 30 s; never throws.
- `getSharedSubscriber()` — dedicated subscriber-mode connection via
  `duplicate()` (a protocol requirement, not a second pool: one command +
  one subscriber connection); never throws.
- `__resetSharedRedisForTests()`.

Note: `cache.ts` keeps its own client (see its module note — verified
working, left untouched).

## `playbooks.ts`

Purpose: Task 6 Phase D — playbooks engine (AWX-executed playbooks live in
`ansible/playbooks/*.yml`; the AWX EXECUTION path is
`remediation/awx.ts triggerAwxJob`, not here).

Key exports:

- `PlaybookDef {file, name, trigger, condition, hasCheckMode,
  hasDryRunVar}`.
- `parsePlaybookYaml(text, file)` — line-parsed; accepts BOTH trigger
  shapes (comment header `# trigger:` for real ansible playbooks and
  `- trigger:` list items for test fixtures); same restricted trigger
  vocabulary.
- `listPlaybooks(dir)` — read-only scan; never throws (unreadable dir logs
  and returns []).
- `findByTrigger(defs, trigger)` (exact, case-sensitive), `dryRunSupported`,
  `assertDryRunGate({dryRun?}, def)` — dryRun tasks ride ONLY
  check_mode-capable playbooks (409-shaped refusal, never a silent full
  run).
