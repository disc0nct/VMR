# Workers

Every background worker lives in `backend/src/worker/` (non-test `.ts` files; the set is
derived by directory listing, never a hand-maintained list — see `worker-boot-set.ts`).
Two categories:

1. **Self-scheduling** — registers into the worker registry (`worker-registry.ts`) at
   import time and is imported for its side effects by `backend/src/main.ts`
   (`NODE_ENV !== 'test'` gates).
2. **Explicitly started** — imported by another module, not by `main.ts`:
   `worker/lifecycle-feed.ts` (side-effect import from `modules/lifecycle/routes.ts`).

`worker/command-bus.ts` is neither category: it is the local long-poll delivery
helper, owns no timer or subscription, and is explicitly listed in
`NON_REGISTERING_WORKER_MODULES` so the derived-set harnesses import it without
demanding a worker registration.

## Worker registry

`worker-registry.ts` is the one place every worker registers, and the one place
`shutdownWorkers()` drains. Four separable obligations per registration:

| Phase | What it does |
|---|---|
| `stop` | Synchronous, first. Refuses NEW work. |
| `drain` | Awaited, bounded. Lets in-flight work finish. |
| `release` | Synchronous, after drain. Drops cross-process claims. |
| `timers` | Armed via `scheduleWorkerTick`, cleared at the end of the stop phase. |

Drain runs in reverse registration order (import order = dependency order).
`scheduleWorkerTick` returns a `WorkerTimerHandle`; a worker reaching for a raw
`setInterval` is caught by `worker-drain-e2e.test.ts`.

## Worker table

"Job" = what the tick accomplishes. Cadence columns: **first** = delay before the
first tick; **period** = repeat interval.

| Name | File | First | Period | Job |
|---|---|---:|---:|---|
| `slaChecker` | `worker/slaChecker.ts` | 60s | 1h (`SLA_CHECK_INTERVAL_MS` default 3600000) | Find overdue findings (`slaDue < now`, not settled, EOL-exception suppressed); audit + webhook dispatch (`MAX_NOTIFY_PER_PASS = 500`) |
| `ingest-queue` | `worker/ingest-queue.ts` | on start | 2s (`VMR_INGEST_POLL_MS`) | Drain the async inventory ingest queue: scan `backend/data/ingest-queue/*.json`, claim, run `processInventoryJob`; exponential-backoff retries (3 attempts then dead-letter); hourly `gcIngestQueue` (journal rotation >10MB, purge done/dead >7d, orphan lease sweep). Cross-process leases: `worker/ingest-lease.ts` |
| `task-timeouts` | `worker/task-timeouts.ts` | 90s | 60s | Fail dispatched/executing tasks past their action budget; auto-retry ≤ `MAX_AUTO_RETRIES` per device+CVE+action chain within 24h, then park for operator; feeds the circuit breaker. AG-022: defer while an unresolved attempt is on a wire and the device is still in contact (`DEFER_GRACE_MS` = 15min), then fail. Conditional-claim race-safe via `updateMany` on `(id, updatedAt)` |
| `auto-dispatch` | `worker/auto-dispatch.ts` | 45s | 60s | Drive `status:'scheduled'` tasks through `dispatchTaskCore` (`SETTLE_MS` = 30s settle); classify gate refusals (retry vs doomed vs unclassified vs worker-fault, `MAX_WORKER_FAULT_ATTEMPTS` = 5 with backoff ladder, marks via `resultJson` on the row). Also runs the backlog sweep `sweepBacklogAutoRem` (per-tick one page via keyset, `SWEEP_WINDOW` = 25, per-tenant override policies via `overridePoliciesByTenant`, triggers `maybeAutoRemediate`) |
| `scan-scheduler` | `worker/scan-scheduler.ts` | 60s | 5m | Drive per-tenant `scan_freq` policies (daily/weekly cron shapes via `prevCronOccurrence`, keyset walks per policy and per default group). One-in-flight per device via `OperationRun` claims (`WK-010`); `scan_dispatch` claims are bucketed by cadence window (`cadenceBucketStart`). Also the platform-default path (`scan_frequency_hours` setting, default tenant only) |
| `scan-watchdog` | `worker/scan-watchdog.ts` | 120s | 5m | Fail requested/running scans older than `SCAN_BUDGET_MS` (30min); dispatch `scan.failed` webhook. Alert `agent.offline` when heartbeats are silent for `OFFLINE_ALERT_AFTER_MS` (10min), in-memory 6h cooldown per device |
| `abandoned-runs-sweep` | `worker/abandoned-runs-sweep.ts` | 120s | 5m | `abandonExpiredRuns` (flip `OperationRun` rows `running` + expired lease → `abandoned`), with a 15-min grace (`ABANDONED_RUN_GRACE_MS`); audits flipped rows (bounded sample, wall-clock budget, both reported via `abandonedRunsOutcomeLine`) |
| `audit-checkpoint` | `worker/audit-checkpoint.ts` | 60s | 15m (`AUDIT_CHECKPOINT_INTERVAL_MS`; `off` disables) | Plan contiguous UTC windows, summarize/sign/persist `AuditCheckpoint` (bounded 24 windows/pass), default one-hour grace; declines without a provisioned `audit-checkpoint.ed25519.json`, never creates one, and refuses to extend history when the newest checkpoint's key is absent from the ring. `POST /audit/checkpoints/run` is the manual SuperAdmin pass |
| `audit-archive` | `worker/audit-archive.ts` | 60s | 5m (`AUDIT_ARCHIVE_INTERVAL_MS`; `off` disables) | Seal pending checkpoint windows into signed copy-on-write JSONL archives under `AUDIT_ARCHIVE_DIR` (bounded `AUDIT_ARCHIVE_MAX_PER_PASS`, default 4, max 96); declines without the checkpoint keyring or when the archive directory is missing (never auto-created). No audit rows are deleted. `POST /audit/archives/run` is the manual SuperAdmin pass |
| `report-scheduler` | `worker/report-scheduler.ts` | 90s | 5m (`REPORT_SCHEDULER_INTERVAL_MS`; `off` disables) | Send due per-tenant report emails through the `smtp` integration credential, one bounded pass of 20; advances `lastRunAt` on success and on a recorded failure; declines without SMTP instead of marking rows sent |
| `epss-refresh` | `worker/epss-refresh.ts` | 60s | `EPSS_REFRESH_INTERVAL_MS` (default 1d, bounds 1min–30d) | Daily backfill of `Vulnerability.epss`/`epssUpdatedAt` from FIRST.org; bounded batch (`EPSS_REFRESH_BATCH` default 500), recomputes risk on changed scores, upstream-outage stamping via the local score cache |
| `msrc-refresh` | `worker/msrc-refresh.ts` | 90s | 10m | MSRC CVE→KB mapping: queries SUG via `lookupKbsCached` for un-mapped `windows/fixedVersion '*'` risks; per-CVE `MsrcClaim` leases + `msrcMappingKey`-identity `Patch` publication; negative cache (`msrc-none`); `MSRC_DISABLED=1` turns it off |
| `posture-sweep` | `worker/posture-sweep.ts` | 90s | 24h | Stuck-dispatch sweep (`sweepPostureStuck`: re-arm `dispatched` older than 24h, fail at 5 unanswered attempts, expire stale requests) + 90-day retention of `PostureAudit` (never the latest per device or referenced by `PostureRemediation.verifiedAuditId`) |
| `offline-bundle-gc` | `worker/offline-bundle-gc.ts` | 90s | 24h | TTL-GC (`OFFLINE_BUNDLE_TTL_DAYS` = 7) of expired bundles in `backend/data/offline-pkg/`; never deletes bundles referenced by non-terminal `offline_pkg_install` tasks (keyset paged read), atomic rename-then-unlink tombstoning (`.tombstones/`), pre-removal reference re-read |
| `ai-thread-retention` | `worker/ai-thread-retention.ts` | startup | 1h | Reap expired assistant reservations, then delete AI threads older than 30 days; counts only in logs |
| `lifecycle-feed` | `worker/lifecycle-feed.ts` | 60s | 7d | Fetch endoflife.date per product (v1/v0 shapes, debian `support` mapping), upsert `LifecycleRelease` rows, vendor-pin protection (`source !== 'endoflife.date'` never overwritten), durable per-product status in `PlatformSetting` + cross-replica `OperationRun` lease |
| `trivy-release` | `worker/trivy-release.ts` | 60s | 12h (`startTrivyReleaseWatcher`) | Polls `api.github.com/repos/aquasecurity/trivy/releases/latest`; sets `trivy_update_available` + `trivy.update_available` audit/webhook; downloads and mirrors the engine + vuln-DB (`trivyDir()` via `lib/agent-mirror.ts`). Every child process gated by `runChecked` (exit-0 only), same-volume staging, atomic publish |

## Explicitly started workers (not side-effect imports)

- `worker/trivy-release.ts` — `startTrivyReleaseWatcher()`, called from `main.ts:58`
  (gated `NODE_ENV !== 'test'`).
- `worker/lifecycle-feed.ts` — side-effect import from `modules/lifecycle/routes.ts:20`.

## Notes

- Every self-scheduling worker is `NODE_ENV=test`-gated: vitest boots workers explicitly
  via `startXxx()`/`sweepX()` instead of timers.
- `worker-drain-e2e.test.ts` boots the full worker set and requires zero timers to fire
  after `shutdownWorkers()`; `main-shutdown-contract.test.ts` covers `main.ts`'s shutdown.
- All workers tolerate DB-outage per their `isDbAvailable()` gates and never report a
  zero triple as "ran" — see each worker's outcome shape.
