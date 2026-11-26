# Settings — platform settings, trivy/posture mirrors, package staging, fleet reset

**Router:** `backend/src/modules/settings/routes.ts`
**Mount:** `/api/v1/settings`

## Key routes

| Method | Path | What it does | Auth |
| --- | --- | --- | --- |
| GET | / | Settings map + `SETTING_KEYS` (`auto_remediation_enabled`, `auto_verify_remediation`, `scan_frequency_hours`, `default_scan_group`, `max_findings_per_scan`, `package_mirror_retain_server`, `trivy_auto_update_engine`, `trivy_auto_update_db`, `maintenance_windows`, `posture_auto_audit`, `kev_two_approvals`) | any authenticated role |
| PUT | / | Update one setting (SuperAdmin) | SuperAdmin |
| GET | /auto-remediation | Global auto-remediation state + `breaker_config_substitutions` | any authenticated role |
| GET | /trivy | Staged version vs latest (recomputed from the mirror), dbSeed stats, per-platform binaries | any authenticated role |
| POST | /trivy/check | Unified check (no install): `checkTrivyRelease({install:false})` + `syncTrivyDbIfStale()`; audited (`trivy.manual_check`) | SuperAdmin |
| POST | /trivy/install | Start a specific engine install (202; `TRIVY_INSTALL_BUSY` / `TRIVY_NOT_NEWER` / `VALIDATION`) | SuperAdmin |
| GET | /trivy/install/status | Install progress | any authenticated role |
| GET | /posture | Staged vs latest for each mirrored posture tool | any authenticated role |
| POST | /posture/install | Install one tool at one version (202) | SuperAdmin |
| GET | /posture/install/status | Posture install progress | any authenticated role |
| GET | /reset-preview | Live counts WITHOUT deleting (devices, agents, software, findings, tasks, scans) | any authenticated role |
| POST | /reset | Fleet wipe (scope `fleet`, confirm `RESET`) — SuperAdmin + fresh login < 5 min; resumable run (`fleet_reset:fleet:<press>-<rand>`, `system.reset` audit + outbox `fleet-reset-complete`); demo mode deletes in memory only | SuperAdmin |
| POST | /packages/stage | Stage a per-app installer into the packages mirror (`app-<version>.ext`, `packages-meta.json` update; streamed digest) | SuperAdmin |
| GET | /integrations | Integration credential status (provider/field configured + source; secret values never returned) | SuperAdmin |
| PUT | /integrations/:provider | Set or clear provider credentials (vault-backed, audited; empty string restores env fallback) | SuperAdmin |
| POST | /vault/rotate | Rewrap every SecretVault row under the active `VAULT_KEYS` ring; audited (`vault.keys_rewrapped`), or 409 `VAULT_ROTATION_INCOMPLETE` (`vault.rotation_incomplete`) when any row failed or conflicted | SuperAdmin |

## Main flows

- **Toggles:** `PUT /` upserts a `platformSetting` row + `setting.updated` audit in one `withDurableWrite`; GET returns the stored row.
- **Mirror lifecycle:** `worker/trivy-release.ts` and `worker/posture-release.ts` own check/install/status for trivy and posture tools.
- **Fleet reset:** `runFleetReset` deletes tasks → findings → scans → software → agents → devices inside ONE `runInTransaction` with per-stage checkpoints; preserves users/policies/intel/audit/settings/tenants.

## Related files

- `backend/src/worker/trivy-release.ts`, `backend/src/worker/posture-release.ts`, `backend/src/lib/agent-mirror.ts`, `backend/src/lib/file-digest.ts`, `backend/src/lib/db.ts`, `backend/src/modules/remediation/breaker-instance.ts`.
