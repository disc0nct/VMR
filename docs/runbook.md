# Runbook — Exploitation & RBAC (On-Prem)

> Palette figée: `slate0 #020617 / stone #E7E5E4 / amber #F59E0B / vermilion #DC2626 / teal #14B8A6`, fonts `Space Grotesk + Inter + JetBrains Mono`. Rôles figés: `SuperAdmin / TenantAdmin / Analyst / Operator / Auditor / Viewer`.

## 1. Rôles & Permissions (least privilege)

| Rôle | Lecture | Trier/triage (`POST /findings/:id/triage`) | Approuver (`/:id/approve`) | Dispatched/schedule/result/verify/rollback | Users/policies | Audit/reports |
|---|---|---|---|---|---|---|
| **SuperAdmin** | ✅ | ✅ | ✅ | ✅ | ✅ (full) | ✅ |
| **TenantAdmin** | ✅ | ✅ | ✅ | ✅ | ✅ (tenant) | ✅ |
| **Analyst** | ✅ | ✅ triaged (403 si dismiss) | — | — | — | ✅ |
| **Operator** | ✅ | ✅ dismiss (`dismissedReason` ≥5) | ✅ | ✅ | — | ✅ |
| **Auditor** | ✅ | — | — | — | — | ✅ (read-only, `chainValid`) |
| **Viewer** | ✅ | — | — | — | — | ✅ (dashboards only) |

- `Auditor`/`Viewer` = read-only: `app.use` `WRITE_ROLES = ['SuperAdmin','TenantAdmin','Analyst','Operator']` + `requireRole` sur `users`/`policies`/`remediations` writes. Les `GET` requièrent un JWT sauf si `VMR_PUBLIC_READ=true` exactement (opt-in développement) ; `Auditor`/`Viewer` restent read-only.
- `Analyst` peut `triaged` mais pas `dismissed` (Operator+). Testé dans `vuln/routes.test.ts`.
- `mTLS` : `main.ts` vérifie `X-VMR-Cert-Fingerprint` vs `Device.certFingerprint` si présent (fail-closed only if exists), agent `verifyPin` (`sha256(leaf.Raw) === pin`).
- **Rate-limit:** `rateLimit.ts` 100/user + 1000/ip ( §7 spec, `RateLimiterMemory` ou Redis si `REDIS_URL`). Le budget par utilisateur est relevable par `VMR_USER_RATE_LIMIT_PER_MIN` (défaut 100, valeurs invalides ignorées) — réservé aux piles de test (le job e2e Playwright le monte à 10000) ; ne l'augmentez pas en production pour masquer une boucle cliente.

## 2. Flux nominal (gated remediation)

```
Host enrollment (15m OTK) → agent heartbeat 60s + long-poll ?wait=25000
 → inventory (software + trivy + osquery) → correlation data-driven (aliases + isVersionLess)
 → Finding (risk = cvss*4 + KEV20 + exploit*0.3 + crit*3 + exposure*0.2, slaDue 1/7/14/30/60d)
 → Remediation pending_approval → approve (KEV≥90 → 2 approvals) → scheduled/dispatch (precheck 500MB)
 → executing → success/failed (postHash) → verify (version-compare) → verified_fixed
 → evidence diff (preHash/postHash/changed/verified, S3 + local) → audit hash-chain
 → rollback si besoin (wusa /uninstall | yum history undo | snap revert)
```

- **Maintenance windows:** `policy(type=maintenance_window, cron, timezone, durationHours, blackouts: ["YYYY-MM-DD"])` via `window.ts:isInWindow()` (Intl, spanning midnight, blackout prioritaire). `findWindowForDevice(group, policies)` → `allowed / nextWindow / reason:blackout|outside_window`. `schedule` avec `windowId=immediate + force:true` bypass en lab, sinon `423 outside_window`.
- **Idempotency:** `Idempotency-Key` header → `IdempotencyKey` table (24h, 409 duplicate).
- **AWX vs agent:** si `policy.configJson.orchestrator==="awx"` ou `process.env.AWX_URL` → `triggerAwxJob(playbook, limit, extraVars)` else `pushCommands` via `realtime.ts` long-poll (~1ms).

## 3. Opérations quotidiennes

### 3.1 Login / MFA / Logout
```bash
curl -X POST http://localhost:3001/api/v1/auth/login -H "Content-Type: application/json" \
  -d '{"email":"admin@vmr.local","password":"Admin123!"}'
# mfaRequired → totpCode
curl -X POST http://localhost:3001/api/v1/auth/mfa/setup -H "Authorization: Bearer $TOKEN"
# Reenrolling an already-enabled account also requires the password or a current TOTP:
# -d '{"password":"..."}' or -d '{"totpCode":"123456"}'
# The active factor stays unchanged until /mfa/enable confirms the pending seed.
# logout (revoke 8h)
curl -X POST http://localhost:3001/api/v1/auth/logout -H "Authorization: Bearer $TOKEN"
```
- Brute-force: `loginLimiter` 5/5min/IP+email → `429`.
- Token blacklist: Redis `blacklistAdd` 8h + in-memory `revokedMemory`.

### 3.2 Findings — file globale
- `GET /findings?kev=true&risk_min=90&deviceId=&group=&status=&q=CVE-...&includeDismissed=false`
- Tri `is_kev DESC, risk DESC, sla_due ASC` (KEV-first).
- `POST /findings/:id/triage {status,dismissedReason}` (Analyst+ / Operator+ pour dismissed, reason ≥5).
- `GET /findings` filtre `exclusion` (`Policy type=exclusion cves:[]`) + `status dismissed` exclu sauf `includeDismissed=true`.
- UI: `/findings` (KEV toggle, risk slider, group dropdown, search CVE, status tabs All/Open/Dismissed/Verified, SLA countdown, triage modal).

### 3.3 Remédiation
```bash
# créer
curl -X POST http://localhost:3001/api/v1/remediations -H "Authorization: Bearer $TOKEN" \
  -H "Idempotency-Key: $(uuid)" -d '{"deviceId":"dev_abc","findingId":"f_abc","action":"pkg_update","params":{"pkg":"openssl","targetVersion":"3.0.14"}}'
# approuver (KEV 2 approvals: 1st alice → pending_approval, 2nd bob → scheduled)
curl -X POST http://localhost:3001/api/v1/remediations/$ID/approve -H "Authorization: Bearer $ALICE" -H "X-Actor-Id: alice" -d '{}'
curl -X POST http://localhost:3001/api/v1/remediations/$ID/approve -H "Authorization: Bearer $BOB" -H "X-Actor-Id: bob" -d '{}'
# scheduler (precheck)
curl -X POST http://localhost:3001/api/v1/remediations/$ID/schedule -H "Authorization: Bearer $TOKEN" -d '{"windowId":"immediate","force":true}'
# T08 échec: freeDiskMb=10 → 423
curl -X POST .../schedule -d '{"windowId":"immediate","force":true,"freeDiskMb":10}'
# result (agent/AWX callback)
curl -X POST http://localhost:3001/api/v1/remediations/$ID/result -H "Authorization: Bearer $TOKEN" \
  -d '{"exitCode":0,"stdout":"upgraded","preHash":"sha256:...","postHash":"sha256:...","attestationSig":"ed25519:..."}'
# verify
curl -X POST http://localhost:3001/api/v1/remediations/$ID/verify -H "Authorization: Bearer $TOKEN"
# rollback (après success)
curl -X POST http://localhost:3001/api/v1/remediations/$ID/rollback -H "Authorization: Bearer $TOKEN" -d '{"reason":"operator rollback"}'
```
- États: `pending_approval → scheduled → dispatched → executing → success/failed → verified/rolled_back`. Transitions validées dans `routes.test.ts`.
- Signature: `payloadHash = SHA-256(canonical CommandEnvelopeV1 bytes)`, puis Ed25519 `ed25519:<base64url>` sur ces mêmes bytes. L'enveloppe lie task/device/tenant/action, nonce, issuedAt/expiresAt, params, dryRun et artifacts ; l'agent vérifie via `serverPublicKeyB64()` (fail-closed).
- `dryRun`: `dryRun=true` → playbook `check_mode` (jamais muté, `changed_when`).

### 3.4 Scans & Vérification
```bash
curl -X POST http://localhost:3001/api/v1/scans/trigger -H "Authorization: Bearer $TOKEN" -d '{"deviceId":"dev_abc","full":true}'
# agent: heartbeat → run_scan → collectInventory → doInventory (POST /devices/:id/inventory) → scan completed
curl http://localhost:3001/api/v1/scans?deviceId=dev_abc
curl http://localhost:3001/api/v1/reports/evidence/$DEVICE/$FINDING/diff
curl http://localhost:3001/api/v1/reports/evidence/bundle.zip?findingId=$F --output bundle.zip
# vérif hash
sha256sum bundle.zip; curl -I http://localhost:3001/api/v1/reports/evidence/bundle.zip | grep X-Bundle-SHA256
```

### 3.5 Audit & Conformité
```bash
curl http://localhost:3001/api/v1/audit -H "Authorization: Bearer $TOKEN" | jq .chainValid
# doit être true (recompute sha256(prevHash || event))
curl http://localhost:3001/api/v1/reports/summary | jq .remediation
curl http://localhost:3001/api/v1/reports/compliance?period=30d
curl http://localhost:3001/api/v1/reports/compliance/pdf -H "Authorization: Bearer $TOKEN" | jq .hash
```
- Chaque mutation `appendAudit({action,targetType,targetId,beforeJson,afterJson})` → `hashChain = sha256(JSON({id,tenantId,actorId,action,targetType,targetId,beforeJson,afterJson,createdAt,prevHash}))`.
- KPIs §10: conformité %, critiques ouvertes/corrigées, taux auto, succès playbooks, MTTR (mean `verifiedAt - discovered`), non conformes, répartition OS/criticité, réapparition rescan, temps détection→correction, taux validation post.

### 3.6 Politiques & Fenêtres
```bash
curl http://localhost:3001/api/v1/policies
curl -X POST http://localhost:3001/api/v1/policies -H "Authorization: Bearer $TOKEN" \
  -d '{"type":"maintenance_window","name":"Prod Sat 02:00","configJson":{"group":"servers","cron":"0 2 * * 6","timezone":"UTC","durationHours":4,"blackouts":["2026-08-15"]},"enabled":true}'
curl -X POST http://localhost:3001/api/v1/policies -d '{"type":"auto_remediate","name":"Auto patch","configJson":{"riskThreshold":90,"allowActions":["pkg_update"],"requireApproval":true,"kevRequiresTwoApprovals":true}}'
curl -X POST http://localhost:3001/api/v1/policies -d '{"type":"exclusion","name":"FP","configJson":{"cves":["CVE-2024-21412"],"reason":"compensating control"}}'
# AWX trigger binding
curl -X POST http://localhost:3001/api/v1/policies/$ID/trigger -d '{"playbook":"linux_patch.yml","limit":"ubuntu-vuln","extraVars":{"pkg":"openssl"}}'
curl http://localhost:3001/api/v1/policies/orchestrator/status
```

### 3.7 Intégrations
- `GET /api/v1/integrations` (summary `{providers, endpoints[]}`) + `GET /api/v1/integrations/:provider/test` (Greenbone, Wazuh, OCS, GLPI, Grafana, Tactical RMM) — `Test connection` button dans `/integrations`.
- `dispatcher.ts` supporte `format=CEF` (`CEF:0|VMR|Remediation|1.0|...|cs1=CVE`) pour SIEM.
- GLPI: `GLPI_URL+APP_TOKEN+USER_TOKEN` → `POST /apirest.php/Ticket`, sinon stub.

### 3.8 Field notes — Windows fleet (heartbeat-only health, offline Win7, choco)
- **Heartbeat-only health:** Online/Offline derives from the agent heartbeat (`Agent.lastHeartbeat`, 90s window + 15s sweeper), never ICMP. Win10 may show ICMP False while the agent reports True — trust the agent; ICMP is host-firewall noise. Stale inventory (`heartbeatAgeSeconds > 120` or `lastSeen > 5 min`) shows "Inventory stale — rescan" in the UI; trigger `POST /scans/trigger` and wait one heartbeat (~60s).
- **Apotrope floor:** posture audits require Windows 10 21H2+. Older builds (Win7 / early Win10) return an explicit skip instead of a score — the device page shows the skip message; do not retry it as a failure.
- **Win7 offline / USB sneakernet:** Win7 hosts run PS2 with BITS transfer blocked and downloads (certutil/Invoke-WebRequest) failing. Posture (Apotrope), trivy DB refresh, and MSU fetch cannot run on-host: mirror trivy DB, `agent/dist/msu/` + `msu-catalog.json`, and evidence via USB, then dispatch from the server cache.
- **Choco version discovery:** run `choco search <pkg> --all-versions` before pinning `targetVersion` — the newest upstream version may not exist in the mirror (e.g. nano 2.9.3 missing, 2.4.1 exists). Pin only versions present in the mirror.

## 4. Incidents & Rollback

- **Échec precheck:** `423` + `checks:{disk:{ok:false, need:500, have:10}}` + `audit precheck.failed`. Vérifier `GET /audit?targetType=remediation`.
- **Rollback:** `POST /:id/rollback` exige `rollbackJson.preState` sinon `422`. Crée nouvelle tâche inverse (`apt install pkg=oldVersion || yum history undo || snap revert || wusa /uninstall /kb:XXXX /quiet /norestart`) + `pushCommands`. Agent `main.go:handleRollback` exécute réel.
- **Evidence:** `pre.json/post.json/diff.json` toujours écrits même si S3 indisponible (probe 1500ms, fallback local).

## 5. Sécurité — Vault, HSTS/CSP, mTLS

- **Vault:** new `SecretVault` rows are v2 AES-256-GCM envelopes with a fresh DEK per secret and a `VAULT_KEYS`/`VAULT_ACTIVE_KEY_ID` ring; legacy `iv:cipher:tag` rows remain readable under kid 1. `VAULT_MASTER_KEY` is the no-ring legacy source and remains required by the backend production preflight. Production rejects placeholders and repeated-byte ring keys.
- **Vault outages:** a valid cache hit may serve for 5 min. On a cache miss, configured DB unavailability/read error/missing model or an unopenable persisted row fails closed; only a missing row may use env fallback. Durable set/delete/rewrap also refuse on configured DB outage/missing model. With DB + Redis configured, cache `GET`/`SETEX`/`DEL`/`SCAN` failures fail closed. The per-key lock is process-local; cross-process races remain.
- **Vault rotation:** back up `SecretVault`; put the current legacy key bytes in ring kid `1`, add a random `openssl rand -hex 32` kid, select it, restart, then call the authenticated SuperAdmin route `POST /api/v1/settings/vault/rotate` (it records `vault.keys_rewrapped`). Require zero `conflicts`/`failed` and `rewrapped + alreadyActive == scanned` before retiring kid `1`; a run with any failed or conflicting row answers 409 `VAULT_ROTATION_INCOMPLETE` and audits `vault.rotation_incomplete`, and must not be treated as safe to retire the old key. A post-commit `SETEX` failure reports failure although the new row is durable and the cache is cold.
- **Integration credentials:** `GET /api/v1/settings/integrations` reports configured fields and their source (vault/environment) without returning secret plaintext. `PUT /api/v1/settings/integrations/:provider` stores provider credentials in `SecretVault` under `integration:<provider>:<field>` with an `integration.credential_set` audit in the same transaction; an empty string clears the vault row and restores the environment fallback. Adapters read the vault first, so a rotated credential takes effect without an environment edit or restart.
- **Application secret rotation:** rotate provider tokens through the settings route above. Vault KEK rotation follows the ring/rewrap procedure.
- **Audit checkpoints (F-10):** provision the dedicated signing ring once with `npm --prefix backend run checkpoint-keyring` (honours `VMR_CA_DIR`, refuses to overwrite). `worker/audit-checkpoint.ts` signs contiguous windows every 15 min; `GET /api/v1/audit/checkpoints` lists them, `GET /api/v1/audit/checkpoints/verify` checks signature/continuity/count/tail, and SuperAdmin `POST /api/v1/audit/checkpoints/run?graceMs=0` forces a bounded pass. Sealed-prefix **content** is still not re-hashed (`sealedPrefixContentVerified:false`); `GET /api/v1/audit/verify` remains the authoritative full-chain content verdict. A ring that no longer holds the newest checkpoint's key makes the worker decline (`keyring-mismatch`) rather than extend an unverifiable history; restore the ring that signed those rows.
- **Audit archives (copy-on-write):** create `AUDIT_ARCHIVE_DIR` (default `<backend>/var/audit-archives`) before enabling the worker; a missing directory is a decline, never auto-created. `worker/audit-archive.ts` seals pending checkpoint windows every 5 min (`AUDIT_ARCHIVE_INTERVAL_MS`, `off` disables; `AUDIT_ARCHIVE_MAX_PER_PASS` default 4, max 96). `GET /api/v1/audit/archives` lists them, `GET /api/v1/audit/archives/<seq>/download?artifact=archive|manifest` returns the exact signed bytes, `GET /api/v1/audit/archives/<seq>/anchor` returns the verified signed anchor, and SuperAdmin `POST /api/v1/audit/archives/run` forces a bounded pass. Use `GET /api/v1/audit/verify?mode=incremental` to verify the archived prefix plus the unsealed tail; it answers `fallback: FULL_CHAIN_VERIFICATION_REQUIRED` (never a false success) when an archive is missing or invalid. **No audit rows are deleted and database retention is unchanged.** External WORM/object-lock retention and printed-hash comparison are operator responsibilities; a local archive success does not prove either.
- **Ticketing sync (F-07):** set `TICKETING_WEBHOOK_SECRET` and point the provider webhook at `POST /api/v1/integrations/ticketing/webhook/{jira|servicenow}` with `X-VMR-Signature: sha256=<hex HMAC of the exact raw body>`. Create/link with `POST /integrations/ticketing/:provider/tickets`, comment/close with `/ticketing/tickets/:id/{comment,close}`. Jira close needs `JIRA_CLOSE_TRANSITION_ID`; ServiceNow uses `SNOW_CLOSE_STATE` (default 7). Inbound state updates the link only — the findings API remains the lifecycle authority.
- **Scheduled reports (F-16):** configure the `smtp` integration (host, port, secure, user, pass, from) through Settings → Integrations or the documented environment fallbacks. Set a tenant schedule with `PUT /api/v1/reports/schedule` (daily/weekly, UTC hour, recipients, period); `GET` returns `nextRunAt`. `POST /schedule/test` is the relay check (409 when unconfigured) and `POST /schedule/run` sends the stored report now. The worker records `delivered` only after the relay's DATA 2xx; a failure is retried at the next cadence, not every tick.
- **HSTS/CSP:** `helmet({hsts:{maxAge:63072000,includeSubDomains:true,preload:true}, contentSecurityPolicy:{defaultSrc:["'self'"], styleSrc:["'self'"], fontSrc:["'self'"], scriptSrc:["'self'"], frameAncestors:["'none'"], objectSrc:["'none'"]}})` — polices auto-hébergées, aucun CDN externe.
- **mTLS:** `httpClient` sans `InsecureSkipVerify`, `RootCAs` depuis `ca.crt`, `VerifyPeerCertificate` pin `hex(sha256(leaf.Raw)) === caPin`; serveur vérifie `X-VMR-Cert-Fingerprint` vs `Device.certFingerprint`.
- **Application secret rotation:** provider credentials are vault-backed through `PUT /api/v1/settings/integrations/:provider`; empty values restore the environment fallback. Vault KEK rotation uses `POST /api/v1/settings/vault/rotate` (SuperAdmin, audited).

### 5.1 Backend TLS (opt-in via setup `--tls`)

- Provision: `sudo bash setup-onprem.sh --tls` (or `VMR_TLS=1`, CN via `VMR_TLS_CN`, default `vmr.local`) writes `./tls/vmr.crt` + `./tls/vmr.key` (key `0600`), reuses them while `openssl x509 -checkend 0` passes, backs up replaced keys to `tls/*.bak.<timestamp>`; compose mounts `./tls:/tls:ro` into the backend and passes `TLS_CERT_PATH`/`TLS_KEY_PATH` (same port `3001` serves HTTPS instead of HTTP).
- BYO cert: replace the two files with your CA-signed pair (or set `TLS_CERT_PATH`/`TLS_KEY_PATH` to your paths — operator values win), then `docker compose up -d --build backend`.
- Migration: rebuild the frontend with `NEXT_PUBLIC_API_URL=https://<host>:3001/api/v1`; fresh agent installs must use `serverUrl=https://<host>:3001`. Existing `http` agents keep working only while HTTP is retained — once the backend is TLS-only, re-enroll them against the `https` URL.
- Verify: `curl -k https://<host>:3001/api/v1/health`; `openssl s_client -connect <host>:3001 -servername <host> </dev/null | openssl x509 -noout -subject -dates`.

### 5.2 Supply-chain advisory response

1. Download the failed `supply-chain` workflow artifacts. Start with
   `npm-audit.json`, `govulncheck.txt`, `trivy-fs.json`, or the per-image Trivy
   JSON; the summary files are indexes, not replacements for the full evidence.
2. Triage CRITICAL first, then HIGH. Check whether the finding is in a production
   dependency, a development-only tool, an OS package, or a language package.
   Do not treat a development-only or non-OS finding as covered by a different
   gate.
3. Apply only compatible non-major dependency updates. Do not jump Zod to v4 or
   Multer to v2 as part of routine advisory remediation, and do not hide a
   residual finding by raising `--audit-level` or narrowing the report.
4. Re-run `npm run audit:security`, `npm run audit:go`, `npm run sbom`, and
   `npm run scan:fs`. After a Dockerfile/base-image change, rebuild both images
   and run `npm run scan:images`; a source scan cannot prove the new image is
   clean.
5. Record remaining HIGH/MODERATE/LOW or unfixed CRITICAL findings with their
   package, advisory, affected scope, compensating control and next review date.
   The CI artifact and `docs/security.md` must continue to show them.

`npm run scan:images` is intentionally loud when Docker or the two image
references are missing. Build `vmr-backend:scan` and `vmr-frontend:scan`, or set
`VMR_BACKEND_IMAGE`/`VMR_FRONTEND_IMAGE`, before treating the image gate as run.

## 6. Monitoring & Backup

- **Health:** `GET /health` (cacheKind) + `GET /api/v1/health`.
- **Status console/API:** `/status` and `GET /api/v1/status` require an Analyst, Operator, TenantAdmin or SuperAdmin session. The payload reports service/database state, registered-worker freshness and lag, ingest/command queue depth, oldest lease age, last scan, scan/dispatch p50/p95, ingest failures, metrics state and the two known `unownedTimers`. A missing worker tick is `never`, not healthy; stale/error/empty states are explicit and refresh is manual.
- **Prometheus:** set a non-empty `METRICS_TOKEN` in the backend process environment, then scrape with `curl -H "Authorization: Bearer $METRICS_TOKEN" https://<host>:3001/metrics`. With the variable unset the endpoint fails closed with `503 METRICS_DISABLED`; a missing/wrong bearer is `401`. Query-string credentials are never accepted. The endpoint uses `text/plain; version=0.0.4`, contains process/worker/queue/scan/dispatch metrics only, and must not be exposed through a proxy that logs Authorization headers.
- **Metric bounds and lifetime:** counters, gauges and histogram buckets are process-local and reset on restart. Labels are declared allow-lists with a per-metric series cap; device/task/tenant ids, payloads, owners, hosts, errors and secrets are never labels. Status reads at most 200 terminal scans, remembers at most 512 scan ids to avoid double-counting a scrape, and inspects at most 1,000 lease files (`leasesTruncated` reports the cap). Histogram percentiles are bucket-interpolated estimates, not exact per-request timings. Dispatch latency is recorded after the signed command-store claim commits; scan duration comes from persisted `startedAt`/`finishedAt` lifecycle rows.
- **Logs:** `pino` + `pino-http` + `morgan combined`.
- **Backup (Windows):** `powershell -File .\backend\scripts\backup-windows.ps1` (stops servers, zips `prisma/dev.db` + `data/pki/` + `data/evidence/` + `backend/.env` + `frontend/.env` to `backend/backups/`, keeps exactly 7 COMPLETE timestamp groups, `-WhatIf` prints a non-writing plan and works while the stack is running). `manifest.json` pins every archived file by sha256 + byte length; `run-windows.ps1` uses the same routine for its pre-migration copy (`-PreMigration`) and `-PruneDir <dir>` prunes without taking a new backup.
- **Restore (Windows):** `.\backend\scripts\restore-windows.ps1 -BackupZip backend\backups\vmr-backup-<ts>.zip -DryRun` (preview, changes nothing) then `-Force` (refuses if ports 3000/3001 are busy). The restore is fail-closed and atomic: it refuses unsafe/unknown paths, an incomplete snapshot, and any file that does not match its manifest pin; it runs the audit-chain gate (`npx tsx scripts/chain-check.ts`) on the STAGED database before touching live data; then it swaps live files with an automatic rollback. A backup taken before 2026-09-26 has no per-file pins and is refused — take a fresh backup. Afterwards `npx prisma generate --schema=prisma/schema.sqlite.prisma`, `npx prisma migrate deploy --schema=prisma/schema.sqlite.prisma` (seed skipped), then `npx tsx scripts/chain-check.ts` (must exit 0; `run-windows.ps1` refuses to start on a nonzero result).

## 7. Support & Validation

- **Validation:** `python scripts/office/validate.py docs/rapport-pfe/*.docx` (XSD si docx) + `npx vitest run backend/tests/e2e/t01-t10.e2e.test.ts` (10/10) + `pandoc` pdf.
- **Bureautique:** `npm run build` doit compiler (16 routes + proxy intact).

## 8. Round-3 hardening - operational deltas (2026-09-14)

- **Rebuild workflow:** always `powershell -File scripts\rebuild.ps1 [-Backend] [-Frontend]` - builds first, restarts only on success, kills stale watchers, health-checks both URLs. Never hand-roll tsc+kill sequences.
- **Maintenance windows are now ENFORCED.** An `immediate` schedule without `force:true` is gated by the group's `maintenance_window` policy: outside-window or blackout day -> `423 WINDOW_BLOCKED` (+ `reason`, `nextWindow`); cap `maxAutoTasks` -> `429 BLAST_RADIUS`. Platform toggle: Settings > Maintenance windows (setting key `maintenance_windows`, default ON). `force:true` = deliberate break-glass (audited via remediation.dispatched windowId).
- **Precheck honesty:** `precheck.source` in schedule responses/audit = `agent-reported` (real disk free via heartbeat `disk.freeMb`, fresh <30min) | `injected` (test/lab override via body/params) | `unverified-default` (old agent - optimistic 2048MB). Upgrade agents to see real numbers.
- **Scan lifecycle is auditable:** audit actions `scan.requested`, `scan.delivered`, `scan.completed`, `scan.failed`; `startedAt` no longer rewritten at delivery. Watchdog worker (`src/worker/scan-watchdog.ts`, every 5min): stuck scans >30min -> failed+audited+webhook `scan.failed`; host silent >10min -> webhook `agent.offline` (6h cooldown per device).
- **Per-host package mutex:** second package-class task (pkg/pip/npm/software_remove/patch_install/wua_update) while one is in flight -> `409 PACKAGE_OP_BUSY` (apt/wusa cannot run concurrently). `ignoreMutex:true` overrides.
- **Param contracts normalized at create:** numeric `port` stringified; `pkg`<->`name` aliased on package actions; firewall accepts custom `name` (sanitized), echoes resolved rule name, `block` accepts string "true"/"false"; rollback DELETES the rule (inverse tasks for firewall_rule and service_disable added - previously re-applied).
- **True rollback:** registry_set captures oldValue/oldMissing at execution -> rollback restores the prior value (or deletes the created value); service_disable rollback re-enables + starts (note: some protected services, e.g. lfsvc, refuse start-type restore - agent reports it honestly as failed).
- **Verify staleness guard:** manual Verify against scan-based evidence (version-compare/software-removed/package-absence) BEFORE any completed rescan lands no longer flips a success task to failed; response carries `stale:true` and auto-verify confirms when fresh inventory arrives. Live-state methods (agent-version, kbPresent) still decide immediately.
- **Cross-tenant hardening:** device console routes (detail GET/PUT/DELETE, posture GET/audit-request/remediations, remediations create, scans trigger) are tenant-scoped - foreign-tenant ids answer 404 (regression tests in `tenant-window-enforcement.test.ts`).
- **Signed intel bundles:** set `INTEL_PUBLIC_KEY` (base64url raw ed25519 pubkey) to enforce; tampered/unsigned -> 401. `VMR_ALLOW_UNSIGNED_BUNDLES=1` only for air-gapped dev imports.
- **Webhook delivery is verifiable live:** POST /integrations/webhooks {url,event,secret} + /:id/test?format=CEF; outbound carries `X-VMR-Signature: sha256=HMAC(WEBHOOK_SECRET or per-hook secret, rawBody)`.
- **Mirror apps (Windows):** stage MSI: `scripts\sync-packages.ps1 -App <id> -Version <ver> -Url <msi>` (or POST /settings/packages/stage). `pkg_update {pkg:<id>}` gets msiUrl+msiSha256 stamped -> agent msiexec from the server (no winget/choco). `software_remove` falls back to Add/Remove-Programs registry -> `msiexec /x {ProductCode}` - works for MSI-installed apps managers cannot see. NOTE: installing an OLDER msi over a newer version is a silent MSI no-op (exit 0, version unchanged) - intended semantics: targetVersion = minimum fixed version.
- **Liveness tuning:** `VMR_LIVENESS_MS` env (floor 45s, default 90s) - raise on fleets with fast reboot churn or where operators need offline flapping visible; reboot-pending now surfaced as a device-list chip (`pendingReboot.flag`).

## 9. Round-4 production readiness - operational deltas (2026-09-15)

- **Package column is guaranteed:** every finding resolves a package identity via the canonical
  chain `software.name > pkg > package > OS label (Windows 10 1507 (10240)) > EOL label >
  priorEvidence > scan target` (`lib/finding-package.ts`, mirrored in the frontend). Existing blanks
  were repaired by `npx tsx scripts/backfill-finding-package.ts` (idempotent - run it after
  importing catalogs from any older DB). A blank cell is now a bug: report it.
- **Auto-remediation is end-to-end.** Enabling Settings > Auto-remediation now means: backlog sweep
  queues tasks for already-open findings within ~1 min (retroactive), new discoveries queue at
  ingest, and the `auto-dispatch` worker delivers scheduled tasks through the real gate stack
  (window/blackout/freeze/blast-radius/mutex/precheck). Window-blocked work WAITS (audited
  `remediation.auto_dispatch_wait` once); doomed hosts (no manager / KB not catalogued) FAIL the
  task honestly instead of queue-piling. `requireApproval:false` also promotes findings to
  `remediation_approved` automatically.
- **Finding lifecycle is visible:** statuses now include `remediation_approved` (approved/queued),
  `in_progress` (dispatched or undo running), `failed` (execution failed / verify inconclusive /
  parked), plus operator-closed `dismissed`, `false_positive` (Analyst+ w/ optional reason) and
  `risk_accepted` (Operator+ w/ mandatory justification). All three operator-closed states are
  hidden by default, exempt from SLA/report math, and NEVER reopened by rescans (FP stays FP).
  Rollback reopens the finding (verified_fixed -> in_progress while the inverse runs).
- **Verification honesty:** inconclusive auto-verify parks as `verify_failed` (distinct from
  `failed`; retryable). A completed scan whose inventory no longer shows a CVE auto-closes the
  finding (`scanner-absent`); targets that cannot verify (versioned kernel headers, stale catalog
  pins) park for operators instead of lying. Rescan-on-success happens even with auto-verify OFF
  (the toggle only gates the automatic flip).
- **Managers route correctly:** pip/npm evidence auto-creates `pip_update`/`npm_update` (apt cannot
  upgrade a pip package); multi-fix targets ("5.2.16, 6.0.7") reduce to the first fix.
- **Bulk remediation:** findings-page multi-select > Remediate (or `POST /remediations/bulk-create
  {findingIds}`) - per-ecosystem actions, OS-level rows refused with a reason, deduped, audited.
- **Scheduling is real:** `scan_freq` policies (cron+group+criticality) request scans via
  `worker/scan-scheduler.ts`; Settings > Scanning "Server-side scan scheduler" (keys
  `scan_frequency_hours` + `default_scan_group`) covers devices no policy matches. '*' in
  minute/hour normalizes to daily-at-00:00 (never every-minute).
- **Governance switch:** Settings > KEV two-approvals now persists `kev_two_approvals` and
  overrides the policy's `kevRequiresTwoApprovals` in the approve route (row absent = policy wins).
- **Editing rule (repo-wide):** backend/frontend sources are UTF-8 - never rewrite them with
  PowerShell Get-Content/Set-Content (BOM + mojibake; one such incident was caught and reverted
  2026-09-15). Use the edit tool or byte-safe .NET calls.
- **After any src change:** `scripts\rebuild.ps1` before testing (stale `node dist/main.js` serves
  old code). New workers: auto-dispatch (60s), scan-scheduler (5min), scan-watchdog (5min).

## 10. Round-5 hardening deltas (2026-09-15)

- **Version semantics are tool-faithful now:** dpkg verrevcmp parity verified against live
  `dpkg --compare-versions` (epochs `:`/`!`, tildes, digit-vs-letter runs, `-0` revs, case), PEP440
  for pip vendors, semver-lite for npm. Multi-fix `fixedVersion` ("1.26.19, 2.2.2") resolves per
  same-major branch; `>0.7.0` operator junk in catalog data is normalized. If a version verdict
  looks wrong, check the vendor -> dialect routing first (`lib/version.ts`).
- **Windows servicing is real:** agents report `build.UBR` (registry UBR); `10.0.x.0` means
  revision-UNKNOWN (legacy agent), not RTM. After updating agents, windows-os findings can resolve
  at the actual cumulative-update level.
- **One risk formula:** `lib/finding-risk.ts findingRiskFor()` - all writers use it;
  `scripts/round5-reconcile.ts` heals historical drift (idempotent, safe to rerun after imports).
  EPSS refresh now recomputes affected findings and selects frozen-EPSS rows (epssUpdatedAt NULL).
- **No zombie promotions:** verify-fail, timeout-park and boot reconciliation demote orphaned
  `in_progress`/`remediation_approved` findings to `failed` (reopenable). If a finding ever shows
  in_progress with no live task, the worker heals it within 15 min - report it anyway.
- **Operator decisions stick:** REJECTED auto tasks are never recreated by the backlog sweep
  (permanent); false-positive/risk-accepted statuses are hidden by default, survive rescans, and
  the triage modal offers one-click application to all same-package siblings (`POST
  /findings/bulk {ids, action:'false_positive'|'risk_accepted', reason}`).
- **Lockfile findings are not host work:** auto-remediation only patches packages present in the
  device's software inventory (audited `not-a-host-package`); trivy scanner-self findings
  (trivy/osquery/apotrope binaries) are filtered agent-side - patch those via the mirror's
  auto-update toggles, never host pkg_update.
- **Search is literal:** `%`/`_` are not wildcards (response carries `searchNotice`); selecting an
  operator-closed status tab implies includeDismissed server-side. `/api/v1` now always answers
  JSON envelopes with `code` (no HTML 404s, parse errors = VALIDATION, no stacks).
- **Test CVE convention:** synthetic ids must use the `CVE-2099-<digits>` shape (all-digit,
  `^CVE-\d{4}-\d{4,}$`-valid) so they never impersonate real catalog data if a run leaks.

## 11. Round-6 deltas (2026-09-15): MSRC KB-closure, kernel purge, tenant-scoped policies

- **Kernel purge flow:** version-pinned packages (`linux-headers|linux-image|linux-modules*
  -<version>`) never take `pkg_update` - the auto trigger and bulk-create route them to
  `software_remove` with `purge:true`, ONE task per superseded package (CVE fan-out dedup on
  `targetPkg`). Suppressed (audited) if the tenant policy's allowActions lacks
  `software_remove`. The agent refuses to purge the RUNNING kernel family. Remediated packages
  disappear from inventory and the absence-resolver closes the whole fan-out as `verified_fixed`.
- **MSRC CVE→KB auto-close:** `worker/msrc-refresh.ts` maps `fixedVersion:'*'` Windows rules to
  fix-KB `Patch` rows (`source:'msrc'`, negative `msrc-none`). `evaluateWindowsOs` closes a '*'
  finding as `false_positive` (reason `[auto-msrc]…`) when the agent's `windows-kb` inventory
  contains a mapped KB. Controls: env `MSRC_DISABLED=1`, `MSRC_REFRESH_BATCH`; endpoint
  `POST /lifecycle/msrc/refresh {limit}` to drain the backlog (pace ~4 CVE/s - keep batches
  ≤200 on one call). First full backfill on this install: 2,706 CVEs → ~35.5k KB rows.
  Outbound egress now also includes `api.msrc.microsoft.com` (add to proxy allowlists).
- **Dialect-safe index columns:** queries use `Finding.evidenceKind/evidencePkg/evidenceKb` and
  `RemediationTask.targetCve/targetPkg`; stamped at every writer + boot self-heal. If adding a
  persisted evidence field, update `lib/finding-index.ts` and BOTH schemas, then run
  `scripts/round6-denormalize.ts` (idempotent).
- **Policies are tenant-scoped** (`lib/policy.ts`): permissive types (auto_remediate, scan_freq,
  orchestrator) apply ONLY to their own tenant's devices (override); restrictive types (freeze,
  maintenance_window, exclusion) apply own + `default` (union). All existing rows live in the
  `default` tenant - single-tenant ops unchanged. SuperAdmin can target/read across tenants via
  the API `?tenantId=`/`body.tenantId`; other roles see only their own. New policy reads MUST
  go through `policyScoped/policiesScoped` (raw global `policy.findMany` reintroduces the leak).
- **Destructive reset test** runs on every suite, against whatever per-run throwaway database that
  lane provisioned (`VMR_TEST_DB`, default `test.db`) — `backend/tests/destructive-db.ts` derives
  the target from `provision-isolated-db.mjs`, snapshots it plus every SQLite sidecar, and restores
  the bytes after the wipe. **There is no way to point it at `prisma/dev.db`.** A `dev.db` target is
  REFUSED with `DESTRUCTIVE_DATABASE_REFUSED`, and so is any target that is not the derived per-run
  database — it is refused rather than skipped, because a skip there is exactly how the wipe went
  missing from a green run. For a live-fleet proof, stop the stack, copy dev.db to a scratch path,
  and drive the API against that copy. `VMR_TEST_DESTRUCTIVE=1` is GONE as a bypass: it authorised a
  permanent, unsnapshotted wipe of the live database, which is the BE-037 hazard.

