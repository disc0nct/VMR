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

- `Auditor`/`Viewer` = read-only: `app.use` `WRITE_ROLES = ['SuperAdmin','Analyst','Operator']` + `requireRole` sur `users`/`policies`/`remediations` writes. `GET` public si `VMR_PUBLIC_READ!=false` (dev), prod `false` → JWT requis partout.
- `Analyst` peut `triaged` mais pas `dismissed` (Operator+). Testé dans `vuln/routes.test.ts`.
- `mTLS` : `main.ts` vérifie `X-VMR-Cert-Fingerprint` vs `Device.certFingerprint` si présent (fail-closed only if exists), agent `verifyPin` (`sha256(leaf.Raw) === pin`).
- **Rate-limit:** `rateLimit.ts` 100/user + 1000/ip ( §7 spec, `RateLimiterMemory` ou Redis si `REDIS_URL`).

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
- Signature: `payloadHash = sha256:16hex(JSON(params))`, `signCommand(payloadHash) = ed25519:...`, agent vérifie via `serverPublicKeyB64()` (fail-closed).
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
- `GET /api/v1/integrations/:provider/test` (Greenbone, Wazuh, OCS, GLPI, Grafana, Tactical RMM) — `Test connection` button dans `/integrations`.
- `dispatcher.ts` supporte `format=CEF` (`CEF:0|VMR|Remediation|1.0|...|cs1=CVE`) pour SIEM.
- GLPI: `GLPI_URL+APP_TOKEN+USER_TOKEN` → `POST /apirest.php/Ticket`, sinon stub.

## 4. Incidents & Rollback

- **Échec precheck:** `423` + `checks:{disk:{ok:false, need:500, have:10}}` + `audit precheck.failed`. Vérifier `GET /audit?targetType=remediation`.
- **Rollback:** `POST /:id/rollback` exige `rollbackJson.preState` sinon `422`. Crée nouvelle tâche inverse (`apt install pkg=oldVersion || yum history undo || snap revert || wusa /uninstall /kb:XXXX /quiet /norestart`) + `pushCommands`. Agent `main.go:handleRollback` exécute réel.
- **Evidence:** `pre.json/post.json/diff.json` toujours écrits même si S3 indisponible (probe 1500ms, fallback local).

## 5. Sécurité — Vault, HSTS/CSP, mTLS

- **Vault:** `vault.ts` AES-GCM 256 (`VAULT_MASTER_KEY` ou dérivé `JWT_SECRET`), stockage `SecretVault` (`iv:cipher:tag`), cache Redis 5m. `getSecret` DB → env fallback, jamais loggé.
- **HSTS/CSP:** `helmet({hsts:{maxAge:63072000,includeSubDomains:true,preload:true}, contentSecurityPolicy:{defaultSrc:["'self'"], styleSrc:["'self'","https://fonts.googleapis.com"], scriptSrc:["'self'"]}})`.
- **mTLS:** `httpClient` sans `InsecureSkipVerify`, `RootCAs` depuis `ca.crt`, `VerifyPeerCertificate` pin `hex(sha256(leaf.Raw)) === caPin`; serveur vérifie `X-VMR-Cert-Fingerprint` vs `Device.certFingerprint`.
- **Secrets rotation:** `WEBHOOK_SECRET/JWT_SECRET/ENROLL_SECRET/JIRA_TOKEN` via `vault.ts` + env fallback.

### 5.1 Backend TLS (opt-in via setup `--tls`)

- Provision: `sudo bash setup-onprem.sh --tls` (or `VMR_TLS=1`, CN via `VMR_TLS_CN`, default `vmr.local`) writes `./tls/vmr.crt` + `./tls/vmr.key` (key `0600`), reuses them while `openssl x509 -checkend 0` passes, backs up replaced keys to `tls/*.bak.<timestamp>`; compose mounts `./tls:/tls:ro` into the backend and passes `TLS_CERT_PATH`/`TLS_KEY_PATH` (same port `3001` serves HTTPS instead of HTTP).
- BYO cert: replace the two files with your CA-signed pair (or set `TLS_CERT_PATH`/`TLS_KEY_PATH` to your paths — operator values win), then `docker compose up -d --build backend`.
- Migration: rebuild the frontend with `NEXT_PUBLIC_API_URL=https://<host>:3001/api/v1`; fresh agent installs must use `serverUrl=https://<host>:3001`. Existing `http` agents keep working only while HTTP is retained — once the backend is TLS-only, re-enroll them against the `https` URL.
- Verify: `curl -k https://<host>:3001/api/v1/health`; `openssl s_client -connect <host>:3001 -servername <host> </dev/null | openssl x509 -noout -subject -dates`.

## 6. Monitoring & Backup

- **Health:** `GET /health` (cacheKind) + `GET /api/v1/health`.
- **Logs:** `pino` + `pino-http` + `morgan combined`.
- **Backup (Windows):** `powershell -File .\backend\scripts\backup-windows.ps1` (stops servers, zips `prisma/dev.db` + `data/pki/` + `data/evidence/` + `backend/.env` + `frontend/.env` to `backend/backups/`, keeps 7, `-WhatIf` supported).
- **Restore (Windows):** `.\backend\scripts\restore-windows.ps1 -BackupZip backend\backups\vmr-backup-<ts>.zip -DryRun` (preview, changes nothing) then `-Force` (refuses if ports 3000/3001 are busy); afterwards `npx prisma generate --schema=prisma/schema.sqlite.prisma`, `npx prisma migrate deploy --schema=prisma/schema.sqlite.prisma` (seed skipped), then `npx tsx scripts/chain-check.ts` (must report 0 mismatches).

## 7. Support & Validation

- **Validation:** `python scripts/office/validate.py docs/rapport-pfe/*.docx` (XSD si docx) + `npx vitest run backend/tests/e2e/t01-t10.e2e.test.ts` (10/10) + `pandoc` pdf.
- **Bureautique:** `npm run build` doit compiler (12 routes + proxy intact).
