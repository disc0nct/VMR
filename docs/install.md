# Installation — On-Prem & Windows-native (SQLite)

> Cahier des charges §12 / §24 — installation, exploitation, sécurité. Palette/roles figés (§ Global Constraints). Version floors: Node 20, Prisma 5.14 (`backend/package.json`, 5.22.0 installed), Next 16.3.4, Go 1.25, Ansible 2.16, AWX 24.

## 1. Prérequis (version floors)

- **Node ≥20**, **TypeScript 5.9**, **Prisma 5.14** (floor per `backend/package.json`; 5.22.0 installed), **Next 16.3.4** (React 19), **Go 1.25** (agent), **Ansible 2.16**, **AWX 24** (optionnel, profile `lab-full`).
- **Windows-native:** pas de WSL, pas de Docker obligatoire — `run-windows.ps1/.bat` lance la **production** (`node dist/main.js` + `next start`) (SQLite fallback). `DATABASE_URL=file:./dev.db`, `prisma/schema.sqlite.prisma` (tous `Json` → `String` via `isSqliteUrl` guard).
- **On-prem air-gapped:** `intel/import` vérifie `Ed25519` offline bundle (`X-VMR-Bundle-Signature`), prod rejette non signé sauf `VMR_ALLOW_UNSIGNED_BUNDLES=1`.

## 2. Quick start — Windows (recommandé, sans Docker)

```bat
REM Option 1: double-clic
run-windows.bat

REM Option 2: PowerShell (health check)
powershell -ExecutionPolicy Bypass -File .\run-windows.ps1
```

**Ce que fait `run-windows.ps1` (5 étapes):**
1. `[1/5]` Vérifie **Node** (`node --version`)
2. `[2/5]` `npm install` (root + backend + frontend)
3. `[3/5]` SQLite via `prisma/schema.sqlite.prisma`: `prisma generate` + `prisma migrate deploy` (drift → message `migrate dev` manuel, jamais auto-créé) + `generate` (final) + `npx tsx src/seed.ts` (tenant `default`, 5 users RBAC, policies — **0 CVEs seedés** : le catalogue vient exclusivement des scans; findings démo si `DEMO_SEED=1`). Sauvegarde pré-migration de `dev.db` vers `backend/backups/` (7 conservées, non-bloquante)
4. `[4/5]` Build: `npx tsc -p tsconfig.json` (backend) + `next build` (frontend, 15 routes) + binaires agent (`go build` ×3 vers `agent/dist` si Go présent, sinon ignoré)
5. `[5/5]` Lance **backend** `http://localhost:3001/health` et **frontend** `http://localhost:3000` en **mode production** (`npm run start` → `node dist/main.js` + `next start`) dans 2 fenêtres CMD

**Vérifier (nouveau PowerShell):**
```powershell
Invoke-RestMethod http://localhost:3001/health | ConvertTo-Json
Invoke-RestMethod http://localhost:3001/api/v1/findings | Select-Object -ExpandProperty stats
# Logins (seed): admin@vmr.local / Admin123!, analyst@vmr.local / Analyst123!, operator@vmr.local / Operator123!
#                auditor@vmr.local / Auditor123!, viewer@vmr.local / Viewer123!
```

**Arrêt:**
```bat
stop-windows.bat
REM ou
powershell -File .\stop-windows.ps1
```

**SQLite guard:** tout nouveau champ persisté passe par `isSqliteUrl()` → `JSON.stringify` si `file:` else `Json`. `backend/prisma/schema.sqlite.prisma` : `EvidenceJson String?`, `ConfigJson String`, `ResultJson String?`, `RollbackJson String?`, etc. `backend/prisma/schema.prisma` (postgres) garde `Json`. Testé via `precheck.test.ts`, `rollback.test.ts`.

**Données:** `backend/prisma/dev.db` (3,7 Mo seedé). Sauvegarde: copier `dev.db` + `data/pki/` (CA + `commands.ed25519.json`) + `data/evidence/`.

## 3. On-prem — Docker (Linux/macOS ou Docker Desktop)

```bash
docker compose up --build
# backend http://localhost:3001/health
# frontend http://localhost:3000
# (optionnel) docker compose --profile full up  → + postgres/redis/nats/minio
# lab complet: docker compose -f lab/docker-compose.lab.yml --profile lab-full config
```

**Env (`backend/.env`):**
```env
PORT=3001
DATABASE_URL=file:./dev.db                # dev Windows (sqlite)
# DATABASE_URL=postgres://vmr:vmr_local_only@postgres:5432/vmr  # prod on-prem
REDIS_URL=redis://127.0.0.1:6379
JWT_SECRET=dev_only_change_me_32_chars_min_for_local
ENROLL_TOKEN_SECRET=dev_enroll_secret_change_me_local_32
SERVER_URL=https://vmr.local:3001
CORS_ORIGIN=http://localhost:3000
LOG_LEVEL=info
```

**Migrations prod (postgres):**
```bash
npx prisma migrate deploy
npx tsx src/seed.ts
```

**TLS opt-in (`--tls`):**
- `sudo bash setup-onprem.sh --tls` (or `VMR_TLS=1`) provisions a self-signed cert at `./tls/vmr.crt` + `./tls/vmr.key` (CN from `VMR_TLS_CN`, default `vmr.local`; SAN `DNS:localhost,IP:127.0.0.1`) and wires `TLS_CERT_PATH=/tls/vmr.crt` + `TLS_KEY_PATH=/tls/vmr.key` into the backend (mounted `./tls:/tls:ro`). Without the flag the install stays plain HTTP.
- Existing valid certs are reused untouched; a replaced key is backed up to `tls/*.bak.<timestamp>`.
- Bring your own CA-signed cert: drop your files at `./tls/vmr.crt` + `./tls/vmr.key` (or any path) and set `TLS_CERT_PATH`/`TLS_KEY_PATH` before running (the script never overwrites operator values), then `docker compose up -d --build backend`.
- Consequences: the same port `3001` serves HTTPS instead of HTTP; the frontend must be rebuilt with an `https` `NEXT_PUBLIC_API_URL`, and agents need an `https` `serverUrl` on fresh installs. Existing `http` agents keep working only while HTTP is retained — switching to TLS-only means re-pointing them to `https`.
- Verify: `curl -k https://<host>:3001/api/v1/health` and `openssl s_client -connect <host>:3001 -servername <host> </dev/null | openssl x509 -noout -subject -dates`.

## 4. Lab isolé — Vulnerable fixtures + Détection bridges

- `lab/docker-compose.lab.yml` (profiles `lab-full`): `greenbone/openvas-scanner:23`, `wazuh/wazuh-manager:4.8.0`, `ocsinventory/ocsinventory-docker-image:2.12`, `glpi:10`, `grafana:10.4.0` (réseau `192.168.56.0/24` host-only, `lab/Vagrantfile` 2 Linux + 1 Win11).
- `lab/vulnerable/provision-ubuntu.sh` installe `openssl 3.0.2-0ubuntu1.12`, `xz-utils 5.4.1`, `nginx 1.18.0` (intentionnellement vulnérables).
- `lab/vulnerable/provision-win11.ps1` installe `chrome 120`, `7zip 22.01`.
- Détection: agent Go embarque `trivy` + `osquery` (zero-deps); `backend/src/modules/integration/adapters/greenbone.ts:parseGreenboneXml` mappe OMP XML → `TrivyItem[]`; `ocs.ts` mappe `GET /ocsapi/v1/computers` → `Device`.
- `docs/benchmark-oss.md` §15 (OCS vs GLPI, Trivy vs OpenVAS/GVM, Wazuh vs Osquery, Ansible vs Tactical RMM).

**Tests lab:**
```bash
npx vitest run lab/lab.test.ts backend/src/modules/vuln/lab.test.ts --reporter=verbose
```

## 5. Ansible + AWX

```bash
# Collections
ansible-galaxy collection install -r ansible/collections/requirements.yml

# Inventaire dynamique (depuis VMR)
VMR_API=http://localhost:3001/api/v1 VMR_TOKEN=$(node vmrctl.js login admin@vmr.local Admin123! --json | jq .token) \
  python ansible/inventory/vmr_inventory.py --list

# Playbooks (idempotents, signés)
ansible-playbook ansible/playbooks/precheck.yml -e "vmr_limit=ubuntu-vuln"
ansible-playbook ansible/playbooks/linux_patch.yml -e "vmr_limit=ubuntu-vuln pkg=openssl targetVersion=3.0.14"
ansible-playbook ansible/playbooks/windows_patch.yml -e "vmr_limit=WKS-012 kb=KB5034441"
ansible-playbook ansible/playbooks/application_update.yml -e "vmr_limit=WKS-012 app_name=chrome"
ansible-playbook ansible/playbooks/postcheck.yml -e "vmr_limit=ubuntu-vuln"
ansible-playbook ansible/playbooks/validation.yml -e "vmr_limit=ubuntu-vuln"
ansible-playbook ansible/playbooks/rollback.yml -e "vmr_limit=ubuntu-vuln pkg=openssl targetVersion=3.0.2"

# Dry-run (exigé avant live)
ansible-playbook ansible/playbooks/linux_patch.yml -e "vmr_limit=ubuntu-vuln dryRun=true" --check

# Signature
python ansible/scripts/sign_playbooks.py --sign ansible/playbooks/linux_patch.yml
python ansible/scripts/sign_playbooks.py --verify ansible/playbooks/linux_patch.yml

# AWX (optionnel, même payloadHash + maintenance_window gate)
AWX_URL=https://awx.local AWX_TOKEN=xxx node -e "import('./backend/src/modules/remediation/awx.js').then(m=>m.triggerAwxJob({playbook:'linux_patch.yml', limit:'ubuntu-vuln', extraVars:{pkg:'openssl'}}))"
```

## 6. Tests — T01–T10

```bash
# Backend unit + e2e (10/10 exigé)
npx vitest run --reporter=verbose
npx vitest run backend/tests/e2e/t01-t10.e2e.test.ts --reporter=verbose
npm --prefix backend run test:e2e

# Frontend smoke (Playwright)
npx playwright test frontend/tests/e2e.spec.ts

# Build
npm run build
```

Note: lancer vitest avec `--fileParallelism false` (vitest flag, not jest `--runInBand`) (séquentiel) — les workers parallèles partagent `backend/prisma/test.db` et polluent la hash-chain d'audit.

**Matrice T01–T10 (§23) implémentée dans `backend/tests/e2e/t01-t10.e2e.test.ts` unique:**

| ID | Titre | Before | After |
|---|---|---|---|
| T01 | Détection CVE Linux | `openssl 3.0.2` inventory → finding | `GET /findings?cve=CVE-2099-00463` has 1 (fixture réservée, anciennement citée CVE-2024-4603) |
| T02 | Détection Windows | `windows KB` trivy → KB | `fixedVersion=KB5034441` |
| T03 | Priorisation | KEV 9.8 risk≥90 sla 24h | `computeRiskScore≥90` + `slaDue` 1d |
| T04 | Patch Linux | `pkg_update` + AWX simulate → `3.0.14` | version bump + `success` |
| T05 | Patch Windows | `patch_install` + reboot | KB `success` |
| T06 | Post-check | disk/connectivity ok | `checks` in audit |
| T07 | Rescan | `POST /scans/trigger` + re-inventory sans vuln | finding disparaît |
| T08 | Échec precheck | `freeDiskMb=10` → `423` | `failed` + `audit precheck.failed` |
| T09 | Validation humaine | KEV crit 4 → 2 approvals | 1st `pending_approval`, 2nd `scheduled` |
| T10 | Rollback | `POST /:id/rollback` après `success` | `rolled_back` + version revert |

## 7. Sauvegarde / Restauration (on-prem)

- **DB:** `backend/prisma/dev.db` (sqlite) ou `pg_dump vmr` (postgres).
- **PKI:** `backend/data/pki/` (`ca.crt`, `ca.key` 0600, `commands.ed25519.json`, `crl.json`).
- **Evidence:** `backend/data/evidence/<device>/<finding>/pre|post|diff.json` + `X-Bundle-SHA256` header sur `bundle.zip`.
- **Audit:** hash-chain `h_n = sha256(h_{n-1} || event)` vérifiée via `GET /api/v1/audit` (`chainValid`).
- **Scripts Windows:** `powershell -File .\backend\scripts\backup-windows.ps1` (arrête les serveurs, zippe `prisma/dev.db` + `data/pki/` + `data/evidence/` + `backend/.env` + `frontend/.env` vers `backend/backups/`, 7 groupes horodatés COMPLETS conservés, `-WhatIf` affiche un plan sans rien écrire et fonctionne même pile démarrée) ; le `manifest.json` épingle chaque fichier archivé par sha256 + taille. `powershell -File .\backend\scripts\restore-windows.ps1 -BackupZip backend\backups\vmr-backup-<ts>.zip -DryRun` (prévisualise sans rien écrire) puis `-Force` (restaure ; refuse si les ports 3000/3001 sont occupés). La restauration est fail-closed et atomique : chemins non sûrs/inconnus, snapshot incomplet et tout fichier dont le hash ne correspond pas au manifeste sont refusés AVANT toute écriture ; la porte de chaîne d'audit (`npx tsx scripts/chain-check.ts`) tourne sur la base STAGÉE avant le moindre contact avec le live ; l'installation se fait par swap avec rollback automatique. Une sauvegarde antérieure au 2026-09-26 n'a pas d'épingles par fichier et sera refusée — refaites une sauvegarde. Après toute restauration : `npx prisma generate --schema=prisma/schema.sqlite.prisma`, `npx prisma migrate deploy --schema=prisma/schema.sqlite.prisma`, seed ignoré, puis `npx tsx scripts/chain-check.ts` (sortie 0 exigée ; `run-windows.ps1` refuse de démarrer sinon).
- **Intel:** `GET /api/v1/intel/status` retourne des valeurs stub par défaut — les compteurs (`cveCount`/`kevCount`) se remplissent après le premier `POST /api/v1/intel/import`.
