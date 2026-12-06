# Installation — On-Prem & Windows-native (SQLite)

> Cahier des charges §12 / §24 — installation, exploitation, sécurité. Palette/roles figés (§ Global Constraints). Version floors: Node 22.19, Prisma 5.14 (`backend/package.json`, 5.22.0 installed), Next 16.3.4, Go 1.27, Ansible 2.16, AWX 24.

## 1. Prérequis (version floors)

- **Node ≥22.19**, **TypeScript 5.9**, **Prisma 5.14** (floor per `backend/package.json`; 5.22.0 installed), **Next 16.3.4** (React 19), **Go 1.27** (agent), **Ansible 2.16**, **AWX 24** (optionnel, profile `lab-full`).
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
4. `[4/5]` Build: `npx tsc -p tsconfig.json` (backend) + `next build` (frontend, 16 routes) + binaires agent (`go build` ×3 vers `agent/dist` si Go présent, sinon ignoré)
5. `[5/5]` Lance **backend** `http://localhost:3001/health` et **frontend** `http://localhost:3000` dans 2 fenêtres CMD, avec les **builds de production** (`npm run start` → `node dist/main.js` + `next start`) mais en **mode développement** : `NODE_ENV` n'est **pas** `production`, les secrets peuvent être ceux par défaut et le trafic peut être en HTTP clair. Ce n'est **pas une frontière de sécurité**. Pour un déploiement réellement exposé, utilisez `.\run-windows.ps1 -Production`, qui **refuse de démarrer** sans une origine publique `https`, `JWT_SECRET` + `ENROLL_TOKEN_SECRET` (non-défauts, ≥ 16 caractères), `TLS_KEY_PATH` + `TLS_CERT_PATH` existants et le matériau de confiance `ca.crt` / `ca.key` / `commands.ed25519.json` — le tableau des prérequis est dans `README.md` (§ « Development vs production boot modes »).

**Démarrage incrémental :** chaque étape coûteuse (install, `prisma generate`, seed + vérification de la chaîne, `tsc`, `next build`, binaires agent) est sautée quand ses entrées sont inchangées depuis le dernier succès, via des empreintes de contenu dans `.vmr-build-cache/` (gitignored ; lib partagée `scripts/lib/vmr-build-cache.ps1`). Un tampon absent ou un artefact manquant reconstruit toujours ; supprimer `.vmr-build-cache/` (et `agent/dist/.build-stamp.txt`) force un build complet. Le refus `-Production` reste avant toutes ces étapes.

**Vérifier (nouveau PowerShell) — les lectures sont authentifiées par défaut.**
`GET /api/v1/findings` **sans** en-tête `Authorization` est **refusé en `401
AUTH_REQUIRED`** : c'est le comportement documenté, pas une installation ratée
(`VMR_PUBLIC_READ=true` ouvre les lectures, opt-in de développement uniquement — jamais en
production). Il faut donc s'authentifier d'abord :

```powershell
# 1. Vivacité : aucun identifiant requis.
Invoke-RestMethod http://localhost:3001/health | ConvertTo-Json

# 2. Connexion (logins de développement du seed) :
#    admin@vmr.local / Admin123!, analyst@vmr.local / Analyst123!, operator@vmr.local / Operator123!
#    auditor@vmr.local / Auditor123!, viewer@vmr.local / Viewer123!
#    Un déploiement -Production n'a AUCUN mot de passe par défaut : le seed en a imprimé
#    un unique par compte au premier démarrage (§ "Logins" du README).
$login = Invoke-RestMethod -Method Post -Uri http://localhost:3001/api/v1/auth/login `
  -ContentType 'application/json' `
  -Body (@{ email = 'admin@vmr.local'; password = 'Admin123!' } | ConvertTo-Json)
$headers = @{ Authorization = "Bearer $($login.token)" }

# 3. La même lecture, authentifiée.
Invoke-RestMethod http://localhost:3001/api/v1/findings -Headers $headers |
  Select-Object -ExpandProperty stats
```

La porte de lecture est verrouillée par `backend/tests/public-read-gate.test.ts` (absent ou
`false` ⇒ `401` ; `true` ⇒ la route répond) : cette procédure ne peut pas diverger du
serveur sans que cette suite passe au rouge.

**Arrêt:**
```bat
stop-windows.bat
REM ou
powershell -File .\stop-windows.ps1
```

**SQLite guard:** tout nouveau champ persisté passe par `isSqliteUrl()` → `JSON.stringify` si `file:` else `Json`. `backend/prisma/schema.sqlite.prisma` : `EvidenceJson String?`, `ConfigJson String`, `ResultJson String?`, `RollbackJson String?`, etc. `backend/prisma/schema.prisma` (postgres) garde `Json`. Testé via `precheck.test.ts`, `rollback.test.ts`.

**Données:** `backend/prisma/dev.db` (3,7 Mo seedé). Sauvegarde: copier `dev.db` + `data/pki/` (CA + `commands.ed25519.json`) + `data/evidence/`. Les copies d'env archivées sont **rédigées** : une sauvegarde ne contient ni `VAULT_MASTER_KEY` ni `VAULT_KEYS`. Conservez ces clés séparément dans un coffre ; leur perte impose de ressaisir les secrets intégration/AI, tandis que la rotation suit la procédure ring/rewrap existante.

## 3. On-prem — Docker (Linux/macOS ou Docker Desktop)

Deux modes de déploiement, un seul fichier. `VMR_DEPLOY_MODE` est mappé **directement** sur `NODE_ENV` (un seul interrupteur, rien qui puisse se contredire), et le preflight de production (`backend/src/lib/deploy-contract.ts`, exécuté par `node dist/main.js` **avant** l'écoute du socket) refuse de démarrer un déploiement "production" qui ne l'est pas.

```bash
# DÉVELOPPEMENT (défaut) — HTTP simple sur loopback, PAS une frontière de sécurité
VMR_DEPLOY_MODE=development docker compose up --build
# lab complet: docker compose -f lab/docker-compose.lab.yml --profile lab-full config

# PRODUCTION — un seul hôte public, https partout, TLS provisionné, secrets générés
sudo VMR_PUBLIC_HOST=vmr.example.com bash setup-onprem.sh
# ou à la main:
#   VMR_DEPLOY_MODE=production \
#   VMR_PUBLIC_URL=https://vmr.example.com:3001 \
#   VMR_CONSOLE_URL=https://vmr.example.com \
#   VMR_PUBLIC_API_URL=https://vmr.example.com:3001/api/v1 \
#   JWT_SECRET=… ENROLL_TOKEN_SECRET=… VAULT_MASTER_KEY=… WEBHOOK_SECRET=… \
#   TLS_CERT_PATH=/tls/vmr.crt TLS_KEY_PATH=/tls/vmr.key \
#   docker compose --profile full --profile tls up -d --build
```

**Le contrat de déploiement (une seule origine publique, dérivée partout) :**

| Variable | Rôle |
| --- | --- |
| `VMR_DEPLOY_MODE` | `development` (défaut) ou `production` → `NODE_ENV`. Un quasi-succès (`prod`, `Production`) est **refusé** au boot : il désactiverait silencieusement tous les garde-fous `=== 'production'`. |
| `VMR_PUBLIC_URL` | l'ORIGINE API publique unique. `SERVER_URL` est son alias historique et reçoit la **même** valeur (origine agents, scripts d'installation, pin des bundles offline, `/health`). |
| `VMR_CONSOLE_URL` | l'origine console (côté navigateur). La liste CORS en est **dérivée** : plus besoin de la redéclarer dans `CORS_ORIGIN`. |
| `VMR_PUBLIC_API_URL` | la base API que la console **bake au build** ; doit être exactement `<VMR_PUBLIC_URL>/api/v1` (sinon refus). |
| `JWT_SECRET`, `ENROLL_TOKEN_SECRET`, `VAULT_MASTER_KEY`, `WEBHOOK_SECRET` | générés par `setup-onprem.sh` (`openssl rand -hex 32`). Aucun défaut dans le compose : défaut livré, placeholder `change_me` ou valeur < 16 caractères ⇒ refus. |
| `TLS_CERT_PATH`, `TLS_KEY_PATH` | chemins **conteneur** (`./tls` monté en lecture seule sur `/tls`). Le certificat doit être lisible, correspondre à sa clé, être valide et **couvrir l'hôte public**, sinon le boot est refusé. |

Le profil compose `tls` est le terminateur TLS de la console (nginx → frontend) : le conteneur console parle HTTP simple, et un déploiement production doit le publier en https.

**Env (`backend/.env`) — voir `backend/.env.example` pour le contrat complet :**
```env
PORT=3001
DATABASE_URL=file:./dev.db                # dev Windows (sqlite)
# DATABASE_URL=postgres://vmr:<generated>@postgres:5432/vmr  # prod on-prem
REDIS_URL=redis://127.0.0.1:6379
NODE_ENV=production
VMR_PUBLIC_URL=https://vmr.example.com:3001
SERVER_URL=https://vmr.example.com:3001     # alias legacy, même origine
VMR_CONSOLE_URL=https://vmr.example.com
CORS_ORIGIN=https://vmr.example.com         # origines console supplémentaires uniquement
VMR_PUBLIC_API_URL=https://vmr.example.com:3001/api/v1
JWT_SECRET=<openssl rand -hex 32>
ENROLL_TOKEN_SECRET=<openssl rand -hex 32>
VAULT_MASTER_KEY=<openssl rand -hex 32>
LOG_LEVEL=info
```

**Réinstallation / upgrade:** `setup-onprem.sh` exige un acquittement explicite
puis **réécrit** `.env`, `backend/.env` et `frontend/.env`. Les secrets reconnus
sont conservés, mais une clé manuelle non reconnue peut disparaître. C'est
pourquoi la configuration durable AI dans la console/vault est le chemin pris en
charge ; un fallback `VMR_AI_*` uniquement dans l'environnement doit être réappliqué
par le processus de déploiement protégé après l'upgrade.

**Migrations prod (postgres) — depuis `backend/` :**
```bash
# 1. Le client doit être généré depuis le schéma PostgreSQL : `migrate deploy`
#    seul lit `prisma/migrations`, qui est verrouillé sqlite.
npx prisma generate --schema=prisma/schema.prisma

# 2. Le runner natif applique `prisma/postgres-migrations` (baseline + incréments)
#    et tient sa propre table d'historique/checksums.
npx tsx scripts/migrate-postgres.ts \
  --database-url "$DATABASE_URL" \
  --dir prisma/postgres-migrations \
  --baseline prisma/postgres-migrations/20260924000000_baseline/migration.sql

# 3. Seed APRÈS la migration complète.
npx tsx src/seed.ts
```

`npx prisma migrate deploy` sans `--schema` est **faux** pour PostgreSQL : il lit
`prisma/migrations` (provider sqlite) et échoue ou applique le mauvais dialecte.
Le chemin Docker fait la même séquence dans son conteneur de bootstrap.

**TLS (`setup-onprem.sh`, obligatoire en production) :**
- `sudo VMR_PUBLIC_HOST=vmr.example.com bash setup-onprem.sh` provisionne un certificat auto-signé dans `./tls/vmr.crt` + `./tls/vmr.key` dont le **subjectAltName contient l'hôte de l'opérateur** (plus `localhost`/`127.0.0.1`). `VMR_TLS_CN` peut surcharger le CN ; un SAN absent = hôte non couvert = le navigateur et les agents refusent le déploiement. Un certificat existant valide est réutilisé tel quel ; un certificat expiré est réémis (sauvegardes `tls/*.bak.<timestamp>`).
- Sans indicateur, une installation de production est **refusée** : `VMR_TLS=0` / `--no-tls` ne sont acceptés qu'avec `--dev` (installation loopback HTTP, qui annonce bruyamment qu'elle n'est pas une frontière de sécurité).
- Chemins **conteneur** : `TLS_CERT_PATH=/tls/vmr.crt`, `TLS_KEY_PATH=/tls/vmr.key` (`./tls:/tls:ro`). Un chemin hôte est l'erreur la plus fréquente — le preflight nomme le fichier introuvable.
- Le profil `tls` publie la console en https sur `VMR_CONSOLE_PORT` (443 par défaut) ; le backend sert lui-même le HTTPS sur 3001. La console est donc bâtie avec une URL d'API en https (`frontend/.env`), sinon elle ne peut pas s'authentifier.
- Conséquence : les agents existants en `http` doivent être repointés vers `https` avant de passer en TLS-only. Les nouveaux agents reçoivent l'origine publique épinglée.
- Vérifier : `curl --cacert ./tls/vmr.crt https://<host>:3001/health` (le `--cacert` valide l'hôte : c'est exactement le contrôle que `-k` masquait) et `openssl x509 -in ./tls/vmr.crt -noout -ext subjectAltName -dates`.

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

# Frontend smoke + UI proof (Playwright, six specs / 33 tests — needs the stack up)
VMR_E2E_FIXTURES=1 npx playwright test --config playwright.config.ts

# Build
npm run build
```

Note: lancer vitest avec `--fileParallelism false` (vitest flag, not jest `--runInBand`) (séquentiel) — les workers parallèles partagent `backend/prisma/test.db` et polluent la hash-chain d'audit.

### Parité PostgreSQL — `npm run test:pg`

Porte ciblée sur `migration-provider`, le câblage de migration PostgreSQL et le
runner natif. `VMR_REQUIRE_POSTGRES=1` est imposé : serveur absent, tests vides,
tests ignorés ou rapport Vitest invalide = échec.

```bash
# Docker : instance jetable du service postgres existant, projet Compose isolé
npm ci
npm run test:pg
```

```powershell
# Windows / PostgreSQL externe jetable (rôle avec CREATEDB)
npm ci
$env:VMR_TEST_POSTGRES_URL = "postgresql://vmr_test:<test-password>@127.0.0.1:55432/vmr_test"
npm run test:pg
Remove-Item Env:VMR_TEST_POSTGRES_URL
```

Le mode Docker génère ses identifiants, choisit un port loopback libre, attend
`pg_isready`, puis supprime uniquement son conteneur et son volume après succès
ou échec. Le mode externe ne démarre/arrête rien et ne supprime pas la base de
l'URL. Ne jamais utiliser la production : les tests créent/suppriment leurs
propres bases. `DATABASE_URL`, `POSTGRES_PASSWORD` et `dev.db` ne servent jamais
de repli. La commande CI complète équivalente est documentée dans
[`docs/database.md`](database.md#postgresql-parity-gate).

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
- **Scripts Windows:** `powershell -File .\backend\scripts\backup-windows.ps1` (arrête les serveurs, zippe `prisma/dev.db` + `data/pki/` + `data/evidence/` + des copies **rédigées** de `backend/.env` et `frontend/.env` vers `backend/backups/`, 7 groupes horodatés COMPLETS conservés, `-WhatIf` affiche un plan sans rien écrire et fonctionne même pile démarrée) ; le `manifest.json` épingle chaque fichier archivé par sha256 + taille. La sauvegarde ne contient **pas** `VAULT_MASTER_KEY`/`VAULT_KEYS` : ces clés doivent être conservées séparément dans un coffre, sinon les secrets chiffrés existants doivent être ressaisis après restauration. `powershell -File .\backend\scripts\restore-windows.ps1 -BackupZip backend\backups\vmr-backup-<ts>.zip -DryRun` (prévisualise sans rien écrire) puis `-Force` (restaure ; refuse si les ports 3000/3001 sont occupés). La restauration est fail-closed et atomique : chemins non sûrs/inconnus, snapshot incomplet et tout fichier dont le hash ne correspond pas au manifeste sont refusés AVANT toute écriture ; la porte de chaîne d'audit (`npx tsx scripts/chain-check.ts`) tourne sur la base STAGÉE avant le moindre contact avec le live ; l'installation se fait par swap avec rollback automatique. Une sauvegarde antérieure au 2026-09-26 n'a pas d'épingles par fichier et sera refusée — refaites une sauvegarde. Après toute restauration : `npx prisma generate --schema=prisma/schema.sqlite.prisma`, `npx prisma migrate deploy --schema=prisma/schema.sqlite.prisma`, seed ignoré, puis `npx tsx scripts/chain-check.ts` (sortie 0 exigée ; `run-windows.ps1` refuse de démarrer sinon).
- **Intel:** `GET /api/v1/intel/status` retourne des valeurs stub par défaut — les compteurs (`cveCount`/`kevCount`) se remplissent après le premier `POST /api/v1/intel/import`.
