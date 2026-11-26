# Rapport PFE — Plateforme VMR : Gestion & Remédiation Automatisée des Vulnérabilités (On-Prem, Air-Gapped)

> **Soutenance** — Juin 2026 — Cahier des charges v1.0 Août 2026 — §§14–24  
> **Auteurs:** Équipe VMR — Stack: Node >=22.19.0 / TypeScript 5.9 / Express 4.19 / Prisma 5.22 / Next 16.3.4 / Go 1.27 / Ansible 2.16 / AWX 24
> **Contraintes globales:** Windows sqlite String guard, air-gapped (Ed25519 bundle), palette/roles figés, audit hash-chain, version floors.

---

## §14 Introduction — Contexte, Problématique, Objectifs

**Contexte:** Les vulnérabilités critiques (KEV CISA) s’exploitent en <24h (CVE-2024-38193 Win32k 9.8, CVE-2024-3094 XZ backdoor 10.0, CVE-2023-44487 HTTP/2 Rapid Reset 7.5). Les SOC doivent détecter → prioriser (risque + SLA) → remédier (patch) → prouver (evidence) → auditer (hash-chain), en boucle, sur milliers d’hôtes hétérogènes (Windows/Linux, Chrome/7zip/openssl).

**Problématique:** Comment automatiser cette boucle **on-prem, air-gapped**, sans dépendance cloud, avec **gouvernance humaine** (2 approvals pour KEV), **fenêtres de maintenance**, **pre/post-check**, **rescan vérifiable** et **rollback**, tout en restant **Windows-native** (`DATABASE_URL=file:./dev.db`, `prisma/schema.sqlite.prisma`, `run-windows.ps1`, 0 Docker obligatoire) ?

**Objectifs (§4 F01–F11):**
- F01 Inventaire (agent Go zero-deps, trivy+osquery)
- F02 Détection (corrél. data-driven `aliases + isVersionLess`)
- F03 Priorisation (risque 0–100 + SLA 1/7/14/30/60d, KEV-first)
- F04 Gouvernance (2 approvals KEV≥90)
- F05 Fenêtres + pre-check (disk 500 MB)
- F06 Orchestration patch (Ansible/AWX + wusa/apt/yum/snap)
- F07 Triage / exclusion
- F08 Vérification (version-compare + evidence diff SHA)
- F09 Sécurité (vault AES-GCM, HSTS/CSP, mTLS pin, rate-limit)
- F11 Reporting (MTTR, burndown, compliance, KPI §10)

**Livrables §24:** jeu de tests T01–T10, doc install/exploit/sécurité, lab isolé, playbooks signés, présentation finale.

---

## §15 Étude Comparative — Solutions Open Source (voir `docs/benchmark-oss.md`)

| Couche | Option A (retenue) | Option B (extension lab) | Critères (détection, empreinte, licence, perf) |
|---|---|---|---|
| Inventaire | **OCS Inventory** (agent 15 MB, GPLv2, `ocsapi/v1/computers`) | GLPI (CMDB/ticketing, initSession) | OCS léger, GLPI ITSM |
| Vuln scan | **Trivy** (Apache-2.0, 60 MB, `trivy fs` <5s, offline bundle) | GVM/OpenVAS (23, 4 GB, OMP 9392) | Trivy agent, GVM réseau |
| SIEM/host | **Osquery** (30 MB, SQL) | Wazuh (4.8, SIEM central) | Léger vs central |
| Patch | **Ansible + AWX 24** (GPLv3/Apache-2.0, idempotent, dryRun, .sig) | Tactical RMM (AGPL, WebSocket) | Ansible air-gapped |

*Détail complet dans `docs/benchmark-oss.md` avec 4 tableaux comparatifs + verdict.*

---

## §16 Architecture — Monolithe Modulaire + Adapteurs Lab

**Principe:** garder `backend/src/main.ts` Express 4 + Prisma dual-schema (postgres `schema.prisma` / sqlite `schema.sqlite.prisma` `String` guard) comme source of truth, ajouter thin adapters.

```
┌─────────────┐  enroll OTK (15m)  ┌──────────────┐  heartbeat?wait=25000  ┌─────────────┐
│  Agent Go   │───────────────────▶│   Backend    │◀──────────────────────│  Frontend   │
│ supervisor  │  inventory (trivy  │  Express 4   │  realtime push        │  Next 16    │
│ zero-deps   │   + osquery)       │  Prisma 5.22 │  (pushCommands)       │  Tailwind   │
└─────────────┘                    └──────┬───────┘                       └─────────────┘
       │  wusa/apt/yum/snap                │  AWX bridge (triggerAwxJob)          │  EvidenceDiff
       │  certs/CIS collectors             │  CEF/SIEM/GLPI dispatch              │  Kanban/Burndown
       ▼                                   ▼                                     ▼
┌─────────────┐                    ┌──────────────┐                       ┌─────────────┐
│ lab/docker- │                    │  AWX 24      │                       │   Vault     │
│ compose.lab │                    │  ansible     │                       │  AES-GCM    │
│ gvm/wazuh/  │                    │  playbooks   │                       │  HSTS/CSP   │
│ ocs/glpi/   │                    │  .sig Ed25519│                       │  mTLS pin   │
│ grafana     │                    └──────────────┘                       └─────────────┘
```

**Tech stack floors:** Node >=22.19.0 (`package.json`), Prisma 5.14 (floor `backend/package.json`, 5.22.0 installed), Next 16.3.4, Go 1.27 (`agent/supervisor/go.mod`), Ansible 2.16, AWX 24 (non downgradés).

**Shéma lab (ASCII, réseau isolé `192.168.56.0/24` host-only Vagrant):**

```
lab/
 ├─ docker-compose.lab.yml (profiles ["lab-full"]:
 │   gvm: greenbone/openvas-scanner:23 (9392/tcp OMP TLS)
 │   wazuh-manager:4.8.0 (55000)
 │   ocsinventory:2.12 (80/ocsapi)
 │   glpi:10 (80/apirest.php)
 │   grafana:10.4.0 (3000, GF_SECURITY_ADMIN_PASSWORD=vmr_lab)
 │   postgres/redis/minio (full profile))
 ├─ Vagrantfile (ubuntu-vuln + win11-vuln, private_network 192.168.56.10/11)
 └─ vulnerable/
      provision-ubuntu.sh (openssl 3.0.2-0ubuntu1.12, xz 5.4.1, nginx 1.18.0)
      provision-win11.ps1 (chrome 120, 7zip 22.01)
```

---

## §17 Inventaire & Collecte (F01)

- **Agent Go** (`agent/supervisor/main.go` + `collectors.go`): `collectInventory()` → `software[]` (dpkg/rpm/win Package), `ports[]`, `services[]`, `certs` (`/etc/ssl/certs` + `certutil -store`), `CIS` (password policy, auditd, ufw). Signature Ed25519 (`payloadHash` + `maintenance_window` gate), queue WAL 7j (SQLite), self-update vérifié, tamper HMAC.
- **Enroll:** `POST /api/v1/auth/enroll-token` → `POST /api/v1/auth/enroll {otk, csr}` (alias `POST /api/v1/enroll`) → `issueDeviceCert` (X.509 1y, CA `data/pki/ca.crt`, pin `sha256(leaf.Raw)`).
- **Heartbeat:** `POST /agents/:id/heartbeat?wait=25000` → `collectCommands` (dispatched + `run_scan`) via `realtime.ts` long-poll (sub-second, Redis pub/sub ready).
- **Stockage:** `Device` (`hostname, os, osVersion, arch, criticality 1-4, group, certFingerprint, lastSeen`), `Software`, `Agent` (`ipAddress, lastHeartbeat`).

---

## §18 Détection & Priorisation (F02/F03)

- **Corrélation data-driven:** `lib/version.ts:matchesVuln(vuln, sw)` → `aliases` (CSV `xz,xz-utils`) `some(name.includes(alias))` + `isVersionLess(installed, fixedVersion)` (tokenized, `3.0.2 < 3.0.12` correct, vs string bug). Pas de règles hardcodées.
- **Trivy ingest:** `inventory/routes.ts` batch `upsert Vulnerability` (fixedVersion, cvss) + `createMany Finding` (dedupe CVE). `lab.test.ts` vérifie OMP XML parse.
- **Finding:** `tenantId, deviceId, vulnerabilityId, status(open/triaged/dismissed/verified_fixed), riskScore, evidenceJson, slaDue`.
- **Risque:** `lib/risk.ts:computeRiskScore({cvss, isKev, exploitMaturity, criticality, exposure/internetFacing})` → `cvss*4 + kev20 + exploit*0.3 + crit*3 + exposure*0.2` cap 0–100. `computeSlaDue(risk, isKev, cvss)` → 1/7/14/30/60d. KEV 9.8 + crit 4 → ~92 + SLA 1d (T03).
- **Queue globale:** `GET /findings?kev=&risk_min=&deviceId=&group=&status=&q=&includeDismissed` tri `is_kev DESC, risk DESC, sla_due ASC` (KEV-first), filtres `exclusion` + `dismissed`. UI `/findings` (KEV toggle, risk slider, group dropdown, search CVE, status tabs All/Open/Dismissed/Verified, SLA pill red si overdue, triage modal `dismissedReason` ≥5, Operator+ pour dismiss).
- **Triage:** `POST /findings/:id/triage {status,dismissedReason}` (Analyst+ triage, Operator+ dismiss, audit `finding.triage`).

**Snippet playbook (benchmark):**
```yaml
# trivy → finding
- name: "Ingest trivy"
  ansible.builtin.include_role: { name: vmr_precheck }
- name: "Report trivy"
  ansible.builtin.uri:
    url: "{{ vmr_api }}/devices/{{ inventory_hostname }}/inventory"
    method: POST
    body_format: json
    body: { collectors: { software: "{{ software_list }}", trivy: "{{ trivy_json }}" } }
```

---

## §19 Gouvernance & Fenêtres (F04/F05)

- **Approval:** `remediation/approval.ts:requiresTwoApprovals(finding, policy)` → `kev && kevRequiresTwoApprovals && risk >= threshold(90)` → `evaluateApproval({approvals,status,finding,policy,approverId})` → `pending_approval` si 1/2, `scheduled` si 2/2 ou non-KEV. Stocké `resultJson.approvals[]`, idempotent (duplicate → `already approved`). Audit `remediation.approved`.
- **Fenêtres:** `policy/window.ts:isInWindow(date, {cron, timezone, durationHours, blackouts})` (Intl, `cron:"0 2 * * 6"` Sat 02:00 UTC, duration 4h, blackouts `["2026-08-15"]` prioritaire, spanning midnight). `findWindowForDevice(group, policies)` → `allowed/reason/nextWindow`. `maintenance-calendar.tsx` weekly grid, blackout amber, next 4 occurrences.
- **Idempotency:** `lib/idempotency.ts` `Idempotency-Key` + `hash(payload)` 24h → `409 duplicate`.
- **Pre-check:** `precheck.ts:runPrecheck({deviceId, freeDiskMb, connectivity, version}, {minDiskMb:500})` → `ok = every(check.ok)`. `POST /:id/schedule` le fait avant `window` check, `freeDiskMb` injectable via `req.body.freeDiskMb` (T08 `10` → `423` + `audit precheck.failed`). `postcheck.ts` vérifie `version === target`.

---

## §20 Orchestration Patch (F06) — Obligatory

**Playbooks signés (`ansible/playbooks/*.yml` + `*.sig` Ed25519, `sign_playbooks.py`):**

- `precheck.yml` (vmr_precheck role)
- `windows_patch.yml` (win_updates, whitelist `KB5034441`, reboot si `reboot_required`, `changed_when: installed_update_count>0`, `check_mode: dryRun`)
- `linux_patch.yml` (apt/yum/dnf `pkg=targetVersion`, `state:present`, `allow_downgrade:true`, `cache_valid_time:3600`)
- `application_update.yml` (win_package/chocolatey/snap, `when: ansible_os_family`)
- `postcheck.yml` (package_facts, SHA)
- `validation.yml` (rescan)
- `rollback.yml` (wusa /uninstall /kb: | yum history undo | snap revert, `failed_when:false`)

**Idempotence proof (extraits):**
```yaml
# windows_patch.yml
- name: Install KB via win_updates
  ansible.windows.win_updates:
    category_names: [SecurityUpdates, CriticalUpdates]
    whitelist: ["{{ kb | default(omit) }}"]
  register: upd
  changed_when: upd.installed_update_count | int > 0
- name: Controlled reboot if needed
  ansible.windows.win_reboot:
    reboot_timeout: 600
  when: upd.reboot_required | default(false) and not vmr_dry_run
  check_mode: "{{ vmr_dry_run | bool }}"
```
Chaque playbook `check_mode` respecté → `dryRun=true` jamais muté.

**AWX bridge:** `remediation/awx.ts:triggerAwxJob({playbook, limit, extraVars, templateId})` launches a configured external AWX job via `POST {{AWX_URL}}/api/v2/job_templates/{{templateId}}/launch/`. Signed dry-run evaluation is local and launches nothing. A real launch without `AWX_URL`, or an unreachable/refused AWX, produces an honest refusal with no fabricated job id and no silent agent fallback; the task stays scheduled. `POST /:id/schedule` choisit `orchestrator==="awx"` → `awx` else `agent pushCommands`. `vmr_inventory.py` dynamic inventory `GET /api/v1/devices?group=`. Callback commun `POST /:id/result`.

**Docs:** `docs/playbooks/*.md` (windows_patch, linux_patch, app_update, rollback, precheck, postcheck) avec idempotence + signature.

---

## §21 Vérification & Evidence (F08 §21)

- **Verify:** `POST /remediations/:id/verify` compare sémantique `!isVersionLess(installed, fixedVersion)` + `software-removed` si `evidenceJson.software.name` disparu, sinon `agent-attestation` (`preHash != postHash`). `isVersionFixed("3.0.14","3.0.12")=true`, `"3.0.2","3.0.12"=false` (lexicographic bug évité).
- **Rescan:** `POST /scans/trigger {deviceId|deviceIds}` → `Scan(requested)` → `pushCommands run_scan` → agent `run_scan` → `collectInventory()` → `doInventory` (full payload, marque `Scan completed`, `reportHash=sha256(software)`).
- **Evidence:** `report/evidence.ts:storeEvidence({deviceId,findingId,taskId,preJson,postJson,preHash,postHash,verified,changed,attestationSig})` → `data/evidence/<device>/<finding>/pre|post|diff.json` (`changed`, `verified`, `preHash/postHash`, `attestationSig`), S3 `PutObject` si `S3_ENDPOINT` (probe 1500ms, sinon local only), ZIP `archiver` niveau 9, header `X-Bundle-SHA256`.
- **Frontend:** `evidence-diff.tsx` split BEFORE/AFTER (SHA 16 + sig), `devices/[id]/page.tsx` reskin `Shell` + buttons `Rescan/Remediate/Rollback`, `RiskBurndown`/`KevCountdown`/`RemediationKanban`.
- **Compliance persist:** `persistComplianceSnapshot` à chaque `verify` + cron nightly (30d/7d).

**T07:** `trigger scan → re-inventory sans vuln → finding disparaît (verified_fixed) → diff.changed=true`.

---

## §22 Reporting & KPIs (F11 §10) — 10 métriques

**Fonction `computeSummaryData` (report/routes.ts):**

- conformité % (`cisScore*0.5 + slaCompliance*0.5`), critiques ouvertes/corrigées, taux auto (`autoCandidates/total`), succès playbooks (`success/total*100`), MTTR (`avg(verifiedAt - discovered)`), non conformes (`overdue`), répartition OS (`Windows/Linux/other`) + criticité (`1-4`), réapparition rescan (audit `verified→open`), temps détection→correction (MTTR), taux validation post (`verified/(success+verified)`), `burndown` 4 semaines `[{week,open,closed,riskAvg}]`, `distribution`, `slaCompliance`, `cisScore`.

**Tests:** `report.test.ts` vérifie `mttrHours !=18` (hardcodé supprimé), `burndown` 4, 10 KPIs présents. `GET /api/v1/intel/status` retourne les compteurs courants `cveCount`/`kevCount` depuis la base (`source: "db"`) ; si la base est indisponible, la réponse identifie explicitement `source: "fallback"`.

**UI:** `page.tsx` `RiskBurndown` (Area amber), `KevCountdown`, `Kanban`, `EvidenceDiff` (tokens `var(--bg-surface)`). `reports/page.tsx` sélecteur `7d/30d/90d`, donut OS + bar criticité, table compliance avec `hash`, `bundle.zip` + `sha256` inline. `globals.css` tokens `slate0/palette` fix.

---

## §23 Tests T01–T10 — Jeu de Tests et Résultats Avant/Après

**Fichier unique:** `backend/tests/e2e/t01-t10.e2e.test.ts` (supertest + bearer helpers). `beforeAll` seed `ubuntu-vuln` + `openssl 3.0.2` + `CVE-2099-00463` (fixture réservée, anciennement citée CVE-2024-4603) KEV 9.8.

| ID | Titre | Before | After check | Technique | Résultat |
|---|---|---|---|---|---|
| **T01** | Détection CVE Linux | `openssl 3.0.2` inventory posted → finding | `GET /findings?cve=CVE-2099-00463` has 1 (fixture réservée) | `POST /devices/:id/inventory` collectors.software+trivy | ✅ PASS |
| **T02** | Détection Windows | `windows KB` trivy → KB | `fixedVersion=KB5034441` | `vuln fixedVersion` via trivy fixed `KB5034441` | ✅ PASS |
| **T03** | Priorisation | KEV 9.8 risk≥90 sla 24h | `riskScore≥90` + `slaDue` 1d | `computeRiskScore` + `computeSlaDue` | ✅ PASS |
| **T04** | Patch Linux | `pkg_update` + AWX simulate | `3.0.14` + `success` | `POST /remediations` → approve → schedule → result → inventory `3.0.14` | ✅ PASS |
| **T05** | Patch Windows | `patch_install` + reboot | KB `success` | même flow `patch_install kb=KB5034441 reboot:true` | ✅ PASS |
| **T06** | Post-check | disk/connectivity ok | `checks` in audit | `runPrecheck` + `GET /audit chainValid` | ✅ PASS |
| **T07** | Rescan | `POST /scans/trigger` + re-inventory sans vuln | finding disparaît | `trigger` → `verify` → `verified_fixed` → `open` filtered | ✅ PASS |
| **T08** | Échec precheck | `freeDiskMb=10` → `423` | `failed` + `audit precheck.failed` | `schedule {freeDiskMb:10}` | ✅ PASS |
| **T09** | Validation humaine | crit 4 + KEV → 2 approvals | 1st `pending_approval`, 2nd `scheduled` | `kevRequiresTwoApprovals:true`, `alice` → pending, `bob` → scheduled | ✅ PASS |
| **T10** | Rollback | `POST /:id/rollback` après `success` | `rolled_back` + version revert | `rollback` inverse `apt install 3.0.2` + inventory | ✅ PASS |

**Captures d'écran — console en mode développement (`run-windows.ps1` sans `-Production`, 2026-09-04, vraies données du lab) :**

- `![Login](screenshots/login.jpg)` - page de connexion (comptes lab affichés)
- `![Dashboard](screenshots/dashboard-overview.jpg)` - posture : 4074 findings, 9 KEV, 1 hôte, kanban 8 colonnes, countdown KEV
- `![Findings](screenshots/findings-queue.jpg)` - file globale KEV-first, descriptions NVD complétes
- `![Remediations](screenshots/remediations-queue.jpg)` - file d'approbation opérateur (onglet pending_approval)
- `![T09](screenshots/t09-2approvals.jpg)` - tâche KEV en `pending_approval` aprés 1re approbation admin (quorum de 2 non atteint) : état T09 reproduit via l'API réelle sur un vrai finding CVE-2022-0995, sans données factices
- `![Devices](screenshots/devices.jpg)` - flotte (filtre OS)
- `![Device](screenshots/device-detail.jpg)` - détail hôte (logiciels, findings, preuves)
- `![Audit](screenshots/audit-chain-valid.jpg)` - badge CHAIN VALID
- `![Reports](screenshots/reports-compliance.jpg)` - KPIs, burndown, benchmarks CIS, exports

**Non rejoués en captures (couverts par `t01-t10.e2e.test.ts` 10/10 + `chainValid`) :** T01 avant/aprés, T04 before/after openssl, T08 423, T10 rollback - recréer ces états exigerait des mutations destructrices du lab ou des fixtures ; aucun fichier fabriqué.

**Procédure exacte (preuves console en mode développement, aucune image fournie) :**
1. Démarrer la stack Windows (`run-windows.ps1`), ouvrir `http://localhost:3000`, se connecter `admin@vmr.local / Admin123!`.
2. Jouer `npx vitest run backend/tests/e2e/t01-t10.e2e.test.ts --reporter=verbose` (10/10 exigé).
3. Pour chaque image : reproduire l'état indiqué (ex. T01 = file `/findings` filtrée `CVE-2099-00463` avant/après inventaire ; T08 = réponse `423 precheck.failed` ; audit = `GET /api/v1/audit` avec `chainValid: true`), capturer le navigateur (ex. DevTools plein écran), enregistrer le PNG sous `docs/rapport-pfe/screenshots/<nom exact ci-dessus>`.
4. Vérifier que chaque lien `screenshots/*.png` du §23 pointe vers un fichier existant.

**Commande:** `npx vitest run backend/tests/e2e/t01-t10.e2e.test.ts --reporter=verbose` → `10/10` (fallback ou sqlite). `python scripts/office/validate.py docs/rapport-pfe/*.docx` XSD si docx.

---

## §24 Documentation, Installation, Exploitation, Sécurité & Soutenance

- **Install:** `docs/install.md` (on-prem + Windows sqlite `file:./dev.db`, `run-windows.ps1`, lab `lab-full`, Ansible/AWX, T01–T10).
- **Exploitation:** `docs/runbook.md` (RBAC, flux gated, scans, audit `chainValid`, vault, HSTS/CSP, mTLS pin).
- **Sécurité:** `vault.ts` AES-GCM (`SecretVault` v2 envelope with fresh DEK; legacy `iv:cipher:tag` readable until rewrap), ring `VAULT_KEYS`/`VAULT_ACTIVE_KEY_ID`, `main.ts` `helmet hsts 63072000` + CSP `default-src 'self'`, `rateLimit` 100/user + 1000/ip, mTLS `X-VMR-Cert-Fingerprint` + `verifyPin`.
- **API:** `POST /auth/login|logout|mfa`, `POST /api/v1/auth/enroll-token` → `POST /api/v1/auth/enroll {otk,csr}` (alias `POST /api/v1/enroll`) → X.509, `POST /agents/:id/heartbeat?wait=25000`, `POST /devices/:id/inventory`, `GET /findings?kev&risk_min`, `POST /remediations` → approve → schedule → result → verify (Ed25519 `payloadHash` + `signature`), `POST /users|policies|scans/trigger`, `POST /intel/import` (Ed25519 bundle), `GET /audit` (`chainValid`), `GET /reports/compliance/pdf`.
- **CLI:** `node vmrctl.js login|status|devices|findings|audit|enroll-token|scan|remediate|approve|dispatch`.
- **Realtime & HA:** long-poll `heartbeat?wait=25000` push ~1ms (local waiter authoritative; Redis optional second hop), HA N replicas + reverse proxy, `docker compose --profile full` Redis/MinIO.
- **Agent:** Go single binary zero-deps, collectors OS/packages/ports/services/certs/CIS, auto-enroll X.509, trivy+osquery auto-install, service systemd/Windows, `wusa/winget/reg/netsh/sc` + `apt/dnf/systemctl/ufw`, offline queue WAL 7j.
- **Présentation finale:** ce rapport + `docs/playbooks/*.md` (idempotence proof) + `frontend/tests/e2e.spec.ts` Playwright (login → findings → remediate → audit CHAIN VALID) + `backend/package.json:test:e2e`.

---

## Annexes — Preuves & Conformité

- **Idempotence:** `changed_when` + `check_mode` sur tous les playbooks, vérifié par `sign_playbooks.py --verify`.
- **Audit:** `h_n = sha256(h_{n-1} || event)` recomputé à chaque `GET /audit`.
- **TDD:** `t01-t10.e2e.test.ts` FAIL avant T01–T09 → PASS 10/10 après.
- **Build:** `npx tsc -p tsconfig.json` + `next build` (12 routes) OK.
- **Commit:** `feat(tests): T01-T10 e2e + install/runbook/rapport PFE bundle`.

---

*Rapport généré pour soutenance — Lab isolé `192.168.56.0/24`, fixtures vulnérables `openssl 3.0.2`, `KB5034441`, playbooks signés `.sig`, evidence `preHash/postHash`, hash-chain `chainValid`.*
