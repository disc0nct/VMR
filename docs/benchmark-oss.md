# Étude comparative — Solutions Open Source (§15)

> Cahier des charges VMR §15 — étude comparative des briques open source  
> Lab isolé: `lab/docker-compose.lab.yml` (profiles `lab-full`, réseau `192.168.56.0/24`)

Cette étude compare les alternatives retenues/écartées pour chaque couche du
prototype VMR: inventaire, détection de vulnérabilités, SIEM/hôte et
orchestration patch. Critères: **détection** (couverture CVE, Faux +/-, temps réel),
**empreinte** (CPU/RAM, agent, réseau), **licence** (compatibilité on-prem/air-gapped),
**perf** (débit, scalabilité >1k hôtes), **intégration VMR** (API, webhooks).

---

## 1. Inventaire / CMDB — OCS Inventory vs GLPI

| Critère | **OCS Inventory NG** (`ocsinventory/ocsinventory-docker-image:2.12`) | **GLPI** (`diouxx/glpi:10`) |
|---|---|---|
| **Détection / couverture** | Agent natif (Win/Linux/macOS) collecte `hardware, software, réseau` via `OCS-Inventory-Agent`. Bonne découverte réseau (SNMP, IPDiscover). Pas de CVE scoring natif; mappe vers CVSS via connecteur externe. | Pas de collecte native — s'appuie sur **OCS** ou **FusionInventory** comme source. Forte modélisation CMDB (assets, licences, contrats, liaisons). Workflows ITSM (tickets, changements). |
| **Empreinte** | Léger: agent ~15 MB RAM, HTTP POST `ocsreports` minimal (≈50 Ko/inventaire). Serveur LAMP modeste (≈512 MB, 1 vCPU pour 1k hôtes). | Plus lourd: LAMP + cron GLPI, ~1 GB RAM pour 1k assets. UI PHP plus verbose. |
| **Licence** | **GPLv2** — 100% open, self-host sans restriction air-gapped. API `ocsapi/v1/computers` simple. | **GPLv2** — même compatibilité on-prem. API REST `apirest.php` avec `APP_TOKEN+USER_TOKEN` (initSession). |
| **Perf / scalabilité** | Conçu pour 10k+ hôtes (poll 24h, déduplication via `DEVICEID`). Bonne horizontalité via `OCS_DB` répliqué. | Scale verticalement; catalogue 100k assets ok mais recherche complexe. Index `glpi_assets` bien optimisé. |
| **Intégration VMR** | `GET http://ocsinventory:80/ocsapi/v1/computers` → `Device[]` (adapteur `ocs.ts`). Push: VMR peut `POST /inventory` depuis agent si OCS indisponible. | `initSession` → `POST /apirest.php/Ticket` pour remédiation ticket, `GET /Computer` pour CMDB. Choisi comme **secondaire** pour traçabilité ITSM. |
| **Verdict VMR** | **Retenue primaire** pour collecte (faible empreinte, air-gapped). GLPI en **miroir CMDB/ticketing** quand l'org a déjà ITSM. Compose lab lance les deux pour démo. |

**Recommandation:** conserver les deux en `profile lab-full`; en prod on-prem l'admin choisit `OCS seul` (empreinte) ou `OCS→GLPI` (ITSM).

---

## 2. Détection de vulnérabilités — Trivy vs OpenVAS / GVM

| Critère | **Trivy** (`aquasec/trivy` — agent local) | **OpenVAS / GVM** (`greenbone/openvas-scanner:23`, `gvm`) |
|---|---|---|
| **Détection** | Scan **OS pkgs + lang deps** (apk/dpkg/rpm + `npm/pip/gem`) via base `trivy-db` (NVD+GHSA). Très bon sur conteneurs/IaC. Rapports `cyclonedx/sbom`. Faux + faibles, CVE `fixedVersion` précis. | Scan **réseau + applicatif** (15k+ NVT). Couvre `HTTP/2 Rapid Reset (CVE-2023-44487)`, `XZ (CVE-2024-3094)` via sondes réseau + SSH. Plus bruyant sur Faux + mais large surface. |
| **Empreinte** | **Très légère**: binaire Go ~60 MB, `trivy fs . --format json` <5s pour 200 pkgs, RAM <300 MB. Pas de serveur; update DB via bundle offline (`.db` tar). | **Lourde**: `gvmd + openvas-scanner + postgres + redis + gpg` ≈4 GB RAM, 2 vCPU mini. Scan complet 5–20 min/hôte. Réseau 9392/tcp (OMP). |
| **Licence** | **Apache-2.0** — libre, offline OK (bundle `X-VMR-Bundle-Signature` vérifié Ed25519 comme §air-gapped). | **GPLv2 / Greenbone Community** — open, mais feeds `Greenbone Community Feed` limités vs Enterprise. Offline sync via `greenbone-feed-sync` (air-gapped possible avec mirror). |
| **Perf** | Débit très haut: 1k hôtes scannés en parallèle via agents (collector Go, pas de central). | Centralisé: goulot au scanner; 1k hôtes => file OMP, besoin plusieurs scanners ou `sensor` distribué. |
| **Intégration VMR** | Agent VMR embarque `trivy` en collector; JSON `trivy:[{cveId,cvss,fixedVersion}]` poussé via `POST /devices/:id/inventory`. Corrélé dans `inventory/routes.ts` via `matchesVuln` + `computeRiskScore`. | Adaptateur `greenbone.ts: parseGreenboneXml(xml)` + `fetchGreenboneFindings({host,port})` (OMP TLS). Lab démo: `lab/docker-compose.lab.yml:gvm` puis import `GET /omp`. Résultats mappés en `TrivyItem[]` compatible ingestor. |
| **Verdict VMR** | **Retenue primaire** (agent, air-gapped, perf). | **Retenue secondaire** pour audits réseau externes et conformité (exigé §11 Open Source: comparer Trivy vs OpenVAS). Lab inclut les deux; prod choisit selon contexte (endpoint vs infra). |

**Mode opératoire lab:** `provision-ubuntu.sh` installe `openssl 3.0.2`/`xz 5.4.1`/`nginx 1.18.0`; Trivy les voit instantanément, GVM les voit après `nmap/ssh` scan (démo `T01-T02`).

---

## 3. SIEM / Endpoint telemetry — Wazuh vs Osquery

| Critère | **Wazuh** (`wazuh/wazuh-manager:4.8.0` + `wazuh-indexer` + `dashboard`) | **Osquery** (agent léger, SQL sur hôte) |
|---|---|---|
| **Détection** | SIEM complet: règles `rootcheck`, `FIM`, `syscheck`, `vuln-detector` (CVE via NVD feed), corrélation Wazuh, alertes `sca`. Natif sur logs `auth, auditd, suricata`. | Endpoint visibility via SQL (`select * from deb_packages where name='openssl'`). Pas de SIEM central, mais **très précis** pour inventory temps réel; peut détecter drift, CIS. |
| **Empreinte** | **Lourde**: stack ELK-like (indexer OpenSearch) ≈2 GB RAM + dashboard. Agent `wazuh-agent` ≈100 MB. | **Ultra-léger**: binaire `osqueryd` ~30 MB RAM, requêtes `SELECT` instantanées, pas de central. |
| **Licence** | **GPLv2** — open, pas de limite hôtes. Feed `wazuh` gratuit, air-gapped via offline ruleset. | **Apache-2.0** — Facebook/Meta, totalement libre, offline OK. |
| **Perf** | Central: indexer ingestion ~5k EPS (events/sec) par nœud, horizontal via cluster. Latence alerte 5–30s. | Distribué: chaque hôte répond en <100 ms; agrégation via `osquery TLS server` ou VMR `POST /inventory?osquery=`. Scales linéaire. |
| **Intégration VMR** | Webhook `WAZUH_URL` → VMR `dispatcher.ts` (format CEF). Lab: `wazuh-manager:55000` envoie `finding.created` via syslog/API. UI Grafana peut consommer `wazuh-indexer:9200`. | Collecteur `osquery` déjà prévu dans VMR collector (Go) comme `collectors.go:osqueryCollector` — résultats mappés en `software/ports/services` dans `inventory/routes.ts`. Pas de serveur central requis. |
| **Verdict VMR** | **Retenue SIEM** quand l'org veut centralisation + corrélation. | **Retenue telemetry** par défaut (déjà dans agent Go, zero-dépendances). Idéal air-gapped; Wazuh en extension lab-full. |

**Choix VMR:** agent embarque **Osquery** (léger, air-gapped) + connecteur **Wazuh** optionnel (`profile lab-full`) pour SIEM.

---

## 4. Orchestration patch — Ansible (AWX) vs Tactical RMM

| Critère | **Ansible + AWX 24** (`ansible 2.16`, collection `ansible.windows`/`community.general`, AWX 24) | **Tactical RMM** (Go + Django, agent MeshCentral) |
|---|---|---|
| **Détection / patch coverage** | Idempotent via `ansible.windows.win_updates` (KB), `apt/yum/dnf`, `snap`, `win_package`/`chocolatey` (chrome/7zip/openssl). `check_mode: true` = dryRun, `changed_when` = idempotence. AWX job template = audit + `signature .sig` Ed25519. | Scripts PowerShell/Bash + checks détection patch; bon sur Windows (RMM traditionnel). Moins outillage Linux déclaratif. |
| **Empreinte** | **Moyenne**: contrôleur AWX (postgres+redis) ≈1.5 GB RAM, mais pas d'agent sur cible (SSH/WinRM). | **Légère côté serveur** (~500 MB) mais **agent lourd** `tacticalagent` toujours connecté (WebSocket Mesh). |
| **Licence** | **GPLv3** (Ansible) + **Apache-2.0** (AWX) — 100% open, air-gapped (collections vendored, playbooks signés `.sig`). AWX 24 supporte execution environments offline. | **AGPL-adjacent / Tactical**: open core mais dépendance MeshCentral + licence mixte; moins adapté air-gapped strict. |
| **Perf** | Parallèle `forks=20` par défaut; 1k hôtes en <10 min pour `apt update` via bastion. AWX queue jobs, callback `POST /api/v1/remediations/:id/result`. | Temps réel (WebSocket); 1k hôtes ok mais mesh central = point de fragilité, pas de `check_mode` natif. |
| **Intégration VMR** | Natif: playbooks `ansible/playbooks/{precheck,windows_patch,linux_patch,application_update,postcheck,validation,rollback}.yml` signés via `sign_playbooks.py` (Ed25519, même `pki.ts`). Dynamic inventory `vmr_inventory.py` (`GET /devices?group=`). AWX bridge `triggerAwxJob(playbook,limit,extraVars)` dans `remediation/routes.ts` (même `payloadHash` + `maintenance_window` gate). Agent Go et AWX convergent sur `POST /:id/result` + `realtime.ts`. | Possible via scripts, mais pas d'idempotence vérifiable ni de pre/post-check unifié. Pas retenu pour F05/F09 (snapshot/rollback). |
| **Verdict VMR** | **Retenue obligatoire** (cahier §8 scénarios 8.1/8.2 + §21 validation/rescan + §F09 rollback). Tactical documenté comme alternative RMM mais écarté pour air-gapped + exigible `dryRun` avant live. | **Écarté** (conservé en benchmark pour complétude). |

**Idempotence proof (Ansible):** chaque playbook utilise `changed_when` + `check_mode` et est vérifié par `sign_playbooks.py --verify`.

---

## Synthèse — Choix VMR et mapping lab

| Couche | Primaire (prod air-gapped) | Extension lab (`--profile lab-full`) | Raison |
|---|---|---|---|
| Inventaire | **OCS Inventory** | + GLPI (CMDB/ticketing) | Empreinte faible, API simple |
| Vuln scan | **Trivy** (agent) | + **GVM/OpenVAS** (réseau) | Agent ultra-léger + couverture réseau |
| SIEM / host | **Osquery** (collector Go) | + **Wazuh** (SIEM central) | Léger par défaut, SIEM si besoin |
| Orchestration | **Ansible + AWX 24** | — (pas de Tactical) | Idempotence + air-gapped + rollback F09 |

Tous les services lab sont **isolés** (`lab/docker-compose.lab.yml` avec `profiles: ["lab-full"]` et réseau `192.168.56.0/24` host-only Vagrant). Le `docker compose up` par défaut reste `postgres + backend + frontend` uniquement, conforme contrainte Windows-native (`DATABASE_URL=file:./dev.db`, `prisma/schema.sqlite.prisma`, `vmrctl.js/run-windows.*`, 0 Docker obligatoire pour `npm run dev`).

---

## Références (versions planchers respectées)

- Node >=22.19.0, Prisma 5.14 (floor per `backend/package.json`, 5.22.0 installed), Next 16.3.4, Go 1.27 (`agent/supervisor/go.mod`), Ansible 2.16, AWX 24
- Images lab figées: `greenbone/openvas-scanner:23`, `wazuh/wazuh-manager:4.8.0`, `ocsinventory/ocsinventory-docker-image:2.12`, `diouxx/glpi:10`, `grafana/grafana:10.4.0`
- Fixtures vulnérables (lab uniquement, `Vagrantfile` + `vulnerable/*.sh|*.ps1`): `openssl 3.0.2-0ubuntu1.12`, `xz-utils 5.4.1`, `nginx 1.18.0`, `chrome 120`, `7zip 22.01`

