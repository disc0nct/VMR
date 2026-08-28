# VMR — Vulnerability Management & Remediation Platform — Design Spec

**Date:** 2026-08-28
**Deployment:** On-Prem Only (single-tenant, air-gapped capable)
**Stack:** TypeScript (Next.js 14 frontend, NestJS/Express backend), PostgreSQL 16 + RLS-ready, Redis 7, NATS JetStream, MinIO (S3), Go supervisor + Python collectors (agent)
**Status:** Approved for MVP Build

---

## 1. Goal & Constraints

Build a production-ready on-prem vulnerability management platform that discovers, prioritizes and fixes vulnerabilities on managed Windows/Linux devices via lightweight agents. All communication encrypted + authenticated, remediation gated by approval + maintenance windows + verification, auditable and reversible.

**Global Constraints (apply to every task):**
- On-Prem Only: no cloud dependency, single docker-compose/helm install, offline CVE bundle import
- TLS 1.2+ everywhere, mTLS agent↔server, Ed25519 binary/policy signing, Vault/encrypted env for secrets
- RBAC (SuperAdmin, Analyst, Operator, Auditor, Viewer) + MFA (TOTP/WebAuthn) + append-only hash-chained audit log
- Least privilege, rate limiting (token bucket), no unauthorized scanning (consent_scope enforced)
- Node >=20, Next.js 14, TypeScript strict, Prisma/Drizzle, Postgres 16, Redis 7, NATS JetStream 2.10

---

## 2. Architecture — Modular Monolith (evolves to microservices)

### 2.1 Topology

```
Devices (Win/Linux) --mTLS+Signed JSON over HTTPS/WSS:443--> API Gateway+Enrollment
Agentless (SSH/WinRM) --------------------------------------->|
                                                             v
                                          Backend API (modular monolith)
                                          ┌─────────────────────────────────┐
                                          │ modules: auth/rbac/audit,      │
                                          │ inventory, vuln-intel, risk,   │
                                          │ remediation, policy/scheduler, │
                                          │ reporting, integration hub      │
                                          └──────┬──────────────────────────┘
                                                 │            │           │
                                          Postgres◄──────────►│◄─────►Redis
                                                 │            │           │
                                          NATS JetStream ◄────┘     MinIO/S3
                                                 │
                                          Worker pool (scheduler/intel/risk/remediator)
                                                 │
                                          Intel feeds (NVD, KEV, MSRC, RHSA) offline bundle
                                                 │
                                          Console (Next.js) ←→ API ←→ Operators/Analysts/Auditors
```

### 2.2 Communication & Tenancy

- Agent poll 60s jittered + WebSocket push for commands; heartbeat carries inventory delta hash.
- Server→Agent commands queued in NATS topic `commands.{device_id}`, delivered on next contact. Agent validates server Ed25519 + nonce + replay window (5m).
- Tenant: single-tenant on-prem — `tenant_id` column present for future SaaS but RLS disabled by default; all tables seeded with `tenant = default`.
- Hybrid relay not needed for on-prem; design keeps `relay/` stub for future.

### 2.3 Mermaid (rendered view)

```mermaid
flowchart TB
    A1[Windows Agent - Go svc + Python] -->|mTLS| GW[API Gateway]
    A2[Linux Agent - systemd + Python] -->|mTLS| GW
    A3[Agentless - SSH WinRM] --> GW
    GW --> API[Backend API]
    API --> DB[(Postgres)]
    API --> REDIS[(Redis)]
    API --> Q[(NATS JetStream)]
    Q --> WK[Workers - Intel Risk Remediator Scheduler]
    WK --> FEED[[Offline CVE Bundle - NVD KEV MSRC]]
    API --> S3[(MinIO - evidence)]
    API --> FE[Console - Next.js]
    API --> IH[Integration Hub - SIEM Ticketing Webhooks]
```

---

## 3. Agent — Lightweight, Resilient, Tamper-Resistant

### 3.1 Install

- Windows: MSI (WiX) installs Go supervisor as Win32 Service + Python venv + `C:\ProgramData\VMR\`. Linux: `.deb/.rpm` + `vmr-agent.service` (systemd).
- Installer baked with `enrollment_token` (JWT, 15m expiry) + `server_url` + `tenant CA pin`. First run: generate Ed25519 keypair, send CSR, server issues device cert ( EST-over-HTTPS).

### 3.2 Collectors (pluggable, signed)

- `os`: version/build/patch (Win: `win32_quickfixengineering` + WU history; Lin: `/etc/os-release` + `dpkg -l`/`rpm -qa`)
- `software`: registry Uninstall + dpkg/rpm/snap, emit `{name,version,vendor,cpe_hint}`
- `ports`: `Get-NetTCPConnection` / `ss -tulpn`
- `services`: `sc query` / `systemctl list-units --type=service`
- `certs`: Win cert store + `/etc/ssl/certs`
- `config`: CIS Level1 checks (firewall, password policy, audit, TLS). Each collector returns JSON + sha256.

### 3.3 Detection & Offline

- Agent runs signed Lua/Python sandbox plugins (policy bundle `policies/*.sig` verified Ed25519). Local match is coarse; server does full CPE→CVE correlation.
- Offline: SQLite `cache.db` queues reports up to 7 days (WAL). Heartbeat backoff 1s→5s→30s→5m.

### 3.4 Execution

Allow-list actions only:
`patch_install | pkg_update | software_remove | service_disable | registry_set | firewall_rule | config_hardening | script_run_sandboxed`
Each task JSON contains `id, action, params, payload_hash, signature, approval_id`. Agent validates, executes in low-priv child, captures exit+stdout, takes pre/post snapshot hash, reports attestation.

### 3.5 Update & Tamper

- Updates: server publishes delta + manifest `.sig`; agent verifies, stages to `.next`, hash-check, watchdog restarts.
- Tamper: service ACL (Win DACL / Linux 0700), binary sig check on start, config HMAC, watchdog, hash-chained local logs.

---

## 4. Vulnerability Detection

- **Ingestor** (cron daily 02:00 + on bundle import): NVD 2.0 JSON, CISA KEV JSON, MSRC, RHSA/Ubuntu OVAL. Stored `vulnerabilities` + `patches`. Supports offline import: `vmrctl intel import bundle-2026-08-28.tar.gz --verify`.
- **Correlation:** software CPE → CVE join + OS patch missing (compare installed KB/package vs fixed_version) + config benchmark failures.
- **Risk Score (0-100):**
  ```
  risk = clamp( CVSS*4 + (isKEV?20:0) + exploitMaturity*3 + criticality*3 + exposure*2 + businessModifier )
  criticality: tier1=10 tier2=7 tier3=4 tier4=1 ; exposure: internet-facing +5 lateral +3
  ```
  SLA: KEV|CVSS>=9 → 24h/7d; High ≥7 →14d; Medium →30d; Low →60d.

---

## 5. Remediation Engine — Gated, Verifiable, Reversible

Flow: `Finding → Risk → Policy → RemediationTask(pending_approval) → Approver → Scheduler(window) → Dispatched → Executing → VerificationScan → verified_fixed|failed → rollback?`

- **Dry-run:** agent simulates (e.g., `apt --dry-run`) and reports would-change.
- **Maintenance windows:** per group cron `0 2 * * 6` + timezone, blackout holidays.
- **Approval:** RBAC gate; KEV requires 2 approvals if configured.
- **Rollback:** snapshot before: package versions, registry key, firewall rules. Windows restore point + `wusa /uninstall /kb:...`; Linux `yum history undo` / `apt install pkg=oldver`.
- **Verification:** re-run inventory + targeted check; diff evidence JSON; mark verified only if CVE no longer matches.

All steps emit `AuditEvent` with `before/after` hashes.

---

## 6. Policy & Automation

Tables: `policies(type, config_json, enabled, updated_by)` types: `scan_freq`, `sla`, `auto_remediate`, `exclusion`, `maintenance_window`, `group`.

- Scan freq: critical daily, standard weekly, on-demand via `POST /scans/trigger`.
- Exclusion: `{cve, asset_selector, expires_at, justification, approved_by}` — auto-expires, surfaced in reports.
- Prioritization: queue `ORDER BY is_kev DESC, risk DESC, sla_due ASC`.
- Playbooks YAML (`/playbooks/*.yaml` signed):
  ```yaml
  - trigger: kev_added
    condition: risk > 90
    actions: [{create_ticket: jira}, {notify: slack}, {schedule_remediation: {window: prod_sat}}]
  ```

---

## 7. Security

- mTLS + TLS1.3, HSTS, cert pinning, no secrets in logs.
- Enrollment: OTK JWT (15m) → CSR → device cert (1y, auto-renew 30d before expiry) → CRL on deprovision.
- Backend: RBAC middleware, MFA, audit hash chain `h_n = sha256(h_{n-1} || event_json)`, rate limit 100 req/60s/user + 1000/ip, secrets via Vault dev file or Docker secret + AES-GCM at rest.
- Artifacts: remediation scripts stored in MinIO `artifacts/` with cosign sig + SLSA provenance.

---

## 8. Dashboards & Reporting — Forensic Console

Design tokens (see `/frontend`): slate `#0F172A/#1E293B`, amber `#F59E0B`, vermilion `#DC2626`, teal `#14B8A6`, stone `#E7E5E4`. Type: Space Grotesk (KPI) + Inter (tables) + JetBrains Mono (CVE/hashes). Signature: Evidence Diff Viewer (before/after split with hash attestation).

Views:
- Analyst: findings queue (KEV badge, risk sparkline), asset drill, CVE detail + exploit refs.
- Operator: remediation kanban + calendar + failures/rollback.
- Exec: burndown, MTTR, SLA compliance, coverage %.
- Auditor: immutable log, CIS report, PDF export with evidence bundle zip.

Evidence: `evidence/{device_id}/{finding_id}/{pre,post}.json` + diff stored SHA256.

---

## 9. Integrations — On-Prem Focus

- SIEM: Splunk/Elastic webhook (HMAC) + CEF.
- Ticketing: Jira/ServiceNow (poll or webhook) bi-di status.
- IdP: OIDC/SAML (Keycloak/Authentik/ADFS) + SCIM stub.
- Patch repos: WSUS, Artifactory/Nexus, local apt mirror.
- CLI `vmrctl` (Go): `enroll`, `intel import`, `agent status`, `scan trigger`.
- Webhooks outbound signed; inbound via Integration Hub allow-list.

---

## 10. Data Model (Prisma)

See `backend/prisma/schema.prisma` (single source). Key entities: Tenant, User, UserRole, Device, Agent, Software, Vulnerability, Finding, Scan, Policy, RemediationTask, Patch, AuditEvent, ComplianceReport. Relations & indexes noted in schema file; RLS-ready `tenantId` on every table.

---

## 11. API (excerpt)

- `POST /api/v1/enroll` (OTK JWT) → device cert
- `POST /api/v1/agents/:id/heartbeat` (mTLS) → commands[]
- `POST /api/v1/agents/:id/inventory` → findings created
- `GET /api/v1/findings?risk_min=80&kev=true` ; `POST /api/v1/findings/:id/triage`
- `POST /api/v1/remediations` (create) → `POST /api/v1/remediations/:id/approve` → `POST /api/v1/remediations/:id/schedule`
- `POST /api/v1/scans/trigger` ; `GET /api/v1/reports/compliance?period=30d`
- `POST /api/v1/intel/import` (multipart bundle)
- `GET /api/v1/audit?from=&to=` ; RBAC enforced per route.

---

## 12. Agent Protocol

```
1. enroll: POST /enroll {otk, csr} -> {deviceCert, caChain, agentId}
2. heartbeat: POST /heartbeat {agentId, inventoryHash, status} mTLS -> {commands: [{id, action, paramsHash, sig}]}
3. inventory: POST /inventory {full: bool, collectors: {...}} -> {accepted: true}
4. result: POST /tasks/:id/result {exitCode, stdout, preHash, postHash, attestationSig}
```

Nonce + timestamp + replay cache (5m).

---

## 13. Phases — On-Prem

**MVP (8-10w):** Compose stack + auth/RBAC/audit + agent (heartbeat/inventory) + offline intel import + risk scorer + findings queue + gated remediation (pkg_update/patch_install dry-run+approve+verify) + evidence + basic SIEM webhook.
**Phase 2:** Self-update, CIS benchmarks, agentless SSH/WinRM, maintenance windows UI, playbooks, ticketing bi-di, hardening.
**Enterprise:** SCIM, FIPS, scale (read replicas, NATS clustering), plugin marketplace, TPM attestation, compliance PDFs, HA postgres.

---

## 14. Open Questions Resolved

- On-Prem Only confirmed — no multi-tenant SaaS, no cloud relay, bundle import required.
- Stack free choice — using TS shared types.
- Gated remediation — approval required, auto only if policy explicitly allows.
- Visual mockups — to be delivered via companion in `frontend/` scaffold.

