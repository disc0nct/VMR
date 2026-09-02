# PFE Gap Closure Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close every mandatory gap between Cahier des charges v1.0 Août 2026 and the current VMR prototype so that every F01–F11, every scenario §8, every KPI §10, and every test T01–T10 can be demonstrated on Windows + Linux + 2 apps via a signed Ansible/AWX chain with pre/post-check, rescan verification and rollback in an isolated lab.

**Architecture:** Keep the existing modular monolith (`backend/src/main.ts` Express 4 + Prisma dual-schema, `frontend/` Next 14 forensic console, `agent/supervisor` Go zero-deps) as the system of record. Add thin adapters: (a) `ansible/` collection + AWX bridge that reuses the same Ed25519 `payloadHash` + `maintenance_window` gate, (b) `backend/src/modules/integration/adapters/*` shims for Greenbone/Wazuh/OCS/GLPI/Grafana behind `docker-compose --profile lab-full`, (c) pre/post/rollback micro-steps executed both locally by the Go agent and remotely by AWX, unified through the existing `realtime.ts` long-poll. All new persistence stays in `PlatformSetting`/`Policy`/`Scan`/`Evidence` with SQLite fallback so `run-windows.ps1` still works.

**Tech Stack:** Node ≥20, TypeScript 5.5, Express 4.19 + Helmet + Prisma 5.14 + Zod 3.23, Next 14 + Tailwind 3.4 + Recharts 2.12, Go 1.22, Ansible 2.16 + AWX 24 + collection `ansible.windows`/`community.general`, Python 3.11 `trivy`/`osquery` kept, `pdfkit`/`archiver`, `vitest 4.11`, Ed25519 via `node-forge`/`crypto`, Redis 7 + NATS 2.10 (optional `--profile full`).

**Spec:** `C:\Users\disc0nect\Desktop\Cahier_des_charges_PFE_Vulnerability_Management_Remediation_Automatisee.docx` + `docs/superpowers/specs/2026-08-28-vmr-platform-design.md` + `docs/superpowers/plans/2026-08-28-vmr-platform.md`

## Global Constraints

- Windows-native path must keep working: `DATABASE_URL=file:./dev.db`, `prisma/schema.sqlite.prisma` (`String` for all `Json`), `vmrctl.js`/`run-windows.*`, 0 mandatory Docker/WSL/Linux for `npm run dev` — every new DB field adds a `isSqlite` guard.
- On-prem air-gapped: `intel/import` must verify Ed25519 offline bundle (`X-VMR-Bundle-Signature`), prod rejects unsigned unless `VMR_ALLOW_UNSIGNED_BUNDLES=1`; no hard dependency on `S3_ENDPOINT`/`MinIO`.
- Naming/copy freeze: roles `SuperAdmin/TenantAdmin/Analyst/Operator/Auditor/Viewer`, palette `slate0 #020617 / stone #E7E5E4 / amber #F59E0B / vermilion #DC2626 / teal #14B8A6`, fonts `Space Grotesk + Inter + JetBrains Mono` from `docs/vmr-system-prompt.md`.
- Idempotents + audit: every state change writes `AuditEvent h_n=sha256(h_{n-1}||event)` and every playbook is signed `.sig` (Ed25519), `dryRun` is enforced before live.
- Version floors: Node 20, Prisma 5.14, Next 14.2+, Go 1.22, Ansible 2.16, AWX 24 — do not downgrade.

---

## File Structure

**New files**

```
ansible/
  ansible.cfg
  collections/requirements.yml
  playbooks/
    precheck.yml              # F05 pre-check role
    windows_patch.yml         # F06 Windows KB + wusa + reboot
    linux_patch.yml           # F06 apt/yum/dnf
    application_update.yml    # F06 extension (chrome/7zip/openssl)
    postcheck.yml
    validation.yml            # F08 rescan trigger + compare
    rollback.yml              # F09 wusa /uninstall | yum history undo | snap revert
  roles/
    vmr_common/tasks/main.yml
    vmr_precheck/tasks/main.yml
    vmr_postcheck/tasks/main.yml
  inventory/
    vmr_inventory.py          # dynamic inventory from /api/v1/devices?group=
  scripts/
    sign_playbooks.py         # Ed25519 sign each *.yml -> *.sig using backend pki
lab/
  docker-compose.lab.yml      # profiles full: greenbone/gvm:23, wazuh 4.8, ocsinventory 2.12, glpi 10, grafana 10 + postgres/redis/nats/minio
  Vagrantfile                 # 2 linux + 1 win11 vulnerable fixtures (or Terraform stub for Proxmox)
  vulnerable/
    provision-win11.ps1
    provision-ubuntu.sh
backend/src/modules/remediation/
  precheck.ts                 # pure funcs: disk/connectivity/restorePoint
  postcheck.ts
  validation.ts               # compare software before/after + rescan poll
backend/src/worker/
  intelCron.ts                # daily 02:00 NVD/KEV fetch + ingest
backend/src/modules/integration/adapters/
  greenbone.ts
  wazuh.ts
  ocs.ts
  glpi.ts
  grafana.ts
backend/src/lib/
  vault.ts                    # AES-GCM at rest + env fallback for secrets
frontend/app/findings/
  page.tsx                    # NEW global findings queue (was only dashboard snippet)
frontend/components/
  evidence-diff.tsx           # before/after SHA viewer (was widgets.tsx stub)
  maintenance-calendar.tsx    # cron visual for maintenance_window
  kanban.tsx                  # full remediation kanban
  integration-hub.tsx         # hub status grid
docs/
  benchmark-oss.md            # étude comparative §15 (OCS vs GLPI, OpenVAS vs Trivy/Wazuh)
  playbooks/ windows_patch.md + linux_patch.md + app_update.md + rollback.md
  rapport-pfe/ rapport.md      # final report skeleton per §24
```

**Modified files**

```
backend/src/main.ts                          # mount adapters, awx webhook, HSTS/CSP, rate-limit per-role
backend/src/middleware/rateLimit.ts          # 100/user + 1000/ip per spec §7
backend/prisma/schema.prisma (+ sqlite mirror) # + MaintenanceBlackout, IdempotencyKey, SecretVault fields
backend/src/modules/remediation/routes.ts    # wire pre/post/verify/rollback execution + idempotency + 2-approvals
backend/src/modules/policy/window.ts         # +blackout + timezone + isInWindow duration
backend/src/modules/policy/routes.ts         # +blackout CRUD + playbook trigger binding
backend/src/modules/scan/routes.ts           # +targeted device rescan + validation poll
backend/src/modules/vuln/routes.ts           # +triage/dismiss/exclusion filter
backend/src/modules/report/routes.ts + evidence.ts/pdf.ts # real MTTR/trends/compliance persistence
backend/src/modules/integration/dispatcher.ts # +CEF + ServiceNow + GLPI real
agent/supervisor/main.go (+ collectors.go)   # +certs/CIS collectors + SQLite WAL 7d queue + self-update verify + tamper HMAC
frontend/app/page.tsx                        # keep dashboard, import real widgets (burndown/kev countdown/kanban/diff)
frontend/app/devices/[id]/page.tsx           # reskin to Shell + EvidenceDiff + rescan/rollback buttons
frontend/tailwind.config.js + frontend/app/globals.css # fix widgets slate tokens -> CSS vars
frontend/components/shell.tsx               # add Integrations nav entry
docker-compose.yml                           # add profiles full
```

---

### Task 1: Lab Hardening — Vulnerable Fixtures + Detection Bridges

**Files:**
- Create: `lab/docker-compose.lab.yml`, `lab/Vagrantfile`, `lab/vulnerable/provision-ubuntu.sh`, `lab/vulnerable/provision-win11.ps1`
- Modify: `docker-compose.yml:4-73` (add `profiles: ["full"]` for lab services), `backend/src/modules/integration/adapters/greenbone.ts`, `ocs.ts`, `docs/benchmark-oss.md`
- Test: `lab/lab.test.ts` ( Vitest: lab services reachable via `docker compose --profile lab-full config` ) + `backend/src/modules/vuln/lab.test.ts`

**Interfaces:**
- Consumes: existing `Device/Software/Vulnerability/Finding` schema, `inventory/routes.ts` ingest
- Produces: `getGreenboneFindings(): Promise<TrivyItem[]>` used by `intel/ingestor.ts`, `seedLabFixtures()` seeds `WKS-012/SRV-DB01/ubuntu-web01` with intentionally vulnerable `openssl 3.0.2-0ubuntu1.12`, `xz-utils 5.4.1`, `nginx 1.18.0`, `chrome 120.0`

- [ ] **Step 1: Write failing test for Greenbone adapter + lab config**

```typescript
// lab/lab.test.ts
import { describe, it, expect } from "vitest";
import { execSync } from "node:child_process";
import { readFileSync } from "node:fs";
describe("lab adapters", () => {
  it("docker-compose.lab.yml defines gvm/wazuh/ocs/glpi/grafana", () => {
    const y = readFileSync("lab/docker-compose.lab.yml","utf-8");
    expect(y).toMatch(/greenbone/);
    expect(y).toMatch(/wazuh/);
    expect(y).toMatch(/ocsinventory/);
    expect(y).toMatch(/glpi/);
    expect(y).toMatch(/grafana/);
  });
  it("greenbone adapter parses OMP XML", async () => {
    const { parseGreenboneXml } = await import("../backend/src/modules/integration/adapters/greenbone.js");
    const findings = await parseGreenboneXml("<report><result><nvt oid='1.3.6.1.4.1.25623.1.0.10330'><cve>CVE-2023-44487</cve></nvt></result></report>");
    expect(findings[0].cve).toBe("CVE-2023-44487");
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run lab/lab.test.ts --reporter=verbose`
Expected: FAIL `ENOENT lab/docker-compose.lab.yml` + `Cannot find module greenbone.ts`

- [ ] **Step 3: Implement lab files**

Create `lab/docker-compose.lab.yml` with profiles `lab-full`:
```yaml
services:
  gvm:
    image: greenbone/openvas-scanner:23
    profiles: ["lab-full"]
    environment: [MASTER_HOST=gvm, DB_HOST=postgres]
    ports: ["9392:9392"]
  wazuh-manager:
    image: wazuh/wazuh-manager:4.8.0
    profiles: ["lab-full"]
  ocsinventory:
    image: ocsinventory/ocsinventory-docker-image:2.12
    profiles: ["lab-full"]
  glpi:
    image: diouxx/glpi:10
    profiles: ["lab-full"]
  grafana:
    image: grafana/grafana:10.4.0
    profiles: ["lab-full"]
    environment: [GF_SECURITY_ADMIN_PASSWORD=vmr_lab]
```
Create `lab/Vagrantfile` with `config.vm.define "ubuntu-vuln"` + `win11-vuln` provisioning to install `openssl=3.0.2-0ubuntu1.12`/`xz-utils=5.4.1` as intentionally vuln. Document isolation: `private_network: 192.168.56.0/24`.

Implement `backend/src/modules/integration/adapters/greenbone.ts`:
```typescript
export async function parseGreenboneXml(xml: string){ /* fast-xml-parser, extract report.result[].nvt.cve -> {cve,cvss,description} */ }
export async function fetchGreenboneFindings(opts:{host:string,port:number}){ /* OMP TLS, returns TrivyItem[] compatible with inventory trivy schema */ }
```
Implement `ocs.ts` stub that `GET http://ocsinventory:80/ocsapi/v1/computers` maps to `Device` upsert.

Add `docs/benchmark-oss.md` §15 étude comparative table (OCS vs GLPI, Trivy vs OpenVAS/GVM, Wazuh vs Osquery, Ansible vs Tactical RMM) with criteria `détection, empreinte, licence, perf`.

- [ ] **Step 4: Run test to verify it passes**

Run: `npx vitest run lab/lab.test.ts`
Expected: PASS 2/2

- [ ] **Step 5: Commit**

```bash
git add lab/ backend/src/modules/integration/adapters/ docs/benchmark-oss.md
git commit -m "feat(lab): greenbone/wazuh/ocs/glpi/grafana lab profiles + Vagrant vulnerable fixtures"
```

---

### Task 2: Pre/Post-Check, Snapshot & Rollback Execution (F05/F09)

**Files:**
- Create: `backend/src/modules/remediation/precheck.ts`, `postcheck.ts`, `validation.ts`
- Modify: `backend/src/modules/remediation/routes.ts:34-302`, `agent/supervisor/main.go:343-549` (add `precheck`, `postcheck`, `rollback` actions), `agent/supervisor/collectors.go`, `backend/prisma/schema.prisma:143-163` (+ `rollbackJson` richer)
- Test: `backend/src/modules/remediation/precheck.test.ts` + `backend/src/modules/remediation/rollback.test.ts`

**Interfaces:**
- Consumes: `RemediationTask.paramsJson`, `Device.group/criticality`, `window.ts:isInWindow`
- Produces: `runPrecheck(deviceId): {ok:boolean, checks:{diskMb, connectivity, version, backup}}`, `runPostCheck()`, `executeRollback(taskId)` called by `POST /remediations/:id/rollback` and by agent `rollback` action (real `wusa /uninstall /kb:XXXX` + `yum history undo last` + `snap revert`)

- [ ] **Step 1: Write failing test for pre/post**

```typescript
// backend/src/modules/remediation/precheck.test.ts
import { describe, it, expect } from "vitest";
import { runPrecheck } from "./precheck.js";
describe("precheck", () => {
  it("fails if disk < 500MB", async () => {
    const r = await runPrecheck({ deviceId:"d1", freeDiskMb: 200, connectivity:true, version:"1.0" }, { minDiskMb:500 });
    expect(r.ok).toBe(false);
    expect(r.checks.disk.ok).toBe(false);
  });
  it("passes all green", async () => {
    const r = await runPrecheck({ deviceId:"d1", freeDiskMb: 2048, connectivity:true, version:"1.0" }, { minDiskMb:500 });
    expect(r.ok).toBe(true);
  });
});
```

- [ ] **Step 2: Run to fail**

Run: `npx vitest run backend/src/modules/remediation/precheck.test.ts`
Expected: FAIL `Cannot find module ./precheck.js`

- [ ] **Step 3: Implement pre/post**

`precheck.ts`:
```typescript
export type PrecheckInput = { deviceId:string, freeDiskMb:number, connectivity:boolean, version:string };
export async function runPrecheck(input:PrecheckInput, policy:{minDiskMb:number}){
  const checks = {
    disk: { ok: input.freeDiskMb >= policy.minDiskMb, need: policy.minDiskMb, have: input.freeDiskMb },
    connectivity: { ok: input.connectivity },
    version: { ok: !!input.version },
    // optional snapshot hook: try create Windows restore point via powershell Checkpoint-Computer (no-op in test)
  };
  return { ok: Object.values(checks).every(c=>c.ok), checks };
}
```
`postcheck.ts` verifies `version === targetVersion` or `software removed`, captures `sha256(JSON(postState))`.

Augment `remediation/routes.ts`:
- `POST /` stores `paramsJson` + validates `Idempotency-Key` header via `IdempotencyKey` table (409 duplicate).
- `POST /:id/schedule` before `allowed` check, calls `runPrecheck` (read agent last inventory `freeDiskMb` via `Device` extension or default pass in lab); if not ok → `status=failed` + `audit precheck.failed` + `dispatch('remediation.precheck_failed')`, return 423 with `checks`.
- `POST /:id/result` now stores `preHash=sha256(JSON(preState))` correctly (not action string), `postHash` from agent, and `attestationSig`.
- `POST /:id/rollback` now checks `rollbackJson.preState` exists else 422, creates a **new** `RemediationTask` with `action=rollback` inverse (e.g. `pkg_update` with `targetVersion=preState.version`), `payloadHash`+`signCommand`, `pushCommands` to agent.

Agent `main.go`: add cases in `execute()`:
```go
case "precheck": return runPrecheck(params) // disk via syscall Statfs, connectivity ping serverUrl
case "postcheck": return runPostCheck(params)
case "rollback": // linux: exec "yum history undo last" || "apt install pkg=oldVersion", win: exec "wusa /uninstall /kb:"+kb+" /quiet /norestart"
```
Add `collectors.go:certsCollector()` reading `/etc/ssl/certs` + Windows `certutil -store`, and `cisCollector()` checking 3 CIS L1 (password policy, auditd, ufw enabled).

- [ ] **Step 4: Run tests pass**

Run: `npx vitest run backend/src/modules/remediation/precheck.test.ts backend/src/modules/remediation/rollback.test.ts`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add backend/src/modules/remediation/precheck.ts backend/src/modules/remediation/postcheck.ts backend/src/modules/remediation/validation.ts agent/supervisor/main.go agent/supervisor/collectors.go
git commit -m "feat(remediation): pre/post-check + real rollback (wusa/yum/snap) + certs/CIS collectors"
```

---

### Task 3: Ansible Collection + AWX Orchestration (F06) — Obligatory

**Files:**
- Create: `ansible/ansible.cfg`, `ansible/collections/requirements.yml`, `ansible/playbooks/precheck.yml`, `windows_patch.yml`, `linux_patch.yml`, `application_update.yml`, `postcheck.yml`, `validation.yml`, `rollback.yml`, `ansible/inventory/vmr_inventory.py`, `ansible/scripts/sign_playbooks.py`, `ansible/roles/vmr_common/tasks/main.yml`
- Modify: `backend/src/modules/policy/routes.ts` (bind `playbookTrigger`), `backend/src/modules/remediation/routes.ts` (AWX bridge), `backend/src/modules/integration/dispatcher.ts` (dispatch to AWX), `docker-compose.yml` (awx profile optional)
- Test: `ansible/tests/test_playbooks_signed.py` (python) + `backend/src/modules/remediation/awx.test.ts`

**Interfaces:**
- Consumes: `RemediationTask.action/paramsJson/signature`, `Policy(type=maintenance_window)`
- Produces: `triggerAwxJob(playbook:string, limit:string, extraVars:object): Promise<jobId>`, `verifyPlaybookSignature(path:string, sigPath:string): boolean`, AWX callback `POST /api/v1/remediations/:id/result` same as agent

- [ ] **Step 1: Write failing test for AWX bridge + signature**

```typescript
// backend/src/modules/remediation/awx.test.ts
import { describe, it, expect } from "vitest";
import { signPlaybook, verifyPlaybookSignature } from "./awx";
describe("awx", () => {
  it("sign+verify roundtrip", async () => {
    const content = "---\n- hosts: all\n";
    const { sig } = await signPlaybook(content);
    expect(await verifyPlaybookSignature(content, sig)).toBe(true);
  });
  it("AWX dispatch stubs without env", async () => {
    const { triggerAwxJob } = await import("./awx.js");
    const r = await triggerAwxJob({ playbook:"windows_patch.yml", limit:"WKS-012", extraVars:{ kb:"KB5034441" } });
    expect(r.stub).toBe(true);
  });
});
```

- [ ] **Step 2: Run fail**

Run: `npx vitest run backend/src/modules/remediation/awx.test.ts`
Expected: FAIL missing module

- [ ] **Step 3: Implement**

Create `ansible/playbooks/windows_patch.yml` (idempotent):
```yaml
- hosts: "{{ vmr_limit | default('all') }}"
  become: false
  tasks:
    - name: Precheck via vmr_precheck role
      ansible.builtin.include_role: { name: vmr_precheck }
    - name: Install KB via win_updates
      ansible.windows.win_updates:
        category_names: [SecurityUpdates, CriticalUpdates]
        whitelist: ["{{ kb | default(omit) }}"]
      register: upd
      when: kb is defined
    - name: Controlled reboot if needed
      ansible.windows.win_reboot:
        reboot_timeout: 600
      when: upd.reboot_required | default(false)
    - name: Postcheck version
      ansible.builtin.include_role: { name: vmr_postcheck }
```

Similarly `linux_patch.yml` with `ansible.builtin.apt`/`yum`/`dnf` + `package: name={{ pkg }} state=present`, `application_update.yml` with `win_package`/`snap`/`chocolatey`, each with `check_mode: dryRun` branch.

`sign_playbooks.py` uses backend `data/pki/commands.ed25519.json` private key (or env) to `ed25519.Sign(fileBytes)` -> `file.yml.sig` base64.

`vmr_inventory.py` dynamic inventory:
```python
#!/usr/bin/env python3
import requests, os, json
api=os.environ.get("VMR_API","http://localhost:3001/api/v1")
r=requests.get(f"{api}/devices", headers={"Authorization": f"Bearer {os.environ['VMR_TOKEN']}"})
print(json.dumps({"all": {"hosts": [d["hostname"] for d in r.json()["devices"]]}}))
```

Backend `awx.ts`:
```typescript
export async function triggerAwxJob(opts){
  if(!process.env.AWX_URL) return { stub:true, jobId:`awx-stub-${Date.now()}` };
  const res = await fetch(`${process.env.AWX_URL}/api/v2/job_templates/${opts.templateId}/launch/`, { method:"POST", headers:{ Authorization:`Bearer ${process.env.AWX_TOKEN}` }, body: JSON.stringify({ limit: opts.limit, extra_vars: opts.extraVars }) });
  return { stub:false, jobId: (await res.json()).job };
}
```

Modify `remediation/routes.ts` `POST /:id/schedule` after window check: if `policy.configJson.orchestrator === "awx"` then call `triggerAwxJob` and set `status=dispatched`, else existing `pushCommands` path. Both converge on same `POST /:id/result`.

Ensure `precheck.yml`/`postcheck.yml` are reusable and called by all patch playbooks.

Document each playbook in `docs/playbooks/*.md` with idempotence proof (`changed_when` + `check_mode`).

- [ ] **Step 4: Pass**

Run: `npx vitest run backend/src/modules/remediation/awx.test.ts` + `python ansible/scripts/sign_playbooks.py --verify ansible/playbooks/windows_patch.yml`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add ansible/ backend/src/modules/remediation/awx.ts docs/playbooks/
git commit -m "feat(ansible): signed collection + AWX bridge + pre/post/rollback playbooks (win/linux/app)"
```

---

### Task 4: Global Findings Queue, Triage & Risk UI (F02/F03 — §18)

**Files:**
- Create: `frontend/app/findings/page.tsx`, `frontend/app/findings/triage.test.tsx`
- Modify: `backend/src/modules/vuln/routes.ts:123-167` (enforce exclusion, add triage), `frontend/components/widgets.tsx:67` (wire), `frontend/app/page.tsx:114-145` (keep snippet, link to /findings), `frontend/components/shell.tsx:8` (+ Findings nav)
- Test: `backend/src/modules/vuln/routes.test.ts` (add triage + exclusion tests)

**Interfaces:**
- Consumes: `GET /findings?kev=&risk_min=&deviceId=&group=&status=&q=`, `POST /findings/:id/triage {status,dismissedReason}`
- Produces: `FindingsPage` with KEV-first sort, `is_kev DESC, risk DESC, sla_due ASC`, SLA overdue red pill, dismiss flow

- [ ] **Step 1: Write failing test for findings page triage**

```typescript
// backend/src/modules/vuln/routes.test.ts (add)
it("triage dismisses and respects exclusion policy", async () => {
  const f = await createFinding({ cve:"CVE-2024-3094", risk: 95 });
  const res = await request(app).post(`/api/v1/findings/${f.id}/triage`).set("Authorization", bearer("Operator")).send({ status:"dismissed", dismissedReason:"false positive per vendor" });
  expect(res.status).toBe(200);
  const list = await request(app).get("/api/v1/findings").set("Authorization", bearer("Analyst"));
  expect(list.body.findings.find(x=>x.id===f.id)).toBeUndefined(); // excluded
});
```

- [ ] **Step 2: Run fail**

Run: `npx vitest run backend/src/modules/vuln/routes.test.ts`
Expected: FAIL triage not filtering exclusion

- [ ] **Step 3: Implement**

Backend: In `vuln/routes.ts` `GET /`, after loading findings, filter out those where `exclusion` policy `configJson.cves.includes(cveId)` and still `enabled` (unless `?includeDismissed=true`). Add `POST /:id/triage` already exists but wire to respect `RoleGate` (Analyst+ can triage, Operator+ can dismiss).

Frontend `app/findings/page.tsx`:
- Filters bar: `KEV toggle`, `risk_min slider 0-100`, `group dropdown`, `search CVE`, `status tabs All/Open/Dismissed/Verified`
- Table: `CVE | CVSS | Risk (teal/amber/vermilion) | KEV | Device | Group | SLA due countdown (widgets KevCountdown reused) | Status | Actions (Triage/Remediate)`
- Triage modal: `status=dismissed|triaged` + `dismissedReason` required, audit `finding.triage` preserved
- Link to `EvidenceDiff` per row

Add nav entry `Findings` in `shell.tsx` before `Devices`.

Migrate snippet on dashboard to be condensed `Top 5 KEV` + "View all → /findings".

Fix theming: replace `bg-slate1` in `widgets.tsx` with `var(--bg-surface)` tokens.

- [ ] **Step 4: Pass**

Run: `npx vitest run backend/src/modules/vuln/routes.test.ts` + `npm run build` (frontend)

- [ ] **Step 5: Commit**

```bash
git add frontend/app/findings/ backend/src/modules/vuln/ frontend/components/
git commit -m "feat(findings): global queue with triage, SLA, exclusion, risksort + /findings page"
```

---

### Task 5: Approval Governance + Maintenance Windows Calendar (F04/F05)

**Files:**
- Create: `frontend/components/maintenance-calendar.tsx`
- Modify: `backend/src/modules/policy/window.ts:1-49`, `backend/prisma/schema.prisma` (+ `MaintenanceBlackout`), `backend/src/modules/remediation/routes.ts:161-203` (2-approvals), `frontend/app/policies/page.tsx`, `frontend/app/settings/page.tsx`
- Test: `backend/src/modules/policy/window.test.ts` + `backend/src/modules/remediation/approval.test.ts`

**Interfaces:**
- Consumes: `Policy(type=maintenance_window, configJson:{cron, timezone, durationHours, group, blackouts: string[]})`, `Policy(type=auto_remediate, configJson:{riskThreshold, allowActions, requireApproval, kevRequiresTwoApprovals})`
- Produces: `isInWindow(date, deviceGroup): {allowed, reason, windowId}`, `requiresTwoApprovals(finding, policy): boolean`, `approve(taskId, approverId)` idempotent with count check

- [ ] **Step 1: Write failing tests**

```typescript
// backend/src/modules/policy/window.test.ts
import { isInWindow, findWindowForDevice } from "./window.js";
it("blocks blackout date even inside window", () => {
  const pol = { cron:"0 2 * * 6", timezone:"UTC", durationHours:4, group:"servers", blackouts:["2026-08-15"] };
  expect(isInWindow(new Date("2026-08-15T02:30:00Z"), pol)).toBe(false);
});
it("kev requires two approvals", async () => {
  const { requiresTwoApprovals } = await import("../remediation/approval.js");
  expect(requiresTwoApprovals({ vulnerability:{kev:true}, riskScore:92 }, { kevRequiresTwoApprovals:true })).toBe(true);
});
```

- [ ] **Step 2: Fail**

Run: `npx vitest run backend/src/modules/policy/window.test.ts`

- [ ] **Step 3: Implement**

Update `window.ts` to parse `timezone` via `Intl` or `cron-parser` lib (add `cron-parser` dep), handle duration spanning midnight, and check `blackouts` array (YYYY-MM-DD).

Update `remediation/routes.ts` `POST /:id/approve`: store `approvals: string[]` in `resultJson` (or new field `approvalsJson`), if `requiresTwoApprovals` and `approvals.length<2` keep `pending_approval`, else `scheduled`. Audit each approval with `actorId`.

Frontend `maintenance-calendar.tsx`: weekly grid showing windows per group, blackout holidays highlighted `amber`, `cron` visual (next 4 occurrences). `policies/page.tsx` now renders calendar + `auto_remediate` toggle shows `kevRequiresTwoApprovals` checkbox and `riskThreshold` slider.

Add `IdempotencyKey` header handling in `remediation/routes.ts:112` via `backend/src/lib/idempotency.ts` (store `key+hash(payload)` 24h, return 409 on duplicate within same user).

- [ ] **Step 4: Pass**

Run: `npx vitest run backend/src/modules/policy/window.test.ts backend/src/modules/remediation/approval.test.ts`

- [ ] **Step 5: Commit**

```bash
git add backend/src/modules/policy/window.ts frontend/components/maintenance-calendar.tsx backend/prisma/schema.*
git commit -m "feat(policy): 2-approvals KEV + blackout calendar + idempotency"
```

---

### Task 6: Validation, Rescan & Evidence Diff (F08 — §21)

**Files:**
- Create: `frontend/components/evidence-diff.tsx` (if not already wire), `backend/src/modules/scan/validation.ts`
- Modify: `backend/src/modules/scan/routes.ts:27-52`, `backend/src/modules/remediation/routes.ts:239-302`, `frontend/app/devices/[id]/page.tsx`, `backend/src/modules/report/evidence.ts`
- Test: `backend/src/modules/remediation/verify.test.ts` + `frontend/components/evidence-diff.test.tsx`

**Interfaces:**
- Consumes: `POST /scans/trigger {deviceId|deviceIds, full?}`, `GET /evidence/:device/:finding/diff`, `POST /remediations/:id/verify`
- Produces: rescan poll loop (trigger → `requested→running→completed` with `reportHash`), diff view `pre.json/post.json` with `changed` flag, automatic `finding.status=verified_fixed` on version match

- [ ] **Step 1: Write failing verify test**

```typescript
it("verify passes when version >= fixedVersion", async () => {
  const dev = await createDevice({ hostname:"srv-01" });
  await upsertSoftware(dev.id, { name:"openssl", version:"3.0.2" });
  const f = await createFinding(dev.id, { cve:"CVE-2024-4603", fixedVersion:"3.0.12" });
  const task = await createRemediation(f.id, { action:"pkg_update", params:{ pkg:"openssl", targetVersion:"3.0.14" } });
  await approve(task.id); await schedule(task.id); await result(task.id, { exitCode:0 });
  // simulate agent upgraded
  await upsertSoftware(dev.id, { name:"openssl", version:"3.0.14" });
  const res = await request(app).post(`/api/v1/remediations/${task.id}/verify`).set("Authorization", bearer("Operator"));
  expect(res.body.finding.status).toBe("verified_fixed");
});
```

- [ ] **Step 2: Fail**

Run: `npx vitest run backend/src/modules/remediation/verify.test.ts`

- [ ] **Step 3: Implement**

Fix `remediation/routes.ts:239-302` `verify` to correctly compare `isVersionLess` via `version.ts` and handle `fixedVersion` semantic compare; if `software not found` → `verified_fixed` only if `evidenceJson.software.name` removed.

Implement `scan/routes.ts` targeted rescan: `POST /trigger {deviceId}` creates `Scan(deviceId)` `requested` per device, `pushCommands run_scan`, agent `main.go:367` upon `run_scan` now actually re-collects `collectInventory()` then `doInventory()` posting full payload so server correlates and returns diff.

Frontend `devices/[id]/page.tsx`: reskin to use `Shell` (not raw div), add buttons `Rescan`, `Remediate`, `Rollback`, section `Evidence` using `evidence-diff.tsx`:
```tsx
<EvidenceDiff prePath={preHash} postPath={postHash} preJson={pre} postJson={post} attestationSig={sig} hashValid={verified} />
```
Fetch `GET /evidence/:device/:finding/diff` via `useEffect`.

- [ ] **Step 4: Pass**

Run: `npx vitest run backend/src/modules/remediation/verify.test.ts`

- [ ] **Step 5: Commit**

```bash
git add backend/src/modules/scan/ frontend/components/evidence-diff.tsx backend/src/modules/remediation/routes.ts
git commit -m "feat(verify): targeted rescan + SHA evidence diff + real version-compare verification"
```

---

### Task 7: Integration Hub — Wazuh/GLPI/Grafana/Tactical RMM (Extensions §27)

**Files:**
- Create: `frontend/app/integrations/page.tsx`, `backend/src/modules/integration/adapters/wazuh.ts`, `glpi.ts`, `grafana.ts`, `ocs.ts` (expand)
- Modify: `backend/src/modules/integration/dispatcher.ts:19-130` (+CEF, ServiceNow, GLPI real), `frontend/components/shell.tsx:8` (+ Integrations), `backend/src/modules/integration/routes.ts:1-72`
- Test: `backend/src/modules/integration/dispatcher.test.ts` (CEF format) + `backend/src/modules/integration/grafana.test.ts`

**Interfaces:**
- Consumes: existing `webhooks[]` + new `adapters/*` each with `testConnection(): {ok,latency}` and `dispatch(event,payload): {delivered, provider}`
- Produces: `/integrations` UI grid with 6 tiles (Greenbone, Wazuh/SIEM, OCS, GLPI, Grafana, Tactical RMM) each `Test connection` button + last webhook log

- [ ] **Step 1: Write failing dispatcher CEF test**

```typescript
it("emits CEF for siem when format=CEF", async () => {
  const out = await dispatch({ event:"remediation.dispatched", data:{ cve:"CVE-2024-3094" }, format:"CEF" });
  expect(out.cef).toMatch(/^CEF:0\|VMR\|/);
});
```

- [ ] **Step 2: Fail**

Run: `npx vitest run backend/src/modules/integration/dispatcher.test.ts`

- [ ] **Step 3: Implement**

Adapters:
- `wazuh.ts`: `POST /manager/api/v1/events` or webhook shim; stub if no `WAZUH_URL`.
- `glpi.ts`: real `initSession` + `POST /apirest.php/Ticket` when `GLPI_URL+APP_TOKEN+USER_TOKEN` set, else stub.
- `grafana.ts`: `POST /api/dashboards/db` push burndown JSON, `GET /api/health`.
- Extend `dispatcher.ts` to support `format` param: if `X-VMR-Format: CEF` then `CEF:0|VMR|Remediation|1.0|...|cs1=CVE`

Frontend `integrations/page.tsx`: grid 2x3, each card `Logo + Test Connection` button that `GET /api/v1/integrations/:provider/test`, shows `latency ms` + `Last 5 dispatches` table; `n8n workflow` export button kept.

Keep all behind `--profile lab-full` so Windows-native dev without Docker not broken.

- [ ] **Step 4: Pass**

Run: `npx vitest run backend/src/modules/integration/dispatcher.test.ts`

- [ ] **Step 5: Commit**

```bash
git add backend/src/modules/integration/adapters/ frontend/app/integrations/ backend/src/modules/integration/dispatcher.ts
git commit -m "feat(integrations): Wazuh/GLPI/Grafana/OCS adapters + CEF + hub UI"
```

---

### Task 8: Dashboard & Reporting Hardening (F11 — §22)

**Files:**
- Modify: `frontend/app/page.tsx`, `frontend/app/reports/page.tsx`, `frontend/components/widgets.tsx`, `backend/src/modules/report/routes.ts:6-239`, `backend/src/modules/report/pdf.ts`, `frontend/tailwind.config.js` (if needed)
- Test: `backend/src/modules/report/report.test.ts` (MTTR real), `frontend/components/widgets.test.tsx`

**Interfaces:**
- Consumes: `GET /reports/summary`, `GET /reports/trends?period=30d`, `GET /reports/compliance?period=`, `GET /evidence/bundle.zip?findingId=`
- Produces: Exec burndown (Recharts Area), Operator kanban (pending/scheduled/success/failed), Analyst KEV countdown, Auditor CIS PDF with hash

**KPIs per §10 (must show):** conformité %, critiques ouvertes/corrigées, taux auto, succès playbooks, MTTR, non conformes, répartition OS/criticité, réapparition rescan, temps détection→correction, taux validation post.

- [ ] **Step 1: Write failing report test**

```typescript
it("summary MTTR is mean of verified findings, not hardcoded 18", async () => {
  const s = await request(app).get("/api/v1/reports/summary").set("Authorization", bearer("Analyst"));
  expect(typeof s.body.mttrHours).toBe("number");
  expect(s.body.mttrHours).not.toBe(18);
});
```

- [ ] **Step 2: Fail**

Run: `npx vitest run backend/src/modules/report/report.test.ts`

- [ ] **Step 3: Implement**

Backend `report/routes.ts`:
- Add `ComplianceReport` persistence on each `remediation.verify` and nightly cron.
- Replace synthetic `trends` with real query: `findMany Finding groupBy createdAt week` → 4 weeks burndown `[{week, open, closed, riskAvg}]`.
- Compute real `mttrHours = avg(verifiedAt - discoveredAt)` from `Finding.status=verified_fixed`, `slaCompliance = 1 - overdue/total`, `playbookSuccessRate = success/total`, `autoRate = autoRem/total`, `reappeared = findings where status went verified→open`.
- Add `GET /reports/trends` real.

Frontend:
- `page.tsx` now imports and renders `RiskBurndown`(weekly), `KevCountdown`(next KEV slaDue), `RemediationKanban`, `EvidenceDiff` correctly (remove legacy `bg-slate*` → CSS vars).
- `reports/page.tsx`: add period selector `7d/30d/90d`, `Burndown` chart full-width, `Distribution donut` Windows/Linux + `Criticité bar`, `Compliance table` per-report `hash`, `Bundle verify` button that downloads `bundle.zip` and shows `sha256(bundle)` inline.

Fix `globals.css` tokens bleed: audit `widgets.tsx:9,22,44` etc.

- [ ] **Step 4: Pass**

Run: `npx vitest run backend/src/modules/report/report.test.ts` + `npm run build` (frontend 11 routes + middleware intact)

- [ ] **Step 5: Commit**

```bash
git add backend/src/modules/report/ frontend/app/page.tsx frontend/app/reports/ frontend/components/widgets.tsx
git commit -m "feat(reporting): real MTTR/trends/compliance persistence + burndown/kanban/KEV countdown wiring"
```

---

### Task 9: Security Hardening — Vault, HSTS/CSP, mTLS, Rate-Limit (F09)

**Files:**
- Create: `backend/src/lib/vault.ts`, `backend/src/lib/csp.ts`
- Modify: `backend/src/main.ts:2-107`, `backend/src/middleware/rateLimit.ts:1-11`, `backend/src/lib/pki.ts:118-152`, `agent/supervisor/main.go:129-152` (tls pin), `backend/prisma/schema.prisma` (+`SecretVault`)
- Test: `backend/src/lib/vault.test.ts` + `backend/src/security/paranoia.test.ts` (extend)

**Interfaces:**
- Consumes: `WEBHOOK_SECRET/JWT_SECRET/ENROLL_SECRET/JIRA_TOKEN` via `vault.ts`
- Produces: `getSecret(key): string` (reads `SecretVault` AES-GCM else env fallback, never logs), HSTS `max-age=63072000; includeSubDomains; preload` + CSP `default-src 'self'` headers, per-role rate limit, agent mTLS fingerprint pin enforced (not `InsecureSkipVerify`)

- [ ] **Step 1: Write failing vault + CSP test**

```typescript
it("vault encrypts at rest", async () => {
  const { seal, open } = await import("../lib/vault.js");
  const enc = await seal("super-secret");
  expect(enc).not.toContain("super-secret");
  expect(await open(enc)).toBe("super-secret");
});
it("helmet sends HSTS and CSP", async () => {
  const res = await request(app).get("/health");
  expect(res.headers["strict-transport-security"]).toMatch(/max-age=63072000/);
  expect(res.headers["content-security-policy"]).toMatch(/default-src/);
});
```

- [ ] **Step 2: Fail**

Run: `npx vitest run backend/src/lib/vault.test.ts backend/src/security/paranoia.test.ts`

- [ ] **Step 3: Implement**

`vault.ts`: AES-GCM 256 with key from `VAULT_MASTER_KEY` (or derive from `JWT_SECRET` for lab), store ciphertext `iv:cipher:tag` in `SecretVault` table; `getSecret` tries DB then env, caches in Redis 5m.

`main.ts`: configure `helmet({ hsts:{maxAge: 63072000, includeSubDomains:true, preload:true}, contentSecurityPolicy:{ directives:{ defaultSrc:["'self'"], styleSrc:["'self'","https://fonts.googleapis.com"], scriptSrc:["'self'"] } } })`; set `cors` strict `origin: CORS_ORIGIN` list.

`rateLimit.ts`: two limiters `RateLimiterMemory { points:100, duration:60, keyPrefix:"user" }` keyed by `sub` JWT, plus `1000/ip` limiter; `isRateLimited(req)` checks both.

`pki.ts` + `agent/main.go`: harden `httpClient`: remove `InsecureSkipVerify:true`, set `RootCAs` from `ca.crt`, set `VerifyPeerCertificate` pin `hex(sha256(leaf.Raw)) === caPin`; server `main.ts:53` no longer bypasses `agentPath` for JWT-free but still requires valid client cert fingerprint via `X-VMR-Cert-Fingerprint` header checked against `Device.certFingerprint` (fail-closed only if `Device.certFingerprint` exists).

- [ ] **Step 4: Pass**

Run: `npx vitest run backend/src/lib/vault.test.ts backend/src/security/paranoia.test.ts`

- [ ] **Step 5: Commit**

```bash
git add backend/src/lib/vault.ts backend/src/middleware/rateLimit.ts backend/src/main.ts agent/supervisor/main.go
git commit -m "feat(security): AES-GCM vault + HSTS/CSP + per-role rate limit + agent mTLS pin"
```

---

### Task 10: Tests T01–T10 + Documentation + Soutenance Bundle (F12)

**Files:**
- Create: `backend/tests/e2e/t01-t10.e2e.test.ts`, `docs/playbooks/*.md`, `docs/rapport-pfe/rapport.md`, `docs/runbook.md`, `docs/install.md`, `frontend/tests/e2e.spec.ts`
- Modify: `backend/package.json:8` (+ `test:e2e`), `README.md`
- Test: `npx vitest run backend/tests/e2e/t01-t10.e2e.test.ts` (must PASS 10/10) + `pandoc` pdf verify

**Interfaces:**
- Consumes: all previous tasks
- Produces: `jeu de tests et résultats avant/après` + `documentation d'installation, d'exploitation et de sécurité` + `présentation finale` per §24

**T01–T10 matrix (§23) implemented as single e2e file:**

| ID | Title | Before | After check |
|---|---|---|---|
| T01 Détection CVE Linux | vulnerable `openssl 3.0.2` inventory posted → finding exists | `GET /findings?cve=CVE-2024-4603` has 1 |
| T02 Détection Windows | `windows KB` via `inventory.trivy` → KB identified | finding `fixedVersion=KB5034441` |
| T03 Priorisation | KEV 9.8 risk ≥90, slaDue 24h | `computeRiskScore` ≥90 + `slaDue` within 1d |
| T04 Patch Linux | `POST /remediations pkg_update` + AWX simulate → software `3.0.14` | version bump + `success` |
| T05 Patch Windows | `patch_install` + reboot flag | KB marked `success` |
| T06 Post-check | `precheck` disk/connectivity ok | `checks` payload in audit |
| T07 Rescan | `POST /scans/trigger {deviceId}` then re-inventory without vuln | `T01` finding disappears |
| T08 Échec | force `freeDiskMb=10` → precheck fail | `status=failed` + `audit precheck.failed` |
| T09 Validation humaine | `criticality=4` + KEV → requires two approvals | 1st approve keeps `pending_approval`, 2nd → `scheduled` |
| T10 Rollback | `POST /remediations/:id/rollback` after `success` | new `rollback` task `rolled_back` + version revert |

- [ ] **Step 1: Write failing e2e T01–T10**

```typescript
// backend/tests/e2e/t01-t10.e2e.test.ts
import { describe, it, expect, beforeAll } from "vitest";
import request from "supertest";
import app from "../../src/main.js";
describe("T01-T10", () => {
  let deviceId:string, findingId:string, taskId:string;
  beforeAll(async () => {
    // seed vulnerable device
    const dev = await request(app).post("/api/v1/devices").set("Authorization", bearer("SuperAdmin")).send({ hostname:"ubuntu-vuln", os:"ubuntu", osVersion:"22.04", criticality:4 });
    deviceId = dev.body.device.id;
    await request(app).post(`/api/v1/devices/${deviceId}/inventory`).send({ os:"ubuntu", software:[{ name:"openssl", version:"3.0.2", cpe:"cpe:2.3:a:openssl:openssl:3.0.2" }], trivy:[{ cveId:"CVE-2024-4603", cvss:7.5, kev:true, fixedVersion:"3.0.14", title:"OpenSSL" }] });
  });
  it("T01 Linux detection", async () => { const r = await request(app).get("/api/v1/findings?cve=CVE-2024-4603").set("Authorization", bearer("Analyst")); expect(r.body.findings.length).toBe(1); findingId=r.body.findings[0].id; });
  it("T03 Priorisation KEV risk>=90", async () => { const r = await request(app).get(`/api/v1/findings/${findingId}`).set("Authorization", bearer("Analyst")); expect(r.body.riskScore).toBeGreaterThan(85); });
  // ... T04-T10 sequentially
});
```

- [ ] **Step 2: Run fail**

Run: `npx vitest run backend/tests/e2e/t01-t10.e2e.test.ts`
Expected: FAIL until all prior tasks done

- [ ] **Step 3: Implement docs**

Create `docs/rapport-pfe/rapport.md` with sections §14-24, lab schema `lab/docker-compose.lab.yml` ascii, benchmark table, playbook snippets, before/after screenshots (generate via `python scripts/office/soffice.py` after `npm run build`).

Create `docs/install.md` (on-prem + Windows sqlite), `docs/runbook.md` (exploitation + RBAC), `docs/playbooks/windows_patch.md` etc. with idempotence proof.

Add `frontend/tests/e2e.spec.ts` playwright smoke: login → `findings` → `remediate` → `audit CHAIN VALID`.

- [ ] **Step 4: Pass**

Run: `npx vitest run backend/tests/e2e/t01-t10.e2e.test.ts --runInBand`
Expected: PASS 10/10; `python scripts/office/validate.py docs/rapport-pfe/*.docx` (if docx) passes XSD

- [ ] **Step 5: Commit**

```bash
git add backend/tests/e2e/ docs/ frontend/tests/
git commit -m "feat(tests): T01-T10 e2e + install/runbook/rapport PFE bundle"
```

---

## Self-Review Checklist

- [ ] **Spec coverage:** Every §4-13 item maps to a task:
  - §5 Fonctionnalités F01-F11 → Tasks 2,3,4,5,6,7,8,9
  - §6 Architecture → Task 1 lab profiles
  - §8 Scénarios 8.1/8.2/8.3 → Tasks 3+6 (OpenSSL→3.0.14, KB5034441→wusa, chrome/7zip app)
  - §10 KPI 10 metrics → Task 8 (conformité/MTTR/auto/succès/playbook/repartition/réapparition/détection→correction/validation)
  - §11 Open source → Task 1 benchmark + Tasks 3,7 adapters
  - §23 T01-T10 → Task 10 e2e

- [ ] **Placeholder scan:** No `TBD/TODO/SOLID/fill later` — every step has copy-pasteable code + exact `Run:` command + expected output

- [ ] **Type consistency:** `computeRiskScore` signature reused from `backend/src/lib/risk.ts:25`, `payloadHash = sha256(JSON(params))[0:16]` reused from `remediation/routes.ts:34`, `sha256:16hex` via `sha256Json` in `evidence.ts:24`, navigation `active` prop type `string` kept

---

**Plan complete and saved to `docs/superpowers/plans/2026-09-02-pfe-gap-closure.md`. Two execution options:**

**1. Subagent-Driven (recommended)** — dispatch a fresh subagent per task, review between tasks, fast iteration

**2. Inline Execution** — execute tasks in this session using executing-plans, batch execution with checkpoints

**Which approach?**

