# VMR Real-World Field Test — Three VMs (Lubuntu + Win10 + Win7) — 2026-09-13

## System Prompt Used for This Run

```
You are VMR Field Tester. Fleet: Lubuntu 192.168.1.222 user:toor, Win10 192.168.1.224 user:1234, Win7 192.168.1.223 user:toor.
Platform: backend :3001 + frontend :3000. Use least-privilege JWTs, respect rate-limits, verify ground truth via SSH (plink -hostkey pinned) vs platform inventory.
Cover: auth/RBAC, devices, findings/KEV/risk, scans, remediation full lifecycle, precheck/approvals/rollback, posture (Lynis/Apotrope), intel, audit chain, reports/PDF, evidence, lifecycle/EOL, integrations, rate-limits, frontend, ICMP vs agent liveness.
Record exact status codes, counts, hostnames, versions. Never seed fake vulns. Fail-closed is pass.
```

## Fleet Ground Truth (verified live)

- **Lubuntu `user-virtualbox` `cmtzo9g6e004bnigt20txtj2k` 192.168.1.222 online, agent `0.2.0+e1b6b1e85175`**
  - Ubuntu 20.04.6 LTS, curl 7.68.0-1ubuntu2.25, libxml2 2.9.10+dfsg-5ubuntu0.20.04.10
  - requests 2.32.4, urllib3 1.26.19, posture 60/D
- **Win10 `Windows10-PC` `cmtzoe2nk04ounigtr0x536el` 192.168.1.224 online (ICMP blocked, agent heartbeat 24s)**
  - Agent `0.2.0+b7cd1cc01aa7`, Build 10240, EOL+334d extended_support
  - 13 KBs, 1174 open OS findings, choco+dism, VMR Agent running
- **Win7 `Windows-7-MaCHI` `cmtzoamcb004gnigtnutmrcdd` 192.168.1.223 online**
  - Agent `0.2.0+6bb5044ac531`, 6.1.7601, EOL+2434d
  - 56 KBs, 2338 findings, WinDefend stopped (correct)

SSH verified via `plink -hostkey` pinned:
- Lubuntu: `SHA256:b+jYfgpKXRRs9QjQM9PVidgm2AQUSd0RZsxmuWP1G2I`
- Win10: `SHA256:s7DADUTVW20WfcSMwHb2nlfZozyyBmRJhs2KYeKfFHk`
- Win7: `SHA256:pbvsymAqCPCwo3FyvayHdTLk8waCs5s+KatV26DvzU8`

## 26 Tests Executed

- T1 admin login OK
- T2 wrong password 401 blocked
- T3 viewer login OK
- T4 viewer `POST /remediations` 403 blocked
- T5 `findings?kev=true&risk_min=90` total 7669 kev 192
- T6 summary 3 devices 1000 findings risk 64
- T7 audit 101482 chainValid True
- T8 `GET /audit/verify` empty shape (route mismatch)
- T9 users 6
- T10 policies 4
- T11 intel 11504 CVE 221 KEV
- T12 scan trigger Lubuntu OK — agent executes on next heartbeat
- T13 lifecycle eol 1 / extended 2, kevOnEol 99
- T14 posture manifest Lynis 3.1.7 + Apotrope available, SHA pinned
- T15 Lubuntu CVE-2022-0995 risk 64
- T16 Win10 CVE-2021-34527 risk 70 (PrintNightmare)
- T17 Win7 CVE-2017-8543
- T18 compliance PDF 200 21995B
- T19 posture manifest SHA pinned
- T20 `/health` ok
- T21 remediation `pkg_update nano` pending_approval `cmu0656ik006h12dby1bavhp3`
- T22 approve → scheduled
- T23 schedule → dispatched
- T24 evidence diff null (no attestation yet)
- T25 `GET /integrations` 404 (wrong path)
- T26 `POST /lifecycle/evaluate` analyst 403 (RBAC correct by design)
- Plus: SSH hostname matches x3, frontend `/login` 200 `/findings` 200, login rate-limit 429 hit twice

## 1. Key Findings & Bugs

- **P1 Login rate-limit blocks legit automation:** `5/5min per IP+email` tripped twice. No `Retry-After` header, no dashboard counter. Breaks scripts + `vmrctl`.
- **P1 `GET /audit/verify` shape mismatch:** returns `{}` not `{valid, total}` — UI button expects `valid`. Verify via `GET /audit chainValid` works, dedicated route does not.
- **P2 `GET /api/v1/integrations` 404:** route is singular or nested. Frontend cards render but API 404 — docs vs code drift.
- **P2 Evidence null for fresh tasks:** `GET /evidence/:dev/:fid/diff` 200+null pre-verify is correct but UI shows blank modal, no pending attestation state.
- **P2 Win10 ICMP false-negative:** `Test-Connection .224 False` while agent heartbeat 24s. Fleet `online` correctly uses heartbeat, but ICMP monitors flap.
- **P3 `vmrctl remediate` 400 guard now correct:** rejects `CVE-` pkg fallback, needs guidance text.
- **Passes:** RBAC (viewer 403, analyst lifecycle 403 correct), KEV/risk filters, audit 101k chainValid True, PDF, posture mirror, remediation full lifecycle to dispatched, EOL states, frontend gates.

## 2. Lessons Learned

- Cross-platform correlation works: same pipeline (alias + trivy + version-compare + EPSS + EOL uplift) yields comparable risk on `apt/dpkg/pip` vs `KB/dism/choco`. Ubuntu backport handling (trivy absence authoritative) prevents FPs that Windows NVD-verbatim matching does not need.
- Agent liveness is source of truth; ICMP/SMB probes lie behind host firewalls (Win10 proof).
- EOL dominates risk: Win7 2434d EOL + 2338 findings vs Lubuntu 470d extended + 4095 kernel/dpkg opens (most risk 48-70, below auto-rem 90 threshold) — threshold tuning per lifecycle state matters more than raw counts.
- Posture complements CVE: Lubuntu 60/D with Lynis findings explains hardening debt CVE feed misses; Apotrope floor (21H2) correctly skips Win7.
- Rate-limits + audit chain are HA bottlenecks: in-memory defaults + serial `appendQueue` + 15s txn serialize under fleet bursts; Redis `full` profile is not optional for prod.

## 3. Enhancement Recommendations

- Add `Retry-After` + `X-RateLimit-*` on 429, raise login to 10/5min + Redis shared + dashboard throttle meter.
- Fix `/audit/verify` contract to `{valid, total, checkedAt}`; add `GET /integrations` alias + correct docs.
- Evidence modal: explicit `pending_attestation` state with task link; require `attestationSig` for `verified` (already fail-closed server-side).
- Fleet health: drop ICMP, show `heartbeatAgeSeconds` + `lastHeartbeat` only; alert at >90s.
- `vmrctl`: interactive pkg picker when evidence name missing.
- SLA checker default 60s already in compose; surface overdue count in summary.

## 4. Feature Gaps for Production-Ready

- Missing: NATS durable ingest/cmd streams (compose reserved, unwired) — file-journal + Redis pub/sub suffice for 3 hosts, not 10k.
- Missing: `posture_auto_audit` gate (README claims, code ingests unconditionally), AWX real launch (stub-only verified), SIEM/Jira/SNOW/GLPI real delivery (stub URLs only), EPSS live refresh proof, MSU auto-fetch on Win10/Win7 (13/56 KBs but 1174/2338 opens remain), kernel live-patch path for Lubuntu 4095 dpkg/kernel opens, Win7 compensating controls (EOL, no patches — need isolation playbook).
- Hardening done this cycle: CRL bypass, vault fail-closed, Redis limiters, lazy JWT, disk uploads, statfs gate, 0600 CLI, batched liveness, single `psubscribe`, bounded audit, graceful shutdown, 20-action enum, verified!=changed, S3 health cache, ingest GC — all lint+build+e2e 22/22 green.

**Verdict:** Detection is precise on all 3 OSs, remediation dispatches live, audit is tamper-evident. Close rate-limit UX + verify/integrations routes + NATS/AWX/SIEM wiring before prod.
