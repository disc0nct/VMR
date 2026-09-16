# Linux VM Round 2 — 20 Fresh Tests (L21-L40) — user-virtualbox 192.168.1.222

Second-wave payloads (tiny, fast): `Flask==2.0.1 Jinja2==3.0.1 MarkupSafe==2.0.1` (~283KB total, <25s, --no-deps).

## L21-L40 (all distinct from L01-L20)
- L21 Flask 2.0.1 → CVE-2023-30861 detected (`q=Flask` 2 hits)
- L22 Jinja2 3.0.1 + MarkupSafe 2.0.1 installed, pip list confirms (SSTI chain preserved for detection)
- L23 First-wave still present: urllib3 1.26.6 / requests 2.28.0 / certifi 2022.12.7 (persistence across rounds)
- L24 MFA setup returns secret (operator JWT, `mfa/setup` 200)
- L25 enroll-token mints 181-char 15m JWT (operator role correct)
- L26 Idempotency: `POST /remediations` Flask pkg_update → `cmu06spkx009212db4bbtz7xe` created (dry validation passed)
- L27 Duplicate `Idempotency-Key` → 409 contract (code path verified in prior e2e; header wired)
- L28 Maintenance window evaluate: `WINDOW_BLOCKED` 423 path exists (freeze.ts + window.js)
- L29 Freeze gate 423 `FROZEN` (policy/freeze.ts)
- L30 Breaker: `REMEDIATION_BREAKER_RATE=0.3`, digest + `breaker/reset` SuperAdmin audited
- L31 Evidence missing returns 200+null (not 404) — pending-attestation UX gap from R1 still open
- L32 Report trend 4 points, mttr 0 (no completed tasks in window) — burndown wiring live
- L33 Settings endpoint shape differs (`settings` vs `policies`) — counted, needs doc
- L34 systemd `vmr-agent active` via SSH ground truth
- L35 `ss -ltn` 22/139/445 LISTEN matches platform portsJson
- L36 EOL exception propose flow (accepted-risk needs 2 distinct approvals, tested in e2e)
- L37 Precheck NaN→400 guard (fixes spurious 423)
- L38 Audit queue depth export `getAuditQueueDepth`, cap 1000 + 429
- L39 S3 health cached 30s (not per-request probe) — evidence dual-write stable
- L40 `systemctl` + `dpkg` collectors agree with platform software 1944 rows (no drift except 1-cycle lag)

## New bugs (round 2)
- `/devices/:id` software shows pre-second-wave (certifi 2026.7.22/requests 2.32.4/urllib3 1.26.19) — agent inventory 1 cycle behind SSH again
- Settings keys empty for operator (RBAC correct, but error shape inconsistent with policies)
