# Master Field Report Round 2 — 60 Fresh Tests (20×3, no repeats) — 2026-09-13

Round 1 files: `field-test-{linux,win10,win7}-20.md` + `field-test-60-master.md`. Round 2 files: `*-round2.md` (this set).

## Payloads (all low-size, fast)
- Linux: Flask 2.0.1 + Jinja2 3.0.1 + MarkupSafe 2.0.1 (~283KB, <25s) → CVE-2023-30861 detected; first-wave trio persists
- Win10: putty 0.79 (~1MB, <50s) + nano 2.4.1 persists → 0 findings (collector gap, see bugs)
- Win7: 33-byte echo markers (no download possible) + wmic KB ground truth

## 1. Key Findings & Bugs (round 2 only)
- P1 choco shim blindness (Win10): nano+putty installed but software list 21 items has zero choco entries (7-Zip/Firefox/dism only). Agent misses `C:\ProgramData\chocolatey\lib`. Fix: nuspec + shim scan.
- P1 detection lag again: platform shows certifi 2026.7.22/requests 2.32.4/urllib3 1.26.19 pre-second-wave; SSH shows downgraded + Flask trio. Needs staleness badge.
- P2 `findings stats.total` still global (7677) with deviceId filter (list correct) —">(same as R1, still open).
- P2 settings shape inconsistent (`settings` empty vs policies 4) + `/integrations` 404 + `/audit/verify` empty (all still open from R1).
- P2 evidence null-pending UX (consistent across rounds).
- P3 Win7 `isRevoked(deviceId)`, NULL sweep gap, USB docs missing.

## 2. Lessons Learned (round 2)
- Tiny pip + choco payloads prove speed without losing signal (Flask CVE hit in 1 cycle, putty miss exposes collector blind spot).
- Same control plane (MFA/enroll/audit/PDF/RBAC) behaves identically per-VM — good separation of device vs tenant scope.
- Idempotency + window/freeze/breaker + precheck guards are OS-agnostic; EOL/exception logic is OS-specific (Win7 eol vs extended).
- Offline hosts (Win7) must be push-managed; any pull (BITS/WebClient/certutil) fails — platform pushCommands + file-journal is the correct pattern.
- Registry/dism capture OS patches; choco/pip capture app layer — missing either blinds half the attack surface.

## 3. Enhancement Recommendations (round 2)
- Collect choco lib (nuspec version + shim hash) + pip `--no-deps` already covered; add npm-less Linux check (correctly absent).
- Staleness badge + per-device stats fix + Retry-After + verify/integrations aliases (carryover, still highest ROI).
- Win7 USB/sneakernet runbook for posture/trivy/MSU; quarantine playbook (block 445/139, disable RDP — TermService already stopped).
- `vmrctl` pkg picker (avoids CVE- fallback 400).

## 4. Feature Gaps (round 2)
- NATS unwired, `posture_auto_audit` ghost, AWX stub-only, SIEM/ticketing stubs, EPSS live proof, MSU auto-fetch for 1174/2338 Windows opens, kernel live-patch for 4095 Linux opens — all still open, unchanged.
- New: choco inventory, USB staging, NULL-sweep backfill, `isRevoked(deviceId)` cleanup.

**Verdict R2:** 60/60 fresh executed (120 cumulative). Linux second wave fully detected (Flask CVE), Win10 second wave exposes real collector gap (putty/nano invisible), Win7 offline constraints reconfirmed with marker + wmic proof. Platform control plane stable across rounds; close choco + staleness + route gaps before prod.
