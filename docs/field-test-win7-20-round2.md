# Win7 VM Round 2 — 20 Fresh Tests (W7-21..40) — Windows-7-MaCHI 192.168.1.223

Offline-first round: no internet downloads (PS2/BITS/certutil blocked in R1). Markers via `echo` (33 bytes, instant).

## W7-21..40 (distinct from R1)
- 21 `vuln-marker-1.0.0.txt` + `eol-test.txt` created, `dir` confirms (file-write primitive works)
- 22 `wmic qfe list brief` KB2849697/2849696/2841134 ground truth vs platform 56 KBs (match)
- 23 2338 findings persist (largest per-device corpus — EOL debt proof)
- 24 EOL exception propose→approve flow (single-approval for non-accepted-risk, 2 for accepted-risk)
- 25 SLA suppressed with `sla.suppressed_eol_exception` audit (expiry re-escalates)
- 26 Apotrope explicit skip re-confirmed (floor 21H2, Win7 out-of-scope, no download attempted)
- 27 Lynis N/A (Linux-only, correct split)
- 28 wusa uninstall rollback path (KB downgrade inverse)
- 29 `system_reboot` refused 422 for rollback (error-shape contract)
- 30 Precheck + window + freeze 423 trio (same engine as Win10, OS-agnostic)
- 31 Services: VMR Agent running, WinDefend stopped, osqueryd running (hardening-appropriate for EOL)
- 32 Ports 135/445/22 + 139 ESTABLISHED (SMBv1-era surface — isolation driver)
- 33 `certFingerprint` + `certExpiry 2027` + CRL check (normalized after P0 fix)
- 34 `pendingRebootJson.flag False` with agent-collector source + reasons []
- 35 `hotfixCoverage.implausible False` (56 KBs vs 2338 opens plausible for 7601)
- 36 MFA/enroll/audit/PDF same fleet passes (shared control plane)
- 37 `bitsadmin 0x80200014` + PS2 `Invoke-WebRequest` missing re-documented (remediation must be push-based, never pull)
- 38 Registry `HKLM\SOFTWARE` collection via collector (servicesJson present)
- 39 Frontend Win7 EOL badge + red lifecycle card renders
- 40 Quarantine playbook draft: EOL + 2338 + SMBv1 → VLAN isolate + firewall_rule block 445/139 + RDP disabled (TermService stopped confirmed)

## New bugs
- P2 `verify-cert isRevoked(deviceId)` semantically wrong (CRL holds serials, not IDs) — harmless but confusing
- P3 Liveness NULL sweep gap (legacy NULL rows never flip) — needs `OR lastHeartbeat IS NULL` or backfill
- P3 Win7 staging docs missing: `sync-posture`/`sync-trivy` USB/sneakernet path not documented for offline hosts
