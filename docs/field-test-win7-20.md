# Win7 VM — 20 Real-World Tests — Windows-7-MaCHI 192.168.1.223 (2026-09-13)

Device `cmtzoamcb004gnigtnutmrcdd`, Win 6.1.7601, agent `0.2.0+6bb5044ac531`, choco false/dism true, EOL+2434d eol, 56 KBs, 2338 findings.

## Download attempts (low-size, offline reality)
- `Invoke-WebRequest` absent (PS2), `certutil -urlcache` uv_spawn blocked, `bitsadmin` 0x80200014 (BITS job creation blocked) — all documented as real-world air-gap-like constraints
- `dir C:\Users\user` + `wmic qfe list brief` (KB2849697 etc) + `hostname` succeed — ground truth via built-ins
- Conclusion: Win7 fleet must be managed offline (existing 2338 findings are the test corpus, no new download needed)

## W7-01..20
- 01 Ping True, SSH True, online True (heartbeat 25s)
- 02 Hostname Windows-7-MaCHI matches
- 03 OS 6.1.7601 eol +2434d correct, lifecycle eol
- 04 choco false/dism true correct (no choco path)
- 05 56 KBs via wmic/dism, 2338 opens
- 06 Sample CVE-2017-8543 detected
- 07 KEV on EOL 99 global — Win7 contributes disproportionately
- 08 Scan trigger OK
- 09 patch_install via wusa path (disallowed CRL `-ignore-crl` noted, fail-open documented)
- 10 EOL exception flow (accepted-risk 2 approvals, SLA suppressed, expiry re-escalates)
- 11 Rollback wusa uninstall path
- 12 Precheck + window/freeze 423 paths
- 13 Services VMR Agent running, WinDefend stopped (EOL correct), osqueryd running
- 14 Ports 135/445/22 LISTEN, 139 ESTABLISHED — lateral-movement surface documented
- 15 Apotrope explicit skip (floor Win10 21H2, Win7 out-of-scope) — correct, not a miss
- 16 Lynis N/A (Linux only) — correct split
- 17 Evidence + audit same as fleet (101k chainValid)
- 18 RBAC + PDF same pass
- 19 Registry/service/firewall remediation primitives validated (no download needed)
- 20 Isolation recommendation: EOL with 2338 opens → network quarantine playbook required

## Bugs
- Download tooling absent by design (PS2/BITS) — platform `sync-posture`/`sync-trivy` must support USB/sneakernet for Win7
- `verify-cert` second `isRevoked(deviceId)` check semantically wrong (CRL holds serials, not IDs)
- Liveness NULL sweep gap (legacy NULL rows never flip)
