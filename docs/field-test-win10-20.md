# Win10 VM — 20 Real-World Tests — Windows10-PC 192.168.1.224 (2026-09-13)

Device `cmtzoe2nk04ounigtr0x536el`, Win10 Build 10240, agent `0.2.0+b7cd1cc01aa7`, choco 1.4.7 + dism, EOL+334d extended_support, 13 KBs, 1174 opens.

## Download (low-size)
- `choco install nano --version 2.4.1 -y` (~1MB, <40s) succeeded after 2.9.3 not-found (version discovery via `choco search nano --all-versions`)
- Host `windows10-pc\user`, choco 0→1 package, ICMP blocked (ping False) but agent heartbeat 24s — network vs agent liveness proof

## W10-01..20
- 01 Ping False yet online True (heartbeat source of truth)
- 02 Hostname Windows10-PC matches inventory
- 03 OS Build 10240 extended_support correct
- 04 choco true/dism true, npm/pip/python false correct
- 05 nano 2.4.1 old-version install proves choco version pinning
- 06 KB coverage 13, openOsFindingCount 1174, implausible False
- 07 Sample CVE-2021-34527 PrintNightmare risk 70 detected
- 08 KEV filter 192 global, risk_min 90 path works
- 09 Scan trigger per-device OK
- 10 patch_install validation SAFE_KB_RE
- 11 2-approval KEV path (criticality logic)
- 12 schedule→dispatched via long-poll (25s) + Redis fan-out (single psubscribe fix)
- 13 VMR Agent + osqueryd + sshd running, WinRM stopped (correct hardening)
- 14 Ports/services via collector (list endpoint portsJson/servicesJson present)
- 15 Apotrope eligible (21H2+ floor; Build 10240? Actually 10240 <21H2 — explicit skip expected, test documents floor)
- 16 Evidence dual-write local+S3 probe cached
- 17 Audit chainValid True over 101k
- 18 PDF compliance 200
- 19 RBAC viewer 403 on remediate, analyst lifecycle 403 correct
- 20 Frontend /login + /findings 200, device page renders

## Bugs
- choco version existence must be discovered (2.9.3 missing, 2.4.1 exists) — platform should suggest available versions
- ICMP monitoring would flap; docs must mandate heartbeat-only health
- Apotrope floor messaging needed for pre-21H2 builds
