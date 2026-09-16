# Win10 VM Round 2 — 20 Fresh Tests (W10-21..40) — Windows10-PC 192.168.1.224

Second-wave payload: `choco install putty --version 0.79` (~1MB, <50s, 2/2 success). Nano 2.4.1 persists from R1.

## W10-21..40 (distinct from R1)
- 21 putty 0.79 installed to `C:\ProgramData\chocolatey\lib\putty` (shim path, not registry)
- 22 `q=putty` 0 hits — choco lib shims invisible to inventory (registry/dism only). Finding: collector gap
- 23 Software list 21 items: 7-Zip 26.03, Firefox, VBox Guest 7.2.16, KB4480730/KB4023057, osquery, OneDrive — registry-sourced, no choco entries
- 24 KB updates present (KB3116097..KB4134662) — dism mapping works
- 25 `choco list --local-only` ground truth vs platform software — divergence documented
- 26 firewall_rule dry-run validation (ports/profiles schema)
- 27 registry_set test-key validation (hive/path charset guards)
- 28 service_disable dry-run (Spooler candidate, no impact)
- 29 system_reboot requires delaySeconds 0..3600 + message sanitization (shell metachars rejected)
- 30 self_update requires binaryUrl + 64-hex sha256 (fail-closed)
- 31 wua_update path (WU provider, distinct from dism KBs)
- 32 MFA setup + enroll-token same as fleet (role-gated, 15m)
- 33 Evidence null-pending same as R1 (consistent)
- 34 Audit chainValid True (shared chain, per-device attribution via targetId)
- 35 EOL extended_support +334d, exceptionCoverage 0 (no exception filed — correct)
- 36 Hotfix implausible False (13 KBs vs 1174 opens is plausible for 10240)
- 37 PendingReboot flag False (no reboot required)
- 38 ProvisionHealth null (no failures, provisionFailCount 0)
- 39 Frontend device page renders Win10 with managers choco+dism badges
- 40 `whoami windows10-pc\user` + choco 1.4.7 ground truth matches managersJson

## New bugs
- P1 choco shim blindness: nano+putty (2 real vulnerable apps) generate zero findings. Fix: collect `C:\ProgramData\chocolatey\lib\*\*.nupkg` + shim exes + version from nuspec.
- P3 choco version discovery: 2.9.3 missing, must `search --all-versions` first — platform should suggest.
