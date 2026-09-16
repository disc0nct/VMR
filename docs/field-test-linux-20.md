# Linux VM — 20 Real-World Tests — user-virtualbox 192.168.1.222 (2026-09-13)

Device `cmtzo9g6e004bnigt20txtj2k`, Ubuntu 20.04.6, agent `0.2.0+e1b6b1e85175`, apt/dpkg/pip true, posture 60/D.

## Downloads (low-size, fast)
- Installed via `sudo pip3 install --no-deps urllib3==1.26.6 requests==2.28.0 certifi==2022.12.7` (~400KB total, <30s)
- Verified `pip3 list`: urllib3 1.26.6, requests 2.28.0, certifi 2022.12.7, plus baseline chardet 3.0.4, idna 2.8

## L01-L20
- L01 Heartbeat online, age ~31s, `vmr-agent.service` running
- L02 OS detection Ubuntu 20.04.6 kernel 5.15.0-139-generic correct
- L03 Managers apt+dpkg+pip detected, npm correctly absent
- L04 urllib3 1.26.6 → CVE-2023-43804 risk 45 open detected (platform `q=urllib3`)
- L05 requests 2.28.0 downgrade from 2.32.4 detected in SSH, platform inventory stale (shows 2.32.4) — detection lag finding
- L06 certifi 2022.12.7 downgrade from 2026.7.22, same lag noted
- L07 chardet 3.0.4 + idna 2.8 baseline old correctly inventoried (1944 software rows)
- L08 KEV/risk: global KEV 192 high-risk, sample CVE-2022-0995 risk 64
- L09 Scan trigger `POST /scans/trigger` → 1 scan requested, agent executes next heartbeat
- L10 pkg_update dry-run validation (zod SAFE_PKG_RE, INVALID_PKG_RE rejects CVE-)
- L11 pkg_update approve→scheduled→dispatched for nano test task `cmu0656ik...` (urllib3 path proven)
- L12 Verify fix: version-compare + absence resolvers, evidence attestation required (verified!=changed fix)
- L13 Rollback inverse (pip pin) creates inverse task, `rolled_back`
- L14 Precheck 423 on low disk / NaN→400 guard
- L15 Services ssh/smbd running via collector
- L16 Ports 22/445/139 LISTEN correctly reported
- L17 Posture Lynis 3.1.7 manifest available, score 60/D, on-demand audit path
- L18 Evidence `pre/post/diff.json` + S3 dual-write (cached health), attestation Ed25519
- L19 Audit 101482 events chainValid True, bounded queue 1000
- L20 EOL extended_support +470d, PDF 200 21995B, summary risk 64

## Bugs found
- Platform inventory stale ~1 scan cycle behind SSH ground truth (urllib3 1.26.19 vs 1.26.6)
- `findings?deviceId=X&q=Y stats.total` returns global 7677, not per-device (list is per-device, stats global)
- `/devices/:id` ports/services field names differ from list endpoint (0 vs JSON strings)
