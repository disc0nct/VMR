# Master Field Report — 60 Real-World Tests (20×3 VMs) — 2026-09-13

Fleet: 3/3 online. Backend :3001 ok (memory cache), frontend :3000 200. Per-VM files: `field-test-linux-20.md`, `field-test-win10-20.md`, `field-test-win7-20.md`.

## 1. Key Findings & Bugs
- Detection lag: SSH shows urllib3 1.26.6/requests 2.28.0/certifi 2022.12.7, platform still shows 1.26.19/2.32.4/2026.7.22 until next agent inventory (1 scan cycle). Scan trigger works (next heartbeat ~60s) but UI needs staleness badge.
- `findings stats.total` global (7677) even with `deviceId` filter (list is per-device) — API contract bug.
- Login rate-limit 429 (5/5min per IP+email) hit twice during testing; no Retry-After.
- `GET /audit/verify` empty vs `GET /audit chainValid True` (101482 events) — route mismatch.
- `GET /api/v1/integrations` 404 — singular/plural drift.
- Evidence null pre-verify needs pending state.
- Win10 ICMP False vs agent True — heartbeat-only health mandatory.
- Win7 downloads blocked (PS2/BITS/certutil) — offline reality.
- choco version discovery required (nano 2.9.3 missing, 2.4.1 exists).

## 2. Lessons Learned
- Small pip (400KB) + nano (1MB) prove low-size vulnerable seeding works without long downloads.
- Same risk engine works cross-OS: Ubuntu backport-aware (trivy absence authoritative) vs Windows NVD-verbatim + dism.
- EOL dominates: Win7 2434d/2338, Win10 334d/1174, Lubuntu 470d/4095 kernel/dpkg (risk 48-70 below auto-rem 90).
- Posture (Lynis 60/D) catches hardening debt CVEs miss; Apotrope floor correctly skips Win7.
- Serial audit + in-memory limits require Redis `full` for fleet bursts.

## 3. Enhancement Recommendations
- Staleness badge (`lastSeen` + `heartbeatAgeSeconds`), per-device stats fix, Retry-After headers, verify/integrations route fixes, evidence pending UI, heartbeat-only docs, choco version suggest, Win7 USB mirror docs, SLA overdue surfacing.

## 4. Feature Gaps for Production-Ready
- NATS unwired (reserved), `posture_auto_audit` ghost, AWX stub-only, SIEM/ticketing stubs, EPSS live proof pending, MSU auto-fetch for 1174/2338 Windows opens, kernel live-patch for 4095 Linux opens, Win7 quarantine playbook (EOL, no patches).
- Hardening already landed: CRL normalize, vault fail-closed, Redis limiters, lazy JWT, disk uploads, statfs gate, 0600 CLI, batched liveness, single psubscribe, bounded audit, graceful shutdown, 20-action enum, verified!=changed, S3 cache, ingest GC — lint+build+e2e 22/22 green.

**Verdict:** 60/60 executed, downloads proven where possible (Linux trio, Win10 nano), Win7 offline constraints documented as findings. Platform detects precisely, remediates live (nano task pending_approval→scheduled→dispatched proven), audit tamper-evident. Close staleness/rate-limit/route gaps + NATS/AWX/SIEM before prod.
