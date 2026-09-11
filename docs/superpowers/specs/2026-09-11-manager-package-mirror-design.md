# Design: Built-in Winget/Choco + Per-App Package Mirror (v2, server-retention toggle)

- **Date:** 2026-09-11
- **Status:** Approved for planning (user approved 2026-09-11)
- **Path:** Architectural (brainstorming skill) → writing-plans next
- **Decisions locked:** Hybrid mirror-first + internet fallback · Both managers mirrored, adaptive per build · Managers-only v1 base + v2 per-app mirror · Silent auto-provision + silent retry · Pinned versions · Server-retention toggle (default ON)

## 1. Problem

`pkg_update` on Windows requires winget or choco. Hosts without either
(Win10 1507 reports `dism:true` only — inbox servicing is not a package
manager) are refused fail-closed with `409 MANAGER_MISSING`
(`backend/src/modules/remediation/routes.ts:managerGateVerdict`,
locked by `manager-gate.test.ts`). The operator must manually install a
manager on every such host. Trivy/Lynis/Apotrope solved the equivalent
problem by bundling from the VMR server mirror; managers were never
bundled because they are OS-integrated, not self-contained binaries.

## 2. Why winget/choco differ from trivy/lynis/apotrope

- **Trivy/Lynis/Apotrope:** self-contained tarball/exe, extracted to
  agent `DataDir`, sha-pinned via `sync-*.ps1` → `GET
  /api/v1/agent/{trivy,posture}/manifest`, agent tracks
  `provisioned.json`. No OS service, no Store, 100% air-gapped.
- **Winget:** MSIX + Store/App Installer service, requires 1809+
  (fleet has Win10 1507 build 10240 and Win7 — winget can never run
  there). No portable standalone zip from Microsoft; redistribution is
  the MSIXbundle installer, which still registers a service.
- **Chocolatey:** `community.chocolatey.org/install.ps1` writes to
  `ProgramData/chocolatey`, needs admin, modifies PATH/SHIMs, pulls
  packages from the community feed at runtime (not air-gapped unless
  packages are also mirrored — a separate scope from mirroring the
  manager itself).

## 3. Goals / Non-Goals

- **Goal:** Eliminate `409 MANAGER_MISSING` by auto-provisioning the
  right manager from the VMR mirror (v1), and make third-party app
  patches work without preinstalled managers (v2 per-app mirror with a
  server-retention toggle).
- **Non-goals:** Full offline package catalog beyond top-N apps;
  Linux manager bundling (apt/dnf are OS-native); per-host package GC
  beyond transient delete; any change to posture/trivy mirroring.

## 4. Architecture

```
scripts/sync-managers.ps1 --WingetVersion <pin> --ChocoVersion <pin>
  → agent/dist/managers/{winget.msixbundle, chocolatey.nupkg, managers-meta.json}
  → GET /api/v1/agent/managers/manifest|winget|choco  (sha256/sizeBytes
     computed server-side at request time, never trusted from meta —
     same fail-closed model as trivy/posture mirrors)

scripts/sync-packages.ps1 -App <name> -Version <ver>  (new; ON-DEMAND —
  nothing pre-staged: an app enters the mirror only when first needed, via
  this script or POST /settings/packages/stage; a serve miss returns 404
  PACKAGE_NOT_MIRRORED with stage instructions, fail-closed)
  → agent/dist/packages/{<app>-<ver>.msi, …, packages-meta.json}
  → GET /api/v1/agent/packages/manifest|<app>  (toggle-aware serve)

agent/supervisor/managers.go (new, ~180 lines)
  ensureManagersFromServer(cfg)          // startup + pre-pkg_update
  findWingetBin / findChocoBin
  installWingetFromServer / installChocoFromServer
  adaptive selector: build <19044 → choco first; else winget → choco fallback
  writeManagersProvisioned (DataDir/managers/provisioned.json)

agent/supervisor/packages.go (new, ~150 lines)
  ensurePackageFromServer(cfg, app, version)  // on-demand, sha-verified, 100 MB cap
  transient DataDir/packages/<app>.msi → msiexec /quiet → delete on verified success

backend/src/modules/settings/routes.ts
  new tenant key: packageMirror.retainOnServer (boolean, default ON,
  SuperAdmin-only writes, audited as settings.updated)
frontend/app/settings/page.tsx
  toggle UI in Agent/Mirrors section (SuperAdmin)

backend/src/modules/remediation/routes.ts
  managerGateVerdict UNCHANGED (stays fail-closed 409) — silent provisioning
  happens agent-side instead (see below), so the gate needs no weakening:
  after the agent provisions, its heartbeat flips managersJson and the next
  task passes. MSI stamping added at task create (msiUrl + msiSha256).
  pkg_update execution: ensurePackageFromServer → msiexec /quiet when mirrored
backend/src/modules/inventory/routes.ts
  no change — managersJson merge already surfaces provisioned managers
```

## 5. Toggle behavior (packageMirror.retainOnServer, default ON)

| Toggle | Server `agent/dist/packages/*.msi` | Endpoint `DataDir/packages/*.msi` |
|---|---|---|
| ON (save) | Kept indefinitely after `sync-packages.ps1` stages it. Air-gapped lab (`192.168.56.0/24`) works offline forever. | Transient: sha-verified download → `msiexec /quiet` → deleted after post-install rescan verifies the finding closed (7-day TTL if verification pending). `provisioned.json` keeps the sha. |
| OFF (don't save) | Pass-through cache: fetched upstream on demand, streamed to agent, deleted immediately after successful 200 (24h TTL fallback). Saves ~200 MB. Fails air-gapped (documented). | Same transient delete as ON. |

- Toggle flips log `settings.updated { packageMirror.retainOnServer }`
  in the hash-chained audit trail.
- Existing KB MSUs (`agent/dist/msu/`) always kept — out of scope.
- Managers themselves (`agent/dist/managers/`) always kept, like trivy.

## 6. Data flow (silent retry)

1. `POST /remediations` `pkg_update 7zip` on a manager-less host →
   gate sees `winget:false,choco:false,dism:true` → silent
   `ensureManagersFromServer()` → heartbeat updates `managersJson` →
   re-check gate → `choco:true` → passes (no extra approval).
2. Execution: `ensurePackageFromServer(7zip, 22.01)` → manifest →
   `downloadFileHashed` → `msiexec /i /quiet /norestart` →
   post-install rescan → finding closed → delete transient MSI.
3. Any provision/download/sha failure → `manager.provision_failed` /
   `package.cache_miss` audit, original `409 MANAGER_MISSING` (or
   `PACKAGE_NOT_MIRRORED` with `fixPath`) preserved.

## 7. Safety / error handling

- Pinned versions only (`sync-*.ps1` manual bump) — no silent breakage.
- Never downgrade a present manager; winget install failure fails soft
  (log, keep choco path).
- No reboot; if an installer ever requires one, set
  `pendingRebootJson` via the collector path — never force.
- Elevation: agent runs as SYSTEM (Windows service); elevation
  failures are audited, not silent.
- Hybrid fallback: mirror miss → public internet (chocolatey.org /
  Store) → both fail → original 409.
- Download caps: 64 MB managers, 100 MB packages; sha mismatch →
  delete + audit.
- `rejected`/`verify_failed` stay out of `pending_approval` (fixed in
  `014387b`) — kanban math unaffected.

## 8. Components / files

- **New:** `scripts/sync-managers.ps1`, `scripts/sync-packages.ps1`,
  `agent/supervisor/managers.go`, `agent/supervisor/packages.go`,
  `agent/dist/managers/managers-meta.json`,
  `agent/dist/packages/packages-meta.json`,
  `managers_test.go`, `packages_test.go`,
  `manager-gate.provisioning.test.ts`
- **Touched:** `backend/src/modules/agent/routes.ts` (mirror
  endpoints), `backend/src/modules/settings/routes.ts` (toggle key),
  `frontend/app/settings/page.tsx` (toggle UI),
  `agent/supervisor/main.go` (wire ensure calls),
  `backend/src/modules/remediation/routes.ts` (provision-first gate +
  msiexec path), `docs/agent/README.md` (Managers + Packages sections)
- **Untouched:** `posture.go`, trivy mirror, `managersJson` merge logic,
  `stop-windows.bat`.

## 9. Testing (TDD)

- `manager-gate.provisioning.test.ts` — first call 409, fake heartbeat
  `choco:true` → 200; provisioning never wipes other scopes.
- `managers_test.go` — adaptive selector (1507→choco, 21H2→winget),
  `findWingetBin`/`findChocoBin`, sha mismatch → delete.
- `packages_test.go` — manifest parse, `downloadFileHashed` cap,
  transient delete on success.
- E2E lab — `provision-win11.ps1` already installs `7zip 22.01` via
  choco; add step: uninstall winget/choco → trigger `pkg_update` →
  expect auto-provision → success; toggle OFF → verify server file
  not retained.
- Regression: `software-prune.test.ts`, `manager-gate.test.ts`,
  `kb-gate-guidance.test.ts` stay green; `npx tsc` both schemas;
  `npm run build`.

## 10. Risks / mitigations

- Store/MSIX on 1507 → choco fallback (both mirrored).
- Choco community supply-chain risk → pin + sha-verify + serve only
  VMR-mirrored MSI, no direct community fetch when ON.
- Disk: ON ≈ 30 MB managers + only staged apps (on-demand, e.g. ~2–90 MB
  each); OFF ≈ 0 MB retained + per-request fetch.
- Win7 toolchain: `managers.go`/`packages.go` must compile under Go
  1.20 (win7 flavor) — no generics newer than 1.20, verify with the
  pinned-toolchain check in `agent/README.md`.
