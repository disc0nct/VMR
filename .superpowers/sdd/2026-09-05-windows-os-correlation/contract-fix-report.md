# Contract-fix report — NVD-verbatim product contract (`windows_10_1507` form)

Branch: `feat/windows-os-correlation` · Worktree: `.worktrees/feat-windows-os`
Date: 2026-09-05 · Mode: one fix wave, no subagents, no re-probe of live NVD facts.

## What was wrong

Three sides of the same contract disagreed with live NVD data: `windowsCpe`
built a colon form (`windows_10:1507`) that matches nothing real; `normalizeNvd`
constructed that same colon form; the sync CLI queried wildcard-version CPE
families (`windows_10:*`) that return HTTP 404. Net effect: the importer could
never produce a Patch row that `matchesWindowsPatch` would join to a real host.

## Fix 1 — `windowsCpe` returns the NVD product form (`backend/src/lib/windows-os.ts`)

- New signature `windowsCpe(product, release, build)`:
  `windows-server` → `windows_server_<release>`; legacy `7`/`8`/`8.1` →
  `windows_<release>`; Win10/11 → build-floor disambiguation
  (`Number(build) >= 22000` → `windows_11_<release>`, else `windows_10_<release>`,
  release lowercased); empty release or build → `""` (never match).
- `matchesWindowsPatch` extracts the bare build via
  `String(identity.fullBuild).split(".")[2]` and calls the 3-arg form; pkg
  equality (case-insensitive) + `isVersionLess` logic otherwise identical.
- Removed the `DESKTOP_CPE_PRODUCT` map (it encoded the dead colon form).
- `backend/src/lib/windows-os.test.ts`: new-form asserts
  (`("windows","1507","10240")→windows_10_1507`,
  `("windows","22H2","19045")→windows_10_22h2`,
  `("windows","22H2","22621")→windows_11_22h2`,
  `("windows-server","2019","17763")→windows_server_2019`, legacy `windows_7`,
  empty→`""`) plus a both-directions 10-vs-11 matcher case (Win11 host rejects
  `windows_10_22h2` rows and vice versa; each accepts its own).

## Fix 2 — importer stores verbatim NVD products (`backend/src/modules/intel/nvd-windows.ts`)

- `normalizeNvd` / `classifyNvdSkips`: `pkg` = lowercased `parts[4]` verbatim;
  all `product:release` colon construction removed.
- Unversioned (`*`/`-`) branch unified on one desktop/server path: emit the
  verbatim product when it is release-specific and `versionEndExcluding` is
  present (this is the real-NVD shape, e.g. `windows_10_1507:*:…`); bare-family
  rows (`windows_10`/`windows_11` with `*`/`-`) stay skipped + counted as
  unversioned (nearly-dead safety net — bare products never occur in real data).
  New `isBareFamilyProduct` helper; server behavior preserved (bare-product
  emission already equalled the verbatim product).
- Fixture (`nvd-windows.fixture.json`): first and third CVE criteria updated to
  the real shape (`windows_10_1507:*:…` + `versionEndExcluding`); x86-no-fixed,
  Linux-ignore, and `windows_11:*` rows untouched so skip-count assertions keep
  their meaning. Test expectation → `pkg: windows_10_1507`.

## Fix 3 — concrete per-release sync families (`backend/scripts/sync-windows-cves.ts`)

- `WINDOWS_CPE_FAMILIES` (24 entries) now owned by the CLI: 13× Win10
  (`1507…22H2`), 4× Win11 (`21H2…24H2`) as
  `cpe:2.3:o:microsoft:<fam>:<rel>:*:*:*:*:*:*:*`, plus 7 dash-version families
  (`windows_7:-`, `windows_8:-`, `windows_8.1:-`, `windows_server_2016/2019/2022/2025:-`).
  `*` arch everywhere; existing casing (`20H2…`) kept.
- Removed the stale 9-entry wildcard export from `nvd-windows.ts` (its only
  consumer was this CLI). Pacing (6 s), retry/backoff, KEV join, upsert,
  dry-run, exit codes, and the per-family 404-warning safety net untouched.

## Fix 4 — fixture alignment (`windows-os-ingest.test.ts`, `t12-windows-os.e2e.test.ts`)

- Patch `pkg` fixtures `windows_10:1507` → `windows_10_1507` (3 spots incl.
  tenant-attribution case) and `evidenceJson.os.cpe` assertions likewise
  (evidence `cpe` flows from `p.pkg`, so this follows automatically).
- Same CVE ids, same sentinels (`10.0.10240.99999` / `…77777`), same FK-order sweeps.

## Fix 5 — test self-sufficiency (`windows-os-ingest.test.ts` only)

- `beforeEach` is now findFirst-or-create for the `default` tenant (mirrors
  `remediation/routes.test.ts` `createDevice`); no more `tenant!.id` crash on a
  virgin DB. `afterEach` still never deletes the shared ambient row.

## Verification (all green, zero network calls in tests)

1. `npx vitest run src/lib/windows-os.test.ts src/lib/windows-os-ingest.test.ts src/modules/intel/nvd-windows.test.ts src/lib/lifecycle.test.ts` → **4 files, 42 tests passed**.
2. Full `npx vitest run` → **42 files, 260 passed, 1 skipped** (pre-existing skip, no new failures).
3. `npx tsc --noEmit` in `backend/` → clean; in `frontend/` → clean.
4. `go test -count=1 ./...` in `agent/supervisor/` → `ok vmr-agent 21.109s`.
- No Prisma schema changes (`Patch.fixedVersion` still NOT NULL; no-Fixed rows stay skipped+counted).

## Notes / concerns

- Deliberate deviation detail: the unversioned branch keys the safety net on
  bare `windows_10`/`windows_11` products rather than desktop-vs-server, because
  real desktop rows also carry `*`/`-` versions — a desktop/server split there
  would drop all real Win10/11 rows. Server behavior is unchanged in practice.
- The sync list omits Win10 `1511` per the specified release set; NVD 404-skip
  warnings remain the safety net if any concrete family 404s.
- Pre-2019 old-form CVEs without `versionEndExcluding` remain a documented
  undercount (skipped + counted, never stored).

## Addendum — Win10 `1511` sync family (follow-up)

Added `"1511"` (build 10586) to `WIN10_RELEASES` in
`backend/scripts/sync-windows-cves.ts`, in version order after `"1507"` —
every other mapped release was already present, so this closes the gap and
brings the sync list to 25 families. No other file or logic touched.
Verification was `npx tsc --noEmit` from `backend/` (clean); the list is a
plain string array and no test asserts its contents, so no vitest run was
needed for this change.
