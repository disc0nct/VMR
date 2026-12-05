# Single derivations

One place per derived vocabulary. Every consumer must import from here
instead of restating literals (`docs/architecture.md` §
"Two conventions matter more than the list").

## `statuses.ts`

Purpose: the single source of truth for the `Finding.status` vocabulary.

Key exports:

- `FINDING_OPERATOR_CLOSED` — `['dismissed','false_positive','risk_accepted']`;
  operator terminal decisions, hidden by default, never auto-reopened.
- `FINDING_VERIFIED` — `['verified_fixed','verified']` (subset of SETTLED that
  excludes operator-closed — used by MTTR/burndown/verify math).
- `FINDING_SETTLED` — DONE for SLA/report math: verified + operator-closed
  (NOT `rolled_back` — a task status; a rolled-back finding returns to open).
- `FINDING_AUTOMATION_MUTABLE` — statuses an automation may promote, never
  overwriting an operator decision.
- `FINDING_STATUSES` — full vocabulary, ordered for UI.

## `finding-package.ts`

Purpose: the single package-identity derivation for the UI Package column,
CSV export, and verification readers.

Key exports:

- `deriveFindingPackage(raw, device?)` — the canonical derivation. Precedence
  (first non-blank wins): `software.name` > `pkg` > `package` > OS label
  (`evidence.os` via `osPackageLabel`) > lifecycle label (`eolPackageLabel`)
  > `priorEvidence.{software,pkg}` > legacy bare `priorEvidence.name` >
  trivy target file (`evidence.target`, never `/`, `.`, `\`) > `''`.
- `osPackageLabel(os)` — human label for windows-os evidence rows (the
  "package" is the OS build; uses build maps `WIN10_RELEASES`,
  `WIN11_RELEASES`, `CLASSIC`, `buildFamily()`).
- `eolPackageLabel(product, cycle, device?)` — label for OS-level lifecycle
  detectors (package = the OS itself; falls back to `device.os` +
  `device.osBuild` when no product).
- `deriveSoftwareName(raw)` — narrow software-name-only derivation for
  `Software`-row lookups (never returns OS/EOL labels or targets).
- `firstFixed(raw)` (alias `firstFixedVersion`) — first catalogued fix only;
  `None` and empty become `'latest'`.

## `finding-risk.ts` and `risk.ts`

Purpose: one canonical risk/SLA derivation (round-5 C1/C2/C3: the formula
used to live in four places; stored `riskScore` drifted ±1 near the 40/70/90
SLA boundaries).

`risk.ts` key exports:

- `RiskInput` — cvss?, isKev, exploitMaturity?, criticality (1–4),
  exposure?, businessModifier?, internetFacing?.
- `exposureScore(input)` — explicit exposure clamped 0–10, else 8 when
  internet-facing, else 2 (internal default).
- `exploitScore(input)` — exploitMaturity clamped, else 9 for KEV, else 7
  with `hasExploit`, else 0.
- `computeRiskScore(input)` — `cvss*4 + KEV(20) + exploit*0.3 + crit*0.3*10
  (critMap 1→1,2→4,3→7,4→10) + exposure*0.2 (+5 internet-facing) +
  businessModifier`, clamped to 0–100 and rounded.
- `computeSlaDue(riskScore, isKev, cvss?)` — due date: KEV or cvss ≥ 9 →
  1 day at ≥90 else 7; ≥70 → 14; ≥40 → 30; else 60.
- `applyEolUplift(riskScore, state)` — EOL adds `EOL_RISK_UPLIFT` capped at
  100 (see `lib/lifecycle.ts`); other states pass through.
- `eolSlaCap(state)` — `EOL_SLA_DAYS` for EOL, else null.

`finding-risk.ts` key exports:

- `epssMaturity(v)` — EPSS → exploit score (via
  `modules/intel/epss.ts epssToExploitScore`).
- `isDetectorVuln(vuln)` — EOL-*/`lifecycle-detector` aliases; pinned, never
  recomputed by background jobs (idempotence + pinned-95 contract).
- `findingRiskFor(vuln, device)` — `{riskScore, slaDue}`; uses
  `computeRiskScore` defaults for unspecified exposure/internetFacing,
  EOL uplift + SLA cap. With `RISK_MODEL_V2` enabled it instead derives
  exposure from fresh (≤7 days) non-loopback TCP listeners
  (`lib/asset-exposure.ts`) and the operator-asserted tri-state
  `internetFacing` (`lib/device-context.ts`); see
  [`../decisions/2026-11-29-risk-model-v2.md`](../decisions/2026-11-29-risk-model-v2.md).
  `risk-recompute.ts` re-scores a device's open findings after a context
  save via a bounded keyset pass (5,000-row cap, one-row probe past the cap);
- `RISK_RECOMPUTABLE_STATUSES` — open/triaged/remediation_approved/
  in_progress/failed (never pinned detectors or resolved rows);
  `RISK_PROTECTED_STATUSES` — verified_fixed/verified + operator-closed.

## `version.ts`

Purpose: dialect-aware version comparison (oracle-verified against
`dpkg --compare-versions` etc.). `compareVersions(a, b, dialect)` is the
entry point for everything else (`isVersionLess`, alias matching).

Key exports:

- `VersionDialect` — `'debian' | 'pip' | 'npm' | 'windows' | 'rpm' | 'arch'
  | 'apk'`.
- `dialectForVendor(vendor)` — routes the SOFTWARE row's vendor:
  windows/windows-kb → `windows`; rpm/dnf/yum/zypper → `rpm`; arch/pacman →
  `arch`; apk/alpine → `apk`; pip/npm → their dialects; default debian.
- `normalizeVersionForDialect(raw, dialect)` — strips range/operator/
  qualifier junk; tolerates `v` prefix.
- `splitFixes(raw)` — comma-separated multi-fix strings → clean fixes
  (filters empty/`none`).
- `compareVersions(a, b, dialect='debian')` — returns -1/0/1.
- `parseAliases(v)` / `matchesVuln(vuln, {name, version, vendor?})` —
  data-driven matching: alias hit (whole tokens, never substring) +
  installed version below the fix, with per-BRANCH multi-fix evaluation.
  No usable fixedVersion → flag (analyst triages).
- `buildAliasIndex(vulns)` — O(software) index for correlation
  (`candidateVulns`) instead of O(software × vulns); exact index for
  multi-token aliases, per-token index for single-token aliases, with the
  `libssl1`→`libssl` digit-suffix stripping and
  `PRODUCT_FAMILY_PREFIXES` (lxqt/kde/gnome/…) for compound names.
- Constants: `ALIAS_STOP_TOKENS` (diff/mime/uuid/tar never enter the index),
  `PROVENANCE_TAGS` (trivy/osquery), `PRODUCT_FAMILY_PREFIXES`.

Semantics notes (documented in the file): dpkg `~` sorts below
end-of-string (pre-release) and digits-vs-letters clash → digits greater
(case-sensitive ASCII elsewhere); RPM adds `^` post-release semantics and
`~`; apk suffix rank `_alpha < _beta < _pre < _rc < '' < _p`; npm uses a
semver-lite with `-pre < release`, `+build` ignored; windows compares
numeric dotted parts.

## `windows-os.ts`

Purpose: Windows OS identity derivations from agent-reported OS data.

Key exports:

- `windowsReleaseFromBuild(product, build)` — build → release string via
  `DESKTOP_RELEASES`/`SERVER_RELEASES` (7/8/8.1/Vista return directly).
- `windowsCpe(product, release, build)` — NVD-verbatim product contract
  (`windows_10_1507`, `windows_11_22h2`, …); "21H2"/"22H2" on both 10 and 11
  disambiguate by build ≥ 22000.
- `windowsFullBuild(osVersion?, osBuild?)` — "x.y.z.rev" (rev = UBR;
  legacy-only agents fall back to 0).
- `windowsIdentity(os?, osVersion?, osBuild?)` — `{product, release,
  fullBuild, revisionKnown}`; null for non-Windows; `revisionKnown` false
  when the reported `.0` is actually RTM.
- `matchesWindowsPatch(identity, patch)` — CPE match + `isVersionLess`
  against the full build; `fixedVersion "*"` matches any build (NVD whole-
  product rows).

## `policy.ts`

Purpose: the only sanctioned policy read path — Round-6 per-tenant scoping.

Key exports:

- `policiesScoped(type, tenantId?, mode='override')` — enabled policies of
  one type visible to the tenant: override = own tenant only (fail-closed);
  union = own tenant + 'default' (restrictive policies).
- `policyScoped(type, tenantId?, mode)` — the most recent, or null.
- `policiesForTenantStrict(tenantId)` — the non-swallowing core for callers
  that must distinguish "no policy" from "store unreadable".
- `policiesForTenant(tenantId)` — thin try/catch wrapper over the strict
  core (fail-closed empty for permissive-feed consumers).
- `policiesListed({tenantId, superAll, type})` — console feed: all enabled
  AND disabled rows the caller may see (no enabled filter).
- `overridePoliciesByTenant(type)` / `policiesByTenant(type)` — worker
  feeds; always tenant-pinned.
- `OFFLINE_FALLBACK_ACTION` = `'offline_pkg_install'`;
  `checkOfflineFallbackAllowed(tenantId)` — Track-D third-party fallback
  gate: needs BOTH `configJson.allowActions` containing the action AND
  `configJson.allowThirdPartyFallback === true` (absent/false → deny, with
  the missing half named in `reason`); never throws (fail-closed deny).

Invariants:

- All policy reads go through this module; a raw global
  `policy.findMany` reopens the cross-tenant leak (locked by
  `policy-scope.test.ts`).
- Fail-closed in a configured DB: `refuseOrDemo()` throws `DB_UNAVAILABLE`
  when `hasConfiguredDatabase()` and the read fails — a locked DB must not
  read as "no policies" because restrictive policies would turn the safety
  net off.

## `tenant.ts`

Purpose: tenant scoping helpers.

Key exports:

- `currentTenantId(req)` — lossy view of the claim: id-or-name, then
  'default' fallback for empty claim and legacy `t_default` sentinel;
  fail-closed null for anything else.
- `resolveTenantScope(req, options)` — the typed scope, three variants:
  `{kind:'platform', tenantId:null, reason}` (explicit, SuperAdmin-only,
  via `allowPlatform:true`), `{kind:'tenant', tenantId, reason}`,
  `{kind:'unresolved', tenantId:null, reason}`.
- `unresolvedScopeResponse(scope, res)` — answers 503
  `TENANT_SCOPE_UNRESOLVED` with the machine-readable `reason` (404 would
  blame the resource).
- `requireTenantScope(req, res, options)` — resolve + answer 503.
- `deviceInTenant(deviceId, req)` — device row iff it exists AND is in the
  caller's tenant (null otherwise; claims-strict, no SuperAdmin bypass).
  A failed read is a THROWN `DB_UNAVAILABLE` (503) when configured, never
  a 404-for-a-missing-row lie.
- `resolveJwtTenantStrict(claim)` — device-identity gate tenant: ''/
  `t_default` → platform default; other claims by id-or-name; null for
  garbage; throws `DB_UNAVAILABLE` when configured and the read fails.
- `isPlatformCaller(req)` — `req.user.role === 'SuperAdmin'`.
- `invalidateTenantCache(key?)` — invalidate the claim→tenant cache.
- `DEFAULT_SESSION_VERSION = 1` lives in `session.ts`, not here.

Invariants:

- `null` from `currentTenantId` is ambiguous ("no tenant" vs "lookup
  failed") — new boundaries must use `resolveTenantScope`.
- Caches are TTL (60 s) with a bounded cap (5000); the typed scope carries
  the `error` field separately because a failed lookup must never read as
  "the claim names no tenant".

## `agent-binary.ts`

Purpose: the ONE derivation for which installer binary a host takes.

Key exports:

- `agentBinaryFile(host: AgentHostInfo): string` — os 'linux' →
  `vmr-agent-linux-amd64|arm64`; Windows/osVersion/osBuild →
  `vmr-agent-windows-amd64.exe` when build ≥ 10240, else
  `vmr-agent-windows-amd64-win7.exe`; unknown/empty → modern.
- Constants used: `LEGACY_WINDOWS_NAMES` (product-name markers, deliberately
  excluding Server 2016), `firstBuildNumber(...)` (first 4–6 digit run,
  UBR-suffix aware).

Invariants:

- Never string-compare `osBuild`: only the leading numeric run counts (a
  dotted "7601.24560" parses to family 7601). A UBR-suffix string-compare
  once bricked a Win7 fleet box.
- Windows ARM gets the x64 artifact deliberately (emulation); no ARM name.

## `finding-index.ts`

Purpose: Round-6 pg-parity — structured, dialect-safe index fields for
finding evidence and task params (String on sqlite, native Json on pg).

Key exports:

- `EvidenceKind` — `'trivy' | 'correlation' | 'windows-os' | 'eol' | null`.
- `classifyFindingEvidence(raw)` — os/lifecycle markers first, then
  `scanner === 'trivy'`, then `matchedAlias`/`software`.
- `extractEvidenceKb(raw)` — KB digits from kb-named fields only (regexes
  match `KBxxxxxxx` in prose or exact 5–8 digit values), and unifies the
  agent's windows-kb Software shape (`{vendor:'windows-kb', name}`).
- `evidencePkgOf(raw)` — display package identity via
  `deriveFindingPackage` (safe, returns '' on throw).
- `findingIndexFields(evidence)` — `{evidenceKind, evidencePkg,
  evidenceKb}` spread onto any finding create/update `data`.
- `taskIndexFields(rawParams)` — `{targetCve, targetPkg}` (CVE regex
  `^CVE-[A-Z0-9][A-Z0-9-]{3,}$`, sliced to 64/128).
- `isKernelPinnedPkg(name)` — version-NAMED linux kernel packages
  (headers-/image-/modules-extra-/modules-, HWE prefix stripped first);
  mirrored in Go (`isKernelPinnedPkg`) and the frontend — keep in step.

Invariant: queries use the scalar index columns, never JSON text
(`lib/pg-parity.test.ts` fails the build otherwise).
