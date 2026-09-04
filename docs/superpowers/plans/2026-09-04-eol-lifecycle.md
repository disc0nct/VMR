# EOL Lifecycle Management Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give VMR first-class end-of-life OS handling: detect EOL hosts from agent-reported OS identity joined to a curated lifecycle DB, surface one actionable detector finding per host with risk uplift and compressed SLAs, govern retention via expiring two-person exceptions, and expose it all in dashboard widgets and an audit-ready Lifecycle page.

**Architecture:** Device-level design, not per-finding statuses. A new `LifecycleRelease` table (seeded from a checked-in endoflife.date snapshot) is joined at inventory-ingest time to produce `Device.lifecycleState`; one singleton Critical detector finding (`EOL-<PRODUCT>-<CYCLE>`) per EOL host; retention is governed by a per-device `EolException` row with expiry and quorum approval. This avoids touching the `Finding.status` allow-list, triage modal, and correlate logic at all.

**Tech Stack:** Express 4 + Prisma 5.22.0 (postgres + sqlite mirror) + Zod + vitest; Go 1.25.0 agent (stdlib testing only); Next.js 16.3.4 + Recharts 3.10.1 frontend.

**Spec:** EOL remediation research, 2026-09-04 session, section 5 ranked capabilities (P0 items 1–7, P1 items 8–12). This plan implements P0 fully plus P1 items 8 (pre-EOL horizons), 10 (SOAR-ready summary shape), 11 (audit export). P1 item 9 (compensating-control mapping) and P2 hardening are explicitly out of scope and noted as follow-ups.

## Global Constraints

- Node v24.20.0, Next.js 16.3.4, React 19.2.8, Recharts 3.10.1, Prisma 5.22.0, Go 1.25.0 (`module vmr-agent`, sole dep `golang.org/x/sys`).
- `vitest run` with `fileParallelism:false` (shared `dev.db`); never `npm install`/`update` inside fix tasks.
- Test isolation: reserved fixtures only — existing `CVE-2099-*` convention; this plan adds product `testos` + cycle `2099` (detector id `EOL-TESTOS-2099`) with `afterEach`/`afterAll` sweeps following `vuln/routes.test.ts:222` and `verify.test.ts:57` patterns.
- Both Prisma schemas stay in sync: `backend/prisma/schema.prisma` (postgres, `Json`) and `backend/prisma/schema.sqlite.prisma` (sqlite, same models, `Json`→`String`).
- `Finding.status` remains a `String` with the existing allow-list; this plan adds NO new finding statuses.
- Severity bands are frozen: Critical ≥90, High 70–89, Medium 40–69, Low <40; copy exactly, never re-derive.
- RBAC fail-closed via `PERM_MAP` (`backend`) / `roleCan` (`frontend`); every mutation writes a hash-chained audit event; unknown roles/actions deny.
- Windows-native, no WSL/Docker; PowerShell 5.1 scripts must be ASCII-only.
- UI copy is human-readable; no raw enum strings or `§22 F11`-style codes in user-facing text.
- `agent/dist/` is gitignored build output; Go tests run from `agent/supervisor/` with stdlib `testing` + `httptest` only.

---

### Task 1: Prisma models for lifecycle + exceptions

**Files:**
- Modify: `backend/prisma/schema.prisma`
- Modify: `backend/prisma/schema.sqlite.prisma`
- Test: `backend/src/modules/inventory/device-delete.test.ts` (existing suite must stay green — it cascades Device deletes)

**Interfaces:**
- Consumes: existing `Device`, `Vulnerability`, `Finding` models.
- Produces: `LifecycleRelease` model (`product`, `cycle`, `eolDate`, `extendedDate`, `extendedKind`, `estimated`, `source`, `updatedAt`, `@@unique([product, cycle])`); `Device` gains `osBuild String?`, `lifecycleState String @default("unknown")`, `lifecycleCheckedAt DateTime?`, `daysSinceEol Int?`; `EolException` model (`tenantId`, `deviceId @unique`, `state`, `reason`, `owner`, `expiresAt`, `approvalsJson`, `createdBy`, `createdAt`). `EolException.state` values: `accepted-risk | compensated | scheduled-replacement`.

- [ ] **Step 1: Add the models to `schema.prisma`**

```prisma
model LifecycleRelease {
  id           String   @id @default(cuid())
  product      String
  cycle        String
  eolDate      DateTime?
  extendedDate DateTime?
  extendedKind String?
  estimated    Boolean  @default(false)
  source       String   @default("endoflife.date")
  updatedAt    DateTime @updatedAt
  @@unique([product, cycle])
}

model EolException {
  id            String   @id @default(cuid())
  tenantId      String
  deviceId      String   @unique
  state         String
  reason        String
  owner         String
  expiresAt     DateTime
  approvalsJson String   @default("[]")
  createdBy     String
  createdAt     DateTime @default(now())
}
```

And on `Device`: `osBuild String?`, `lifecycleState String @default("unknown")`, `lifecycleCheckedAt DateTime?`, `daysSinceEol Int?`. In `schema.sqlite.prisma` use identical models except `approvalsJson String` stays `String` (it is already `String` in postgres too — deliberately, so both files match exactly).

- [ ] **Step 2: Generate the sqlite client and validate**

Run: `npx prisma generate --schema=prisma/schema.sqlite.prisma` (from `backend/`)
Expected: succeeds with no drift warnings.

- [ ] **Step 3: Run the Device-touching suite to prove no regression**

Run: `npx vitest run src/modules/inventory/device-delete.test.ts` (from `backend/`)
Expected: PASS (cascade deletes unaffected by new nullable columns).

- [ ] **Step 4: Commit**

```bash
git add backend/prisma/schema.prisma backend/prisma/schema.sqlite.prisma
git commit -m "feat(eol): lifecycle + exception models (both prisma schemas)"
```

### Task 2: OS canonicalization + lifecycle state (pure logic, TDD)

**Files:**
- Create: `backend/src/lib/lifecycle.ts`
- Test: `backend/src/lib/lifecycle.test.ts`

**Interfaces:**
- Consumes: `LifecycleRelease` rows (plain objects `{product, cycle, eolDate, extendedDate}`); `Device` fields `{os, osVersion, osBuild}`.
- Produces: `normalizeOs(os, osVersion, osBuild?) → {product, cycle} | null`; `lifecycleStateFor(identity, releases, now?) → {state, daysSinceEol, release?}` with `state ∈ supported | approaching_eol | eol_grace | eol | extended_support | unknown`; constants `APPROACHING_DAYS = 180`, `GRACE_DAYS = 30`, `EOL_RISK_UPLIFT = 15`, `EOL_SLA_DAYS = 15`.

- [ ] **Step 1: Write the failing test**

```ts
import { describe, expect, it } from "vitest";
import { lifecycleStateFor, normalizeOs } from "./lifecycle.js";

describe("normalizeOs", () => {
  it("maps Ubuntu VERSION_ID to product+cycle", () => {
    expect(normalizeOs("Ubuntu", "22.04.5 LTS (Jammy Jellyfish)")).toEqual({ product: "ubuntu", cycle: "22.04" });
  });
  it("maps Windows build number to server cycle", () => {
    expect(normalizeOs("Windows", "Microsoft Windows [Version 10.0.17763]", "17763")).toEqual({ product: "windows-server", cycle: "2019" });
  });
  it("returns null for unknown os", () => {
    expect(normalizeOs("Frobnix", "1.0")).toBeNull();
  });
});

describe("lifecycleStateFor", () => {
  const rel = { product: "testos", cycle: "2099", eolDate: new Date("2026-01-01T00:00:00Z"), extendedDate: null };
  it("marks long-past EOL as eol with day count", () => {
    const r = lifecycleStateFor({ product: "testos", cycle: "2099" }, [rel], new Date("2026-09-04T00:00:00Z"));
    expect(r.state).toBe("eol");
    expect(r.daysSinceEol).toBe(246);
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run src/lib/lifecycle.test.ts` (from `backend/`)
Expected: FAIL with "Cannot find module './lifecycle.js'".

- [ ] **Step 3: Write minimal implementation**

`normalizeOs` mapping table (exact, no guessing): ubuntu (`/(\d{2}\.\d{2})/` from osVersion or osBuild `VERSION_ID`), debian (`/(\d+)/`), rhel/centos/almalinux/rocky/oracle (`el(\d+)` or major), `windows-server` (build map: 14393→2016, 17763→2019, 20348→2022, 26100→2025; `2012`/`2012 R2` string match → `2012`, `2012-r2`), `windows` desktop (build 1904x→10, 22xxx/26xxx→11). Return `null` when nothing matches. `lifecycleStateFor`: find release by exact `[product, cycle]`; no row → `unknown`; `now < eolDate - 180d` → `supported`; within 180d before → `approaching_eol`; within 30d after → `eol_grace`; after + `extendedDate` in future → `extended_support`; else `eol` with `daysSinceEol = floor((now - eolDate)/86400000)`.

- [ ] **Step 4: Run test to verify it passes**

Run: `npx vitest run src/lib/lifecycle.test.ts` (from `backend/`)
Expected: PASS, all 4 tests.

- [ ] **Step 5: Commit**

```bash
git add backend/src/lib/lifecycle.ts backend/src/lib/lifecycle.test.ts
git commit -m "feat(eol): OS canonicalization + lifecycle state machine"
```

### Task 3: Lifecycle seed snapshot + releases read API

**Files:**
- Create: `backend/prisma/lifecycle-snapshot.json` (header comment documents refresh: re-check dates against `https://endoflife.date` before editing; nightly refresh is a follow-up, not this task)
- Create: `backend/scripts/seed-lifecycle.ts` (upserts every entry by `[product, cycle]`, wired as `npm run seed:lifecycle`)
- Modify: `backend/package.json` (add `seed:lifecycle` script only — no new dependencies)
- Create: `backend/src/modules/lifecycle/routes.ts` with `GET /releases?product=` (Analyst+ read via existing `requireRole` helper pattern from `vuln/routes.ts`)
- Modify: `backend/src/main.ts` (mount at `/api/v1/lifecycle`)
- Test: `backend/src/modules/lifecycle/releases.test.ts`

**Interfaces:**
- Consumes: `LifecycleRelease` model; `normalizeOs` product vocabulary from Task 2.
- Produces: seeded rows for ubuntu (14.04–24.04), debian (10–12), rhel/centos/alma/rocky (7–9), windows-server (2012–2025), windows (10, 11) with real `eolDate`/`extendedDate`/`extendedKind` values; `GET /api/v1/lifecycle/releases` returning `{releases: [...]}`.

- [ ] **Step 1: Write the failing test**

```ts
import { afterEach, describe, expect, it } from "vitest";
import request from "supertest";
import { app, bearer } from "../../test-utils.js"; // follow vuln/routes.test.ts imports exactly

describe("GET /api/v1/lifecycle/releases", () => {
  afterEach(async () => { /* sweep product=testos rows, mirror vuln/routes.test.ts:222 pattern */ });
  it("lists seeded ubuntu releases", async () => {
    const res = await request(app).get("/api/v1/lifecycle/releases?product=ubuntu").set("Authorization", bearer("analyst"));
    expect(res.status).toBe(200);
    expect(res.body.releases.some((r: any) => r.cycle === "22.04")).toBe(true);
  });
});
```

(Before writing, read `vuln/routes.test.ts` lines 1–60 and copy its `app`/`bearer`/prisma-client imports verbatim — do not invent helper names.)

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run src/modules/lifecycle/releases.test.ts` (from `backend/`)
Expected: FAIL with 404 (route not mounted).

- [ ] **Step 3: Seed snapshot + script + route + mount**

Snapshot entries carry `{product, cycle, eolDate, extendedDate, extendedKind, estimated:false, source:"endoflife.date"}`. Seed script upserts by composite key. Route handler queries prisma by optional `product` filter, ordered by `cycle`. Mount `lifecycleRouter` in `main.ts` next to `vulnRouter`.

- [ ] **Step 4: Run seed then test**

Run: `npm run seed:lifecycle; if ($?) { npx vitest run src/modules/lifecycle/releases.test.ts }` (from `backend/`)
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/prisma/lifecycle-snapshot.json backend/scripts/seed-lifecycle.ts backend/package.json backend/src/modules/lifecycle/ backend/src/main.ts
git commit -m "feat(eol): lifecycle seed + releases read API"
```

### Task 4: Agent reports build identity; backend accepts it

**Files:**
- Modify: `agent/supervisor/collectors.go` (`basicSystemInfo` gains `osBuild`; pure helpers `parseOsReleaseField`, `parseWindowsBuild`)
- Modify: `agent/supervisor/main.go` (spread `osBuild` into enroll payload and `collectInventoryNative` output)
- Modify: `backend/src/modules/auth/routes.ts` (enroll body accepts optional `osBuild`, 128-char cap like siblings)
- Modify: `backend/src/modules/inventory/routes.ts` (`inventorySchema` accepts optional `osBuild`; `POST /:id/inventory` persists `Device.osBuild`)
- Test (Go): extend `agent/supervisor/basicinfo_test.go` (osBuild non-empty, ≤128 chars) + new cases for the two pure parsers
- Test (backend): extend ingest test in Task 5's file — no separate backend test file here

**Interfaces:**
- Consumes: `/etc/os-release` (`VERSION_ID=`), `uname -r` (kernel release, Linux), `cmd /c ver` (Windows).
- Produces: `osBuild` string — Linux: `"<VERSION_ID> kernel <uname -r>"` (e.g. `22.04 kernel 5.15.0-91-generic`); Windows: build number (e.g. `17763`); enroll/inventory JSON carries it end to end into `Device.osBuild`.

- [ ] **Step 1: Write the failing Go test**

```go
func TestBasicSystemInfoHasOsBuild(t *testing.T) {
	info := basicSystemInfo()
	if b, ok := info["osBuild"].(string); !ok || len(b) == 0 || len(b) > 128 {
		t.Fatalf("osBuild missing or out of bounds: %#v", info)
	}
}

func TestParseWindowsBuild(t *testing.T) {
	if got := parseWindowsBuild("Microsoft Windows [Version 10.0.17763.1]"); got != "17763" {
		t.Fatalf("got %q", got)
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test -run 'TestBasicSystemInfoHasOsBuild|TestParseWindowsBuild' -v .` (from `agent/supervisor/`)
Expected: FAIL (`osBuild` key absent; `parseWindowsBuild` undefined).

- [ ] **Step 3: Implement (Go + backend schema)**

Go: `parseOsReleaseField(data, "VERSION_ID")` strips quotes; `parseWindowsBuild` applies regex `(\d+)\.(\d+)\.(\d+)` returning the third group; `linuxOSVersion` unchanged; `basicSystemInfo` adds `osBuild`. Backend: add `osBuild: z.string().max(128).optional()` to both enroll and inventory schemas; persist on create/update paths exactly where `osVersion` is handled.

- [ ] **Step 4: Run tests to verify**

Run: `go test ./...; if ($?) { go vet ./... }` (from `agent/supervisor/`); then `npx vitest run src/modules/inventory/device-delete.test.ts` (from `backend/`)
Expected: Go suite green, vet clean, backend suite green.

- [ ] **Step 5: Commit**

```bash
git add agent/supervisor/collectors.go agent/supervisor/main.go agent/supervisor/basicinfo_test.go backend/src/modules/auth/routes.ts backend/src/modules/inventory/routes.ts
git commit -m "feat(eol): agent reports os build identity end to end"
```

### Task 5: Ingest hook — detector finding + risk uplift + SLA compression

**Files:**
- Create: `backend/src/lib/lifecycle-sync.ts` (`refreshDeviceLifecycle(deviceId)` — the only writer of `Device.lifecycleState`, detector findings, and EOL recompute)
- Modify: `backend/src/modules/inventory/routes.ts` (call `refreshDeviceLifecycle` after the existing Device update in `POST /:id/inventory`, same style as the KEV-flip recompute block)
- Modify: `backend/src/lib/risk.ts` (export `applyEolUplift(riskScore, state)` → `min(100, risk + 15)` for `eol`, `+0` otherwise; export `eolSlaCap(state)` → `15` days for `eol`, `null` otherwise)
- Test: `backend/src/lib/lifecycle-sync.test.ts` (ingest `testos/2099` device via the real `POST /:id/inventory` handler with `osBuild: "2099"` and `collectors.software` carrying one `CVE-2099-60001` row; assert `Device.osBuild` persisted, detector `EOL-TESTOS-2099` finding exists at risk ≥90, the CVE finding got `+15` uplift capped at 100, and `slaDue ≤ now+15d`; second ingest with supported identity resolves detector to `verified_fixed`)

**Interfaces:**
- Consumes: `normalizeOs`, `lifecycleStateFor` (Task 2); `computeRiskScore`, `computeSlaDue` (existing `lib/risk.ts`); `Vulnerability`/`Finding` models.
- Produces: `refreshDeviceLifecycle(deviceId) → {state, daysSinceEol}`; detector `Vulnerability.cveId = "EOL-<PRODUCT>-<CYCLE>"` (uppercase), `description` = human sentence (`Test OS 2099 reached end of life on <date>; no vendor security patches are issued.`), aliases `["lifecycle-detector"]`; audit events `lifecycle.eol_detected` / `lifecycle.supported_restored`.

- [ ] **Step 1: Write the failing test** (full ingest-level test per the description above; seed the `testos/2099` release row in `beforeEach`, sweep `EOL-TESTOS-2099` + `CVE-2099-60001` vulns/findings in `afterEach`)

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run src/lib/lifecycle-sync.test.ts` (from `backend/`)
Expected: FAIL with "refreshDeviceLifecycle is not defined" (or import error).

- [ ] **Step 3: Implement**

`refreshDeviceLifecycle`: load device + all releases; `normalizeOs` → null = set `unknown`, return. `lifecycleStateFor` → persist `lifecycleState/daysSinceEol/lifecycleCheckedAt`. If `eol`: upsert detector vulnerability + ensure one `open` finding (risk 95, `slaDue = now + 15d`, `evidenceJson = {lifecycle: {state, daysSinceEol, eolDate}}` — sqlite path stringifies, follow the existing `evidenceJson` handling in the trivy ingest block); recompute all device `open` findings: `risk = applyEolUplift(risk)`, `slaDue = min(slaDue, now + 15d)`; audit `lifecycle.eol_detected`. If `supported/extended_support/approaching_eol/eol_grace` and an `open` detector exists → `verified_fixed` + audit `lifecycle.supported_restored`. Wire one call into `POST /:id/inventory` after Device update, before response.

- [ ] **Step 4: Run test to verify it passes**

Run: `npx vitest run src/lib/lifecycle-sync.test.ts src/lib/lifecycle.test.ts` (from `backend/`)
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/src/lib/lifecycle-sync.ts backend/src/lib/lifecycle-sync.test.ts backend/src/lib/risk.ts backend/src/modules/inventory/routes.ts
git commit -m "feat(eol): detector finding + uplift + SLA compression on ingest"
```

### Task 6: Exceptions with expiry + two-person quorum; SLA checker honors them

**Files:**
- Modify: `backend/src/modules/lifecycle/routes.ts` (`POST /exceptions`, `POST /exceptions/:id/approve`, `GET /exceptions?deviceId=`)
- Modify: `backend/src/worker/slaChecker.ts` (`checkOverdue` skips findings whose device has an unexpired `EolException`)
- Test: `backend/src/modules/lifecycle/exceptions.test.ts`

**Interfaces:**
- Consumes: `EolException` model; JWT identity (`sub`) for quorum distinctness; existing audit writer used by triage/approve flows.
- Produces: exception lifecycle `pending → active` (`accepted-risk` needs a second distinct identity via `/approve`; `compensated`/`scheduled-replacement` activate on create by Operator+); validation: `reason ≥ 20 chars`, `owner` non-empty, `expiresAt ≤ now + 180d`, `state` in the 3 values; audit `lifecycle.exception_created/approved/expired`; `GET` returns active exception per device with `daysLeft`.

- [ ] **Step 1: Write the failing test**

```ts
it("requires two distinct approvers for accepted-risk", async () => {
  const created = await request(app).post("/api/v1/lifecycle/exceptions")
    .set("Authorization", bearer("operator"))
    .send({ deviceId, state: "accepted-risk", reason: "Vendor appliance, isolated VLAN 40, replacement Q2", owner: "infra-team", expiresAt: plus90d });
  expect(created.status).toBe(201);
  expect(created.body.exception.active).toBe(false);
  const selfApprove = await request(app).post(`/api/v1/lifecycle/exceptions/${created.body.exception.id}/approve`)
    .set("Authorization", bearer("operator"));
  expect(selfApprove.status).toBe(403);
  const quorum = await request(app).post(`/api/v1/lifecycle/exceptions/${created.body.exception.id}/approve`)
    .set("Authorization", bearer("tenantAdmin"));
  expect(quorum.status).toBe(200);
  expect(quorum.body.exception.active).toBe(true);
});
```

(First read the `bearer()` helper and `t01` usage: spell both role strings exactly as existing tests do, and confirm the two roles resolve to distinct `sub` identities — e.g. operator vs tenant-admin spellings as used in-repo. If they do not yield distinct subs, mint the second identity with a different role string that maps to a distinct test user and note it in the test comment.)

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run src/modules/lifecycle/exceptions.test.ts` (from `backend/`)
Expected: FAIL with 404 (no route).

- [ ] **Step 3: Implement endpoints + checker skip**

`approvalsJson` stores `[{sub, role, at}]`; creator auto-recorded; `/approve` rejects same-`sub` with 403 `quorum_self_approval`. `checkOverdue`: for each overdue candidate, `findFirst EolException where deviceId + expiresAt > now` → skip + audit `sla.suppressed_eol_exception` (debug-level, no dispatcher call). Expired exceptions stay as history; detector finding remains `open` so expiry re-escalates naturally.

- [ ] **Step 4: Run tests**

Run: `npx vitest run src/modules/lifecycle/ src/worker/` (from `backend/`)
Expected: PASS (existing `slaChecker` tests unaffected).

- [ ] **Step 5: Commit**

```bash
git add backend/src/modules/lifecycle/routes.ts backend/src/modules/lifecycle/exceptions.test.ts backend/src/worker/slaChecker.ts
git commit -m "feat(eol): expiring exceptions with two-person quorum"
```

### Task 7: Summary, horizons, and device-detail shape (SOAR-ready API)

**Files:**
- Modify: `backend/src/modules/lifecycle/routes.ts` (`GET /summary`, `GET /horizons`)
- Modify: `backend/src/modules/inventory/routes.ts` (`GET /devices` and `GET /devices/:id` include `lifecycleState`, `daysSinceEol`, `osBuild`, active `exception`)
- Test: `backend/src/modules/lifecycle/summary.test.ts`

**Interfaces:**
- Consumes: `Device.lifecycleState/daysSinceEol`, `Finding` (KEV join via `Vulnerability.kev`), `EolException`.
- Produces: `GET /summary → {fleetPctEol, meanDaysPastEol, kevOnEol, exceptionCoverage, controlCoverage: null (follow-up marker, never fake zeros), byState: {...}, generatedAt}`; `GET /horizons?within=90|180|365 → [{deviceId, hostname, os, cycle, eolDate, daysLeft}]` for `approaching_eol` + already-EOL excluded; device payloads gain `lifecycle: {state, daysSinceEol, osBuild, exception}` object.

- [ ] **Step 1: Write the failing test** (seed 3 devices: one `eol` testos/2099 with a KEV finding, one `supported`, one `approaching_eol`; assert `fleetPctEol`, `kevOnEol === 1`, horizon membership; sweep all `testos`/`CVE-2099-*` rows after)

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run src/modules/lifecycle/summary.test.ts` (from `backend/`)
Expected: FAIL with 404.

- [ ] **Step 3: Implement** (single-query-per-section implementation — no N+1 per device; reuse the KEV-first join style from `vuln/routes.ts GET /`)

- [ ] **Step 4: Run test to verify it passes**

Run: `npx vitest run src/modules/lifecycle/` (from `backend/`)
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/src/modules/lifecycle/routes.ts backend/src/modules/lifecycle/summary.test.ts backend/src/modules/inventory/routes.ts
git commit -m "feat(eol): summary, horizons, device lifecycle shape"
```

### Task 8: Frontend — EOL widget, Lifecycle page, device card, nav

**Files:**
- Modify: `frontend/components/widgets.tsx` (export `EolPosture`)
- Modify: `frontend/app/page.tsx` (register `WidgetKey "eol"` with title "OS Lifecycle", default-visible, honor `hidden`/`fleetEmpty`, click-through to `/eol`)
- Create: `frontend/app/eol/page.tsx` (inventory table + horizon bands + exception request/approve UI + CSV export button; `QueryReader` + `Suspense` + `applyParams` for `?state=`, copied from `findings/page.tsx`)
- Modify: `frontend/app/devices/[id]/page.tsx` (lifecycle card: state `Badge`, days past EOL, EOL date, exception status + Request/Approve buttons gated `can("approve")`)
- Modify: `frontend/components/shell.tsx` (`NAV` entry `{href: "/eol", label: "Lifecycle"}` with no `roles` restriction — visible to all authenticated, like Audit/Reports)
- Test: `npx tsc --noEmit` (from `frontend/`) + live visual check of `/eol` against dev backend

**Interfaces:**
- Consumes: `GET /lifecycle/summary`, `/lifecycle/horizons?within=`, `/lifecycle/releases`, `/lifecycle/exceptions`, device `lifecycle` object; `authHeaders()`, `Card/Badge/Button/Stat/Meter/Skeleton/EmptyState` from `ui.tsx`, `timeAgo/fmtDateTime` from `format.ts`.
- Produces: `EolPosture` widget (fleet % EOL, mean days past EOL, KEV-on-EOL, exception coverage; `EmptyState` when zero EOL hosts — never fake zeros); `/eol` route with `?state=` deep link; outbound links only via existing vocab (`/findings?deviceId=`, `/devices/<id>`).

- [ ] **Step 1: Add the widget + registry + nav entry, verify it renders loading state**

Render `EolPosture` with `loading → Skeleton`, `loadError → ErrorState + Retry`, empty → `EmptyState("No end-of-life hosts")`. Run `npx tsc --noEmit` — Expected: clean.

- [ ] **Step 2: Build the `/eol` page against the real Task 7 API**

Table columns: Host (→ `/devices/<id>`) / OS + build / State `Badge` / EOL date + `timeAgo` / Days past / KEV count (→ `/findings?deviceId=<id>&kev=true`) / Exception (`Badge` + days left or Request button). Horizon bands: ≤90d / ≤180d / ≤365d via three `GET /horizons?within=` calls in parallel (same `loadAll` style as dashboard). Exception modal: `state` select (human labels: "Accepted risk", "Compensated", "Scheduled replacement"), reason textarea (≥20 chars enforced client-side), owner input, expiry date (≤180d); Approve button on pending `accepted-risk` rows when `can("approve")`. CSV export: client-side join of table rows → `Blob` download `eol-inventory-<date>.csv` (host, OS, EOL date, KEV count, exception, owner, expiry) — the audit artifact.

- [ ] **Step 3: Typecheck + visual verify**

Run: `npx tsc --noEmit` (from `frontend/`)
Expected: clean. Then start dev backend + frontend, visit `/eol` with a seeded `testos/2099` device, confirm table row, badges, deep links, and CSV download.

- [ ] **Step 4: Commit**

```bash
git add frontend/components/widgets.tsx frontend/app/page.tsx frontend/app/eol/page.tsx "frontend/app/devices/[id]/page.tsx" frontend/components/shell.tsx
git commit -m "feat(eol): lifecycle widget, page, device card, nav"
```

### Task 9: E2E lifecycle flow + full verification

**Files:**
- Create: `backend/tests/e2e/t11-lifecycle.e2e.test.ts`
- Test: the whole battery (below)

**Interfaces:**
- Consumes: `bearer(role)` e2e helper, `ensureVuln`-style fixture pattern, all Tasks 1–8 endpoints.
- Produces: green end-to-end proof: enroll `testos/2099` device → inventory with `CVE-2099-60001` → detector `EOL-TESTOS-2099` open at risk ≥90 with `slaDue ≤ 15d` → summary reflects it → `accepted-risk` quorum (operator creates, tenantAdmin approves) → `checkOverdue` skips it → `afterAll` cascade-deletes device, `EOL-TESTOS-2099` + `CVE-2099-60001` vulns/findings, `testos/2099` release row.

- [ ] **Step 1: Write `t11-lifecycle.e2e.test.ts`** (follow `t01-t10` structure: `beforeAll` enroll+inventory, per-step asserts, `afterAll` cascade delete in `software → finding → task → scan → device` order + vuln sweeps)

- [ ] **Step 2: Run it to verify it fails-or-passes honestly**

Run: `npm run test:e2e -- t11-lifecycle` (from `backend/`)
Expected: PASS on first run if Tasks 1–8 are complete; if FAIL, fix the product code (never weaken the test) and re-run.

- [ ] **Step 3: Full battery**

Run: `npx vitest run` (from `backend/`); `go test ./...` (from `agent/supervisor/`); `npx tsc --noEmit` (from `backend/` and `frontend/`); `npm audit --omit=dev` (both); live `GET /api/v1/lifecycle/summary` + audit-chain check
Expected: 160+ green (grown by the new files), 0 CVEs, chain valid.

- [ ] **Step 4: Commit**

```bash
git add backend/tests/e2e/t11-lifecycle.e2e.test.ts
git commit -m "test(eol): end-to-end lifecycle flow"
```

## Follow-ups (explicitly NOT in this plan)

- Per-CVE ticket suppression / host-upgrade-epic rollup on EOL hosts (P0-6 remainder: this plan ships the singleton detector + exception-scoped SLA relief, but per-CVE findings still ticket normally).
- P1-9 compensating-control mapping per finding (needs a controls inventory that does not exist yet).
- Nightly `endoflife.date` sync job + feed-diff alerts (seed snapshot is manual-refresh until then).
- P2 exposure-gated scoring and backport-aware fixability.
- Agent behavior change on EOL hosts (reduced-capability flag, frozen feature updates).
- SOAR auto-isolate playbook (API shape in Task 7 is ready for it; no automation built here).
