# Windows OS CVE Correlation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give Windows hosts real CVE findings by correlating the agent-reported OS build against NVD CPE version ranges, ending the platform's Windows OS blind spot.

**Architecture:** NVD CVE API 2.0 is queried once per Windows CPE family and normalized into the existing `Vulnerability` + `Patch{os:'windows', pkg:<cpe>, fixedVersion, source:'nvd'}` tables (the Patch model exists precisely for this and is currently unused); a pure matcher joins host build identity to patches at inventory-ingest time and creates/resolves `open` findings with `evidenceJson.os`, reusing the software path's risk/SLA/audit calls. No agent change, no schema change, no new finding statuses.

**Tech Stack:** Express 4 + Prisma 5.22.0 (postgres + sqlite mirror) + Zod + vitest; Next.js 16.3.4 frontend; Node 20+ global fetch; NVD CVE API 2.0 + CISA KEV feed (both unauthenticated).

**Spec:** In-session research 2026-09-05 (this conversation): trivy 0.74 `fs C:\Windows` and `fs C:\` probes on a fully-unpatched Win10 1507 host both return zero `Results` — trivy has no usable Windows-OS coverage, so the platform must correlate OS identity itself. NVD `cpeMatch` entries carry `versionEndExcluding` full builds (e.g. `10.0.10240.19829`); the existing `compareVersions` already orders dotted numerics with shorter-is-older, so `isVersionLess("10.0.10240", "10.0.10240.19829")` is true with zero new version logic.

## Global Constraints

- Node v24.20.0, Next.js 16.3.4, Prisma 5.22.0, Go 1.25.0 agent (agent is NOT touched by this plan — but `go test ./...` still runs in the final battery).
- `npx vitest run` with `fileParallelism:false` (shared `dev.db`); never `npm install`/`update` inside tasks.
- Test isolation: reserved fixtures only — `CVE-2099-*` CVE ids, Patch rows with sentinel `fixedVersion: "10.0.10240.99999"` (an impossible build that can never collide with real NVD rows), real CPE strings required for join tests (`windows_10:1507` — the matcher compares exact CPE, so fake namespaces never match). Every test file sweeps its fixtures in `afterEach`/`afterAll` (findings → patches → vulns → devices → releases, FK order).
- No Prisma schema change in v1 (Vulnerability, Patch, Finding, Device, LifecycleRelease all already exist).
- `Finding.status` stays a String with the existing allow-list; no new statuses. Severity bands frozen (Critical ≥90, High 70–89, Medium 40–69, Low <40).
- RBAC fail-closed: reads Analyst+, mutations Operator+; every user-facing mutation writes a hash-chained audit event.
- UI copy is human-readable; no raw enum strings user-facing. `npx tsc --noEmit` clean in backend/ and frontend/.
- NVD unauthenticated limit is 5 req/30s: minimum 6s delay between requests, 3× retry with backoff; optional `NVD_API_KEY` env (header `apiKey`) is read but never logged or committed.

---

### Task 1: Windows build identity logic + legacy Win10 lifecycle mapping

**Files:**
- Create: `backend/src/lib/windows-os.ts`
- Test: `backend/src/lib/windows-os.test.ts`
- Modify: `backend/src/lib/lifecycle.ts` (desktop Windows-10 release regex only)
- Test: `backend/src/lib/lifecycle.test.ts` (append legacy-10 cases)

**Interfaces:**
- Consumes: `normalizeOs(os, osVersion, osBuild?) → {product, cycle} | null`, `isVersionLess(a, b)` from `./version.js`.
- Produces: `windowsReleaseFromBuild(product: string, build: string) → string | null`; `windowsCpe(product: string, release: string) → string`; `windowsFullBuild(osVersion?: string, osBuild?: string) → string | null`; `windowsIdentity(os?: string, osVersion?: string, osBuild?: string) → { product: string; release: string; fullBuild: string } | null`; `matchesWindowsPatch(identity, patch: { pkg: string; fixedVersion: string }) → boolean`. All CPE strings lowercase.

- [ ] **Step 1: Write the failing test**

```ts
import { describe, expect, it } from "vitest";
import { matchesWindowsPatch, windowsCpe, windowsFullBuild, windowsIdentity, windowsReleaseFromBuild } from "./windows-os.js";

describe("windowsReleaseFromBuild", () => {
  it("maps consumer builds to releases", () => {
    expect(windowsReleaseFromBuild("windows", "10240")).toBe("1507");
    expect(windowsReleaseFromBuild("windows", "19045")).toBe("22H2");
    expect(windowsReleaseFromBuild("windows", "26100")).toBe("24H2");
    expect(windowsReleaseFromBuild("windows", "7")).toBe("7");
  });
  it("maps server builds to server releases", () => {
    expect(windowsReleaseFromBuild("windows-server", "14393")).toBe("2016");
    expect(windowsReleaseFromBuild("windows-server", "20348")).toBe("2022");
    expect(windowsReleaseFromBuild("windows", "99999")).toBeNull();
  });
});

describe("windowsIdentity", () => {
  it("builds the real Win10 1507 agent shape", () => {
    expect(windowsIdentity("Windows", "Microsoft Windows [Version 10.0.10240]", "10240")).toEqual({
      product: "windows", release: "1507", fullBuild: "10.0.10240.0",
    });
  });
  it("returns null for Linux", () => {
    expect(windowsIdentity("Linux", "Ubuntu 22.04.5 LTS (Jammy Jellyfish)", "22.04 kernel 5.15.0-91-generic")).toBeNull();
  });
});

describe("matchesWindowsPatch", () => {
  const id = { product: "windows", release: "1507", fullBuild: "10.0.10240.0" };
  it("matches an older build against a fixed build", () => {
    expect(matchesWindowsPatch(id, { pkg: "windows_10:1507", fixedVersion: "10.0.10240.19829" })).toBe(true);
  });
  it("rejects other releases and patched builds", () => {
    expect(matchesWindowsPatch(id, { pkg: "windows_10:22H2", fixedVersion: "10.0.19045.9999" })).toBe(false);
    expect(matchesWindowsPatch({ ...id, fullBuild: "10.0.10240.19829" }, { pkg: "windows_10:1507", fixedVersion: "10.0.10240.19829" })).toBe(false);
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run src/lib/windows-os.test.ts` (from `backend/`, with `$env:DATABASE_URL="file:./dev.db"`)
Expected: FAIL with "Cannot find module './windows-os.js'".

- [ ] **Step 3: Write minimal implementation**

`backend/src/lib/windows-os.ts` (exact behavior — no deviations):

```ts
import { isVersionLess } from "./version.js";
import { normalizeOs } from "./lifecycle.js";

const DESKTOP_RELEASES: Record<string, string> = {
  "10240": "1507", "10586": "1511", "14393": "1607", "15063": "1703",
  "16299": "1709", "17134": "1803", "17763": "1809", "18362": "1903",
  "18363": "1909", "19041": "2004", "19042": "20H2", "19043": "21H1",
  "19044": "21H2", "19045": "22H2", "22000": "21H2", "22621": "22H2",
  "22631": "22H2", "26100": "24H2",
};
const SERVER_RELEASES: Record<string, string> = {
  "14393": "2016", "17763": "2019", "20348": "2022", "26100": "2025",
};

export function windowsReleaseFromBuild(product: string, build: string): string | null {
  if (!build) return null;
  if (product === "windows-server") return SERVER_RELEASES[build] ?? null;
  if (product !== "windows") return null;
  if (build === "7" || build === "8" || build === "8.1") return build;
  return DESKTOP_RELEASES[build] ?? null;
}

export function windowsCpe(product: string, release: string): string {
  const p = product === "windows-server" ? "windows_server" : "windows";
  return `${p}_${release}`.toLowerCase();
}

const TRIPLE_RE = /(\d+)\.(\d+)\.(\d+)/;

export function windowsFullBuild(osVersion?: string, osBuild?: string): string | null {
  const m = `${osVersion ?? ""} ${osBuild ?? ""}`.match(TRIPLE_RE);
  if (!m) return null;
  return `${m[1]}.${m[2]}.${m[3]}.0`;
}

export function windowsIdentity(os?: string, osVersion?: string, osBuild?: string) {
  const norm = normalizeOs(os ?? "", osVersion ?? "", osBuild);
  if (!norm || (norm.product !== "windows" && norm.product !== "windows-server")) return null;
  const buildMatch = `${osVersion ?? ""} ${osBuild ?? ""}`.match(/(?:^|\D)(\d{4,5})(?:\D|$)/);
  const build = buildMatch ? buildMatch[1] : norm.cycle;
  const release = ["7", "8", "8.1"].includes(norm.cycle)
    ? norm.cycle
    : windowsReleaseFromBuild(norm.product, build);
  if (!release) return null;
  const fullBuild = windowsFullBuild(osVersion, osBuild);
  if (!fullBuild) return null;
  return { product: norm.product, release, fullBuild };
}

export function matchesWindowsPatch(
  identity: { product: string; release: string; fullBuild: string },
  patch: { pkg: string; fixedVersion: string },
): boolean {
  if (!identity || !patch?.pkg || !patch?.fixedVersion) return false;
  if (String(patch.pkg).toLowerCase() !== windowsCpe(identity.product, identity.release)) return false;
  return isVersionLess(identity.fullBuild, patch.fixedVersion);
}
```

`backend/src/lib/lifecycle.ts` desktop block — insert ONE line before the existing `1904` line (precedence unchanged: server builds, legacy 7/8, then this, then 1904x/22xxx/26xxx, then string fallbacks):

```ts
if (/^(10240|10586|14393|15063|16299|17134|18362|18363|19041|19042|19043)$/.test(buildNo)) return { product: 'windows', cycle: '10' };
```

(14393 stays server-precedented by the earlier `serverFromBuild` call — the parked Task-2 ruling stands; this line only catches what falls through. A desktop 1607 host keeps its existing classification; document that in the test comment.)

Append to `backend/src/lib/lifecycle.test.ts`:

```ts
it("maps legacy Win10 builds to the windows/10 cycle", () => {
  expect(normalizeOs("Windows", "Microsoft Windows [Version 10.0.10240]", "10240")).toEqual({ product: "windows", cycle: "10" });
  expect(normalizeOs("Windows", "Microsoft Windows [Version 10.0.10586]", "10586")).toEqual({ product: "windows", cycle: "10" });
});
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `npx vitest run src/lib/windows-os.test.ts src/lib/lifecycle.test.ts` (from `backend/`)
Expected: PASS (all new + all existing).

- [ ] **Step 5: Commit**

```bash
git add backend/src/lib/windows-os.ts backend/src/lib/windows-os.test.ts backend/src/lib/lifecycle.ts backend/src/lib/lifecycle.test.ts
git commit -m "feat(windows): build-identity logic + legacy Win10 lifecycle mapping"
```

### Task 2: NVD importer — Windows CVEs into Vulnerability + Patch

**Files:**
- Create: `backend/src/modules/intel/nvd-windows.ts` (pure fetch + normalize; NO prisma writes — returns rows)
- Create: `backend/src/modules/intel/nvd-windows.test.ts` (fixture NVD JSON, zero network)
- Create: `backend/scripts/sync-windows-cves.ts` (CLI: fetch → normalize → KEV join → upsert; `--dry-run` supported)
- Modify: `backend/package.json` (add `"intel:windows": "tsx scripts/sync-windows-cves.ts"` — script entry only, no dependencies)
- Test: `backend/src/modules/intel/nvd-windows.test.ts`

**Interfaces:**
- Consumes: NVD CVE API 2.0 (`https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=<cpe>&resultsPerPage=2000`), CISA KEV feed (`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`, fields `vulnerabilities[].{cveID, dateAdded, dueDate}` — same URL the Go agent already parses), `windowsCpe` from Task 1 (CPE strings only, importer does not import the matcher).
- Produces: `fetchNvdPage(cpe: string, startIndex: number) → raw JSON`; `normalizeNvd(cveItem) → { vuln: { cveId, cvss?, description, advisoryUrl }, patches: [{ os: 'windows', pkg, fixedVersion }] }[]` (one entry per affected CPE-match; skips matches without `versionEndExcluding`, unversioned releases `*`/`-`, and non-windows products; counts every skip); `syncWindowsCves(opts: { dryRun?: boolean }) → { vulnsUpserted, patchesUpserted, skippedNoFixed, skippedUnversioned, kevMarked }`. CPE families queried (exact): `cpe:2.3:o:microsoft:windows_10:*:*:*:*:*:*:*:*`, `windows_11`, `windows_7`, `windows_8`, `windows_8_1`(? verify against NVD product naming at runtime — log the family and continue on 404), `windows_server_2016`, `windows_server_2019`, `windows_server_2022`, `windows_server_2025`.

- [ ] **Step 1: Write the failing test** (fixture is a hand-written minimal NVD item exercising: two CPE matches — one with `versionEndExcluding: "10.0.10240.19829"` on `criteria: "cpe:2.3:o:microsoft:windows_10:1507:*:*:*:*:*:x64:*"`, one Linux CPE (must be ignored), one match without EndExcluding (counted skipped); metrics `cvssMetricV31[0].cvssData.baseScore: 9.8`; one `msrc.microsoft.com` reference + one other reference):

```ts
import { describe, expect, it } from "vitest";
import { normalizeNvd } from "./nvd-windows.js";
import fixture from "./nvd-windows.fixture.json";

describe("normalizeNvd", () => {
  it("extracts one patch per affected windows CPE match", () => {
    const rows = normalizeNvd((fixture as any).cves[0].cve);
    expect(rows).toHaveLength(1);
    expect(rows[0].vuln.cveId).toBe("CVE-2099-88888");
    expect(rows[0].vuln.cvss).toBe(9.8);
    expect(rows[0].vuln.advisoryUrl).toContain("msrc.microsoft.com");
    expect(rows[0].patches).toEqual([
      { os: "windows", pkg: "windows_10:1507", fixedVersion: "10.0.10240.19829" },
    ]);
  });
  it("skips matches without versionEndExcluding and reports the count", () => {
    const rows = normalizeNvd((fixture as any).cves[1].cve);
    expect(rows).toEqual([]);
  });
});
```

(write the fixture file `backend/src/modules/intel/nvd-windows.fixture.json` with those two CVE items; CVE ids must use the reserved `CVE-2099-*` namespace even in fixtures.)

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run src/modules/intel/nvd-windows.test.ts` (from `backend/`)
Expected: FAIL with "Cannot find module './nvd-windows.js'".

- [ ] **Step 3: Write minimal implementation**

`normalizeNvd` (exact field paths — NVD API 2.0 uses `criteria`, not `cpeName`, in responses):

```ts
export interface WindowsPatchRow { os: "windows"; pkg: string; fixedVersion: string }
export interface NormalizedWindowsCve {
  vuln: { cveId: string; cvss?: number; description: string; advisoryUrl?: string };
  patches: WindowsPatchRow[];
  skippedNoFixed: number;
  skippedUnversioned: number;
}

export function normalizeNvd(cve: any): NormalizedWindowsCve[] {
  const cveId = String(cve?.id || "");
  if (!/^CVE-2099-\d+/.test(cveId) && !/^CVE-\d{4}-\d+$/.test(cveId)) return [];
  // ... (accept real CVEs; the 2099 branch exists so fixtures flow through the same code)
  const out: NormalizedWindowsCve[] = [];
  const metrics = cve?.metrics ?? {};
  const cvss = metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore
    ?? metrics?.cvssMetricV30?.[0]?.cvssData?.baseScore
    ?? metrics?.cvssMetricV2?.[0]?.cvssData?.baseScore;
  const description = String((cve?.descriptions ?? []).find((d: any) => d?.lang === "en")?.value ?? "").slice(0, 2000);
  const refs: string[] = (cve?.references ?? []).map((r: any) => String(r?.url || "")).filter(Boolean);
  const advisoryUrl = refs.find((u) => u.includes("msrc.microsoft.com")) ?? refs[0];
  for (const config of cve?.configurations ?? []) {
    for (const node of config?.nodes ?? []) {
      for (const m of node?.cpeMatch ?? []) {
        if (m?.vulnerable !== true) continue;
        const parts = String(m?.criteria || "").toLowerCase().split(":");
        // ["cpe","2.3","o","microsoft","windows_10","1507",...]
        if (parts.length < 6 || parts[2] !== "o" || parts[3] !== "microsoft") continue;
        const product = parts[4] || "";
        if (!product.startsWith("windows")) continue;
        const release = parts[5] || "";
        if (!release || release === "*" || release === "-") { skippedUnversioned++; continue; }
        const fixed = m?.versionEndExcluding;
        if (!fixed) { skippedNoFixed++; continue; }
        out.push({ vuln: { cveId, cvss, description, advisoryUrl }, patches: [{ os: "windows", pkg: `${product}:${release}`, fixedVersion: String(fixed) }] });
      }
    }
  }
  return out;
}
```

(Implement the skip counters as a second return or module-level aggregation the CLI sums — simplest: return `{ rows, skippedNoFixed, skippedUnversioned }`? The test above expects an array. Keep the test's array contract: return rows only, and expose `normalizeNvdStats()` resettable counters? NO global state — instead the CLI counts skips by re-deriving: it can't. Decision (record in code comment): `normalizeNvd` returns rows; a sibling `classifyNvdSkips(cve)` returns `{ noFixed, unversioned }` counts used by the CLI summary AND asserted in the second test. Adjust Step-1 test 2 to call `classifyNvdSkips`. Both pure, both tested.)

`fetchNvdPage(cpe, startIndex, apiKey?)`: `fetch` with `apiKey` header when `NVD_API_KEY` set, `User-Agent: VMR-intel/0.1`, throws on non-2xx with status in the message (retry lives in the CLI).

`backend/scripts/sync-windows-cves.ts`: for each family → paginate (`totalResults`, `startIndex += resultsPerPage`) with 6s delay between requests and 3× backoff retry → `normalizeNvd` each item → KEV join (fetch CISA feed once; `kev: set.has(cveId)`, `kevDueDate: due map`) → upsert `Vulnerability` by `cveId` (`{cvss, kev, kevDueDate, description, advisoryUrl}`, aliases left untouched, `fixedVersion` left null — per-patch versions live on Patch rows) → for each patch `findFirst({vulnerabilityId, os, pkg, fixedVersion})` then create if missing → console summary per family + totals. `--dry-run` prints the same summary with zero writes. Exit non-zero with the failing family + reason on persistent fetch failure (never half-commit silently: upserts are per-row idempotent, rerun-safe).

- [ ] **Step 4: Run tests to verify they pass**

Run: `npx vitest run src/modules/intel/nvd-windows.test.ts` (from `backend/`) + `npx tsc --noEmit` (from `backend/`)
Expected: PASS, tsc clean.

- [ ] **Step 5: Commit**

```bash
git add backend/src/modules/intel/nvd-windows.ts backend/src/modules/intel/nvd-windows.test.ts backend/src/modules/intel/nvd-windows.fixture.json backend/scripts/sync-windows-cves.ts backend/package.json
git commit -m "feat(windows): NVD importer for Windows CVEs into Vulnerability+Patch"
```

### Task 3: Ingest-time Windows OS evaluation + resolve + manual trigger

**Files:**
- Modify: `backend/src/lib/lifecycle-sync.ts` (add `evaluateWindowsOs(deviceId)`; call it from the existing inventory hook site next to `refreshDeviceLifecycle`)
- Modify: `backend/src/modules/lifecycle/routes.ts` (add `POST /evaluate/:deviceId`, Operator+, tenant-scoped via the file's existing `requestTenant()`)
- Test: `backend/src/lib/windows-os-ingest.test.ts`

**Interfaces:**
- Consumes: `windowsIdentity`, `matchesWindowsPatch` (Task 1); `computeRiskScore`, `computeSlaDue` (existing `lib/risk.ts`); `Patch` rows (`os: 'windows'`); `Vulnerability` rows from Task 2.
- Produces: `evaluateWindowsOs(deviceId: string) → Promise<{ evaluated: boolean; created: number; resolved: number }>`; endpoint `POST /api/v1/lifecycle/evaluate/:deviceId → { evaluated, created, resolved }`.

- [ ] **Step 1: Write the failing test**

```ts
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { prisma } from "./prisma.js"; // copy the exact import path from lifecycle-sync.test.ts
import { evaluateWindowsOs } from "./lifecycle-sync.js";

const ISO = "10.0.10240.99999"; // sentinel: impossible build, never collides with NVD rows
let deviceId = "";

beforeEach(async () => {
  const tenant = await prisma.tenant.findFirst({ where: { name: "default" } });
  const dev: any = await prisma.device.create({ data: { id: "dev_win_" + Date.now().toString(36), tenantId: tenant!.id, hostname: "win-e2e-t3", os: "Windows", osVersion: "Microsoft Windows [Version 10.0.10240]", osBuild: "10240", arch: "x64", criticality: 2, group: "default" } as any });
  deviceId = dev.id;
  const vuln: any = await prisma.vulnerability.create({ data: { cveId: "CVE-2099-WIN01", cvss: 9.0, kev: true, description: "windows fixture", aliases: "" } as any });
  await prisma.patch.create({ data: { vulnerabilityId: vuln.id, os: "windows", pkg: "windows_10:1507", fixedVersion: ISO, source: "nvd-test" } as any });
});

afterEach(async () => {
  await prisma.finding.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.patch.deleteMany({ where: { fixedVersion: ISO } }).catch(() => {});
  await prisma.vulnerability.deleteMany({ where: { cveId: { startsWith: "CVE-2099-WIN" } } }).catch(() => {});
  await prisma.device.delete({ where: { id: deviceId } }).catch(() => {});
});

describe("evaluateWindowsOs", () => {
  it("creates an open KEV finding with os evidence for a vulnerable build", async () => {
    const r = await evaluateWindowsOs(deviceId);
    expect(r).toEqual({ evaluated: true, created: 1, resolved: 0 });
    const f: any = await prisma.finding.findFirst({ where: { deviceId }, include: { vulnerability: true } });
    expect(f.status).toBe("open");
    expect(f.riskScore).toBeGreaterThanOrEqual(70);
    expect(f.vulnerability.cveId).toBe("CVE-2099-WIN01");
    const ev = typeof f.evidenceJson === "string" ? JSON.parse(f.evidenceJson) : f.evidenceJson;
    expect(ev.os.cpe).toBe("windows_10:1507");
    expect(ev.os.fixedBuild).toBe(ISO);
  });
  it("resolves the finding when the host upgrades past the fix", async () => {
    await evaluateWindowsOs(deviceId);
    await prisma.device.update({ where: { id: deviceId }, data: { osVersion: "Microsoft Windows [Version 10.0.19045]", osBuild: "19045" } as any });
    const r = await evaluateWindowsOs(deviceId);
    expect(r.resolved).toBe(1);
    const f: any = await prisma.finding.findFirst({ where: { deviceId } });
    expect(f.status).toBe("verified_fixed");
  });
  it("does nothing for non-Windows hosts", async () => {
    await prisma.device.update({ where: { id: deviceId }, data: { os: "Linux", osVersion: "Ubuntu 22.04", osBuild: "22.04" } as any });
    const r = await evaluateWindowsOs(deviceId);
    expect(r).toEqual({ evaluated: false, created: 0, resolved: 0 });
  });
});
```

(Before writing, read `lifecycle-sync.test.ts` lines 1–60 and copy its prisma import + `isDbAvailable` gating pattern verbatim if tests skip without DB.)

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run src/lib/windows-os-ingest.test.ts` (from `backend/`)
Expected: FAIL with `evaluateWindowsOs is not a function` (or import error).

- [ ] **Step 3: Write minimal implementation**

In `backend/src/lib/lifecycle-sync.ts`, after `refreshDeviceLifecycle` (same file, same conventions — read them first: `isSqliteUrl()` evidence handling, `appendAudit` import style, `computeRiskScore`/`computeSlaDue` call shapes):

```ts
import { matchesWindowsPatch, windowsIdentity } from "./windows-os.js";

function readOsEvidence(f: any): any | null {
  try {
    const ev = typeof f?.evidenceJson === "string" ? JSON.parse(f.evidenceJson) : f?.evidenceJson;
    return ev && typeof ev.os === "object" ? ev.os : null;
  } catch { return null; }
}

export async function evaluateWindowsOs(deviceId: string) {
  const device: any = await prisma.device.findUnique({ where: { id: deviceId } });
  if (!device) return { evaluated: false, created: 0, resolved: 0 };
  const ident = windowsIdentity(device.os, device.osVersion, device.osBuild);
  if (!ident) return { evaluated: false, created: 0, resolved: 0 };
  const tenant = await prisma.tenant.findFirst({ where: { name: "default" } });
  const tenantId = tenant?.id || device.tenantId;
  const isSqlite = isSqliteUrl();
  const patches: any[] = await prisma.patch.findMany({ where: { os: "windows" }, include: { vulnerability: true } });
  const matchedVulnIds = new Set<string>();
  let created = 0;
  for (const p of patches) {
    if (!p?.vulnerability?.id) continue;
    if (matchedVulnIds.has(p.vulnerability.id)) continue;
    if (!matchesWindowsPatch(ident, { pkg: p.pkg, fixedVersion: p.fixedVersion })) continue;
    matchedVulnIds.add(p.vulnerability.id);
    const existing = await prisma.finding.findFirst({ where: { deviceId: device.id, vulnerabilityId: p.vulnerability.id } });
    if (existing) continue;
    const risk = computeRiskScore({ cvss: p.vulnerability.cvss, isKev: !!p.vulnerability.kev, criticality: device.criticality || 3 });
    const slaDue = computeSlaDue(risk, !!p.vulnerability.kev, p.vulnerability.cvss);
    const evidence: any = { os: { product: ident.product, release: ident.release, fullBuild: ident.fullBuild, fixedBuild: p.fixedVersion, cpe: String(p.pkg).toLowerCase(), source: p.source || "nvd" } };
    const createdFinding: any = await prisma.finding.create({ data: { tenantId, deviceId: device.id, vulnerabilityId: p.vulnerability.id, status: "open", riskScore: risk, evidenceJson: isSqlite ? JSON.stringify(evidence) : evidence, slaDue } as any });
    try {
      const { appendAudit } = await import("../modules/audit/routes.js");
      await appendAudit({ action: "finding.discovered", targetType: "finding", targetId: createdFinding.id, afterJson: { cve: p.vulnerability.cveId, host: device.hostname, os: ident.fullBuild, risk } });
    } catch {}
    created++;
  }
  // Resolve: open findings carrying our os-evidence marker that no longer match any patch.
  let resolved = 0;
  const open: any[] = await prisma.finding.findMany({ where: { deviceId: device.id, status: "open" } });
  for (const f of open) {
    if (!readOsEvidence(f)) continue;
    if (matchedVulnIds.has(f.vulnerabilityId)) continue;
    await prisma.finding.update({ where: { id: f.id }, data: { status: "verified_fixed" } as any });
    try {
      const { appendAudit } = await import("../modules/audit/routes.js");
      await appendAudit({ action: "finding.resolved", targetType: "finding", targetId: f.id, afterJson: { reason: "os-no-longer-matches" } });
    } catch {}
    resolved++;
  }
  return { evaluated: true, created, resolved };
}
```

Hook site in `backend/src/modules/inventory/routes.ts` — immediately after the existing `refreshDeviceLifecycle(device.id)` call (find it; same try/catch-never-fail-ingest discipline):

```ts
try { await evaluateWindowsOs(updated.id); } catch (e) { console.warn("[inventory] windows-os evaluate failed:", String(e).slice(0, 200)); }
```

(`updated` is the variable name the software block uses for the device — verify against the file; use whatever identifier the surrounding code uses for the persisted device.)

Endpoint in `backend/src/modules/lifecycle/routes.ts` next to the other POST routes, same `authRequired` + Operator+ `requireRole` + `requestTenant()` pattern:

```ts
lifecycleRouter.post("/evaluate/:deviceId", authRequired, requireRole(...WRITE_ROLES_OPERATOR), async (req, res) => {
  const r = await evaluateWindowsOs(req.params.deviceId);
  res.json(r);
});
```

(copy the exact role-list constant the file already uses for Operator+ mutations — do not invent a new one.)

- [ ] **Step 4: Run tests to verify they pass**

Run: `npx vitest run src/lib/windows-os-ingest.test.ts src/lib/lifecycle-sync.test.ts src/lib/windows-os.test.ts` (from `backend/`)
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/src/lib/lifecycle-sync.ts backend/src/lib/windows-os-ingest.test.ts backend/src/modules/lifecycle/routes.ts backend/src/modules/inventory/routes.ts
git commit -m "feat(windows): ingest-time OS evaluation, resolve, manual trigger"
```

### Task 4: Frontend — OS evidence in the drawer + Remediate guard

**Files:**
- Modify: `frontend/app/findings/page.tsx` (drawer OS block + Remediate guard in row and drawer)
- Modify: `frontend/components/widgets.tsx` (FindingStream Remediate guard)
- Modify: `frontend/app/devices/[id]/page.tsx` (exclude os-evidence findings from the Remediate dropdown's actionable list)
- Test: `npx tsc --noEmit` (from `frontend/`) + live visual check in the browser panel

**Interfaces:**
- Consumes: `finding.evidenceJson.os = { product, release, fullBuild, fixedBuild, cpe, source }` (Task 3 contract — always an object when present, never null fields except source).
- Produces: no new API; purely presentational + button gating.

- [ ] **Step 1: Add the drawer OS block** (next to the existing `selSwName`/`selSwVersion` block, same styling — read lines 283–300 for the exact JSX to mirror):

```tsx
const selOs = selected?.evidenceJson?.os || null;
...
{selOs && (
  <div className="mono text-2xs text-text-secondary">
    OS build: {selOs.product} {selOs.release} — installed {selOs.fullBuild}, fixed in {selOs.fixedBuild} (source: {selOs.source || "nvd"})
  </div>
)}
```

- [ ] **Step 2: Guard the three Remediate buttons** — in `findings/page.tsx` row action + drawer action, and `widgets.tsx` FindingStream row action: when `f.evidenceJson?.os` (or `t` equivalent) is present, render instead a disabled button with `title="OS upgrade required — use OS replacement, ESU, or a rebuilt image; package update cannot fix an OS build"` and label `OS upgrade`. Do NOT change the `act()`/`remediate` function itself.

- [ ] **Step 3: Exclude OS findings from the device-page Remediate dropdown** — wherever it builds the actionable list (find the `.filter` on findings), add `&& !(f?.evidenceJson?.os)`.

- [ ] **Step 4: Typecheck + visual verify**

Run: `npx tsc --noEmit` (from `frontend/`)
Expected: clean. Then open the dashboard + findings in the browser panel against the dev backend with a seeded OS finding (Task 3 test data is swept — create one manually via the API or reuse the live Win10 box after Task 6) and confirm: OS block renders in the drawer, Remediate replaced by the OS-upgrade note in all three spots.

- [ ] **Step 5: Commit**

```bash
git add frontend/app/findings/page.tsx frontend/components/widgets.tsx "frontend/app/devices/[id]/page.tsx"
git commit -m "feat(windows): OS evidence in drawer, Remediate guard for OS findings"
```

### Task 5: E2E t12 + full battery green

**Files:**
- Create: `backend/tests/e2e/t12-windows-os.e2e.test.ts`
- Test: the whole battery (below)

**Interfaces:**
- Consumes: `bearer(role)` e2e helper, t11 fixture/cascade pattern, all Tasks 1–4 endpoints.
- Produces: green end-to-end proof + widened `test:e2e` if needed (check whether the script globs `tests/e2e` or names files — mirror t11's handling exactly).

- [ ] **Step 1: Write `t12-windows-os.e2e.test.ts`** (follow `t11-lifecycle.e2e.test.ts` structure: `beforeAll` seed via API (windows Patch rows with sentinel fixed `10.0.10240.99999` + `CVE-2099-WIN02` KEV vuln), device enroll `os: "Windows"`, `osVersion: "Microsoft Windows [Version 10.0.10240]"`, `osBuild: "10240"`, inventory POST, per-step asserts, `afterAll` cascade delete in FK order + sentinel sweeps):

Assert: `POST /lifecycle/evaluate/:deviceId → { evaluated: true, created: 1, resolved: 0 }`; finding `open` at risk ≥70 with `evidenceJson.os.cpe === "windows_10:1507"`; `POST /lifecycle/exceptions` quorum flow still works on the same device (reuse the Task-6-tested shape, don't re-prove quorum — one create+approve is enough); `afterAll` leaves zero `CVE-2099-WIN02` / sentinel-patch / device rows.

- [ ] **Step 2: Run it**

Run: `npx vitest run tests/e2e/t12-windows-os.e2e.test.ts` (from `backend/`, with `$env:DATABASE_URL="file:./dev.db"`)
Expected: PASS on first run if Tasks 1–4 are complete; if FAIL, fix product code (never weaken the test) and re-run.

- [ ] **Step 3: Full battery**

Run: `npx vitest run` (from `backend/`); `go test ./...` (from `agent/supervisor/`); `npx tsc --noEmit` (from `backend/` and `frontend/`); `npm audit --omit=dev` (both workspaces)
Expected: all green, 0 CVEs.

- [ ] **Step 4: Commit**

```bash
git add backend/tests/e2e/t12-windows-os.e2e.test.ts backend/package.json
git commit -m "test(windows): end-to-end OS correlation flow"
```

### Task 6: Live sync + Win10 1507 verification (ops — no commit)

**Files:** none (operational run against production; report evidence only)

- [ ] **Step 1: Run the real sync**

Run: `npm run intel:windows` (from `backend/`, production env)
Expected: per-family summaries; total Vulnerability rows in the low thousands; spot-check: `CVE-2021-34527` (PrintNightmare) present with a `windows_10:1507` patch row.

- [ ] **Step 2: Evaluate the live Win10 1507 box**

Run: `POST /api/v1/lifecycle/evaluate/cmtodg98h000411lvjc2ij9yg` (Operator+ JWT) — or trigger Rescan and wait for the 6h/agent cycle
Expected: `created` in the hundreds; `GET /findings?deviceId=...&kev=true` non-empty (PrintNightmare-class KEVs); risk scores ≥70 present; audit chain still valid.

- [ ] **Step 3: UI proof**

Open Findings → the new OS rows show the OS-build evidence block in the drawer and the OS-upgrade note instead of Remediate; Lifecycle page unaffected; dashboard counts moved.
Expected: visual confirmation in the browser panel.

- [ ] **Step 4: Record results**

Append a dated section to this plan file? NO — plans are frozen records. Report the numbers (families synced, vuln/patch counts, findings created on the live box, KEV count, battery output) back in chat instead. No commit.

## Follow-ups (explicitly NOT in this plan)

- UBR precision: agent reports `osUbr` (registry UBR DWORD), matcher compares full `10.0.<build>.<ubr>` — without it, hosts are evaluated at `<build>.0` (conservative: correct for EOL fleets, may over-flag fully-patched supported releases).
- Nightly scheduler for `intel:windows` (currently CLI on demand) + NVD `lastModStartDate` incremental sync.
- MSRC KB-article enrichment (KB numbers + severity) on Patch rows; `versionStartIncluding` range handling (currently EndExcluding-only, conservative).
- Compensating-control mapping for unfixable OS findings (EOL research P1-9, still open).
- `exceptionActiveState` lib home (deferred minor from the EOL feature — untouched here).
