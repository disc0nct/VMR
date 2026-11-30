// F-18 stage 5: the pre-dispatch package gate stack, extracted from
// routes.ts. KB catalog/mapping, the manager-capability vocabulary and the
// observed pre-execution baseline are unchanged.
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { parseJsonField } from '../../lib/db.js';
import { pickSoftwareRow } from '../../lib/auto-verify.js';
// --- Pre-dispatch KB gate (fail fast on doomed patch_install) ---
// A patch_install's only reliable install path is the cached MSU (bare
// `wusa /kb:` cannot INSTALL — see the agent/routes.ts catalog contract).
// This consults the SAME sources the kb-lookup route
// (modules/lifecycle/routes.ts) uses: loadMsuCatalog (the on-disk MSU store)
// + lookupKbsCached/rankKbsForDevice (intel/kb-lookup.js MSRC/NVD mapping).
// A refusal is 409 KB_NOT_CATALOGUED with a human message and leaves the
// task untouched (still pending_approval/scheduled) instead of dispatching a
// doomed task. Deliberately fail-open when intel is unreachable or the CVE
// is unmapped (air-gapped labs, unknown CVEs): a cached MSU is ground truth
// there — only a positive mismatch (cached, but the mapping knows this
// CVE's KBs and this isn't one of them) or a cache miss refuses.
export async function checkKbInstallable(task: any): Promise<{ ok: boolean; kb: string; cve: string | null; catalogued: string[]; bestKb: string | null; reason?: string; message?: string; fixPath?: string; kbLookup?: string | null }> {  const params = parseJsonField(task.paramsJson) || {};
  const kbNum = String(params.kb || '').replace(/^kb/i, '').replace(/\D/g, '');
  if (!kbNum) return { ok: true, kb: '', cve: null, catalogued: [], bestKb: null };
  let catalog: Record<string, any> = {};
  try {
    const { loadMsuCatalog } = await import('../agent/routes.js');
    catalog = loadMsuCatalog() || {};
  } catch { catalog = {}; }
  const catalogued = Object.keys(catalog);
  const entryOk = !!catalog[kbNum]?.file;
  let cve: string | null = null;
  let bestKb: string | null = null;
  let knownKbs: string[] = [];
  let intelUnreachable = false;
  if (task.findingId && await isDbAvailable()) {
    try {
      const f: any = await prisma.finding.findUnique({ where: { id: task.findingId }, include: { vulnerability: true } });
      cve = f?.vulnerability?.cveId || null;
      if (cve) {
        try {
          const { lookupKbsCached, rankKbsForDevice } = await import('../intel/kb-lookup.js');
          const kbl = await lookupKbsCached(cve);
          knownKbs = kbl.kbs || [];
          let device: any = null;
          try { device = await prisma.device.findUnique({ where: { id: task.deviceId } }); } catch { device = null; }
          const ranked = rankKbsForDevice(kbl.articles || [], device ? { os: device.os, osVersion: device.osVersion, osBuild: device.osBuild, arch: device.arch } : null);
          bestKb = ranked.bestKb ?? (knownKbs.includes(kbNum) ? kbNum : null);
        } catch {
          intelUnreachable = true;
        }
      }
    } catch { /* finding/device unreadable — the catalog alone judges */ }
  } else if (!task.findingId && entryOk) {
    bestKb = kbNum;
  }
  // Operator guidance shared by both refusal reasons: the concrete next
  // action (cache WHICH MSU, where) + the kb-lookup path for this CVE so the
  // UI can link the mapped-KB list (live E2E: refusals named the problem but
  // not the fix).
  const kbLookup = cve ? `/api/v1/lifecycle/kb-lookup/${cve}` : null;
  const wantKb = bestKb || kbNum;
  const fixPath = `Download the MSU for KB${wantKb} from the Microsoft Update Catalog, drop it in agent/dist/msu/, and add its filename + sha256 to agent/dist/msu-catalog.json — then re-dispatch.`
    + ` Or press [Fetch from Microsoft] in this dialog (SuperAdmin/Operator), or POST /api/v1/lifecycle/kb-fetch/${wantKb}.`
    + (catalogued.length ? ` Already cached: KB${catalogued.join(', KB')}.` : ' Nothing is cached yet.');
  if (!entryOk) {
    return {
      ok: false, kb: kbNum, cve, catalogued, bestKb, reason: 'catalog-miss', fixPath, kbLookup,
      message: `KB ${kbNum} is not catalogued for install${cve ? ` (${cve})` : ''} — no cached MSU on the server. Fix: ${fixPath}`,
    };
  }
  if (!intelUnreachable && knownKbs.length > 0 && !knownKbs.includes(kbNum)) {
    return {
      ok: false, kb: kbNum, cve, catalogued, bestKb, reason: 'kb-not-for-cve', fixPath, kbLookup,
      message: `KB ${kbNum} is not mapped to ${cve} (MSRC expects ${bestKb || knownKbs.slice(0, 5).join(', ')}). Fix: ${fixPath}`,
    };
  }
  return { ok: true, kb: kbNum, cve, catalogued, bestKb, fixPath, kbLookup };
}

// Pre-dispatch package-manager capability gate: the pkg_update/-remove
// mirror of the KB gate. The action needs an installer on the host
// (Windows: any of winget/choco for system packages; pip/npm actions
// need their own interpreters, reported the same way). Facts come from the
// agent's collectors.managers, persisted per-Agent by inventory ingest.
// Unknown (host never reported) means deployable — only a POSITIVE "all
// required managers absent" blocks. Pure logic, exported for tests.
export interface ManagerGateResult {
  ok: boolean;
  needed: string[];
  have: Record<string, boolean>;
  os: string;
  message?: string;
  fixPath?: string;
}

/**
 * AG-027: the ONE server-side manager-capability vocabulary.
 *
 * The row's root cause is that the vocabulary was RESTATED rather than
 * generated, and this table is the generation. Before it, the required set was
 * a literal ternary chain and the operator guidance was a SECOND, hand-written
 * list of the same names in prose - and the two had already drifted, in two
 * measured ways that were live on the platform the moment this was written:
 *
 *   1. The Linux system set is `apt, dpkg, yum, dnf, rpm, zypper, pacman, apk`
 *      and the guidance prose listed seven of the eight. `rpm` was missing: a
 *      host whose only manager is `rpm` was refused and then told to install
 *      something else, by text the gate itself never consulted.
 *   2. The guidance branched on the OS ALONE, so a `pip_update` refused for
 *      having no pip told the operator to "ensure a system package manager
 *      (apt/dpkg, ...)" - a key the gate does not even want - and a
 *      `npm_update` on Windows told them to install winget. Following the
 *      advice changes nothing and the refusal repeats forever.
 *
 * Every operator-visible string below is now BUILT from these rows, so the
 * guidance cannot name a manager the verdict does not accept, and the
 * exclusions carry their reason AS DATA rather than as a comment beside the
 * list that can drift away from it.
 *
 * `platforms` is the set whose agent publishes the key, and it is what the
 * cross-language contract guard checks: every key this gate can REQUIRE must be
 * a key `managerCapabilities()` in `agent/supervisor/collectors.go` actually
 * publishes on that platform. A gate that requires a key the agent never
 * reports refuses every dispatch of the action, fleet-wide, for every host that
 * reports at all - and that is the direction that stranded pip_update before.
 *
 * ONE LINE PER ROW, deliberately: `agent/supervisor/ag-027_test.go` reads this
 * table out of the TypeScript source (a vitest process cannot execute Go, and
 * this is a comparison of two DECLARATIONS, so the Go side reads the server's
 * and the server side reads the agent's). The guard fails LOUDLY if the shape
 * changes, so a reformat is a two-line fix rather than a silent zero-match.
 */
export type ManagerEcosystem = 'system' | 'pip' | 'npm';
export type ManagerPlatform = 'windows' | 'posix';

export interface ManagerCapability {
  /** The key the agent publishes in `Agent.managersJson` (collectors.go). */
  key: string;
  /** Which action ecosystem this key can satisfy. */
  ecosystem: ManagerEcosystem;
  /** Platforms whose agent publishes this key. */
  platforms: readonly ManagerPlatform[];
  /** Operator-facing name, used to BUILD the refusal guidance. */
  label: string;
  /**
   * Present when the agent publishes the key but the gate DELIBERATELY refuses
   * to count it. The value is the reason, as data: a comment beside a list is
   * a second thing that can disagree with the list, and this one already had.
   */
  gateExcluded?: string;
}

export const MANAGER_CAPABILITY_VOCABULARY: readonly ManagerCapability[] = [
  { key: 'winget', ecosystem: 'system', platforms: ['windows'], label: 'winget (App Installer from the Microsoft Store)' },
  { key: 'choco', ecosystem: 'system', platforms: ['windows'], label: 'Chocolatey' },
  { key: 'dism', ecosystem: 'system', platforms: ['windows'], label: 'DISM', gateExcluded: 'services MSU packages only; the agent drives package actions exclusively through winget, and counting dism re-admits the exact Win10-1507 false-success class' },
  { key: 'powershell', ecosystem: 'system', platforms: ['windows'], label: 'Windows PowerShell', gateExcluded: 'a shell, not a package manager: the agent never drives a pkg action through it' },
  { key: 'apt', ecosystem: 'system', platforms: ['posix'], label: 'apt' },
  { key: 'dpkg', ecosystem: 'system', platforms: ['posix'], label: 'dpkg' },
  { key: 'yum', ecosystem: 'system', platforms: ['posix'], label: 'yum' },
  { key: 'dnf', ecosystem: 'system', platforms: ['posix'], label: 'dnf' },
  { key: 'rpm', ecosystem: 'system', platforms: ['posix'], label: 'rpm' },
  { key: 'zypper', ecosystem: 'system', platforms: ['posix'], label: 'zypper' },
  { key: 'pacman', ecosystem: 'system', platforms: ['posix'], label: 'pacman' },
  { key: 'apk', ecosystem: 'system', platforms: ['posix'], label: 'apk' },
  { key: 'pip', ecosystem: 'pip', platforms: ['windows', 'posix'], label: 'pip - a standalone pip, or any python that answers `python -m pip`' },
  { key: 'python', ecosystem: 'pip', platforms: ['windows', 'posix'], label: 'python', gateExcluded: 'an interpreter is not a pip: the agent reports the pip fact from a real `<candidate> -m pip --version` probe, because PATH proves a binary exists and not that the interpreter carries a pip module' },
  { key: 'npm', ecosystem: 'npm', platforms: ['windows', 'posix'], label: 'npm' },
  { key: 'node', ecosystem: 'npm', platforms: ['windows', 'posix'], label: 'Node.js', gateExcluded: 'a JavaScript runtime is not the npm CLI, and the agent drives npm_update through the npm binary' },
];

/** The ecosystem an action belongs to. Everything that is not an ecosystem action drives a system package manager. */
export function managerEcosystemForAction(action: string): ManagerEcosystem {
  if (action === 'pip_update') return 'pip';
  if (action === 'npm_update') return 'npm';
  return 'system';
}

/** The gate-accepted capabilities for an action on a host, in table order. Pure. */
export function managerGateKeys(os: string, action: string): ManagerCapability[] {
  const platform: ManagerPlatform = String(os || '').toLowerCase().includes('win') ? 'windows' : 'posix';
  const ecosystem = managerEcosystemForAction(action);
  return MANAGER_CAPABILITY_VOCABULARY.filter((c) => c.ecosystem === ecosystem && c.platforms.includes(platform) && !c.gateExcluded);
}

/** Why the gate refuses a key the agent DID report, or '' when the key is accepted. */
export function managerGateExclusion(key: string): string {
  return String(MANAGER_CAPABILITY_VOCABULARY.find((c) => c.key === key)?.gateExcluded || '');
}

export function managerGateVerdict(os: string, action: string, have: Record<string, boolean> | null | undefined, reported: boolean): ManagerGateResult {
  // The required set and the guidance are now the SAME rows, so the two cannot
  // disagree. See MANAGER_CAPABILITY_VOCABULARY for the two drifts this closed.
  const keys = managerGateKeys(os, action);
  const needed = keys.map((c) => c.key);
  if (!reported) return { ok: true, needed, have: {}, os };
  const present = needed.filter((m) => have?.[m] === true);
  if (present.length) return { ok: true, needed, have: have || {}, os };
  const haveList = Object.entries(have || {}).filter(([, v]) => v === true).map(([k]) => k);
  // A key the agent REPORTED PRESENT and the gate still refused is the case an
  // operator cannot otherwise explain, so the refusal names it and its reason.
  // The reason is the same `gateExcluded` data the verdict is built from.
  const refused = haveList.map((k) => ({ k, why: managerGateExclusion(k) })).filter((e) => e.why);
  return {
    ok: false,
    needed,
    have: have || {},
    os,
    message: `${action} needs one of [${needed.join(', ')}] on this host, but the agent reported none of them${haveList.length ? ` (reported present: ${haveList.join(', ')})` : ' (nothing reported present)'}. Refusing a dispatch that would fail with command-not-found.${refused.length ? ` Reported but deliberately NOT accepted: ${refused.map((e) => `${e.k} (${e.why})`).join('; ')}.` : ''} Install one of them, and let the agent report it - its facts refresh on the next inventory or task result, so retry the dispatch after that.`,
    // WHY fixPath IS THE SHORT ONE AND message IS THE LONG ONE. The console
    // truncates `fixPath` at 160 characters (frontend/app/remediations/page.tsx,
    // the MANAGER_MISSING / KB_NOT_CATALOGUED branch), so the sentence that must
    // survive intact - the list of managers this gate will accept - goes here
    // and everything else goes in the message, which is not truncated. Putting
    // the retry guidance here instead would have made the console cut the list
    // off mid-way on exactly the Linux host that has eight of them.
    fixPath: `Install one of [${keys.map((c) => c.label).join(' | ')}] and re-dispatch.`,
  };
}

// R1 manager-capability feedback loop: the agent reports fresh manager facts
// in the task-result payload (e.g. after mirror-provisioning choco mid-task).
// Sanitize agent-supplied input (plain object, boolean values, sane keys,
// capped entries) — returns null when nothing usable remains. Pure, exported.
export function sanitizeManagerFacts(raw: unknown): Record<string, boolean> | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const out: Record<string, boolean> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof v !== 'boolean') continue;
    if (!/^[a-z0-9_.-]{1,32}$/.test(k)) continue;
    out[k] = v;
    if (Object.keys(out).length >= 32) break;
  }
  return Object.keys(out).length ? out : null;
}

// Merge fresh agent-reported facts over the stored ones (fresh wins per key,
// unknown old keys preserved). Tolerates sqlite-String / postgres-Json shapes
// and garbage. Pure, exported.
export function mergeManagerFacts(existing: unknown, fresh: Record<string, boolean> | null): Record<string, boolean> {
  let base: Record<string, boolean> = {};
  try {
    const parsed = typeof existing === 'string' ? JSON.parse(existing) : existing;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
        if (typeof v === 'boolean') base[k] = v;
      }
    }
  } catch { /* garbage stored facts — start clean */ }
  if (fresh && typeof fresh === 'object') {
    for (const [k, v] of Object.entries(fresh)) {
      if (typeof v === 'boolean') base[k] = v;
    }
  }
  return base;
}

export async function checkPkgManagerCapable(task: any): Promise<ManagerGateResult> {
  const action = String(task?.action || '');
  const params = parseJsonField(task.paramsJson) || {};
  void params;
  let os = '';
  let managers: Record<string, boolean> | null = null;
  let reported = false;
  if (await isDbAvailable()) {
    try {
      const dev: any = await prisma.device.findUnique({ where: { id: task.deviceId }, include: { agent: true } });
      os = String(dev?.os || '');
      const raw = (dev as any)?.agent?.managersJson;
      if (raw !== undefined && raw !== null) {
        reported = true;
        try { managers = typeof raw === 'string' ? JSON.parse(raw) : raw; } catch { managers = {}; }
      }
    } catch { return { ok: true, needed: [], have: {}, os }; }
  }
  return managerGateVerdict(os, action, managers, reported);
}

/** Actions whose inverse is a version change, and therefore needs an OBSERVED
 *  version to invert to. Everything else (KB install, service, firewall,
 *  registry, config, reboot) is inverted by removing/restoring the thing the
 *  action created, which the action's own params already name. */
const VERSION_INVERSE_ACTIONS: ReadonlySet<string> = new Set(['pkg_update', 'pip_update', 'npm_update']);

/**
 * AG-018: the immutable pre-execution record a rollback inverts from.
 *
 * Read from the device's OWN software inventory (`Software` rows the agent
 * ingested) at dispatch time - i.e. before anything has run on the host. It is
 * the same read the verify path uses to decide a fix landed, so the baseline
 * and the verdict are derived from one source rather than two that can
 * disagree.
 *
 * WHY AN ABSENCE IS A VALUE AND NOT A DEFAULT. A device with no matching row
 * produces `source:'none'`, never an invented version. The inverse derivation
 * (`resolveRollbackBaseline`) refuses on that, which is the whole point: the
 * old fallback filled the hole from the request and produced an inverse that
 * reinstalled the remediation. `observedAt` is when the server READ the row;
 * the `Software` model carries no per-row ingest timestamp, so a stale
 * inventory is indistinguishable here from a fresh one - recorded as a
 * known limit of the baseline rather than claimed to be fresh telemetry.
 */
export async function observedPreExecutionState(
  deviceId: string,
  action: string,
  params: any,
  now: Date = new Date(),
): Promise<{
  source: 'device-inventory' | 'none';
  observedAt: string;
  pkg?: string;
  version?: string;
  vendor?: string;
  present?: boolean;
}> {
  const observedAt = now.toISOString();
  const pkg = String(params?.pkg || params?.name || '').trim();
  if (!pkg || !VERSION_INVERSE_ACTIONS.has(String(action))) return { source: 'none', observedAt };
  if (!(await isDbAvailable())) return { source: 'none', observedAt, pkg };
  try {
    const row = await pickSoftwareRow(deviceId, pkg);
    if (!row) return { source: 'none', observedAt, pkg, present: false };
    return {
      source: 'device-inventory',
      observedAt,
      pkg,
      present: true,
      version: String(row.version || ''),
      ...(row.vendor ? { vendor: String(row.vendor) } : {}),
    };
  } catch {
    return { source: 'none', observedAt, pkg };
  }
}
