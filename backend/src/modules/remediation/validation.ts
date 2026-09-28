import { isVersionLess } from "../../lib/version.js";
import { sha256Json } from "../../lib/hash.js";

export type TaskLike = {
  id?: string;
  action: string;
  paramsJson: any;
  rollbackJson?: any;
};

export type RollbackTaskParams = {
  action: string;
  params: any;
  command?: string;
  description: string;
  /**
   * AG-018: whether a SAFE inverse exists at all.
   *
   * `false` means the server holds no observed pre-execution state to invert
   * to. The caller must refuse rather than publish, because the historical
   * fallback - "use the requested target as the old version" - produces a task
   * whose command is `apt install pkg=<the version we just installed>`: an
   * inverse that re-installs the thing it was asked to undo, reported to the
   * operator as `remediation.rollback_dispatched`.
   */
  derivable: boolean;
  /** Why `derivable` is false, or which observed reading supplied the target. */
  baseline: BaselineVerdict;
};

/**
 * AG-018: where the version an inverse targets came from.
 *
 * The defect this type exists to stop is an ABSENCE read as a fact. The
 * dispatch-time snapshot used to be a shallow copy of the task's own params:
 * for `pkg_update` that bag carries `targetVersion` = B, the version the task
 * UPGRADED TO, and `buildRollbackParams` walked `preState.version ||
 * preState.targetVersion || ...`, so with no other candidate it selected B and
 * called it the "previous version". The inverse of "install B over A" was
 * therefore "install B", and the server reported a compensation it had not
 * performed.
 *
 * A requested input and an observed fact are different kinds of thing, and only
 * the second may be the target of an inverse. So the baseline is resolved here,
 * once, and a candidate is accepted ONLY when it is provably not just the
 * request restated.
 */
export type BaselineVerdict = {
  /** The version an inverse may target. '' when the server observed none. */
  version: string;
  /**
   * Provenance, always populated. `no-baseline` / `preState-equals-target` /
   * `observed-equals-target` are the three ways "we have no old version" can
   * arrive, and they are reported rather than collapsed into a default, so a
   * refusal names its cause.
   */
  source:
    | 'device-inventory'
    | 'legacy-preState'
    | 'no-baseline'
    | 'preState-equals-target'
    | 'observed-equals-target'
    | 'not-versioned';
}

/** The requested target of the ORIGINAL task, which must never be the inverse's. */
function requestedTargetVersion(params: any): string {
  return String(params?.targetVersion || params?.oldVersion || '').trim();
}

/**
 * Resolve the version an inverse may target, or an explicit refusal.
 *
 * `preState.observed` is the immutable pre-execution record the dispatch-time
 * snapshot now carries (`{ source, observedAt, version, vendor, present }`).
 * A pre-AG-018 row has no such block, because its `preState` IS `paramsJson`;
 * for those the only defensible reading is a `version` that DIFFERS from the
 * requested target, and anything else is refused rather than guessed.
 */
export function resolveRollbackBaseline(preState: any, params: any): BaselineVerdict {
  const requested = requestedTargetVersion(params);
  const observed = preState?.observed;
  if (observed && typeof observed === 'object' && !Array.isArray(observed)) {
    if (String(observed.source || '') === 'none') return { version: '', source: 'no-baseline' };
    const v = String(observed.version || '').trim();
    if (!v) return { version: '', source: 'no-baseline' };
    if (requested && v === requested) return { version: '', source: 'observed-equals-target' };
    return { version: v, source: 'device-inventory' };
  }
  // A pre-AG-018 `preState` IS a copy of the request, so every VERSION-SHAPED
  // field in it is a REQUEST field and none of them is a baseline. That holds
  // even where the value differs from `params.targetVersion`: a snapshot that
  // disagrees with the request it was copied from has no provenance at all, so
  // it is refused rather than trusted on a technicality.
  const requestedShaped = [preState?.targetVersion, preState?.oldVersion]
    .map((v) => String(v ?? '').trim())
    .filter(Boolean);
  if (requestedShaped.includes(requested)) return { version: '', source: 'preState-equals-target' };
  if (requestedShaped.length) return { version: '', source: 'no-baseline' };
  const legacy = String(preState?.version || '').trim();
  if (!legacy) return { version: '', source: 'no-baseline' };
  if (requested && legacy === requested) return { version: '', source: 'preState-equals-target' };
  return { version: legacy, source: 'legacy-preState' };
}

/** The result of a version-inverse with no baseline: an honest refusal shape. */
function noBaseline(params: any, action: string, verdict: BaselineVerdict): RollbackTaskParams {
  return {
    action,
    params: { ...(params?.pkg ? { pkg: params.pkg } : params?.name ? { name: params.name } : {}), rollback: true },
    command: undefined,
    description: `no observed pre-execution version for ${params?.pkg || params?.name || 'the target'} - refusing to derive an inverse from the requested inputs`,
    derivable: false,
    baseline: verdict,
  };
}

/**
 * Build inverse rollback params for a given task.
 * - windows_patch: wusa /uninstall /kb:XXXX for windows_patch/patch_install with kb
 * - linux pkg_update: yum history undo / apt install pkg=<OBSERVED old version>
 * - app snap: snap revert
 * - pip_update: pip install pkg==<OBSERVED old version> (downgrade to the pre-remediation pin)
 * - npm_update: npm install -g pkg@<OBSERVED old version>
 */
export function buildRollbackParams(task: TaskLike): RollbackTaskParams {
  const params = task.paramsJson || {};
  const preState = task.rollbackJson?.preState || {};
  const action = task.action;

  // Windows KB rollback
  if (action === "patch_install" && (params.kb || preState.kb)) {
    const kb: string = params.kb || preState.kb;
    const cleanKb = String(kb).replace(/^KB/i, "").replace(/^kb:/i, "");
    return {
      action: "patch_install",
      params: { kb, rollback: true, uninstall: true },
      command: `wusa /uninstall /kb:${cleanKb} /quiet /norestart`,
      description: `wusa uninstall ${kb}`,
      derivable: true,
      baseline: { version: '', source: 'not-versioned' },
    };
  }

  // Linux pkg_update rollback -> downgrade to the OBSERVED pre-remediation
  // version. AG-018: `preState.targetVersion` used to sit in this chain, which
  // for every task dispatched by this server meant "the version we just
  // installed" - the inverse re-installed the remediation and was reported as
  // a successful compensation. The target now comes from
  // `resolveRollbackBaseline` and, with no observed baseline, there is NO
  // inverse to publish.
  if (action === "pkg_update") {
    const pkg: string = params.pkg || params.name || preState.pkg || preState.name || "unknown";
    const verdict = resolveRollbackBaseline(preState, params);
    if (!verdict.version) return noBaseline(params, action, verdict);
    const targetVersion = verdict.version;
    // For apt: apt install pkg=<observed>, for yum: yum downgrade or history undo
    // We provide generic inverse; agent will pick correct manager
    return {
      action: "pkg_update",
      params: { pkg, targetVersion, rollback: true, oldVersion: targetVersion },
      command: `apt install ${pkg}=${targetVersion} || yum history undo last || yum downgrade ${pkg}-${targetVersion} || snap revert ${pkg}`,
      description: `downgrade ${pkg} to ${targetVersion}`,
      derivable: true,
      baseline: verdict,
    };
  }

  // firewall_rule rollback: DELETE the rule (the generic inverse re-added it -
  // field-test round 3 caught "rolled_back" leaving a duplicate block rule).
  if (action === "firewall_rule") {
    const port: string = String(params.port || preState.port || "");
    const dir: string = String(params.direction || preState.direction || "in");
    const rawName: string = String(params.name || preState.name || "");
    const safeName = /^[A-Za-z0-9 ._-]{1,64}$/.test(rawName) ? rawName : "";
    return {
      action: "firewall_rule",
      params: { port, direction: dir, ...(safeName ? { name: safeName } : {}), delete: true, rollback: true },
      command: `netsh advfirewall firewall delete rule name=${safeName || `VMR-${dir}-${port}`}`,
      description: `delete firewall rule on port ${port}`,
      derivable: true,
      baseline: { version: '', source: 'not-versioned' },
    };
  }

  // service_disable rollback: re-enable + start (generic inverse re-ran the
  // disable). The agent's rollback branch flips start type back to demand and
  // attempts a start.
  if (action === "service_disable") {
    const svc: string = String(params.service || preState.service || "");
    return {
      action: "service_disable",
      params: { service: svc, rollback: true },
      command: `sc config ${svc} start= demand & sc start ${svc}`,
      description: `re-enable service ${svc}`,
      derivable: true,
      baseline: { version: '', source: 'not-versioned' },
    };
  }

  // Snap / app revert
  if (action === "software_remove" || params.snap || preState.snap) {
    const pkg = params.pkg || params.name || preState.pkg || "app";
    return {
      action: "software_remove",
      params: { pkg, rollback: true },
      command: `snap revert ${pkg}`,
      description: `snap revert ${pkg}`,
      derivable: true,
      baseline: { version: '', source: 'not-versioned' },
    };
  }

  // pip_update rollback -> pin back to the OBSERVED pre-remediation version
  if (action === "pip_update") {
    const pkg: string = params.pkg || params.name || preState.pkg || "unknown";
    const verdict = resolveRollbackBaseline(preState, params);
    if (!verdict.version) return noBaseline(params, action, verdict);
    return {
      action: "pip_update",
      params: { pkg, targetVersion: verdict.version, rollback: true, oldVersion: verdict.version },
      command: `pip install ${pkg}==${verdict.version}`,
      description: `downgrade ${pkg} to ${verdict.version}`,
      derivable: true,
      baseline: verdict,
    };
  }

  // npm_update rollback -> pin back to the OBSERVED pre-remediation version
  if (action === "npm_update") {
    const pkg: string = params.pkg || params.name || preState.pkg || "unknown";
    const verdict = resolveRollbackBaseline(preState, params);
    if (!verdict.version) return noBaseline(params, action, verdict);
    return {
      action: "npm_update",
      params: { pkg, targetVersion: verdict.version, rollback: true, oldVersion: verdict.version },
      command: `npm install -g ${pkg}@${verdict.version}`,
      description: `downgrade ${pkg} to ${verdict.version}`,
      derivable: true,
      baseline: verdict,
    };
  }

  // offline_pkg_install rollback: NEVER re-install the bundle. The generic
  // preState-restore branch below would replay the install (params carry url
  // + sha256), turning a rollback into a second install of the same bytes.
  // The safe inverse is removing the package via the native managers. No
  // version is needed - removal is the inverse of an install.
  if (action === "offline_pkg_install") {
    const pkg: string = params.pkg || params.name || preState.pkg || preState.name || "unknown";
    return {
      action: "software_remove",
      params: { pkg, rollback: true },
      command: `dpkg --remove ${pkg} || rpm -e ${pkg} || apk del ${pkg} || pacman -R ${pkg}`,
      description: `remove offline-installed ${pkg}`,
      derivable: true,
      baseline: { version: '', source: 'not-versioned' },
    };
  }

  // Generic rollback for other actions: restore preState. AG-017: this branch
  // used to fire on ANY action whose snapshot was non-empty, which for a
  // pre-AG-018 row means the task's own params - so the "compensating action"
  // was the original action re-run with a rollback flag, and for
  // patch_install/pkg_update it re-ran the INSTALL. There is nothing here to
  // invert without an observed state, so it is now an explicit refusal and the
  // caller parks the task rather than claiming a compensation.
  if (preState && Object.keys(preState).length) {
    const verdict = resolveRollbackBaseline(preState, params);
    return {
      action,
      params: { ...preState, rollback: true, restore: true },
      command: `restore snapshot ${sha256Json(preState).slice(0, 12)}`,
      description: `restore snapshot for ${action}`,
      // A snapshot that is a restatement of the request is not a baseline.
      derivable: !!preState.observed || verdict.source === 'legacy-preState',
      baseline: verdict,
    };
  }

  return {
    action,
    params: { ...params, rollback: true },
    command: `rollback ${action}`,
    description: `generic rollback ${action}`,
    derivable: false,
    baseline: { version: '', source: 'no-baseline' },
  };
}

export function compareSoftware(before: any[], after: any[], targetName?: string): { changed: boolean; beforeVersion?: string; afterVersion?: string; removed?: boolean } {
  if (!targetName) return { changed: JSON.stringify(before) !== JSON.stringify(after) };
  const b = before.find((s: any) => s.name === targetName || s.pkg === targetName);
  const a = after.find((s: any) => s.name === targetName || s.pkg === targetName);
  if (!b && !a) return { changed: false };
  if (b && !a) return { changed: true, beforeVersion: b.version, removed: true };
  if (!b && a) return { changed: true, afterVersion: a.version };
  return { changed: b.version !== a.version, beforeVersion: b.version, afterVersion: a.version };
}

export function isVersionFixed(installed: string, fixed: string): boolean {
  if (!installed || !fixed) return false;
  if (installed === fixed) return true;
  // semantic compare via version.ts tokenized comparator (handles 3.0.2 vs 3.0.12, ubuntu suffix, etc.)
  return !isVersionLess(installed, fixed);
}

export async function validateRemediation(task: TaskLike, currentSoftware: any[]): Promise<{ verified: boolean; method: string; evidence: any }> {
  const params = task.paramsJson || {};
  const pkg = params.pkg || params.name;
  const targetVersion = params.targetVersion;
  const before = task.rollbackJson?.preState ? [task.rollbackJson.preState] : [];
  const cmp = compareSoftware(before, currentSoftware, pkg);
  if (cmp.removed) return { verified: true, method: "software-removed", evidence: cmp };
  if (targetVersion && cmp.afterVersion) {
    const ok = isVersionFixed(cmp.afterVersion, targetVersion);
    return { verified: ok, method: "version-compare", evidence: { ...cmp, targetVersion } };
  }
  return { verified: cmp.changed, method: "agent-attestation", evidence: cmp };
}
