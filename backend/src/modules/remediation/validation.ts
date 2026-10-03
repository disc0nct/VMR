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
  /**
   * AG-017: WHICH compensating operation this is, typed rather than implied.
   *
   * Before this existed a rollback was `action: <the original>` plus an ad-hoc
   * `rollback: true` / `restore: true` / `delete: true` flag, and nothing in
   * the system could answer "does this action family have a supported inverse?"
   * without running the thing. The vocabulary below is closed and is the only
   * place a family is declared invertible, so a family that is not in it is
   * refused with a NAMED reason instead of being handed its own inputs back
   * with a flag on them.
   */
  compensation: Compensation;
};

/**
 * AG-017: the closed vocabulary of compensating operations.
 *
 * A rollback is not "the same action with `rollback: true`". Each member is a
 * DISTINCT operation with its own executor on the agent and its own
 * preconditions, and a family either has one or it does not. `none` is not a
 * member an operator can act on - it is the typed statement "this family has no
 * automated inverse", which is a different fact from "we hold no baseline for
 * this one" and has to be diagnosable as such.
 */
export type CompensatingKind =
  | 'uninstall-kb'
  | 'downgrade-package'
  | 'downgrade-pip'
  | 'downgrade-npm'
  | 'remove-software'
  | 're-enable-service'
  | 'delete-firewall-rule'
  | 'none';

export type Compensation = {
  kind: CompensatingKind;
  /**
   * `false` when the family has no supported inverse AT ALL. That is a property
   * of the ACTION, not of the state this server happens to hold, so it is
   * computed from the vocabulary and never from a snapshot.
   */
  supported: boolean;
  /**
   * Always populated, so a refusal names its cause. `typed-inverse` is the only
   * value that means "this family can be compensated".
   */
  reason:
    | 'typed-inverse'
    | 'no-typed-inverse'
    | 'no-baseline'
    | 'baseline-not-invertible';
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

/**
 * AG-017: the ONE place an action family is declared invertible.
 *
 * `system_reboot` and `snapshot_create` are deliberately absent and are also
 * refused earlier, by name, in the rollback route. Everything not listed here -
 * `registry_set`, `config_hardening`, `script_run_sandboxed`, `wua_update`,
 * `self_update`, `run_scan`, `precheck`, `postcheck`, `uninstall_agent` - has no
 * inverse this platform can execute, and asking for one now produces a refusal
 * that says so, instead of a task that re-runs the original operation with a
 * flag on it.
 */
export const COMPENSATING_FAMILY: Readonly<Record<string, CompensatingKind>> = Object.freeze({
  patch_install: 'uninstall-kb',
  pkg_update: 'downgrade-package',
  pip_update: 'downgrade-pip',
  npm_update: 'downgrade-npm',
  software_remove: 'remove-software',
  offline_pkg_install: 'remove-software',
  service_disable: 're-enable-service',
  firewall_rule: 'delete-firewall-rule',
});

/** The typed compensation for an action family, or an explicit refusal. */
export function compensatingOperationFor(action: string): Compensation {
  const kind = COMPENSATING_FAMILY[String(action)] || 'none';
  return kind === 'none'
    ? { kind, supported: false, reason: 'no-typed-inverse' }
    : { kind, supported: true, reason: 'typed-inverse' };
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
  const op = compensatingOperationFor(action);
  return {
    action,
    params: { ...(params?.pkg ? { pkg: params.pkg } : params?.name ? { name: params.name } : {}), rollback: true },
    command: undefined,
    description: `no observed pre-execution version for ${params?.pkg || params?.name || 'the target'} - refusing to derive an inverse from the requested inputs`,
    derivable: false,
    baseline: verdict,
    // The family CAN be compensated; this particular task cannot, because the
    // state needed to do it was never observed. Those are different answers
    // and an operator asking "can this ever be undone?" deserves the first one.
    compensation: { kind: op.kind, supported: op.supported, reason: 'no-baseline' },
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
      compensation: { kind: 'uninstall-kb', supported: true, reason: 'typed-inverse' },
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
      compensation: { kind: 'downgrade-package', supported: true, reason: 'typed-inverse' },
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
      compensation: { kind: 'delete-firewall-rule', supported: true, reason: 'typed-inverse' },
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
      compensation: { kind: 're-enable-service', supported: true, reason: 'typed-inverse' },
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
      compensation: { kind: 'remove-software', supported: true, reason: 'typed-inverse' },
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
      compensation: { kind: 'downgrade-pip', supported: true, reason: 'typed-inverse' },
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
      compensation: { kind: 'downgrade-npm', supported: true, reason: 'typed-inverse' },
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
      compensation: { kind: 'remove-software', supported: true, reason: 'typed-inverse' },
    };
  }

  // AG-017: A FAMILY WITH NO INVERSE IS A TYPED REFUSAL, NOT A FLAGGED RE-RUN.
  //
  // This used to be a "generic rollback" that fired on ANY action whose
  // snapshot was non-empty and answered with `{ ...preState, rollback: true,
  // restore: true }` - the original action, re-run, carrying a flag that says
  // it is a compensation. It is what the row means by "an ordinary action plus
  // ad-hoc flags", and it is a no-op dressed as an undo: `registry_set` with the
  // same key and value, `config_hardening` with the same rules, both reported
  // as `remediation.rollback_dispatched`. Note the old `derivable` was
  // `!!preState.observed`, and `observed` is a TRUTHY OBJECT even when the
  // server recorded `source: 'none'` - so this branch claimed derivability for
  // every dispatched task whose snapshot existed.
  //
  // There is no honest inverse to emit for these families: a registry value
  // that was overwritten has no recorded predecessor unless the agent captured
  // one, and a configuration change is not the input to any other operation.
  // So the answer is a refusal that NAMES the family, and the caller parks the
  // task. The snapshot is still returned for the operator's own recovery - it
  // is simply not published as a task this platform will run.
  const op = compensatingOperationFor(action);
  if (!op.supported) {
    const verdict = resolveRollbackBaseline(preState, params);
    return {
      action,
      // The retained snapshot, and NOTHING ELSE. There is no inverse task, so
      // there are no inverse params: no `rollback: true` and no
      // `restore: true`, because a flag that says "this is a compensation" on
      // an object that compensates nothing is exactly the defect. The snapshot
      // is here for the operator's own recovery, and the route never publishes
      // it as work.
      params: { ...preState },
      command: undefined,
      description: `no compensating operation is defined for "${action}" - this platform will not publish the original action re-run with a rollback flag as a compensation. The pre-execution snapshot is retained for manual recovery.`,
      derivable: false,
      baseline: verdict,
      compensation: op,
    };
  }

  // A snap-flagged variant of an otherwise typed family (the snap branch above
  // does not fire for e.g. a `pkg_update` whose preState carried `snap`), which
  // IS invertible, so it is honoured.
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
      compensation: { kind: op.kind, supported: true, reason: verdict.version ? 'typed-inverse' : 'baseline-not-invertible' },
    };
  }

  return {
    action,
    params: { ...params, rollback: true },
    command: undefined,
    description: op.supported
      ? `no pre-execution snapshot for ${action} - there is nothing to compensate from`
      : `no compensating operation is defined for "${action}"`,
    derivable: false,
    baseline: { version: '', source: 'no-baseline' },
    compensation: op.supported ? { kind: op.kind, supported: true, reason: 'no-baseline' } : op,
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
