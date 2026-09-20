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
};

/**
 * Build inverse rollback params for a given task.
 * - windows_patch: wusa /uninstall /kb:XXXX for windows_patch/patch_install with kb
 * - linux pkg_update: yum history undo / apt install pkg=oldVersion
 * - app snap: snap revert
 * - pip_update: pip install pkg==oldVersion (downgrade to pre-remediation pin)
 * - npm_update: npm install -g pkg@oldVersion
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
    };
  }

  // Linux pkg_update rollback -> downgrade to oldVersion
  if (action === "pkg_update") {
    const pkg: string = params.pkg || params.name || preState.pkg || preState.name || "unknown";
    const oldVersion: string = preState.version || preState.targetVersion || preState.oldVersion || params.oldVersion || "";
    // Prefer preState version as rollback target
    const targetVersion = oldVersion || preState.version;
    if (targetVersion) {
      // For apt: apt install pkg=oldVersion, for yum: yum downgrade or history undo
      // We provide generic inverse; agent will pick correct manager
      return {
        action: "pkg_update",
        params: { pkg, targetVersion, rollback: true, oldVersion: targetVersion },
        command: `apt install ${pkg}=${targetVersion} || yum history undo last || yum downgrade ${pkg}-${targetVersion} || snap revert ${pkg}`,
        description: `downgrade ${pkg} to ${targetVersion}`,
      };
    }
    return {
      action: "pkg_update",
      params: { pkg, rollback: true },
      command: `yum history undo last || apt install ${pkg}`,
      description: `yum history undo for ${pkg}`,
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
    };
  }

  // pip_update rollback -> pin back to the pre-remediation version
  if (action === "pip_update") {
    const pkg: string = params.pkg || params.name || preState.pkg || "unknown";
    const oldVersion: string = preState.version || preState.oldVersion || params.oldVersion || "";
    if (oldVersion) {
      return {
        action: "pip_update",
        params: { pkg, targetVersion: oldVersion, rollback: true, oldVersion },
        command: `pip install ${pkg}==${oldVersion}`,
        description: `downgrade ${pkg} to ${oldVersion}`,
      };
    }
    return {
      action: "pip_update",
      params: { pkg, rollback: true },
      command: `pip uninstall -y ${pkg}`,
      description: `uninstall ${pkg} (no prior version recorded)`,
    };
  }

  // npm_update rollback -> pin back to the pre-remediation version
  if (action === "npm_update") {
    const pkg: string = params.pkg || params.name || preState.pkg || "unknown";
    const oldVersion: string = preState.version || preState.oldVersion || params.oldVersion || "";
    if (oldVersion) {
      return {
        action: "npm_update",
        params: { pkg, targetVersion: oldVersion, rollback: true, oldVersion },
        command: `npm install -g ${pkg}@${oldVersion}`,
        description: `downgrade ${pkg} to ${oldVersion}`,
      };
    }
    return {
      action: "npm_update",
      params: { pkg, rollback: true },
      command: `npm uninstall -g ${pkg}`,
      description: `uninstall ${pkg} (no prior version recorded)`,
    };
  }

  // offline_pkg_install rollback: NEVER re-install the bundle. The generic
  // preState-restore branch below would replay the install (params carry url
  // + sha256), turning a rollback into a second install of the same bytes.
  // The safe inverse is removing the package via the native managers.
  if (action === "offline_pkg_install") {
    const pkg: string = params.pkg || params.name || preState.pkg || preState.name || "unknown";
    return {
      action: "software_remove",
      params: { pkg, rollback: true },
      command: `dpkg --remove ${pkg} || rpm -e ${pkg} || apk del ${pkg} || pacman -R ${pkg}`,
      description: `remove offline-installed ${pkg}`,
    };
  }

  // Generic rollback for other actions: restore preState
  if (preState && Object.keys(preState).length) {
    return {
      action,
      params: { ...preState, rollback: true, restore: true },
      command: `restore snapshot ${sha256Json(preState).slice(0, 12)}`,
      description: `restore snapshot for ${action}`,
    };
  }

  return {
    action,
    params: { ...params, rollback: true },
    command: `rollback ${action}`,
    description: `generic rollback ${action}`,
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
