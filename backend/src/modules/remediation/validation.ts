import crypto from "node:crypto";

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

function sha256Json(obj: any): string {
  return "sha256:" + crypto.createHash("sha256").update(JSON.stringify(obj)).digest("hex").slice(0, 32);
}

/**
 * Build inverse rollback params for a given task.
 * - windows_patch: wusa /uninstall /kb:XXXX for windows_patch/patch_install with kb
 * - linux pkg_update: yum history undo / apt install pkg=oldVersion
 * - app snap: snap revert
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
  // naive semver compare fallback to string >=
  if (!installed || !fixed) return false;
  if (installed === fixed) return true;
  // simple lexicographic for now; real impl uses version.ts
  try {
    const a = installed.split(".").map((n) => parseInt(n, 10) || 0);
    const b = fixed.split(".").map((n) => parseInt(n, 10) || 0);
    for (let i = 0; i < Math.max(a.length, b.length); i++) {
      const av = a[i] || 0;
      const bv = b[i] || 0;
      if (av > bv) return true;
      if (av < bv) return false;
    }
    return true;
  } catch {
    return installed >= fixed;
  }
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
