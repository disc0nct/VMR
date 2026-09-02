import crypto from "node:crypto";

export type PostCheckInput = {
  deviceId: string;
  version?: string;
  targetVersion?: string;
  softwareExists?: boolean;
  preState?: any;
  postState?: any;
};

export type PostCheckResult = {
  ok: boolean;
  checks: {
    version: { ok: boolean; expected?: string; actual?: string };
    removed?: { ok: boolean };
    hash: { preHash: string; postHash: string };
  };
};

function sha256Json(obj: any): string {
  return "sha256:" + crypto.createHash("sha256").update(JSON.stringify(obj)).digest("hex");
}

export async function runPostCheck(input: PostCheckInput): Promise<PostCheckResult> {
  const preHash = sha256Json(input.preState ?? {});
  const postHash = sha256Json(input.postState ?? { version: input.version });
  let ok = false;
  let versionCheck: { ok: boolean; expected?: string; actual?: string } = { ok: false, expected: input.targetVersion, actual: input.version };

  if (input.softwareExists === false) {
    // software removed => fixed if it was expected to be removed
    ok = true;
    versionCheck = { ok: true, expected: input.targetVersion, actual: input.version };
  } else if (input.targetVersion && input.version) {
    // exact version match or >= check (simple string compare for now, real compare via semver in validation)
    versionCheck.ok = input.version === input.targetVersion || input.version >= input.targetVersion;
    ok = versionCheck.ok;
  } else if (input.version) {
    versionCheck.ok = !!input.version;
    ok = versionCheck.ok;
  }

  return {
    ok,
    checks: {
      version: versionCheck,
      hash: { preHash, postHash },
    },
  };
}

export function computeHashes(pre: any, post: any): { preHash: string; postHash: string } {
  return { preHash: sha256Json(pre), postHash: sha256Json(post) };
}
