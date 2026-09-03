import { sha256Json } from "../../lib/hash.js";

export type PrecheckInput = { deviceId: string; freeDiskMb: number; connectivity: boolean; version: string };
export type PrecheckPolicy = { minDiskMb: number };
export type PrecheckResult = {
  ok: boolean;
  checks: {
    disk: { ok: boolean; need: number; have: number };
    connectivity: { ok: boolean };
    version: { ok: boolean };
  };
};

export async function runPrecheck(input: PrecheckInput, policy: PrecheckPolicy): Promise<PrecheckResult> {
  const checks = {
    disk: { ok: input.freeDiskMb >= policy.minDiskMb, need: policy.minDiskMb, have: input.freeDiskMb },
    connectivity: { ok: !!input.connectivity },
    version: { ok: !!input.version },
  };
  const ok = Object.values(checks).every((c) => c.ok);
  return { ok, checks };
}

// helper for route precheck: compute sha of preState for audit (re-exported from lib/hash — kept for import compat)
export { sha256Json };
