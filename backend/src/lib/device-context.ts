import { deriveAssetExposure } from './asset-exposure.js';
import { isRiskModelV2Enabled } from './risk.js';

/** Additive context projection shared by device list/detail/update payloads. */
export function deviceRiskContextPayload(device: any, now: Date = new Date()) {
  const enabled = isRiskModelV2Enabled();
  return {
    owner: typeof device?.owner === 'string' ? device.owner : null,
    environment: typeof device?.environment === 'string' ? device.environment : null,
    internetFacing: typeof device?.internetFacing === 'boolean' ? device.internetFacing : null,
    portsAt: device?.portsAt ?? null,
    assetExposure: deriveAssetExposure(device || {}, now),
    riskModel: { enabled, version: enabled ? 'v2' as const : 'v1' as const },
  };
}
