export type Device = { id: string; hostname: string; os: string; osVersion: string; arch: string; criticality: number; lastSeen: string; group: string };
export type Finding = { id: string; deviceId: string; vulnerability: { cveId: string; cvss: number; kev: boolean; description: string }; status: string; riskScore: number; slaDue: string };
export type RemediationTask = { id: string; deviceId: string; action: string; paramsJson: any; status: string; dryRun: boolean };
