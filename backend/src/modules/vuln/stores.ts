// In-memory demo stores for the vulnerability module. Moved out of routes.ts
// unchanged; the live bindings are re-exported there for existing imports.
// Fallback in-memory when DB not available (Windows without `prisma migrate`)
// Real data is in Prisma (sqlite file:./dev.db or postgres) seeded via `seed.ts` + `intel` ingestor
export const vulns: any[] = [
  { id: 'v_001', cveId: 'CVE-2024-38193', cvss: 9.8, kev: true, description: 'Windows Win32k Elevation of Privilege', advisoryUrl: 'https://msrc.microsoft.com/CVE-2024-38193', aliases: 'windows,win32k' },
  { id: 'v_002', cveId: 'CVE-2023-44487', cvss: 7.5, kev: true, description: 'HTTP/2 Rapid Reset', advisoryUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2023-44487', aliases: 'nginx', fixedVersion: '1.25.3' },
  { id: 'v_003', cveId: 'CVE-2024-21412', cvss: 8.1, kev: false, description: 'Microsoft Defender Smartscreen Bypass', advisoryUrl: 'https://msrc.microsoft.com/CVE-2024-21412', aliases: 'defender,smartscreen' },
  { id: 'v_004', cveId: 'CVE-2024-3094', cvss: 10.0, kev: true, description: 'XZ Utils backdoor', advisoryUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2024-3094', aliases: 'xz,xz-utils', fixedVersion: '5.4.5' },
];

// Real findings are in DB after seed + scans; this is fallback only
export let findings: any[] = [
  { id: 'f_001', tenantId: 't_default', deviceId: 'dev_001', vulnerabilityId: 'v_001', vulnerability: vulns[0], status: 'open', riskScore: 96, firstSeen: new Date(Date.now()-86400000*2).toISOString(), lastSeen: new Date().toISOString(), slaDue: new Date(Date.now()+86400000*1).toISOString(), evidenceJson: { osVersion: '10.0.19045', missingKb: 'KB5040442' } },
  { id: 'f_002', tenantId: 't_default', deviceId: 'dev_002', vulnerabilityId: 'v_002', vulnerability: vulns[1], status: 'triaged', riskScore: 82, firstSeen: new Date(Date.now()-86400000*5).toISOString(), lastSeen: new Date().toISOString(), slaDue: new Date(Date.now()+86400000*3).toISOString(), evidenceJson: { service: 'nginx 1.18.0', cpe: 'cpe:2.3:a:nginx:nginx:1.18.0:*' } },
  { id: 'f_003', tenantId: 't_default', deviceId: 'dev_003', vulnerabilityId: 'v_004', vulnerability: vulns[3], status: 'open', riskScore: 99, firstSeen: new Date().toISOString(), lastSeen: new Date().toISOString(), slaDue: new Date(Date.now()+86400000*1).toISOString(), evidenceJson: { pkg: 'xz-utils 5.4.1', fixedVersion: '5.4.5' } },
  { id: 'f_004', tenantId: 't_default', deviceId: 'dev_001', vulnerabilityId: 'v_003', vulnerability: vulns[2], status: 'open', riskScore: 58, firstSeen: new Date(Date.now()-86400000*10).toISOString(), lastSeen: new Date().toISOString(), slaDue: new Date(Date.now()+86400000*14).toISOString(), evidenceJson: { config: 'SmartScreen disabled' } },
];
