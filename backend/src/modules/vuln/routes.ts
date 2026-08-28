import { Router } from 'express';
import { computeRiskScore, computeSlaDue } from '../../lib/risk.js';

export const vulnRouter = Router();

// Demo vulnerabilities (would come from NVD/KEV ingestor). Offline bundle seeds this.
const vulns: any[] = [
  { id: 'v_001', cveId: 'CVE-2024-38193', cvss: 9.8, kev: true, description: 'Windows Win32k Elevation of Privilege', advisoryUrl: 'https://msrc.microsoft.com/CVE-2024-38193' },
  { id: 'v_002', cveId: 'CVE-2023-44487', cvss: 7.5, kev: true, description: 'HTTP/2 Rapid Reset', advisoryUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2023-44487' },
  { id: 'v_003', cveId: 'CVE-2024-21412', cvss: 8.1, kev: false, description: 'Microsoft Defender Smartscreen Bypass', advisoryUrl: 'https://msrc.microsoft.com/CVE-2024-21412' },
  { id: 'v_004', cveId: 'CVE-2024-3094', cvss: 10.0, kev: true, description: 'XZ Utils backdoor', advisoryUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2024-3094' },
];

// Demo findings
let findings: any[] = [
  { id: 'f_001', tenantId: 't_default', deviceId: 'dev_001', vulnerabilityId: 'v_001', vulnerability: vulns[0], status: 'open', riskScore: 96, firstSeen: new Date(Date.now()-86400000*2).toISOString(), lastSeen: new Date().toISOString(), slaDue: new Date(Date.now()+86400000*1).toISOString(), evidenceJson: { osVersion: '10.0.19045', missingKb: 'KB5040442' } },
  { id: 'f_002', tenantId: 't_default', deviceId: 'dev_002', vulnerabilityId: 'v_002', vulnerability: vulns[1], status: 'triaged', riskScore: 82, firstSeen: new Date(Date.now()-86400000*5).toISOString(), lastSeen: new Date().toISOString(), slaDue: new Date(Date.now()+86400000*3).toISOString(), evidenceJson: { service: 'nginx 1.18.0', cpe: 'cpe:2.3:a:nginx:nginx:1.18.0:*' } },
  { id: 'f_003', tenantId: 't_default', deviceId: 'dev_003', vulnerabilityId: 'v_004', vulnerability: vulns[3], status: 'open', riskScore: 99, firstSeen: new Date().toISOString(), lastSeen: new Date().toISOString(), slaDue: new Date(Date.now()+86400000*1).toISOString(), evidenceJson: { pkg: 'xz-utils 5.4.1', fixedVersion: '5.4.5' } },
  { id: 'f_004', tenantId: 't_default', deviceId: 'dev_001', vulnerabilityId: 'v_003', vulnerability: vulns[2], status: 'open', riskScore: 58, firstSeen: new Date(Date.now()-86400000*10).toISOString(), lastSeen: new Date().toISOString(), slaDue: new Date(Date.now()+86400000*14).toISOString(), evidenceJson: { config: 'SmartScreen disabled' } },
];

vulnRouter.get('/', (req, res) => {
  const kev = req.query.kev === 'true' ? true : req.query.kev === 'false' ? false : undefined;
  const status = req.query.status as string | undefined;
  const riskMin = req.query.risk_min ? parseInt(req.query.risk_min as string, 10) : undefined;
  let filtered = [...findings];
  if (kev !== undefined) filtered = filtered.filter(f => f.vulnerability.kev === kev);
  if (status) filtered = filtered.filter(f => f.status === status);
  if (riskMin !== undefined) filtered = filtered.filter(f => f.riskScore >= riskMin);
  // Default sort: KEV first, risk desc, sla due asc
  filtered.sort((a, b) => (Number(b.vulnerability.kev) - Number(a.vulnerability.kev)) || (b.riskScore - a.riskScore) || (new Date(a.slaDue).getTime() - new Date(b.slaDue).getTime()));
  const stats = {
    total: findings.length,
    kevCount: findings.filter(f => f.vulnerability.kev).length,
    critical: findings.filter(f => f.riskScore >= 90).length,
    overdue: findings.filter(f => new Date(f.slaDue) < new Date()).length,
  };
  res.json({ findings: filtered, stats });
});

vulnRouter.get('/:id', (req, res) => {
  const f = findings.find(x => x.id === req.params.id);
  if (!f) return res.status(404).json({ error: 'Not found' });
  res.json({ finding: f });
});

vulnRouter.post('/:id/triage', (req, res) => {
  const f = findings.find(x => x.id === req.params.id);
  if (!f) return res.status(404).json({ error: 'Not found' });
  const { status, dismissedReason } = req.body;
  f.status = status || 'triaged';
  if (dismissedReason) f.dismissedReason = dismissedReason;
  f.lastSeen = new Date().toISOString();
  res.json({ finding: f });
});

vulnRouter.get('/vulns/list', (_req, res) => {
  res.json({ vulnerabilities: vulns });
});

// Correlation endpoint: given software list, return matched CVEs (simplified CPE string match + version compare)
vulnRouter.post('/correlate', (req, res) => {
  const { software } = req.body as { software: Array<{ name: string; version: string; cpe?: string }> };
  if (!Array.isArray(software)) return res.status(400).json({ error: 'software array required' });
  const matches: any[] = [];
  for (const s of software) {
    for (const v of vulns) {
      // naive: if software name appears in CVE description or version < fixed? Stub logic
      if (v.cveId === 'CVE-2024-3094' && s.name.toLowerCase().includes('xz') && s.version < '5.4.5') {
        matches.push({ software: s, vulnerability: v, riskScore: computeRiskScore({ cvss: v.cvss, isKev: v.kev, criticality: 3 }) });
      }
      if (v.cveId === 'CVE-2023-44487' && s.name.toLowerCase().includes('nginx') && s.version < '1.25.3') {
        matches.push({ software: s, vulnerability: v, riskScore: computeRiskScore({ cvss: v.cvss, isKev: v.kev, criticality: 3 }) });
      }
    }
  }
  res.json({ matches });
});

export { vulns, findings };
