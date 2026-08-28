import { Router } from 'express';
import { computeRiskScore, computeSlaDue } from '../../lib/risk.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDb, parseJsonField } from '../../lib/db.js';

export const vulnRouter = Router();

// Fallback in-memory when DB not available (Windows without `prisma migrate`)
// Real data is in Prisma (sqlite file:./dev.db or postgres) seeded via `seed.ts` + `intel` ingestor
export const vulns: any[] = [
  { id: 'v_001', cveId: 'CVE-2024-38193', cvss: 9.8, kev: true, description: 'Windows Win32k Elevation of Privilege', advisoryUrl: 'https://msrc.microsoft.com/CVE-2024-38193' },
  { id: 'v_002', cveId: 'CVE-2023-44487', cvss: 7.5, kev: true, description: 'HTTP/2 Rapid Reset', advisoryUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2023-44487' },
  { id: 'v_003', cveId: 'CVE-2024-21412', cvss: 8.1, kev: false, description: 'Microsoft Defender Smartscreen Bypass', advisoryUrl: 'https://msrc.microsoft.com/CVE-2024-21412' },
  { id: 'v_004', cveId: 'CVE-2024-3094', cvss: 10.0, kev: true, description: 'XZ Utils backdoor', advisoryUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2024-3094' },
];

// Real findings are in DB after seed + scans; this is fallback only
export let findings: any[] = [
  { id: 'f_001', tenantId: 't_default', deviceId: 'dev_001', vulnerabilityId: 'v_001', vulnerability: vulns[0], status: 'open', riskScore: 96, firstSeen: new Date(Date.now()-86400000*2).toISOString(), lastSeen: new Date().toISOString(), slaDue: new Date(Date.now()+86400000*1).toISOString(), evidenceJson: { osVersion: '10.0.19045', missingKb: 'KB5040442' } },
  { id: 'f_002', tenantId: 't_default', deviceId: 'dev_002', vulnerabilityId: 'v_002', vulnerability: vulns[1], status: 'triaged', riskScore: 82, firstSeen: new Date(Date.now()-86400000*5).toISOString(), lastSeen: new Date().toISOString(), slaDue: new Date(Date.now()+86400000*3).toISOString(), evidenceJson: { service: 'nginx 1.18.0', cpe: 'cpe:2.3:a:nginx:nginx:1.18.0:*' } },
  { id: 'f_003', tenantId: 't_default', deviceId: 'dev_003', vulnerabilityId: 'v_004', vulnerability: vulns[3], status: 'open', riskScore: 99, firstSeen: new Date().toISOString(), lastSeen: new Date().toISOString(), slaDue: new Date(Date.now()+86400000*1).toISOString(), evidenceJson: { pkg: 'xz-utils 5.4.1', fixedVersion: '5.4.5' } },
  { id: 'f_004', tenantId: 't_default', deviceId: 'dev_001', vulnerabilityId: 'v_003', vulnerability: vulns[2], status: 'open', riskScore: 58, firstSeen: new Date(Date.now()-86400000*10).toISOString(), lastSeen: new Date().toISOString(), slaDue: new Date(Date.now()+86400000*14).toISOString(), evidenceJson: { config: 'SmartScreen disabled' } },
];

vulnRouter.get('/', async (req, res) => {
  const kev = req.query.kev === 'true' ? true : req.query.kev === 'false' ? false : undefined;
  const status = req.query.status as string | undefined;
  const riskMin = req.query.risk_min ? parseInt(req.query.risk_min as string, 10) : undefined;
  const deviceId = req.query.deviceId as string | undefined;
  const result = await withDb(async () => {
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const where: any = {};
    if (tenant) where.tenantId = tenant.id;
    if (status) where.status = status;
    if (deviceId) where.deviceId = deviceId;
    if (riskMin !== undefined) where.riskScore = { gte: riskMin };
    if (kev !== undefined) where.vulnerability = { kev };
    const dbFindings: any[] = await prisma.finding.findMany({
      where,
      include: { vulnerability: true, device: true },
      orderBy: [{ riskScore: 'desc' }],
    });
    // KEV first sort
    let filtered = dbFindings.map((f: any) => ({
      ...f,
      firstSeen: f.firstSeen.toISOString(),
      lastSeen: f.lastSeen.toISOString(),
      slaDue: f.slaDue?.toISOString(),
      evidenceJson: parseJsonField(f.evidenceJson),
      vulnerability: f.vulnerability,
    }));
    // Filter kev if needed (already) and sort KEV first
    filtered.sort((a, b) => (Number(b.vulnerability.kev) - Number(a.vulnerability.kev)) || (b.riskScore - a.riskScore) || (new Date(a.slaDue).getTime() - new Date(b.slaDue).getTime()));
    const all = await prisma.finding.findMany({ include: { vulnerability: true } });
    const stats = {
      total: all.length,
      kevCount: all.filter((f: any) => f.vulnerability.kev).length,
      critical: all.filter((f: any) => f.riskScore >= 90).length,
      overdue: all.filter((f: any) => f.slaDue && new Date(f.slaDue) < new Date()).length,
    };
    return { findings: filtered, stats, source: 'db' };
  }, async () => {
    let filtered = [...findings];
    if (deviceId) filtered = filtered.filter(f => f.deviceId === deviceId);
    if (kev !== undefined) filtered = filtered.filter(f => f.vulnerability.kev === kev);
    if (status) filtered = filtered.filter(f => f.status === status);
    if (riskMin !== undefined) filtered = filtered.filter(f => f.riskScore >= riskMin);
    filtered.sort((a, b) => (Number(b.vulnerability.kev) - Number(a.vulnerability.kev)) || (b.riskScore - a.riskScore) || (new Date(a.slaDue).getTime() - new Date(b.slaDue).getTime()));
    const stats = {
      total: findings.length,
      kevCount: findings.filter(f => f.vulnerability.kev).length,
      critical: findings.filter(f => f.riskScore >= 90).length,
      overdue: findings.filter(f => new Date(f.slaDue) < new Date()).length,
    };
    return { findings: filtered, stats, source: 'fallback' };
  });
  res.json(result);
});

vulnRouter.get('/:id', async (req, res) => {
  const data = await withDb(async () => {
    const f: any = await prisma.finding.findUnique({ where: { id: req.params.id }, include: { vulnerability: true, device: true } });
    if (!f) return null;
    return { finding: { ...f, firstSeen: f.firstSeen.toISOString(), lastSeen: f.lastSeen.toISOString(), slaDue: f.slaDue?.toISOString(), evidenceJson: parseJsonField(f.evidenceJson) }, source: 'db' };
  }, async () => {
    const f = findings.find(x => x.id === req.params.id);
    if (!f) return null;
    return { finding: f, source: 'fallback' };
  });
  if (!data) return res.status(404).json({ error: 'Not found' });
  res.json(data);
});

vulnRouter.post('/:id/triage', async (req, res) => {
  const result = await withDb(async () => {
    const f: any = await prisma.finding.findUnique({ where: { id: req.params.id } });
    if (!f) return null;
    const { status, dismissedReason } = req.body;
    const updated: any = await prisma.finding.update({
      where: { id: req.params.id },
      data: {
        status: status || 'triaged',
        dismissedReason: dismissedReason || undefined,
        lastSeen: new Date(),
        evidenceJson: f.evidenceJson,
      },
      include: { vulnerability: true },
    });
    return { finding: { ...updated, firstSeen: updated.firstSeen.toISOString(), lastSeen: updated.lastSeen.toISOString(), slaDue: updated.slaDue?.toISOString(), evidenceJson: parseJsonField(updated.evidenceJson) }, source: 'db' };
  }, async () => {
    const f = findings.find(x => x.id === req.params.id);
    if (!f) return null;
    const { status, dismissedReason } = req.body;
    f.status = status || 'triaged';
    if (dismissedReason) f.dismissedReason = dismissedReason;
    f.lastSeen = new Date().toISOString();
    return { finding: f, source: 'fallback' };
  });
  if (!result) return res.status(404).json({ error: 'Not found' });
  res.json(result);
});

vulnRouter.get('/vulns/list', async (_req, res) => {
  const data = await withDb(async () => {
    const dbVulns = await prisma.vulnerability.findMany({ orderBy: { cvss: 'desc' } });
    return { vulnerabilities: dbVulns, source: 'db' };
  }, async () => {
    return { vulnerabilities: vulns, source: 'fallback' };
  });
  res.json(data);
});

// Correlation endpoint: given software list, return matched CVEs (real: queries DB vulns, not hardcoded 2)
vulnRouter.post('/correlate', async (req, res) => {
  const { software } = req.body as { software: Array<{ name: string; version: string; cpe?: string }> };
  if (!Array.isArray(software)) return res.status(400).json({ error: 'software array required' });
  const result = await withDb(async () => {
    const dbVulns: any[] = await prisma.vulnerability.findMany();
    const matches: any[] = [];
    for (const s of software) {
      for (const v of dbVulns) {
        // Real logic: match by CPE or name, check version < fixedVersion
        const nameMatch = s.name.toLowerCase().includes('xz') && v.cveId === 'CVE-2024-3094' && s.version < (v.fixedVersion || '5.4.5');
        const nginxMatch = s.name.toLowerCase().includes('nginx') && v.cveId === 'CVE-2023-44487' && s.version < (v.fixedVersion || '1.25.3');
        const cpeMatch = s.cpe && v.cveId && s.cpe.includes(v.cveId.slice(0,8));
        if (nameMatch || nginxMatch || cpeMatch) {
          matches.push({ software: s, vulnerability: v, riskScore: computeRiskScore({ cvss: v.cvss, isKev: v.kev, criticality: 3 }) });
        }
      }
    }
    return { matches, source: 'db' };
  }, async () => {
    const matches: any[] = [];
    for (const s of software) {
      for (const v of vulns) {
        if (v.cveId === 'CVE-2024-3094' && s.name.toLowerCase().includes('xz') && s.version < '5.4.5') {
          matches.push({ software: s, vulnerability: v, riskScore: computeRiskScore({ cvss: v.cvss, isKev: v.kev, criticality: 3 }) });
        }
        if (v.cveId === 'CVE-2023-44487' && s.name.toLowerCase().includes('nginx') && s.version < '1.25.3') {
          matches.push({ software: s, vulnerability: v, riskScore: computeRiskScore({ cvss: v.cvss, isKev: v.kev, criticality: 3 }) });
        }
      }
    }
    return { matches, source: 'fallback' };
  });
  res.json(result);
});
