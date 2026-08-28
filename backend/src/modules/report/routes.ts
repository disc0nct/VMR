import { Router } from 'express';
export const reportRouter = Router();

reportRouter.get('/summary', (_req, res) => {
  res.json({
    riskScore: 68,
    trend: [62,65,68,66,68],
    devices: { total: 3, online: 3, offline: 0, coverage: 100 },
    findings: { total: 4, critical: 2, kev: 3, overdue: 0, fixed7d: 12 },
    remediation: { pendingApproval: 1, scheduled: 1, success: 8, failed: 1, mttrHours: 18 },
    compliance: { cisScore: 82, slaCompliance: 94 },
  });
});

reportRouter.get('/compliance', (req, res) => {
  const period = (req.query.period as string) || '30d';
  res.json({
    period, generatedAt: new Date().toISOString(),
    cis: { score: 82, benchmarks: [{ id: 'CIS-Win10-L1', passed: 42, total: 52 }, { id: 'CIS-Ubuntu-L1', passed: 38, total: 45 }] },
    sla: { compliance: 94, overdue: [], onTrack: 4 },
    devices: 3, findings: 4, fixed: 12,
    evidenceBundleUrl: '/api/v1/reports/evidence/bundle.zip',
  });
});

reportRouter.get('/export/csv', (_req, res) => {
  res.setHeader('Content-Type', 'text/csv');
  res.setHeader('Content-Disposition', 'attachment; filename="findings.csv"');
  res.send('id,cve,risk,status,device,hostname\nf_001,CVE-2024-38193,96,open,dev_001,WKS-012\nf_003,CVE-2024-3094,99,open,dev_003,ubuntu-web01\n');
});

reportRouter.get('/trends', (_req, res) => {
  res.json({ weeks: ['W1','W2','W3','W4'], risk: [72,68,65,68], findings: [12,9,7,4], remediated: [5,7,8,12] });
});
