import { Router } from 'express';
import { getEvidenceDiff, getEvidenceBundle, storeEvidence } from './evidence.js';
import { generateCompliancePdfStub } from './pdf.js';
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

reportRouter.get('/evidence/:deviceId/:findingId/diff', async (req, res) => {
  const { deviceId, findingId } = req.params;
  const diff = await getEvidenceDiff(deviceId, findingId);
  if (!diff) return res.status(404).json({ error: 'No evidence for device/finding' });
  res.json({ evidence: diff });
});

reportRouter.post('/evidence', async (req, res) => {
  const { deviceId, findingId, taskId, preJson, postJson, preHash, postHash, attestationSig } = req.body;
  if (!deviceId || !findingId || !preJson || !postJson) return res.status(400).json({ error: 'deviceId, findingId, preJson, postJson required' });
  const result = await storeEvidence({
    deviceId, findingId, taskId, preJson, postJson,
    preHash: preHash || 'sha256:pre', postHash: postHash || 'sha256:post',
    attestationSig, createdAt: new Date().toISOString(),
  });
  res.status(201).json({ evidence: result });
});

reportRouter.get('/evidence/bundle.zip', async (req, res) => {
  const deviceId = req.query.deviceId as string | undefined;
  const buf = await getEvidenceBundle(deviceId);
  res.setHeader('Content-Type', 'application/zip');
  res.setHeader('Content-Disposition', `attachment; filename="vmr-evidence-${deviceId || 'all'}.zip"`);
  res.send(buf);
});

// Compliance PDF export (stub)
reportRouter.get('/compliance/pdf', async (_req, res) => {
  // Collect findings + audit for stub
  let findings: any[] = [];
  let audit: any[] = [];
  try {
    const vulnMod: any = await import('../vuln/routes.js');
    findings = vulnMod.findings || [];
  } catch {}
  try {
    const auditMod: any = await import('../audit/routes.js');
    audit = (auditMod.getAuditChain?.() || []).slice(0, 10);
  } catch {}
  const input = {
    period: '30d',
    cisScore: 82,
    slaCompliance: 94,
    totalDevices: 3,
    totalFindings: findings.length,
    fixedCount: findings.filter((f: any) => f.status === 'verified_fixed' || f.status === 'verified').length,
    generatedAt: new Date().toISOString(),
    findings,
    auditSample: audit,
  };
  const pdf = generateCompliancePdfStub(input as any);
  res.json({ pdf: pdf.pdfBase64, hash: pdf.hash, filename: pdf.filename, preview: JSON.parse(Buffer.from(pdf.pdfBase64, 'base64').toString('utf8')) });
});
