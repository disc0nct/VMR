import crypto from 'node:crypto';

/**
 * Minimal compliance PDF stub — generates JSON that frontend can render as PDF via browser print.
 * In production, use pdfkit or puppeteer to render real PDF to MinIO.
 */
export interface CompliancePdfInput {
  period: string;
  tenantId?: string;
  cisScore: number;
  slaCompliance: number;
  totalDevices: number;
  totalFindings: number;
  fixedCount: number;
  generatedAt: string;
  findings: any[];
  auditSample: any[];
}

export function generateCompliancePdfStub(input: CompliancePdfInput): { pdfBase64: string; hash: string; filename: string } {
  const doc = {
    title: `VMR Compliance Report — ${input.period}`,
    generatedAt: input.generatedAt,
    tenantId: input.tenantId || 't_default',
    summary: {
      cisScore: input.cisScore,
      slaCompliance: input.slaCompliance,
      totalDevices: input.totalDevices,
      totalFindings: input.totalFindings,
      fixedCount: input.fixedCount,
    },
    findings: input.findings.slice(0, 50).map((f: any) => ({
      cve: f.vulnerability?.cveId || f.cveId,
      risk: f.riskScore,
      status: f.status,
      device: f.deviceId,
      kev: !!f.vulnerability?.kev,
    })),
    auditSample: input.auditSample.slice(0, 10),
    attestation: {
      hashChain: crypto.createHash('sha256').update(JSON.stringify(input.findings)).digest('hex').slice(0, 16),
      note: 'stub pdf — hash-chained audit included',
    },
  };
  const json = JSON.stringify(doc, null, 2);
  const b64 = Buffer.from(json).toString('base64');
  const hash = crypto.createHash('sha256').update(json).digest('hex').slice(0, 16);
  const filename = `vmr-compliance-${input.period}-${new Date().toISOString().slice(0, 10)}.pdf.json`;
  return { pdfBase64: b64, hash, filename };
}
