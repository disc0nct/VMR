import PDFDocument from 'pdfkit';
import crypto from 'node:crypto';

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
  mttrHours?: number;
  burndown?: { week: string; open: number; closed: number; riskAvg: number }[];
  playbookSuccessRate?: number;
  autoRate?: number;
  validationRate?: number;
}

/** Real PDF via pdfkit — auditor-grade compliance report (not JSON renamed .pdf) */
export function generateCompliancePdf(input: CompliancePdfInput): Promise<{ pdfBase64: string; hash: string; filename: string }> {
  return new Promise((resolve, reject) => {
    try {
      const doc = new PDFDocument({ margin: 50, size: 'A4' });
      const chunks: Buffer[] = [];
      doc.on('data', (c: Buffer) => chunks.push(c));
      doc.on('end', () => {
        const buf = Buffer.concat(chunks);
        const hash = crypto.createHash('sha256').update(buf).digest('hex').slice(0, 16);
        const filename = `vmr-compliance-${input.period}-${new Date().toISOString().slice(0, 10)}.pdf`;
        resolve({ pdfBase64: buf.toString('base64'), hash, filename });
      });
      doc.on('error', reject);

      // Cover
      doc.fontSize(22).fillColor('#0F172A').text('VMR — Vulnerability Management & Remediation', { align: 'left' });
      doc.moveDown(0.3);
      doc.fontSize(14).fillColor('#334155').text(`Compliance Report — ${input.period}`);
      doc.fontSize(10).fillColor('#64748B').text(`Generated: ${input.generatedAt}  •  Tenant: ${input.tenantId || 'default'}  •  On-Prem`);
      doc.moveDown(1);

      // Summary box — 10 KPIs §10
      doc.fontSize(13).fillColor('#0F172A').text('Executive Summary — 10 KPIs §10', { underline: true });
      doc.moveDown(0.4);
      const rows: [string, string][] = [
        ['Total hosts', String(input.totalDevices)],
        ['Total findings', String(input.totalFindings)],
        ['Fixed (verified)', String(input.fixedCount)],
        ['CIS score', `${input.cisScore}`],
        ['SLA compliance', `${input.slaCompliance}%`],
        ['MTTR (détection→correction)', `${input.mttrHours ?? 0}h`],
        ['Succès playbooks', `${input.playbookSuccessRate ?? 0}%`],
        ['Taux auto', `${input.autoRate ?? 0}%`],
        ['Validation post', `${input.validationRate ?? 0}%`],
        ['Burndown', input.burndown ? input.burndown.map(b=>`${b.week}:${b.open}o/${b.closed}c`).join(' ') : '—'],
      ];
      rows.forEach(([k, v]) => {
        doc.fontSize(10).fillColor('#475569').text(k, { continued: true })
          .fillColor('#0F172A').text(`  ${v}`, { align: 'right' });
      });
      doc.moveDown(1);

      // Findings table
      doc.fontSize(13).fillColor('#0F172A').text('Top Findings', { underline: true });
      doc.moveDown(0.3);
      const header = ['CVE', 'Risk', 'Status', 'Host', 'KEV'];
      const colX = [50, 240, 290, 380, 470];
      doc.fontSize(9).fillColor('#334155');
      header.forEach((h, i) => doc.text(h, colX[i], doc.y, { width: 80 }));
      doc.moveDown(0.6);
      input.findings.slice(0, 40).forEach((f: any, idx: number) => {
        const y = doc.y;
        if (y > 720) { doc.addPage(); }
        doc.fontSize(8).fillColor(idx % 2 ? '#475569' : '#0F172A');
        doc.text(f.vulnerability?.cveId || f.cveId || '—', colX[0], doc.y, { width: 180, ellipsis: true });
        doc.text(String(f.riskScore ?? ''), colX[1], doc.y - doc.currentLineHeight(), { width: 45 });
        doc.text(f.status || '', colX[2], doc.y - doc.currentLineHeight(), { width: 85, ellipsis: true });
        doc.text(f.device?.hostname || f.deviceId || '', colX[3], doc.y - doc.currentLineHeight(), { width: 85, ellipsis: true });
        doc.text(f.vulnerability?.kev ? 'YES' : '', colX[4], doc.y - doc.currentLineHeight(), { width: 40 });
      });
      doc.moveDown(1);

      // Attestation
      if (doc.y > 680) doc.addPage();
      doc.fontSize(10).fillColor('#64748B')
        .text('Attestation: findings and remediation evidence are stored with SHA-256 hashes; the audit log is hash-chained (h_n = sha256(h_{n-1} || event)). This report reflects the database state at generation time.', { width: 490 });
      doc.text(`Report hash: sha256:${crypto.createHash('sha256').update(JSON.stringify(input.findings)).digest('hex').slice(0, 32)}`);

      doc.end();
    } catch (e) {
      reject(e);
    }
  });
}

// Back-compat alias
export const generateCompliancePdfStub = generateCompliancePdf;
