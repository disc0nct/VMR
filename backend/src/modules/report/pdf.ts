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
  severity?: { critical: number; high: number; medium: number; low: number };
  statuses?: Record<string, number>;
  kev?: { cve: string; host: string; risk: number; slaDue: string }[];
  overdue?: number;
  remediation?: { pendingApproval: number; scheduled: number; dispatched: number; success: number; failed: number; total: number };
  reportHash: string;
}

// Palette (matches the VMR UI)
const INK = '#0F172A';
const MUTED = '#64748B';
const SOFT = '#F1F5F9';
const ACCENT = '#01A1D9';
const DANGER = '#DC2626';
const HIGH = '#EA580C';
const WARN = '#D97706';
const GOOD = '#059669';
const LINE = '#E2E8F0';

const PAGE_W = 595.28; // A4
const PAGE_H = 841.89;
const M = 50;
const CONTENT_W = PAGE_W - M * 2;

function severityColor(risk: number): string {
  if (risk >= 90) return DANGER;
  if (risk >= 70) return HIGH;
  if (risk >= 40) return WARN;
  return GOOD;
}

function band(risk: number): 'critical' | 'high' | 'medium' | 'low' {
  if (risk >= 90) return 'critical';
  if (risk >= 70) return 'high';
  if (risk >= 40) return 'medium';
  return 'low';
}

/** Real PDF via pdfkit — auditor-grade compliance report (not JSON renamed .pdf) */
export function generateCompliancePdf(input: CompliancePdfInput): Promise<{ pdfBase64: string; hash: string; filename: string }> {
  return new Promise((resolve, reject) => {
    try {
      const doc = new PDFDocument({ margin: M, size: 'A4', info: { Title: `VMR Compliance Report ${input.period}`, Author: 'VMR on-prem', Subject: 'Vulnerability Management & Remediation' } });
      const chunks: Buffer[] = [];
      doc.on('data', (c: Buffer) => chunks.push(c));
      doc.on('error', reject);

      // ---------- shared layout helpers ----------
      const footer = (pageNo: number, ofPages: number | null) => {
        const y = PAGE_H - 36;
        doc.save();
        doc.moveTo(M, y - 8).lineTo(PAGE_W - M, y - 8).strokeColor(LINE).lineWidth(0.75).stroke();
        doc.fontSize(7.5).fillColor(MUTED);
        doc.text(`VMR Compliance Report - ${input.period} - generated ${input.generatedAt}`, M, y, { width: 300, lineBreak: false });
        const pageLabel = ofPages ? `Page ${pageNo} of ${ofPages}` : `Page ${pageNo}`;
        doc.text(pageLabel, PAGE_W - M - 90, y, { width: 90, align: 'right', lineBreak: false });
        doc.text(`sha256:${input.reportHash.slice(0, 16)}`, M, y + 10, { width: CONTENT_W, align: 'center', lineBreak: false });
        doc.restore();
      };

      const sectionTitle = (label: string, sub?: string) => {
        doc.moveTo(M, doc.y + 4).lineTo(PAGE_W - M, doc.y + 4).strokeColor(ACCENT).lineWidth(2).stroke();
        doc.moveDown(0.35);
        doc.fontSize(13).fillColor(INK).font('Helvetica-Bold').text(label);
        doc.font('Helvetica');
        if (sub) { doc.fontSize(8.5).fillColor(MUTED).text(sub); }
        doc.moveDown(0.45);
      };

      const ensure = (h: number) => { if (doc.y + h > PAGE_H - 70) doc.addPage(); };

      const kpiGrid = (items: [string, string, string?][]) => {
        const colW = (CONTENT_W - 12) / 2;
        const boxH = 40;
        items.forEach(([k, v, color], i) => {
          const col = i % 2;
          const x = M + col * (colW + 12);
          const y = doc.y + Math.floor(i / 2) * (boxH + 8);
          doc.save();
          doc.roundedRect(x, y, colW, boxH, 5).fill(SOFT);
          doc.fontSize(7.5).fillColor(MUTED).text(k.toUpperCase(), x + 10, y + 7, { width: colW - 20, lineBreak: false });
          doc.fontSize(15).font('Helvetica-Bold').fillColor(color || INK).text(v, x + 10, y + 18, { width: colW - 20, lineBreak: false });
          doc.font('Helvetica');
          doc.restore();
        });
        const rowsUsed = Math.ceil(items.length / 2);
        doc.y += rowsUsed * (boxH + 8);
        doc.moveDown(0.6);
      };

      const hBar = (label: string, value: number, total: number, color: string, max: number) => {
        const barW = CONTENT_W * 0.55;
        const y = doc.y;
        doc.fontSize(9).fillColor(INK).text(label, M, y, { width: 130, lineBreak: false });
        const filled = total > 0 ? Math.max(2, Math.round((value / Math.max(1, max)) * barW)) : 2;
        doc.save();
        doc.roundedRect(M + 135, y - 1, barW, 11, 2).fill('#E9EEF5');
        if (value > 0) doc.roundedRect(M + 135, y - 1, filled, 11, 2).fill(color);
        doc.restore();
        doc.fontSize(9).font('Helvetica-Bold').fillColor(INK).text(String(value), M + 135 + barW + 8, y, { lineBreak: false });
        doc.font('Helvetica');
        doc.y = y + 15;
      };

      const simpleTable = (headers: string[], widths: number[], rows: ((y: number) => void)[], rowH: number) => {
        const y0 = doc.y;
        doc.save();
        doc.rect(M, y0, CONTENT_W, 18).fill(INK);
        doc.fontSize(8).fillColor('#FFFFFF').font('Helvetica-Bold');
        let x = M + 6;
        headers.forEach((h, i) => { doc.text(h, x, y0 + 5, { width: widths[i] - 8, lineBreak: false }); x += widths[i]; });
        doc.font('Helvetica');
        doc.restore();
        let y = y0 + 18;
        rows.forEach((draw, i) => {
          if (y + rowH > PAGE_H - 70) { doc.addPage(); y = doc.y; doc.save(); doc.rect(M, y, CONTENT_W, 18).fill(INK); doc.fontSize(8).fillColor('#FFFFFF').font('Helvetica-Bold'); let x = M + 6; headers.forEach((h, j) => { doc.text(h, x, y + 5, { width: widths[j] - 8, lineBreak: false }); x += widths[j]; }); doc.font('Helvetica'); doc.restore(); y += 18; }
          if (i % 2 === 0) { doc.save(); doc.rect(M, y, CONTENT_W, rowH).fill('#F8FAFC'); doc.restore(); }
          doc.save();
          doc.rect(M, y, CONTENT_W, rowH).strokeColor(LINE).lineWidth(0.5).stroke();
          doc.restore();
          draw(y);
          y += rowH;
        });
        doc.y = y;
      };

      // ---------- COVER ----------
      doc.rect(0, 0, PAGE_W, 6).fill(ACCENT);
      doc.moveDown(2.2);
      doc.fontSize(26).font('Helvetica-Bold').fillColor(INK).text('VMR', { continued: false });
      doc.fontSize(19).font('Helvetica-Bold').fillColor(INK).text('Vulnerability Management & Remediation');
      doc.font('Helvetica');
      doc.moveDown(0.2);
      doc.fontSize(13).fillColor(ACCENT).text(`Compliance Report - ${input.period}`);
      doc.moveDown(0.6);
      doc.fontSize(9.5).fillColor(MUTED)
        .text(`Generated: ${input.generatedAt}`)
        .text(`Tenant: ${input.tenantId || 'default'}`)
        .text(`Deployment: on-prem, air-gapped`)
        .text(`Report sha256: ${input.reportHash}`);
      doc.moveDown(1);
      doc.fontSize(9).fillColor(MUTED)
        .text('Findings and remediation evidence are stored with SHA-256 hashes. The audit log is hash-chained: h_n = sha256(h_(n-1) || event), making it tamper-evident and append-only. This report reflects the database state at generation time.', { width: CONTENT_W });
      doc.moveDown(0.8);
      kpiGrid([
        ['Total hosts', String(input.totalDevices)],
        ['Total findings', String(input.totalFindings)],
        ['Fixed (verified)', String(input.fixedCount)],
        ['CIS score', String(input.cisScore)],
        ['SLA compliance', `${input.slaCompliance}%`],
        ['Overdue (SLA breached)', String(input.overdue ?? 0), (input.overdue ?? 0) > 0 ? DANGER : GOOD],
        ['MTTR (detect to fix)', `${input.mttrHours ?? 0}h`],
        ['Playbook success', `${input.playbookSuccessRate ?? 0}%`],
        ['Automation rate', `${input.autoRate ?? 0}%`],
        ['Post-fix validation', `${input.validationRate ?? 0}%`],
      ]);
      doc.addPage();

      // ---------- severity breakdown ----------
      const sev = input.severity || { critical: 0, high: 0, medium: 0, low: 0 };
      sectionTitle('Risk severity breakdown', 'Open + triaged findings by risk score band (all findings in scope)');
      const sevMax = Math.max(sev.critical, sev.high, sev.medium, sev.low, 1);
      hBar('Critical (>= 90)', sev.critical, sev.critical, DANGER, sevMax);
      hBar('High (70-89)', sev.high, sev.high, HIGH, sevMax);
      hBar('Medium (40-69)', sev.medium, sev.medium, WARN, sevMax);
      hBar('Low (< 40)', sev.low, sev.low, GOOD, sevMax);
      doc.moveDown(0.4);

      // ---------- status breakdown ----------
      const st = input.statuses || {};
      const stRows = Object.entries(st).sort((a, b) => b[1] - a[1]);
      if (stRows.length) {
        sectionTitle('Status breakdown', 'Lifecycle state of every finding in scope');
        const stMax = Math.max(...stRows.map(([, v]) => v), 1);
        stRows.forEach(([k, v]) => hBar(k.replace(/_/g, ' '), v, v, ACCENT, stMax));
        doc.moveDown(0.4);
      }

      // ---------- KEV exposure ----------
      const kev = input.kev || [];
      ensure(120);
      sectionTitle('KEV exposure', `${kev.length} finding(s) matching CISA Known Exploited Vulnerabilities`);
      if (kev.length) {
        const widths = [110, 150, 55, 185];
        simpleTable(['CVE', 'Host', 'Risk', 'SLA due'], widths,
          kev.slice(0, 12).map((k) => (y: number) => {
            doc.fontSize(8).fillColor(INK).text(k.cve, M + 6, y + 5, { width: widths[0] - 10, lineBreak: false, ellipsis: true });
            doc.text(k.host, M + 6 + widths[0], y + 5, { width: widths[1] - 10, lineBreak: false, ellipsis: true });
            doc.font('Helvetica-Bold').fillColor(severityColor(k.risk)).text(String(k.risk), M + 6 + widths[0] + widths[1], y + 5, { width: widths[2] - 10, lineBreak: false });
            doc.font('Helvetica').fillColor(MUTED).text(k.slaDue, M + 6 + widths[0] + widths[1] + widths[2], y + 5, { width: widths[3] - 10, lineBreak: false, ellipsis: true });
          }), 20);
      } else {
        doc.fontSize(9).fillColor(MUTED).text('No KEV findings in scope.');
      }
      doc.moveDown(0.6);

      // ---------- remediation performance ----------
      ensure(150);
      sectionTitle('Remediation performance', 'Task pipeline health for the reporting period');
      const rem = input.remediation || { pendingApproval: 0, scheduled: 0, dispatched: 0, success: 0, failed: 0, total: 0 };
      kpiGrid([
        ['Tasks total', String(rem.total ?? 0)],
        ['Pending approval', String(rem.pendingApproval ?? 0), (rem.pendingApproval ?? 0) > 0 ? WARN : GOOD],
        ['Scheduled / dispatched', `${rem.scheduled ?? 0} / ${rem.dispatched ?? 0}`],
        ['Succeeded', String(rem.success ?? 0), GOOD],
        ['Failed', String(rem.failed ?? 0), (rem.failed ?? 0) > 0 ? DANGER : GOOD],
        ['MTTR (detect to fix)', `${input.mttrHours ?? 0}h`],
      ]);
      const bd = input.burndown || [];
      if (bd.length) {
        ensure(20 + bd.length * 18);
        doc.fontSize(10).fillColor(INK).font('Helvetica-Bold').text('Weekly burndown (open / closed / avg risk)');
        doc.font('Helvetica');
        doc.moveDown(0.3);
        const widths = [140, 90, 90, 90];
        simpleTable(['Week', 'Open', 'Closed', 'Avg risk'], widths,
          bd.map((b) => (y: number) => {
            doc.fontSize(8.5).fillColor(INK).text(b.week, M + 6, y + 5, { width: widths[0] - 10, lineBreak: false });
            doc.text(String(b.open), M + 6 + widths[0], y + 5, { width: widths[1] - 10, lineBreak: false });
            doc.text(String(b.closed), M + 6 + widths[1], y + 5, { width: widths[2] - 10, lineBreak: false });
            doc.text(String(b.riskAvg), M + 6 + widths[2], y + 5, { width: widths[3] - 10, lineBreak: false });
          }), 18);
      }
      doc.addPage();

      // ---------- top findings ----------
      sectionTitle('Top findings', `Highest-risk findings (showing ${Math.min(input.findings.length, 25)} of ${input.totalFindings})`);
      const widths = [105, 120, 40, 75, 60, 100];
      const rows = input.findings.slice(0, 25).map((f: any) => (y: number) => {
        const cve = f.vulnerability?.cveId || f.cveId || '-';
        const host = f.device?.hostname || f.deviceId || '-';
        const risk = Number(f.riskScore ?? 0);
        doc.fontSize(8).fillColor(INK).text(cve, M + 6, y + 4, { width: widths[0] - 10, lineBreak: false, ellipsis: true });
        doc.text(host, M + 6 + widths[0], y + 4, { width: widths[1] - 10, lineBreak: false, ellipsis: true });
        doc.font('Helvetica-Bold').fillColor(severityColor(risk)).text(String(risk), M + 6 + widths[0] + widths[1], y + 4, { width: widths[2] - 10, lineBreak: false });
        doc.font('Helvetica').fillColor(MUTED).text(String(f.status || '-').replace(/_/g, ' '), M + 6 + widths[0] + widths[1] + widths[2], y + 4, { width: widths[3] - 10, lineBreak: false, ellipsis: true });
        if (f.vulnerability?.kev) { doc.font('Helvetica-Bold').fillColor(DANGER).text('KEV', M + 6 + widths[0] + widths[1] + widths[2] + widths[3], y + 4, { width: widths[4] - 10, lineBreak: false }); doc.font('Helvetica'); }
        doc.fillColor(MUTED).fontSize(7).text(String(f.vulnerability?.description || '').slice(0, 90), M + 6 + widths[0] + widths[1] + widths[2] + widths[3] + widths[4], y + 4, { width: widths[5] - 10, lineBreak: false, ellipsis: true });
      });
      simpleTable(['CVE', 'Host', 'Risk', 'Status', 'KEV', 'Summary'], widths, rows, 24);
      doc.moveDown(0.6);

      // ---------- audit sample ----------
      if (input.auditSample.length) {
        ensure(140);
        sectionTitle('Audit trail sample', `Most recent ${input.auditSample.length} hash-chained events (of the append-only log)`);
        const widths = [80, 120, 160, 145];
        simpleTable(['When', 'Action', 'Target', 'Chain hash'], widths,
          input.auditSample.map((a: any) => (y: number) => {
            doc.fontSize(7.5).fillColor(INK).text(new Date(a.createdAt).toISOString().slice(0, 16).replace('T', ' '), M + 6, y + 5, { width: widths[0] - 10, lineBreak: false });
            doc.text(String(a.action || '').replace(/_/g, ' '), M + 6 + widths[0], y + 5, { width: widths[1] - 10, lineBreak: false, ellipsis: true });
            doc.text(String(a.targetType || '') + ' ' + String(a.targetId || '').slice(-8), M + 6 + widths[1], y + 5, { width: widths[2] - 10, lineBreak: false, ellipsis: true });
            doc.font('Courier').fillColor(MUTED).text(String(a.hashChain || '').slice(0, 14) + '...', M + 6 + widths[2], y + 5, { width: widths[3] - 10, lineBreak: false });
            doc.font('Helvetica');
          }), 18);
      }

      // ---------- attestation ----------
      ensure(90);
      doc.moveDown(0.8);
      doc.save();
      doc.roundedRect(M, doc.y, CONTENT_W, 62, 5).fill(SOFT);
      doc.fontSize(8).fillColor(MUTED).text(
        'Attestation: findings and remediation evidence are stored with SHA-256 hashes; the audit log is hash-chained (h_n = sha256(h_(n-1) || event)) and append-only, making the trail tamper-evident. Remediation commands are Ed25519-signed and agents verify signatures fail-closed. This report reflects the database state at generation time.',
        M + 10, doc.y + 8, { width: CONTENT_W - 20 });
      doc.fontSize(8).fillColor(INK).font('Courier').text(`Report sha256: ${input.reportHash}`, M + 10, doc.y + 42, { width: CONTENT_W - 20, lineBreak: false });
      doc.font('Helvetica');
      doc.restore();

      // ---------- footers on every page (needs total count -> stamp after content) ----------
      const range = doc.bufferedPageRange();
      for (let i = range.start; i < range.start + range.count; i++) {
        doc.switchToPage(i);
        footer(i - range.start + 1, range.count);
      }

      doc.end();
      doc.on('end', () => {
        const buf = Buffer.concat(chunks);
        const hash = crypto.createHash('sha256').update(buf).digest('hex');
        const filename = `vmr-compliance-${input.period}-${new Date().toISOString().slice(0, 10)}.pdf`;
        resolve({ pdfBase64: buf.toString('base64'), hash, filename });
      });
    } catch (e) {
      reject(e);
    }
  });
}

// Back-compat alias
export const generateCompliancePdfStub = generateCompliancePdf;
