import { describe, it, expect, beforeAll } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app } from "../../main.js";
import { findings as memFindings } from "../vuln/routes.js";

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
function bearer(role: string) {
  return `Bearer ${jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' }, JWT_SECRET, { expiresIn: '1h' })}`;
}

describe("Task 8 — report real MTTR/trends/compliance (F11 §22)", () => {
  it("summary MTTR is mean of verified findings, not hardcoded 18", async () => {
    const s = await request(app).get("/api/v1/reports/summary").set("Authorization", bearer("Analyst"));
    expect(s.status).toBe(200);
    expect(typeof s.body.remediation?.mttrHours).toBe("number");
    // Current buggy impl returns 18 whenever findings exist. Real impl returns 0 when no verified_fixed or computed mean.
    // This test will FAIL with buggy code (18) and PASS after fix (0 or real mean !=18 unless coincidental)
    expect(s.body.remediation.mttrHours).not.toBe(18);
  });

  it("summary computes real MTTR as avg(verifiedAt - discoveredAt) for verified_fixed", async () => {
    // Create two verified_fixed findings with known intervals: 24h and 72h => avg 48h
    const now = Date.now();
    const f1: any = {
      id: 'f_mttr_1_' + Math.random().toString(36).slice(2,6),
      tenantId: 't_default',
      deviceId: 'dev_001',
      vulnerabilityId: 'v_001',
      vulnerability: { cveId: 'CVE-2024-38193', cvss: 9.8, kev: true, description: 'test' },
      status: 'verified_fixed',
      riskScore: 95,
      firstSeen: new Date(now - 24*3600000).toISOString(),
      lastSeen: new Date(now).toISOString(),
      slaDue: new Date(now + 86400000).toISOString(),
      evidenceJson: {},
    };
    const f2: any = {
      id: 'f_mttr_2_' + Math.random().toString(36).slice(2,6),
      tenantId: 't_default',
      deviceId: 'dev_001',
      vulnerabilityId: 'v_001',
      vulnerability: { cveId: 'CVE-2024-38193', cvss: 9.8, kev: true, description: 'test' },
      status: 'verified_fixed',
      riskScore: 90,
      firstSeen: new Date(now - 72*3600000).toISOString(),
      lastSeen: new Date(now).toISOString(),
      slaDue: new Date(now + 86400000).toISOString(),
      evidenceJson: {},
    };
    // Inject into fallback memory
    const origLen = memFindings.length;
    memFindings.push(f1, f2);
    try {
      const s = await request(app).get("/api/v1/reports/summary").set("Authorization", bearer("Analyst"));
      expect(s.status).toBe(200);
      const mttr = s.body.remediation.mttrHours;
      expect(typeof mttr).toBe("number");
      // Expected avg = (24+72)/2 =48
      // Allow small delta for timing and rounding
      expect(Math.abs(mttr - 48)).toBeLessThan(2);
      expect(mttr).not.toBe(18);
    } finally {
      // cleanup
      memFindings.splice(origLen, 2);
    }
  });

  it("trends returns real burndown [{week, open, closed, riskAvg}] for 4 weeks", async () => {
    const r = await request(app).get("/api/v1/reports/trends").set("Authorization", bearer("Analyst"));
    expect(r.status).toBe(200);
    // New real impl returns burndown array
    const burndown = r.body.burndown || r.body.weeks?.length ? r.body : null;
    // Expect burndown array of 4 entries
    const bd = r.body.burndown;
    expect(Array.isArray(bd)).toBe(true);
    expect(bd.length).toBe(4);
    for (const w of bd) {
      expect(w).toHaveProperty('week');
      expect(w).toHaveProperty('open');
      expect(w).toHaveProperty('closed');
      expect(w).toHaveProperty('riskAvg');
      expect(typeof w.open).toBe('number');
      expect(typeof w.closed).toBe('number');
      expect(typeof w.riskAvg).toBe('number');
    }
  });

  it("compliance and summary expose 10 KPI §10: conformité, critiques, taux auto, succès playbooks, MTTR, non conformes, répartition OS/criticité, réapparition, détection→correction, validation", async () => {
    const s = await request(app).get("/api/v1/reports/summary").set("Authorization", bearer("Analyst"));
    expect(s.status).toBe(200);
    const body = s.body;
    // conformité %
    expect(typeof body.compliance?.slaCompliance).toBe("number");
    expect(typeof body.compliance?.cisScore).toBe("number");
    // critiques ouvertes/corrigées
    expect(typeof body.findings?.critical).toBe("number");
    // taux auto
    expect(body.remediation).toHaveProperty('autoRate');
    // succès playbooks
    expect(body.remediation).toHaveProperty('playbookSuccessRate');
    // MTTR
    expect(body.remediation).toHaveProperty('mttrHours');
    // non conformes
    expect(body.compliance).toHaveProperty('nonConformes');
    // répartition OS/criticité
    expect(body).toHaveProperty('distribution');
    expect(body.distribution).toHaveProperty('os');
    expect(body.distribution).toHaveProperty('criticality');
    // réapparition
    expect(body.findings).toHaveProperty('reappeared');
    // temps détection→correction (same as MTTR but separate)
    expect(body.remediation).toHaveProperty('detectionToCorrectionHours');
    // taux validation post
    expect(body.remediation).toHaveProperty('validationRate');
  });
});
