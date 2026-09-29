import { describe, it, expect } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app } from "../../main.js";
import { prisma, isDbAvailable } from "../../lib/prisma.js";
import { requireDb } from '../../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
function bearer(role: string) {
  const token = jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}
const op = () => bearer('Operator');
const uid = () => Math.random().toString(36).slice(2, 8);

async function createDevice(hostname: string, online: boolean) {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({
    data: { id: 'dev_del_' + uid(), tenantId: tenant.id, hostname, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'servers' } as any,
  });
  await prisma.agent.create({
    data: {
      deviceId: dev.id, version: '0.1.0', status: online ? 'active' : 'offline',
      lastHeartbeat: online ? new Date() : new Date(Date.now() - 3600_000),
    } as any,
  });
  await prisma.software.create({ data: { deviceId: dev.id, name: 'testpkg', version: '1.0', vendor: 'test' } as any });
  return dev;
}

async function cleanupDevice(deviceId: string) {
  try { await prisma.software.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.finding.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.device.delete({ where: { id: deviceId } }); } catch {}
}

describe("DELETE /devices/:id with agent uninstall", () => {
  it("requires auth + write role (Viewer gets 403, anonymous 401)", async () => {
    const noAuth = await request(app).delete("/api/v1/devices/dev_nope");
    expect([401, 403]).toContain(noAuth.status);
    const viewer = await request(app).delete("/api/v1/devices/dev_nope").set("Authorization", bearer('Viewer'));
    expect(viewer.status).toBe(403);
  });

  it("unknown device -> 404", async () => {
    const r = await request(app).delete("/api/v1/devices/dev_does_not_exist_xyz").set("Authorization", op());
    expect(r.status).toBe(404);
  });

  it("OFFLINE device: deletes immediately with cascade", async () => {
        await requireDb('device-delete');
    const dev = await createDevice('del-offline-' + uid(), false);
    const r = await request(app).delete(`/api/v1/devices/${dev.id}`).set("Authorization", op());
    expect(r.status).toBe(200);
    expect(r.body.status).toBe('deleted');
    expect(await prisma.device.findUnique({ where: { id: dev.id } })).toBeNull();
    expect(await prisma.software.findMany({ where: { deviceId: dev.id } })).toEqual([]);
    expect(await prisma.agent.findMany({ where: { deviceId: dev.id } })).toEqual([]);
    await cleanupDevice(dev.id);
  });

  it("ONLINE device: dispatches signed uninstall_agent (202); an UNPROVEN success does not remove the device", async () => {
        await requireDb('device-delete');
    const dev = await createDevice('del-online-' + uid(), true);
    const r = await request(app).delete(`/api/v1/devices/${dev.id}`).set("Authorization", op());
    expect(r.status).toBe(202);
    expect(r.body.status).toBe('uninstall_pending');
    expect(typeof r.body.taskId).toBe('string');
    // device still present until the agent confirms
    expect(await prisma.device.findUnique({ where: { id: dev.id } })).not.toBeNull();
    // persisted dispatched task the agent picks up on next heartbeat
    const task = await prisma.remediationTask.findUnique({ where: { id: r.body.taskId } });
    expect(task).not.toBeNull();
    expect((task as any).action).toBe('uninstall_agent');
    expect((task as any).status).toBe('dispatched');
    expect(String((task as any).signature)).toMatch(/^ed25519:/);
    // AG-003: an operator-posted "I uninstalled myself" carries no device proof,
    // so the irreversible cascade must NOT run - the device row stays and the
    // refusal is audited. A device-signed result is the only thing that removes
    // it (see modules/remediation/result-attestation.test.ts).
    const res = await request(app).post(`/api/v1/remediations/${r.body.taskId}/result`).set("Authorization", op()).send({
      exitCode: 0, stdout: 'agent self-uninstall on linux', preHash: 'sha256:x', postHash: 'sha256:y', attestationSig: '',
    });
    expect(res.status).toBe(200);
    expect(res.body.uninstallVerified).toBe(false);
    expect(await prisma.device.findUnique({ where: { id: dev.id } })).not.toBeNull();
    expect(await prisma.auditEvent.count({ where: { action: 'remediation.uninstall_not_verified', targetId: r.body.taskId } })).toBe(1);
    // The operator can still force the removal explicitly.
    const f = await request(app).delete(`/api/v1/devices/${dev.id}?force=true`).set("Authorization", op());
    expect(f.status).toBe(200);
    expect(await prisma.device.findUnique({ where: { id: dev.id } })).toBeNull();
    expect(await prisma.software.findMany({ where: { deviceId: dev.id } })).toEqual([]);
    await cleanupDevice(dev.id);
  });

  it("ONLINE device, failed uninstall: device stays for retry/force", async () => {
        await requireDb('device-delete');
    const dev = await createDevice('del-fail-' + uid(), true);
    const r = await request(app).delete(`/api/v1/devices/${dev.id}`).set("Authorization", op());
    expect(r.status).toBe(202);
    const res = await request(app).post(`/api/v1/remediations/${r.body.taskId}/result`).set("Authorization", op()).send({
      exitCode: 1, stdout: 'systemctl not found', preHash: 'sha256:x', postHash: 'sha256:y', attestationSig: '',
    });
    expect(res.status).toBe(200);
    expect(await prisma.device.findUnique({ where: { id: dev.id } })).not.toBeNull();
    // operator can then force-delete
    const f = await request(app).delete(`/api/v1/devices/${dev.id}?force=true`).set("Authorization", op());
    expect(f.status).toBe(200);
    expect(f.body.status).toBe('deleted');
    expect(f.body.forced).toBe(true);
    expect(await prisma.device.findUnique({ where: { id: dev.id } })).toBeNull();
    await cleanupDevice(dev.id);
  });

  it("heartbeat advertises serverPublicKey so keyless agents self-heal", async () => {
        await requireDb('device-delete');
    const dev = await createDevice('hb-pub-' + uid(), true);
    const r = await request(app).post(`/api/v1/agents/${dev.id}/heartbeat`).set("Authorization", op()).send({ status: "online" });
    expect(r.status).toBe(200);
    expect(typeof r.body.serverPublicKey).toBe('string');
    expect((r.body.serverPublicKey as string).length).toBeGreaterThan(20);
    await cleanupDevice(dev.id);
  });

  it("run_scan commands are canonical signed envelopes and are not re-delivered", async () => {
        await requireDb('device-delete');
    const dev = await createDevice('scan-sig-' + uid(), true);
    const trig = await request(app).post("/api/v1/scans/trigger").set("Authorization", op()).send({ deviceId: dev.id });
    expect(trig.status).toBe(201);
    const scanId = trig.body.scans[0].id;
    // AG-001: the command is a full CommandEnvelopeV1 (taskId, not the legacy
    // `id` alias) signed over the canonical bytes, so the agent verifies the
    // WHOLE command instead of a short mutable hash.
    const { verifyCommandEnvelope } = await import("../../lib/command-envelope.js");
    const { serverPublicKeyB64 } = await import("../../lib/pki.js");
    const hb = await request(app).post(`/api/v1/agents/${dev.id}/heartbeat`).set("Authorization", op()).send({ status: "online" });
    const cmd = (hb.body.commands || []).find((c: any) => c.taskId === scanId);
    expect(cmd).toBeTruthy();
    expect(cmd).toMatchObject({ version: 1, action: "run_scan", deviceId: dev.id, dryRun: false });
    expect(String(cmd.signature).startsWith("ed25519:")).toBe(true);
    // the old hardcoded 'ed25519:scan' placeholder failed exactly this check
    expect(verifyCommandEnvelope(cmd, serverPublicKeyB64())).toBe(true);
    const mutated = structuredClone(cmd);
    mutated.params = { full: !mutated.params.full };
    expect(verifyCommandEnvelope(mutated, serverPublicKeyB64())).toBe(false);
    // second heartbeat: scan is 'running' now -> must NOT be re-delivered
    const hb2 = await request(app).post(`/api/v1/agents/${dev.id}/heartbeat`).set("Authorization", op()).send({ status: "online" });
    expect((hb2.body.commands || []).find((c: any) => c.taskId === scanId)).toBeUndefined();
    await cleanupDevice(dev.id);
  });

  it("agent KEV flag propagates: trivy kev:true creates KEV vuln + higher-risk finding than non-KEV twin", async () => {
        await requireDb('device-delete');
    const dev = await createDevice('kev-prop-' + uid(), true);
    const tag = uid().toUpperCase().slice(0, 5);
    const cveK = 'CVE-2099-K' + tag, cveN = 'CVE-2099-N' + tag;
    const mk = (cve: string, kev: boolean) => ({ cve, pkg: 'openssl', installed: '3.0.2', fixed: '3.0.14', cvss: 9.8, severity: 'CRITICAL', title: 'test', kev });
    const r = await request(app).post(`/api/v1/agents/${dev.id}/inventory`).set("Authorization", op()).send({
      os: 'Linux', osVersion: '22.04', arch: 'x64',
      collectors: { trivy: [mk(cveK, true), mk(cveN, false)] },
    });
    expect(r.status).toBe(200);
    const vK = await prisma.vulnerability.findUnique({ where: { cveId: cveK } });
    const vN = await prisma.vulnerability.findUnique({ where: { cveId: cveN } });
    expect(vK && (vK as any).kev).toBe(true);
    expect(vN && (vN as any).kev).toBe(false);
    const fK = await prisma.finding.findFirst({ where: { deviceId: dev.id, vulnerabilityId: (vK as any).id } });
    const fN = await prisma.finding.findFirst({ where: { deviceId: dev.id, vulnerabilityId: (vN as any).id } });
    expect(fK && fN).toBeTruthy();
    expect((fK as any).riskScore).toBeGreaterThan((fN as any).riskScore); // KEV boost, same cvss
    await cleanupDevice(dev.id);
    await prisma.vulnerability.deleteMany({ where: { cveId: { in: [cveK, cveN] } } }).catch(() => {});
  });

  it("trivy full description is stored whole (not title-sliced) and upgrades shorter text", async () => {
        await requireDb('device-delete');
    const dev = await createDevice('desc-' + uid(), true);
    const cve = 'CVE-2099-D' + uid().toUpperCase().slice(0, 5);
    const longDesc = 'Full NVD-style description. ' + 'Lorem ipsum dolor sit amet, consectetur adipiscing elit. '.repeat(20); // ~1100 chars
    expect(longDesc.length).toBeGreaterThan(500);
    // 1. create with title only -> title stored
    await request(app).post(`/api/v1/agents/${dev.id}/inventory`).set("Authorization", op()).send({
      os: 'Linux', osVersion: '22.04', arch: 'x64',
      collectors: { trivy: [{ cve, pkg: 'openssl', installed: '3.0.2', fixed: '3.0.14', cvss: 7.5, title: 'Short one-line title' }] },
    });
    let vuln: any = await prisma.vulnerability.findUnique({ where: { cveId: cve } });
    expect(vuln?.description).toBe('Short one-line title');
    // 2. rescan with full description -> upgraded to the whole text
    await request(app).post(`/api/v1/agents/${dev.id}/inventory`).set("Authorization", op()).send({
      os: 'Linux', osVersion: '22.04', arch: 'x64',
      collectors: { trivy: [{ cve, pkg: 'openssl', installed: '3.0.2', fixed: '3.0.14', cvss: 7.5, title: 'Short one-line title', description: longDesc }] },
    });
    vuln = await prisma.vulnerability.findUnique({ where: { cveId: cve } });
    expect(vuln?.description).toBe(longDesc.slice(0, 2000));
    // 3. title-only push must NOT downgrade the fuller text
    await request(app).post(`/api/v1/agents/${dev.id}/inventory`).set("Authorization", op()).send({
      os: 'Linux', osVersion: '22.04', arch: 'x64',
      collectors: { trivy: [{ cve, pkg: 'openssl', installed: '3.0.2', fixed: '3.0.14', cvss: 7.5, title: 'Short one-line title' }] },
    });
    vuln = await prisma.vulnerability.findUnique({ where: { cveId: cve } });
    expect(vuln?.description).toBe(longDesc.slice(0, 2000));
    await cleanupDevice(dev.id);
    await prisma.vulnerability.deleteMany({ where: { cveId: cve } }).catch(() => {});
  });

  it("install.sh is hardened: atomic tmp download, retries, size guard, stale-dir fix", async () => {
    const r = await request(app).get("/api/v1/agent/install.sh?token=T");
    expect(r.status).toBe(200);
    expect(r.text).toContain("vmr-agent.tmp");
    expect(r.text).toContain("CURL_RETRY"); // old-curl compat: --retry-all-errors only when supported
    expect(r.text).toContain("retry-all-errors");
    expect(r.text).toContain("-lt 2000000");
    expect(r.text).toContain('rm -rf "$DATA_DIR/vmr-agent"');
    expect(r.text).toContain("Failed writing body");
    expect(r.text).toContain("serverPubKey"); // reinstall must preserve the key (else signed commands fail-closed)
  });
});
