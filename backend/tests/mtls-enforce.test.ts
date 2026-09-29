/**
 * Task 5 (mTLS rollout) — per-tenant + global enforce with legacy exemption.
 *
 * Contract under test (plan Task 5, implementer brief):
 *  - MTLS_ENFORCE_TENANTS allowlist: a device whose tenant is listed MUST
 *    present a verified client cert (authMethod cert). Fingerprint-only or
 *    device-path JWT-fallback auth on those tenants -> 401 (same denial class
 *    as revocation: known device, bad credential).
 *  - MTLS_ENFORCE=true: same 401 semantics, all tenants.
 *  - Legacy exemption: agent build family <10240 (numeric agentBinaryFile
 *    routing — never string-compared UBR) keeps fingerprint fallback EVEN
 *    under enforce, unless the tenant is ALSO in MTLS_ENFORCE_STRICT_TENANTS.
 *  - Human JWT operator paths are NEVER affected (console reads/writes with a
 *    write-role JWT pass as today, even under global enforce).
 *  - Rollback: unsetting the flags + restart restores today's behavior
 *    (proven mid-suite: toggle env off -> fingerprint accepted again).
 *  - Default-off: with no env set, every verdict is byte-identical to today.
 *
 * Isolation: isolated test.db copy (globalSetup), never dev.db. Env is
 * hermetic per case (saved ambient restored in afterEach; no reliance on
 * ambient MTLS_*). Audit rows are append-only (never deleted); device+tenant
 * rows are removed in cleanup. fileParallelism:false is untouched.
 */
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import { app, deviceIdentityCheck } from "../src/main.js";
import { prisma } from "../src/lib/prisma.js";
import { requireDb } from "./require-db.js";
import { parseJsonField } from "../src/lib/db.js";
import {
  mtlsEnforceTenants,
  mtlsEnforceStrictTenants,
  isMtlsEnforceGlobal,
  isMtlsEnforcedForTenant,
  isLegacyExemptDevice,
  mtlsEnforceDeniesDevice,
} from "../src/lib/mtls.js";

const JWT_SECRET = process.env.JWT_SECRET || "dev_only_change_me_32_chars_min";
const SAVED_ENFORCE = process.env.MTLS_ENFORCE;
const SAVED_TENANTS = process.env.MTLS_ENFORCE_TENANTS;
const SAVED_STRICT = process.env.MTLS_ENFORCE_STRICT_TENANTS;
const uid = () => Math.random().toString(36).slice(2, 8);
// Per-device enrolled pins (64 lowercase hex, EST-issuance shape). Unique per
// device: Device.certFingerprint is @unique, so sharing one constant across
// devices P2002s the second create.
const randFp = () =>
  Array.from({ length: 32 }, () => Math.floor(Math.random() * 256).toString(16).padStart(2, "0")).join("");
const toColon = (fp: string) => fp.toUpperCase().replace(/(..)(?=.)/g, "$1:");
const ENFORCE_401 = { status: 401, error: "mTLS client certificate required" };

const MODERN = { os: "Windows", osVersion: "Microsoft Windows [Version 10.0.19045]", osBuild: "19045", arch: "x64" };
// Win7 family via a UBR-dotted build: numeric routing must read the FAMILY
// "7601" (never string-compare the whole "7601.24560" token).
const LEGACY = { os: "Windows", osVersion: "Microsoft Windows [Version 6.1.7601]", osBuild: "7601.24560", arch: "x64" };

function op(role = "Operator") {
  return `Bearer ${jwt.sign({ sub: "enf-op", email: "enf-op@test.local", role, tenantId: "t_default" , ver: 1 }, JWT_SECRET, { expiresIn: "1h" })}`;
}

// S3: the device-path JWT fallback is tenant-bound — a JWT only passes the
// gate for devices of its OWN tenant. Tests below use fresh non-default
// tenants, so they mint matching-tenant JWTs (the legacy t_default claim
// correctly 404s on foreign devices).
function opFor(role: string, tenantId: string) {
  return `Bearer ${jwt.sign({ sub: "enf-op", email: "enf-op@test.local", role, tenantId , ver: 1 }, JWT_SECRET, { expiresIn: "1h" })}`;
}

/** Fake express req carrying a (possibly verified) TLS peer cert. No egress. */
function fakeReq(opts: { fpHeader?: string; jwt?: string; cert?: any; authorized?: boolean } = {}) {
  const headers: Record<string, string> = {};
  if (opts.fpHeader !== undefined) headers["x-vmr-cert-fingerprint"] = opts.fpHeader;
  if (opts.jwt !== undefined) headers["authorization"] = opts.jwt;
  return {
    headers,
    socket: {
      authorized: opts.authorized === true,
      getPeerCertificate: () => (opts.cert === undefined ? {} : opts.cert),
    },
  } as any;
}

async function makeTenant(tag: string) {
  return await prisma.tenant.create({ data: { name: `mtls-enf-${tag}-${uid()}` } });
}

async function createDevice(
  hostname: string,
  opts: { tenantId: string; fp?: string | null; host?: Record<string, string> } = {} as any,
) {
  const host = opts.host ?? MODERN;
  const fp = opts.fp === undefined ? randFp() : opts.fp;
  const dev: any = await prisma.device.create({
    data: {
      id: "dev_enf_" + uid(),
      tenantId: opts.tenantId,
      hostname,
      os: host.os,
      osVersion: host.osVersion,
      arch: host.arch,
      osBuild: host.osBuild,
      criticality: 2,
      group: "lab",
      certFingerprint: fp,
    } as any,
  });
  await prisma.agent.create({ data: { deviceId: dev.id, version: "0.1.0", status: "active", lastHeartbeat: new Date() } as any });
  return dev;
}

async function cleanupDevice(deviceId: string) {
  try { await prisma.agent.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.device.delete({ where: { id: deviceId } }); } catch {}
  // Audit rows are append-only: valid chain links, never deleted.
}

async function latestGateAudit(deviceId: string) {
  const row: any = await prisma.auditEvent.findFirst({
    where: { action: "device.authenticated", targetId: deviceId },
    orderBy: [{ createdAt: "desc" }, { id: "desc" }],
  });
  return row ? parseJsonField(row.afterJson) : null;
}

beforeEach(() => {
  delete process.env.MTLS_ENFORCE;
  delete process.env.MTLS_ENFORCE_TENANTS;
  delete process.env.MTLS_ENFORCE_STRICT_TENANTS;
});

afterEach(() => {
  if (SAVED_ENFORCE === undefined) delete process.env.MTLS_ENFORCE;
  else process.env.MTLS_ENFORCE = SAVED_ENFORCE;
  if (SAVED_TENANTS === undefined) delete process.env.MTLS_ENFORCE_TENANTS;
  else process.env.MTLS_ENFORCE_TENANTS = SAVED_TENANTS;
  if (SAVED_STRICT === undefined) delete process.env.MTLS_ENFORCE_STRICT_TENANTS;
  else process.env.MTLS_ENFORCE_STRICT_TENANTS = SAVED_STRICT;
});

describe("enforce flag parsing (default-off, hermetic)", () => {
  it("flags unset: everything reports off/empty (today's behavior)", async () => {
    expect(mtlsEnforceTenants()).toEqual([]);
    expect(mtlsEnforceStrictTenants()).toEqual([]);
    expect(isMtlsEnforceGlobal()).toBe(false);
    expect(isMtlsEnforcedForTenant("any-tenant")).toBe(false);
    expect(isMtlsEnforcedForTenant(undefined)).toBe(false);
  });

  it("allowlist parsing trims entries and drops blanks", async () => {
    process.env.MTLS_ENFORCE_TENANTS = "  t_a ,, t_b ,";
    expect(mtlsEnforceTenants()).toEqual(["t_a", "t_b"]);
    expect(isMtlsEnforcedForTenant("t_a")).toBe(true);
    expect(isMtlsEnforcedForTenant("t_b")).toBe(true);
    expect(isMtlsEnforcedForTenant("t_c")).toBe(false);
    process.env.MTLS_ENFORCE_STRICT_TENANTS = " s1 , ,s2 ";
    expect(mtlsEnforceStrictTenants()).toEqual(["s1", "s2"]);
  });

  it("global flag truthiness: true/TRUE/1 on; false/blank/unset off", async () => {
    expect(isMtlsEnforceGlobal()).toBe(false);
    for (const on of ["true", "TRUE", " True ", "1"]) {
      process.env.MTLS_ENFORCE = on;
      expect(isMtlsEnforceGlobal()).toBe(true);
    }
    for (const off of ["false", "FALSE", "0", "", "   ", "yes"]) {
      process.env.MTLS_ENFORCE = off;
      expect(isMtlsEnforceGlobal()).toBe(false);
    }
    delete process.env.MTLS_ENFORCE;
    expect(isMtlsEnforceGlobal()).toBe(false);
  });

  it("global enforce covers every tenant id, even unknown ones", async () => {
    process.env.MTLS_ENFORCE = "true";
    expect(isMtlsEnforcedForTenant("t_anything")).toBe(true);
    expect(isMtlsEnforcedForTenant("")).toBe(true);
  });

  it("legacy predicate is numeric-family routed (UBR-dotted Win7 build counts)", async () => {
    // 7601.24560 must route legacy via the numeric FAMILY, never by
    // string-comparing the whole UBR token (round-5 bricking incident).
    expect(isLegacyExemptDevice({ ...LEGACY }, "t_plain")).toBe(true);
    expect(isLegacyExemptDevice({ ...MODERN }, "t_plain")).toBe(false);
    expect(isLegacyExemptDevice({ os: "Linux", osVersion: "22.04", arch: "x64" }, "t_plain")).toBe(false);
    // Strict-listed tenants get NO exemptions, even for legacy families.
    expect(isLegacyExemptDevice({ ...LEGACY }, "t_plain")).toBe(true);
    process.env.MTLS_ENFORCE_STRICT_TENANTS = "t_plain";
    expect(isLegacyExemptDevice({ ...LEGACY }, "t_plain")).toBe(false);
    expect(isLegacyExemptDevice({ ...MODERN }, "t_plain")).toBe(false);
  });

  it("gate predicate: cert never denied; fp/jwt denied only when enforced and not exempt", async () => {
    expect(mtlsEnforceDeniesDevice({ ...MODERN }, "t_plain", "cert")).toBe(false);
    expect(mtlsEnforceDeniesDevice({ ...MODERN }, "t_plain", "fingerprint")).toBe(false);
    expect(mtlsEnforceDeniesDevice({ ...MODERN }, "t_plain", "jwt")).toBe(false);
    process.env.MTLS_ENFORCE_TENANTS = "t_plain";
    expect(mtlsEnforceDeniesDevice({ ...MODERN }, "t_plain", "cert")).toBe(false);
    expect(mtlsEnforceDeniesDevice({ ...MODERN }, "t_plain", "fingerprint")).toBe(true);
    expect(mtlsEnforceDeniesDevice({ ...MODERN }, "t_plain", "jwt")).toBe(true);
    expect(mtlsEnforceDeniesDevice({ ...MODERN }, "t_other", "fingerprint")).toBe(false);
    // Legacy keeps fingerprint fallback under enforce...
    expect(mtlsEnforceDeniesDevice({ ...LEGACY }, "t_plain", "fingerprint")).toBe(false);
    // ...unless the tenant is also strict.
    process.env.MTLS_ENFORCE_STRICT_TENANTS = "t_plain";
    expect(mtlsEnforceDeniesDevice({ ...LEGACY }, "t_plain", "fingerprint")).toBe(true);
    expect(mtlsEnforceDeniesDevice({ ...LEGACY }, "t_plain", "cert")).toBe(false);
  });
});

describe("device gate under enforce (isolated test.db)", () => {
  it("default-off is byte-identical: fp ok + mismatch 401 shape + jwt ok", async () => {
    await requireDb("mTLS enforce device gate");
    const tenant = await makeTenant("off");
    const dev = await createDevice("enf-off-" + uid(), { tenantId: tenant.id });
    const fp: string = dev.certFingerprint;
    try {
      const fpOk: any = fakeReq({ fpHeader: fp });
      expect(await deviceIdentityCheck(fpOk, dev.id)).toBe("ok");
      expect(fpOk.authMethod).toBe("fingerprint");
      expect(await latestGateAudit(dev.id)).toMatchObject({ authMethod: "fingerprint" });
      const jwtOk: any = fakeReq({ jwt: opFor("Operator", tenant.id) });
      expect(await deviceIdentityCheck(jwtOk, dev.id)).toBe("ok");
      expect(jwtOk.authMethod).toBe("jwt");
      expect(await deviceIdentityCheck(fakeReq({ fpHeader: "00".repeat(32) }), dev.id))
        .toEqual({ status: 401, error: "Invalid or missing client cert fingerprint" });
    } finally {
      await cleanupDevice(dev.id);
      try { await prisma.tenant.delete({ where: { id: tenant.id } }); } catch {}
    }
  }, 30000);

  it("enforced tenant: fingerprint-only -> 401 (revocation denial class), verified cert -> ok", async () => {
    await requireDb("mTLS enforce device gate");
    const tenant = await makeTenant("canary");
    process.env.MTLS_ENFORCE_TENANTS = tenant.id;
    const dev = await createDevice("enf-canary-" + uid(), { tenantId: tenant.id });
    const fp: string = dev.certFingerprint;
    const colon = toColon(fp);
    try {
      // Fingerprint-only is rejected like a bad credential on a known device.
      expect(await deviceIdentityCheck(fakeReq({ fpHeader: fp }), dev.id)).toEqual(ENFORCE_401);
      // Same over HTTP: heartbeat with the header pin answers 401, not 200.
      const r = await request(app).post(`/api/v1/agents/${dev.id}/heartbeat`)
        .set("X-VMR-Cert-Fingerprint", fp).send({ status: "online" });
      expect(r.status).toBe(401);
      // Denied presentations leave no success audit row behind.
      expect(await latestGateAudit(dev.id)).toBeNull();
      // A verified client cert matching the enrolled pin still authenticates.
      const cert: any = fakeReq({ cert: { fingerprint256: colon, serialNumber: "ENF-CLEAN-01" }, authorized: true });
      expect(await deviceIdentityCheck(cert, dev.id)).toBe("ok");
      expect(cert.authMethod).toBe("cert");
      expect(await latestGateAudit(dev.id)).toMatchObject({ authMethod: "cert" });
    } finally {
      await cleanupDevice(dev.id);
      try { await prisma.tenant.delete({ where: { id: tenant.id } }); } catch {}
    }
  }, 30000);

  it("non-listed tenant is unchanged while another tenant is enforced", async () => {
    await requireDb("mTLS enforce device gate");
    const enforced = await makeTenant("listed");
    const plain = await makeTenant("plain");
    process.env.MTLS_ENFORCE_TENANTS = enforced.id;
    const dev = await createDevice("enf-plain-" + uid(), { tenantId: plain.id });
    const fp: string = dev.certFingerprint;
    try {
      const fpOk: any = fakeReq({ fpHeader: fp });
      expect(await deviceIdentityCheck(fpOk, dev.id)).toBe("ok");
      expect(fpOk.authMethod).toBe("fingerprint");
      const r = await request(app).post(`/api/v1/agents/${dev.id}/heartbeat`)
        .set("X-VMR-Cert-Fingerprint", fp).send({ status: "online" });
      expect(r.status).toBe(200);
      expect(await latestGateAudit(dev.id)).toMatchObject({ authMethod: "fingerprint" });
    } finally {
      await cleanupDevice(dev.id);
      try { await prisma.tenant.delete({ where: { id: enforced.id } }); } catch {}
      try { await prisma.tenant.delete({ where: { id: plain.id } }); } catch {}
    }
  }, 30000);

  it("global MTLS_ENFORCE=true rejects fingerprint on any tenant, accepts cert", async () => {
    await requireDb("mTLS enforce device gate");
    const tenant = await makeTenant("global");
    process.env.MTLS_ENFORCE = "true";
    const dev = await createDevice("enf-global-" + uid(), { tenantId: tenant.id });
    const fp: string = dev.certFingerprint;
    try {
      expect(await deviceIdentityCheck(fakeReq({ fpHeader: fp }), dev.id)).toEqual(ENFORCE_401);
      const cert: any = fakeReq({ cert: { fingerprint256: toColon(fp), serialNumber: "ENF-GLOBAL-01" }, authorized: true });
      expect(await deviceIdentityCheck(cert, dev.id)).toBe("ok");
      expect(cert.authMethod).toBe("cert");
    } finally {
      await cleanupDevice(dev.id);
      try { await prisma.tenant.delete({ where: { id: tenant.id } }); } catch {}
    }
  }, 30000);

  it("legacy family keeps fingerprint fallback under enforce; strict list removes it", async () => {
    await requireDb("mTLS enforce device gate");
    const tenant = await makeTenant("legacy");
    process.env.MTLS_ENFORCE_TENANTS = tenant.id;
    let legacy: any = null;
    let modern: any = null;
    try {
      legacy = await createDevice("enf-legacy-" + uid(), { tenantId: tenant.id, host: LEGACY });
      modern = await createDevice("enf-modern-" + uid(), { tenantId: tenant.id, host: MODERN });
      const legacyFp: string = legacy.certFingerprint;
      const modernFp: string = modern.certFingerprint;
      // Win7-family (UBR-dotted 7601.24560) fingerprint still passes.
      const fpOk: any = fakeReq({ fpHeader: legacyFp });
      expect(await deviceIdentityCheck(fpOk, legacy.id)).toBe("ok");
      expect(fpOk.authMethod).toBe("fingerprint");
      // Modern family on the same tenant is denied.
      expect(await deviceIdentityCheck(fakeReq({ fpHeader: modernFp }), modern.id)).toEqual(ENFORCE_401);
      // Strict override: the SAME legacy device loses the exemption.
      process.env.MTLS_ENFORCE_STRICT_TENANTS = tenant.id;
      expect(await deviceIdentityCheck(fakeReq({ fpHeader: legacyFp }), legacy.id)).toEqual(ENFORCE_401);
      // ...but its verified cert still authenticates.
      const cert: any = fakeReq({ cert: { fingerprint256: toColon(legacyFp), serialNumber: "ENF-STRICT-01" }, authorized: true });
      expect(await deviceIdentityCheck(cert, legacy.id)).toBe("ok");
      expect(cert.authMethod).toBe("cert");
    } finally {
      if (legacy) await cleanupDevice(legacy.id);
      if (modern) await cleanupDevice(modern.id);
      try { await prisma.tenant.delete({ where: { id: tenant.id } }); } catch {}
    }
  }, 30000);

  it("device-path JWT fallback is denied under enforce (device credential, not operator path)", async () => {
    await requireDb("mTLS enforce device gate");
    const tenant = await makeTenant("jwtdev");
    process.env.MTLS_ENFORCE_TENANTS = tenant.id;
    // Dashboard-created device (null pin): JWT is its only device-path credential.
    const dev = await createDevice("enf-jwtdev-" + uid(), { tenantId: tenant.id, fp: null });
    try {
      expect(await deviceIdentityCheck(fakeReq({ jwt: opFor("Operator", tenant.id) }), dev.id)).toEqual(ENFORCE_401);
      const r = await request(app).post(`/api/v1/agents/${dev.id}/heartbeat`)
        .set("Authorization", opFor("Operator", tenant.id)).send({ status: "online" });
      expect(r.status).toBe(401);
      expect(await latestGateAudit(dev.id)).toBeNull();
    } finally {
      await cleanupDevice(dev.id);
      try { await prisma.tenant.delete({ where: { id: tenant.id } }); } catch {}
    }
  }, 30000);

  it("human JWT operator paths are NEVER affected by enforce (even global)", async () => {
    await requireDb("mTLS enforce device gate");
    process.env.MTLS_ENFORCE = "true";
    const tenant = await makeTenant("human");
    const dev = await createDevice("enf-human-" + uid(), { tenantId: tenant.id });
    try {
      // Console read with an operator JWT passes as today.
      const list = await request(app).get("/api/v1/devices").set("Authorization", op());
      expect(list.status).toBe(200);
      // And per-tenant allowlists do not touch it either.
      process.env.MTLS_ENFORCE_TENANTS = tenant.id;
      const list2 = await request(app).get("/api/v1/devices").set("Authorization", op());
      expect(list2.status).toBe(200);
    } finally {
      await cleanupDevice(dev.id);
      try { await prisma.tenant.delete({ where: { id: tenant.id } }); } catch {}
    }
  }, 30000);

  it("rollback: unsetting the flags restores fingerprint acceptance mid-suite", async () => {
    await requireDb("mTLS enforce device gate");
    const tenant = await makeTenant("rollback");
    const dev = await createDevice("enf-rollback-" + uid(), { tenantId: tenant.id });
    const fp: string = dev.certFingerprint;
    try {
      // Enforce on (allowlist, then global): fingerprint denied.
      process.env.MTLS_ENFORCE_TENANTS = tenant.id;
      expect(await deviceIdentityCheck(fakeReq({ fpHeader: fp }), dev.id)).toEqual(ENFORCE_401);
      delete process.env.MTLS_ENFORCE_TENANTS;
      process.env.MTLS_ENFORCE = "true";
      expect(await deviceIdentityCheck(fakeReq({ fpHeader: fp }), dev.id)).toEqual(ENFORCE_401);
      // Rollback = unset + (restart); the same device authenticates again.
      delete process.env.MTLS_ENFORCE;
      delete process.env.MTLS_ENFORCE_TENANTS;
      delete process.env.MTLS_ENFORCE_STRICT_TENANTS;
      const fpOk: any = fakeReq({ fpHeader: fp });
      expect(await deviceIdentityCheck(fpOk, dev.id)).toBe("ok");
      expect(fpOk.authMethod).toBe("fingerprint");
      const r = await request(app).post(`/api/v1/agents/${dev.id}/heartbeat`)
        .set("X-VMR-Cert-Fingerprint", fp).send({ status: "online" });
      expect(r.status).toBe(200);
    } finally {
      await cleanupDevice(dev.id);
      try { await prisma.tenant.delete({ where: { id: tenant.id } }); } catch {}
    }
  }, 30000);
});
