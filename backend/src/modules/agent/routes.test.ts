import { describe, it, expect, afterEach, beforeAll, afterAll, beforeEach } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { app } from "../../main.js";
import { msuDir as storeMsuDir, msuCatalogPath } from "../../lib/msu-store.js";
import { AGENT_MIRROR_TEST_ROOT_ENV, postureDir } from "../../lib/agent-mirror.js";

// Every mirror fixture in this file lands in a PER-RUN MIRROR, never in the
// operator's agent/dist. The posture block used to write posture-meta.json into
// the real mirror; it now stages through the one seam (lib/agent-mirror.ts), and
// the mirror tools are fixtures rather than something the developer has to have
// staged for the assertions to run at all.
let mirrorRoot = "";
const previousSeam = process.env[AGENT_MIRROR_TEST_ROOT_ENV];
beforeAll(() => {
  mirrorRoot = fs.mkdtempSync(path.join(os.tmpdir(), "vmr-routes-mirror-"));
  process.env[AGENT_MIRROR_TEST_ROOT_ENV] = mirrorRoot;
});
afterAll(() => {
  if (previousSeam === undefined) delete process.env[AGENT_MIRROR_TEST_ROOT_ENV];
  else process.env[AGENT_MIRROR_TEST_ROOT_ENV] = previousSeam;
  try { fs.rmSync(mirrorRoot, { recursive: true, force: true }); } catch { /* temp will do */ }
});

const JWT_SECRET = process.env.JWT_SECRET || "dev_only_change_me_32_chars_min";
// H5: discovery manifests require device-or-JWT (no longer anonymous).
function authed(role = "Operator") {
  const token = jwt.sign({ sub: "test-routes", email: "routes@test.local", role, tenantId: "t_default" , ver: 1 }, JWT_SECRET, { expiresIn: "1h" });
  return `Bearer ${token}`;
}

describe("agent install + heartbeat failover contract", () => {
  it("GET /agent/server-urls lists LAN urls with a primary", async () => {
    const anon = await request(app).get("/api/v1/agent/server-urls");
    expect(anon.status).toBe(401);
    const r = await request(app).get("/api/v1/agent/server-urls").set("Authorization", authed());
    expect(r.status).toBe(200);
    expect(Array.isArray(r.body.urls)).toBe(true);
    expect(typeof r.body.primary).toBe("string");
    expect(r.body.primary.startsWith("http")).toBe(true);
    // The enrollment wizard renders `addresses`, not `urls`: an entry with an
    // empty ip/iface is the "()" option operators saw after moving to Wi-Fi.
    expect(Array.isArray(r.body.addresses)).toBe(true);
    expect(r.body.addresses.length).toBeGreaterThan(0);
    for (const a of r.body.addresses) {
      expect(typeof a.url).toBe("string");
      expect(a.ip.trim()).not.toBe("");
      expect(a.iface.trim()).not.toBe("");
    }
    expect(r.body.urls).toContain(r.body.primary);
    expect(r.body.primary).toBe(r.body.addresses[0].url);
  });

  it("install.sh bakes serverUrls failover list into config (no localhost default)", async () => {
    const r = await request(app).get("/api/v1/agent/install.sh?token=TESTTOKEN");
    expect(r.status).toBe(200);
    // H6: the token is never baked into the script — it flows via the
    // VMR_ENROLL_TOKEN environment variable.
    expect(r.text).not.toContain("TESTTOKEN");
    expect(r.text).toContain("VMR_ENROLL_TOKEN");
    expect(r.text).toContain('"serverUrls":');
    // requested via localhost: must NOT bake localhost (unreachable from other machines)
    expect(r.text).not.toContain('"serverUrl":"http://localhost:');
  });

  it("install.sh honors explicit ?serverUrl= and keeps it first in the list", async () => {
    const r = await request(app).get("/api/v1/agent/install.sh?token=T&serverUrl=http://10.9.9.9:3001");
    expect(r.status).toBe(200);
    // SERVER_URL is baked at the top; config.json references it at install time
    expect(r.text).toContain('SERVER_URL="http://10.9.9.9:3001"');
    expect(r.text).toContain("FAILOVER_JSON='[\"http://10.9.9.9:3001\"");
  });

  // The wizard now always sends the address the operator picked. Without that,
  // a `SERVER_URL` left over from a previous network won: the command said
  // 172.20.10.3 (Wi-Fi) and the script still printed 192.168.1.130 (the dead
  // Ethernet lease), so the agent enrolled against an unreachable host.
  it("explicit ?serverUrl= overrides a stale configured SERVER_URL on every installer", async () => {
    const prev = process.env.SERVER_URL;
    process.env.SERVER_URL = "http://192.168.1.130:3001";
    try {
      const picked = encodeURIComponent("http://172.20.10.3:3001");
      const sh = await request(app).get("/api/v1/agent/install.sh?serverUrl=" + picked);
      expect(sh.status).toBe(200);
      expect(sh.text).toContain('SERVER_URL="http://172.20.10.3:3001"');
      expect(sh.text).not.toContain("192.168.1.130");

      const ps = await request(app).get("/api/v1/agent/install.ps1?serverUrl=" + picked);
      expect(ps.status).toBe(200);
      expect(ps.text).toContain('$ServerUrl = "http://172.20.10.3:3001"');

      const win7 = await request(app).get("/api/v1/agent/install-win7.ps1?serverUrl=" + picked);
      expect(win7.status).toBe(200);
      // win7 builds its config by concatenating $ServerUrl (PS 2.0 has no JSON cmdlet)
      expect(win7.text).toContain('$ServerUrl = "http://172.20.10.3:3001"');
      expect(win7.text).not.toContain("192.168.1.130");
    } finally {
      if (prev === undefined) delete process.env.SERVER_URL; else process.env.SERVER_URL = prev;
    }
  });

  it("install.ps1 bakes serverUrls failover list", async () => {
    const r = await request(app).get("/api/v1/agent/install.ps1?token=TESTTOKEN");
    expect(r.status).toBe(200);
    // H6: no token interpolation, enroll via -tokenEnv.
    expect(r.text).not.toContain("TESTTOKEN");
    expect(r.text).toContain("-tokenEnv VMR_ENROLL_TOKEN");
    expect(r.text).toContain("serverUrls");
    // dataDir must be JSON-escaped or the agent rejects the config: C:\ProgramData\VMR
    // would emit an invalid \P escape and the agent falls back to defaults.
    expect(r.text).toContain("$DataDir.Replace('\\', '\\\\')");
    expect(r.text).toContain('"dataDir": "\' + $DataDirJson + \'"');
    // stderr-terminating guard: agent debug output on stderr must not abort the script
    expect(r.text).toContain('$ErrorActionPreference = "Continue"');
  });

  it("install-win7.ps1 is PowerShell 2.0 compatible (no PS3+ cmdlets/syntax) and downloads the win7 artifact", async () => {
    const r = await request(app).get("/api/v1/agent/install-win7.ps1?token=TESTTOKEN");
    expect(r.status).toBe(200);
    // H6: no token interpolation, enroll via -tokenEnv.
    expect(r.text).not.toContain("TESTTOKEN");
    expect(r.text).toContain("-tokenEnv VMR_ENROLL_TOKEN");
    expect(r.text).toContain("vmr-agent-windows-amd64-win7.exe");
    // PS 3.0+: Invoke-WebRequest / -Raw switch
    expect(r.text).not.toMatch(/Invoke-WebRequest/i);
    expect(r.text).not.toMatch(/Get-Content .*-Raw/);
    // PS 3.0+: ConvertFrom-Json
    expect(r.text).not.toMatch(/ConvertFrom-Json/);
    // PS 7+: null-coalescing operator
    expect(r.text).not.toContain("??");
    // Win8+: ScheduledTasks module cmdlets (use schtasks.exe instead)
    expect(r.text).not.toMatch(/New-ScheduledTaskAction|Register-ScheduledTask/);
    // failover list still baked
    expect(r.text).toContain("serverUrls");
    // dataDir JSON-escaping guard (same corruption as the modern installer had)
    expect(r.text).toContain("$DataDir.Replace('\\', '\\\\')");
    expect(r.text).toContain('"dataDir": "\' + $DataDirJson + \'"');
    // stderr-terminating guard (PS2.0: native stderr + EAP Stop = script abort)
    expect(r.text).toContain('$ErrorActionPreference = "Continue"');
  });

  it("downloads list exposes the win7 artifact separately from the modern one", async () => {
    const r = await request(app).get("/api/v1/agent/downloads");
    expect(r.status).toBe(200);
    const names = (r.body.downloads || []).map((d: any) => d.file);
    expect(names).toContain("vmr-agent-windows-amd64-win7.exe");
    expect(names).toContain("vmr-agent-windows-amd64.exe");
  });

  it("msu-catalog lists known KB numbers (no file data)", async () => {
    const fs = require("node:fs");
    const catalogPath = msuCatalogPath();
    // Save + restore the surrounding catalog (the KB gate reads it live): a
    // previous fixture write+rm here deleted it and broke T05's dispatch.
    const realCatalog = fs.existsSync(catalogPath) ? fs.readFileSync(catalogPath, "utf8") : null;
    fs.writeFileSync(catalogPath, JSON.stringify({ "4012212": { file: "x.msu" }, "9999999": { file: "y.msu" } }));
    try {
      const r = await request(app).get("/api/v1/agent/msu-catalog").set("Authorization", authed());
      expect(r.status).toBe(200);
      expect(r.body.kbs).toEqual(["4012212", "9999999"]);
    } finally {
      if (realCatalog !== null) fs.writeFileSync(catalogPath, realCatalog);
      else fs.rmSync(catalogPath, { force: true });
    }
  });
});

describe("GET /api/v1/agent/msu/:kb (KB catalog)", () => {
  // One resolver for the MSU store (msu/ + msu-catalog.json). Under vitest it
  // is the per-run mirror the provisioner staged (VMR_TEST_MSU_ROOT), so these
  // fixtures never touch a developer's live agent/dist.
  const msuDir = storeMsuDir();
  const catalogPath = msuCatalogPath();
  const msuPath = path.join(msuDir, "test-kb-fixture.msu");

  it("404s with the known-KB list when the KB is not cached", async () => {
    const r = await request(app).get("/api/v1/agent/msu/0000000");
    expect(r.status).toBe(404);
    expect(r.body.error).toContain("KB 0000000 not in catalog");
  });

  it("serves a catalogued msu with hash headers", async () => {
    // Fixture: write a placeholder catalog + msu (into the msu/ subdir the
    // route serves from), clean up after. Real catalog is saved + restored —
    // rmSync here previously deleted it for the rest of the suite (T05 gate).
    fs.mkdirSync(msuDir, { recursive: true });
    const realCatalog = fs.existsSync(catalogPath) ? fs.readFileSync(catalogPath, "utf8") : null;
    fs.writeFileSync(msuPath, "MSU-FIXTURE-BYTES");
    fs.writeFileSync(catalogPath, JSON.stringify({
      "9999999": { file: "test-kb-fixture.msu", sha256: require("node:crypto").createHash("sha256").update("MSU-FIXTURE-BYTES").digest("hex") },
    }));
    try {
      const r = await request(app).get("/api/v1/agent/msu/KB9999999");
      expect(r.status).toBe(200);
      expect(r.headers["x-msu-sha256"]).toBe(require("node:crypto").createHash("sha256").update("MSU-FIXTURE-BYTES").digest("hex"));
      expect(Buffer.from(r.body).toString()).toBe("MSU-FIXTURE-BYTES");
    } finally {
      fs.rmSync(msuPath, { force: true });
      if (realCatalog !== null) fs.writeFileSync(catalogPath, realCatalog);
      else fs.rmSync(catalogPath, { force: true });
    }
  });

  it("404s when a catalogued KBs file is missing on disk", async () => {
    const realCatalog = fs.existsSync(catalogPath) ? fs.readFileSync(catalogPath, "utf8") : null;
    fs.writeFileSync(catalogPath, JSON.stringify({ "8888888": { file: "missing-file.msu" } }));
    try {
      const r = await request(app).get("/api/v1/agent/msu/8888888");
      expect(r.status).toBe(404);
      expect(r.body.error).toContain("not cached on disk");
    } finally {
      if (realCatalog !== null) fs.writeFileSync(catalogPath, realCatalog);
      else fs.rmSync(catalogPath, { force: true });
    }
  });
});

describe("GET /api/v1/agent/posture/* (Lynis + Apotrope mirror)", () => {
  // Resolved PER CALL, never at describe-collection time: a module-scope
  // `const metaPath = path.join(postureDir(), ...)` is evaluated before the
  // file's beforeAll publishes the seam, so it names the operator's real
  // mirror and every "fixture" write lands in agent/dist. (That is how this
  // block overwrote a developer's posture-meta.json once already.)
  const metaPath = () => path.join(postureDir(), "posture-meta.json");
  const LYNIS = "LYNIS-TARBALL-FIXTURE-BYTES";
  const APOTROPE = "APOTROPE-EXE-FIXTURE-BYTES";
  const sha256 = (b: string) => require("node:crypto").createHash("sha256").update(b).digest("hex");

  beforeEach(() => {
    fs.mkdirSync(postureDir(), { recursive: true });
    fs.writeFileSync(path.join(postureDir(), "lynis-3.1.7.tar.gz"), LYNIS);
    fs.writeFileSync(path.join(postureDir(), "apotrope.exe"), APOTROPE);
    fs.writeFileSync(metaPath(), JSON.stringify({
      lynis: { version: "3.1.7", tarball: { file: "lynis-3.1.7.tar.gz" } },
      apotrope: { version: "0.2.0", exe: { file: "apotrope.exe" } },
    }));
  });

  it("manifest lists mirrored lynis + apotrope with server-computed sha256 + versions", async () => {
    const r = await request(app).get("/api/v1/agent/posture/manifest").set("Authorization", authed());
    expect(r.status).toBe(200);
    expect(r.body.available).toBe(true);
    expect(r.body.source).toBe("server-mirror");
    expect(r.body.lynis.version).toBe("3.1.7");
    expect(r.body.lynis.file).toBe("lynis-3.1.7.tar.gz");
    // Server-computed over the mirrored bytes, never trusted from the meta.
    expect(r.body.lynis.sha256).toBe(sha256(LYNIS));
    expect(r.body.lynis.sizeBytes).toBe(LYNIS.length);
    expect(r.body.apotrope.version).toBe("0.2.0");
    expect(r.body.apotrope.file).toBe("apotrope.exe");
    expect(r.body.apotrope.sha256).toBe(sha256(APOTROPE));
    expect(r.body.apotrope.sizeBytes).toBe(APOTROPE.length);
  });

  it("serves the lynis tarball + apotrope exe with pinned-hash headers", async () => {
    const rl = await request(app).get("/api/v1/agent/posture/lynis");
    expect(rl.status).toBe(200);
    expect(rl.headers["x-posture-sha256"]).toBe(sha256(LYNIS));
    expect(Buffer.from(rl.body).toString()).toBe(LYNIS);
    const ra = await request(app).get("/api/v1/agent/posture/apotrope");
    expect(ra.status).toBe(200);
    expect(ra.headers["x-posture-sha256"]).toBe(sha256(APOTROPE));
    expect(Buffer.from(ra.body).toString()).toBe(APOTROPE);
  });

  it("404s with the staging hint when the meta names a file the mirror lacks", async () => {
    fs.writeFileSync(metaPath(), JSON.stringify({ lynis: { version: "9", tarball: { file: "no-such-file.tar.gz" } } }));
    const r = await request(app).get("/api/v1/agent/posture/lynis");
    expect(r.status).toBe(404);
    expect(r.body.error).toContain("not mirrored");
    expect(r.body.hint).toContain("sync-posture");
  });

  it("404s with the staging hint when nothing is mirrored at all", async () => {
    fs.rmSync(metaPath(), { force: true });
    const r = await request(app).get("/api/v1/agent/posture/lynis");
    expect(r.status).toBe(404);
    expect(r.body.hint).toContain("sync-posture");
  });

  it("path-traversal guard: meta entries cannot escape the posture dir", async () => {
    fs.writeFileSync(metaPath(), JSON.stringify({ apotrope: { version: "0", exe: { file: "../trivy/trivy-db.tar.gz" } } }));
    const r = await request(app).get("/api/v1/agent/posture/manifest").set("Authorization", authed());
    expect(r.status).toBe(200);
    expect(r.body.apotrope).toBeNull();
  });
});

describe("S2: ?serverUrl= reflected script injection", () => {
  // Install scripts run as Administrator/root: a quote/newline/$() breakout
  // in the anonymous ?serverUrl= param would be remote code execution.
  // Bar: attacker bytes may ride along INSIDE escaped quoted strings, but
  // must never form a live statement. Validation rejects non-URL shapes;
  // escaping neutralizes the rest; failover lists drop non-URLs entirely.
  const psAssignment = (text: string) => {
    const line = text.split("\n").find((l) => l.startsWith("$ServerUrl = "));
    expect(line).toBeDefined();
    return line!;
  };
  const shAssignment = (text: string) => {
    const line = text.split("\n").find((l) => l.startsWith("SERVER_URL="));
    expect(line).toBeDefined();
    return line!;
  };
  it("ps1: quote-breakout cannot form a live statement", async () => {
    const r = await request(app).get("/api/v1/agent/install.ps1?serverUrl=" + encodeURIComponent('http://h/";Write-Host S2PWNED;"'));
    expect(r.status).toBe(200);
    // every double-quote inside the assignment is backtick-escaped
    expect(psAssignment(r.text)).toMatch(/^\$ServerUrl = "(`.|[^"`])*"\r?$/);
    // no live attacker line anywhere in the script
    expect(r.text).not.toMatch(/^Write-Host S2PWNED/m);
  });
  it("win7 ps1: same contract", async () => {
    const r = await request(app).get("/api/v1/agent/install-win7.ps1?serverUrl=" + encodeURIComponent('http://h/";Write-Host S2PWNED;"'));
    expect(r.status).toBe(200);
    expect(psAssignment(r.text)).toMatch(/^\$ServerUrl = "(`.|[^"`])*"\r?$/);
    expect(r.text).not.toMatch(/^Write-Host S2PWNED/m);
  });
  it("sh: quote-breakout cannot form a live statement", async () => {
    const r = await request(app).get("/api/v1/agent/install.sh?serverUrl=" + encodeURIComponent('http://h/";echo S2PWNED;"'));
    expect(r.status).toBe(200);
    expect(shAssignment(r.text)).toMatch(/^SERVER_URL="(\\.|[^"\\])*"\r?$/);
    expect(r.text).not.toMatch(/^echo S2PWNED/m);
  });
  it("newline in a # comment cannot start a live line", async () => {
    for (const p of ["/api/v1/agent/install.ps1", "/api/v1/agent/install.sh", "/api/v1/agent/install-win7.ps1"]) {
      const r = await request(app).get(p + "?serverUrl=" + encodeURIComponent("http://h\nS2PWNED"));
      expect(r.status).toBe(200);
      expect(r.text).not.toMatch(/^S2PWNED/m);
    }
  });
  it("valid-but-tricky URL ($() interpolation) is escaped, not executed", async () => {
    const evil = "http://h/$(S2PWNED)";
    const ps = await request(app).get("/api/v1/agent/install.ps1?serverUrl=" + encodeURIComponent(evil));
    expect(ps.status).toBe(200);
    // the executable assignment carries no raw $() (every $ backtick-escaped)
    const psLine = psAssignment(ps.text);
    expect(psLine).not.toMatch(/(?<!`)\$\(/);
    expect(psLine).toContain("`$(");
    const sh = await request(app).get("/api/v1/agent/install.sh?serverUrl=" + encodeURIComponent(evil));
    expect(sh.status).toBe(200);
    const shLine = shAssignment(sh.text);
    expect(shLine).not.toMatch(/(?<!\\)\$\(/);
    expect(shLine).toContain("\\$(");
  });
});

// AG-007: the origin list the server hands an agent is an authorization
// boundary, not a convenience. A configured https origin must be the ONLY
// thing an agent is told about (never an http LAN fallback discovered on the
// server host), and a production deployment with no configured origin must
// fail closed instead of advertising plaintext addresses.
describe("AG-007: server origins handed to agents stay pinned", () => {
  const savedPublic = process.env.VMR_PUBLIC_URL;
  const savedServer = process.env.SERVER_URL;
  const savedNodeEnv = process.env.NODE_ENV;
  const savedJwt = process.env.JWT_SECRET;
  afterEach(() => {
    if (savedPublic === undefined) delete process.env.VMR_PUBLIC_URL; else process.env.VMR_PUBLIC_URL = savedPublic;
    if (savedServer === undefined) delete process.env.SERVER_URL; else process.env.SERVER_URL = savedServer;
    if (savedNodeEnv === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = savedNodeEnv;
    if (savedJwt === undefined) delete process.env.JWT_SECRET; else process.env.JWT_SECRET = savedJwt;
  });

  it("/server-urls answers with the configured origin only, never a LAN http fallback", async () => {
    process.env.VMR_PUBLIC_URL = "https://vmr.example.com:8443";
    process.env.SERVER_URL = "http://192.168.1.130:3001";
    const r = await request(app).get("/api/v1/agent/server-urls").set("Authorization", authed());
    expect(r.status).toBe(200);
    expect(r.body.urls).toEqual(["https://vmr.example.com:8443"]);
    expect(r.body.primary).toBe("https://vmr.example.com:8443");
    expect(JSON.stringify(r.body)).not.toContain("http://");
  });

  it("/server-urls fails closed in production with no configured origin", async () => {
    delete process.env.VMR_PUBLIC_URL;
    delete process.env.SERVER_URL;
    process.env.NODE_ENV = "production";
    // Production refuses a placeholder JWT secret (lib/vault.ts), so this case
    // must present a real one or the manifest gate 401s before the route runs.
    const savedSecret = process.env.JWT_SECRET;
    process.env.JWT_SECRET = "ag007_production_probe_secret_0123456789abcdef";
    try {
      // P1 Task 3: the subject must be a real User — the manifest gate applies
      // the same current-state session check as every other authenticated path.
      const { prisma } = await import("../../lib/prisma.js");
      const tenant = await prisma.tenant.findFirst({ where: { name: "default" } });
      await prisma.user.upsert({
        where: { id: "ag007" },
        update: { role: "Operator", enabled: true, sessionVersion: 1 },
        create: { id: "ag007", email: "ag007@test.local", passwordHash: "fixture", role: "Operator", tenantId: tenant?.id || "t_default", enabled: true, sessionVersion: 1 },
      });
      const token = jwt.sign({ sub: "ag007", email: "ag007@test.local", role: "Operator", tenantId: "t_default", ver: 1 }, process.env.JWT_SECRET, { expiresIn: "1h" });
      const r = await request(app).get("/api/v1/agent/server-urls").set("Authorization", `Bearer ${token}`);
      expect(r.status).toBe(503);
      expect(r.body.code).toBe("BOOTSTRAP_ORIGIN_UNCONFIGURED");
      expect(r.body.urls ?? []).toEqual([]);
    } finally {
      if (savedSecret === undefined) delete process.env.JWT_SECRET; else process.env.JWT_SECRET = savedSecret;
    }
  });

  it("the heartbeat advertises pinned origins only (an agent can never be steered by the response)", async () => {
    const { prisma, isDbAvailable } = await import("../../lib/prisma.js");
    if (!(await isDbAvailable())) throw new Error("DB unavailable: AG-007 heartbeat pin cannot be vacuously skipped");
    const uid = () => Math.random().toString(36).slice(2, 10);
    process.env.VMR_PUBLIC_URL = "https://vmr.example.com:8443";
    delete process.env.SERVER_URL;
    let tenant = await prisma.tenant.findFirst({ where: { name: "default" } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: "default" } as any });
    const dev: any = await prisma.device.create({
      data: { id: "ag007_" + uid(), tenantId: tenant.id, hostname: "ag007-" + uid(), os: "Linux", osVersion: "22.04", arch: "x64", criticality: 2, group: "servers" } as any,
    });
    await prisma.agent.create({ data: { deviceId: dev.id, version: "0.1.0", status: "active", lastHeartbeat: new Date() } as any });
    try {
      const hb = await request(app).post(`/api/v1/agents/${dev.id}/heartbeat`).set("Authorization", authed()).send({ status: "online" });
      expect(hb.status).toBe(200);
      // The agent merges this list into its failover pool. It must therefore be
      // exactly the operator-configured origin - an http LAN address here is the
      // downgrade this finding closes.
      expect(hb.body.serverUrls).toEqual(["https://vmr.example.com:8443"]);
    } finally {
      try { await prisma.agent.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.device.delete({ where: { id: dev.id } }); } catch {}
    }
  });
});

// The console list is the one place that may widen, and only outside
// production. This exercises the ROUTE, not just the library.
describe("enrollment widening reaches the /server-urls route", () => {
  const savedPublic = process.env.VMR_PUBLIC_URL;
  const savedServer = process.env.SERVER_URL;
  const savedNodeEnv = process.env.NODE_ENV;
  const savedProbe = process.env.VMR_TEST_ROUTE_PROBE_IP;
  afterEach(() => {
    if (savedPublic === undefined) delete process.env.VMR_PUBLIC_URL; else process.env.VMR_PUBLIC_URL = savedPublic;
    if (savedServer === undefined) delete process.env.SERVER_URL; else process.env.SERVER_URL = savedServer;
    if (savedNodeEnv === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = savedNodeEnv;
    if (savedProbe === undefined) delete process.env.VMR_TEST_ROUTE_PROBE_IP; else process.env.VMR_TEST_ROUTE_PROBE_IP = savedProbe;
  });

  it("a configured http origin is offered as `configured` and discovered LAN addresses are appended", async () => {
    process.env.NODE_ENV = "development";
    delete process.env.VMR_PUBLIC_URL;
    process.env.SERVER_URL = "http://192.168.1.130:3001";
    const r = await request(app).get("/api/v1/agent/server-urls").set("Authorization", authed());
    expect(r.status).toBe(200);
    // The fact the wizard's safety decision rests on. It only comes from
    // `enrollmentServerUrls`, so a route that bypassed it (or that stopped
    // publishing it) fails here even when the list itself looks right.
    expect(r.body.widening).toBe(true);
    const configuredEntries = r.body.addresses.filter((a: any) => a.iface === "configured");
    expect(configuredEntries).toHaveLength(1);
    expect(configuredEntries[0].url).toBe("http://192.168.1.130:3001");
    expect(r.body.urls.filter((u: string) => u === "http://192.168.1.130:3001")).toHaveLength(1);

    // Membership of the extras depends on the machine's adapters (virtual
    // switches are filtered out), so this half states a property: every
    // non-configured entry must name a REAL interface of this host and carry
    // one of that interface's addresses. A route that fabricated labels, or
    // that reused the pinned string list as if it were addressed entries,
    // fails here.
    const ifaces = os.networkInterfaces();
    for (const a of r.body.addresses.filter((x: any) => x.iface !== "configured" && x.iface !== "loopback")) {
      const addrs = ifaces[a.iface];
      expect(addrs, `interface ${a.iface} does not exist on this host`).toBeDefined();
      expect(addrs!.map(x => x.address)).toContain(a.ip);
      expect(a.url).toBe(`http://${a.ip}:${r.body.port}`);
    }
  });

  it("puts the probed adapter first — the wiring, not just the ordering function", async () => {
    // The injectable `probe` covers `enrollmentPayload`; the ROUTE has no
    // argument to inject into, so deleting the probe argument at the call site
    // left every suite green. This uses the test-only seam instead: pick an
    // address the server actually offers (whatever this host's NICs are), pin a
    // DIFFERENT configured origin, then require the route to put the probed one
    // first. Without the wiring, the configured origin stays primary.
    process.env.NODE_ENV = "test"; // widens (anything but production), and arms the seam
    delete process.env.VMR_PUBLIC_URL;
    process.env.SERVER_URL = "http://10.9.9.9:3001"; // not an address of this host
    const probeTarget = await (async () => {
      const { enrollmentServerUrls } = await import("../../lib/net.js");
      const list = enrollmentServerUrls(3001, undefined, null);
      return list.addresses.find(a => a.iface !== "configured")?.ip ?? null;
    })();
    expect(probeTarget, "this host offers no non-configured address to probe for").toBeTruthy();
    process.env.VMR_TEST_ROUTE_PROBE_IP = probeTarget!;

    const r = await request(app).get("/api/v1/agent/server-urls").set("Authorization", authed());
    expect(r.status).toBe(200);
    // POSITIVE CONTROL: the configured origin is still in the list, so "first"
    // is a claim about order rather than about a list of one.
    expect(r.body.urls).toContain("http://10.9.9.9:3001");
    expect(r.body.primary).toBe(`http://${probeTarget}:3001`);
    expect(r.body.primary).not.toBe("http://10.9.9.9:3001");
  });

  it("production is pinned even when SERVER_URL is a plaintext LAN address", async () => {
    // The widening is a console convenience, never a trust decision: in
    // production the same env answers with nothing rather than handing an
    // operator a plaintext origin (agentServerAddresses owns that rule).
    process.env.NODE_ENV = "production";
    delete process.env.VMR_PUBLIC_URL;
    process.env.SERVER_URL = "http://192.168.1.130:3001";
    const savedSecret = process.env.JWT_SECRET;
    process.env.JWT_SECRET = "ag007_production_probe_secret_0123456789abcdef";
    try {
      const { prisma } = await import("../../lib/prisma.js");
      const tenant = await prisma.tenant.findFirst({ where: { name: "default" } });
      await prisma.user.upsert({
        where: { id: "ag007w" },
        update: { role: "Operator", enabled: true, sessionVersion: 1 },
        create: { id: "ag007w", email: "ag007w@test.local", passwordHash: "fixture", role: "Operator", tenantId: tenant?.id || "t_default", enabled: true, sessionVersion: 1 },
      });
      const token = jwt.sign({ sub: "ag007w", email: "ag007w@test.local", role: "Operator", tenantId: "t_default", ver: 1 }, process.env.JWT_SECRET, { expiresIn: "1h" });
      const r = await request(app).get("/api/v1/agent/server-urls").set("Authorization", `Bearer ${token}`);
      expect(r.status).toBe(503);
      // The wizard reads this to decide whether a hand-typed origin may be
      // passed to the installer; a 503 that omitted or inverted it would let the
      // console append a parameter this deployment refuses.
      expect(r.body.widening).toBe(false);
      expect(r.body.urls).toEqual([]);
      expect(r.body.addresses).toEqual([]);
    } finally {
      if (savedSecret === undefined) delete process.env.JWT_SECRET; else process.env.JWT_SECRET = savedSecret;
    }
  });
});

