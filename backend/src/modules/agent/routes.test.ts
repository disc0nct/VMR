import { describe, it, expect } from "vitest";
import request from "supertest";
import { app } from "../../main.js";

describe("agent install + heartbeat failover contract", () => {
  it("GET /agent/server-urls lists LAN urls with a primary", async () => {
    const r = await request(app).get("/api/v1/agent/server-urls");
    expect(r.status).toBe(200);
    expect(Array.isArray(r.body.urls)).toBe(true);
    expect(typeof r.body.primary).toBe("string");
    expect(r.body.primary.startsWith("http")).toBe(true);
  });

  it("install.sh bakes serverUrls failover list into config (no localhost default)", async () => {
    const r = await request(app).get("/api/v1/agent/install.sh?token=TESTTOKEN");
    expect(r.status).toBe(200);
    expect(r.text).toContain("TESTTOKEN");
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

  it("install.ps1 bakes serverUrls failover list", async () => {
    const r = await request(app).get("/api/v1/agent/install.ps1?token=TESTTOKEN");
    expect(r.status).toBe(200);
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
    expect(r.text).toContain("TESTTOKEN");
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
});
