/**
 * Supply-chain gate contracts.
 *
 * Run: npx vitest run scripts/supply-chain.contract.test.mjs --fileParallelism false
 *
 * The external tools are replaced at the process boundary with byte-complete
 * fixtures; artifact writing, JSON validation, severity gates and command
 * selection remain the shipped implementation. The workflow is parsed as YAML
 * and checked as an executable graph, not grepped for source text.
 */
import { afterEach, describe, expect, it } from "vitest";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";

import { runSecurityAudit, summarizeAudit } from "./security-audit.mjs";
import { generateNpmSbom, generateSbom, generateTrivyFsSbom } from "./sbom.mjs";
import { scanFilesystem } from "./scan-filesystem.mjs";
import { scanImages } from "./scan-images.mjs";
import {
  compareGoVersions,
  parseGoDirective,
  runGovulncheck,
} from "./govulncheck.mjs";

const require = createRequire(import.meta.url);
const yaml = require("js-yaml");
const repo = join(import.meta.dirname, "..");

const tempDirs = [];
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function tempDir() {
  const dir = mkdtempSync(join(tmpdir(), "vmr-supply-chain-"));
  tempDirs.push(dir);
  return dir;
}

function auditFixture(vulnerabilities) {
  return {
    auditReportVersion: 2,
    metadata: { vulnerabilities },
    vulnerabilities: {},
  };
}

function cycloneDxFixture() {
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: "urn:uuid:00000000-0000-4000-8000-000000000001",
    version: 1,
    components: [{ type: "library", name: "fixture", version: "1.0.0" }],
  };
}

function finding(severity, fixedVersion, id = "CVE-2026-0001") {
  return {
    VulnerabilityID: id,
    PkgName: "fixture-pkg",
    InstalledVersion: "1.0.0",
    FixedVersion: fixedVersion,
    Severity: severity,
    Title: `fixture ${severity}`,
  };
}

function trivyFixture(vulnerabilities, klass = "os-pkgs") {
  return {
    SchemaVersion: 2,
    ArtifactName: "fixture",
    ArtifactType: "filesystem",
    Results: [
      {
        Target: "fixture",
        Class: klass,
        Type: "alpine",
        Vulnerabilities: vulnerabilities,
      },
    ],
  };
}

function fakeTrivy(runReport) {
  return (command, args) => {
    if (!String(command).includes("trivy")) throw new Error(`unexpected tool: ${command}`);
    const format = args[args.indexOf("--format") + 1];
    const output = args[args.indexOf("--output") + 1];
    if (format === "json") {
      writeFileSync(output, JSON.stringify(runReport(args)), "utf8");
    } else if (format === "cyclonedx") {
      writeFileSync(output, JSON.stringify(cycloneDxFixture()), "utf8");
    } else {
      throw new Error(`unexpected Trivy format: ${format}`);
    }
    return { status: 0, stdout: "", stderr: "" };
  };
}

describe("npm production audit", () => {
  it("fails only for critical production advisories while retaining every severity count", () => {
    const highOnly = summarizeAudit(
      auditFixture({ info: 0, low: 1, moderate: 7, high: 7, critical: 0, total: 15 }),
    );
    expect(highOnly).toMatchObject({
      ok: true,
      counts: { info: 0, low: 1, moderate: 7, high: 7, critical: 0, total: 15 },
    });

    const critical = summarizeAudit(
      auditFixture({ info: 0, low: 1, moderate: 7, high: 7, critical: 2, total: 17 }),
    );
    expect(critical.ok).toBe(false);
    expect(critical.counts.critical).toBe(2);
  });

  it("runs the package-lock-only critical gate and preserves the full audit JSON artifact", (t) => {
    const cwd = tempDir(t);
    const artifactDir = join(cwd, "artifacts");
    const fixture = auditFixture({ info: 0, low: 1, moderate: 7, high: 7, critical: 0, total: 15 });
    const calls = [];
    const result = runSecurityAudit({
      cwd,
      artifactDir,
      runCommand: (command, args, options) => {
        calls.push({ command, args, options });
        return { status: 0, stdout: JSON.stringify(fixture), stderr: "" };
      },
    });

    expect(result.ok).toBe(true);
    expect(result.artifact).toBe(join(artifactDir, "npm-audit.json"));
    expect(JSON.parse(readFileSync(result.artifact, "utf8"))).toEqual(fixture);
    expect(calls).toHaveLength(1);
    expect(calls[0].args.slice(-5)).toEqual([
      "audit",
      "--omit=dev",
      "--audit-level=critical",
      "--package-lock-only",
      "--json",
    ]);
    expect(calls[0].options.cwd).toBe(cwd);
  });

  it("returns a failing verdict for critical advisories instead of throwing away the report", (t) => {
    const cwd = tempDir(t);
    const fixture = auditFixture({ info: 0, low: 1, moderate: 7, high: 7, critical: 2, total: 17 });
    const result = runSecurityAudit({
      cwd,
      artifactDir: join(cwd, "artifacts"),
      runCommand: () => ({ status: 1, stdout: JSON.stringify(fixture), stderr: "" }),
    });
    expect(result.ok).toBe(false);
    expect(result.counts.critical).toBe(2);
    expect(existsSync(result.artifact)).toBe(true);
  });

  it("fails with an actionable message when npm is unavailable", (t) => {
    const cwd = tempDir(t);
    expect(() =>
      runSecurityAudit({
        cwd,
        artifactDir: join(cwd, "artifacts"),
        runCommand: () => ({
          status: null,
          error: new Error("spawnSync npm ENOENT"),
          stdout: "",
          stderr: "",
        }),
      }),
    ).toThrow(/npm.*(install|required|available)/i);
  });
});

describe("CycloneDX SBOM generation", () => {
  it("uses npm's built-in CycloneDX output and writes stdout directly without --sbom-output", (t) => {
    const cwd = tempDir(t);
    const fixture = cycloneDxFixture();
    const calls = [];
    const result = generateNpmSbom({
      cwd,
      artifactDir: join(cwd, "artifacts"),
      runCommand: (command, args) => {
        calls.push({ command, args });
        return { status: 0, stdout: JSON.stringify(fixture), stderr: "" };
      },
    });
    expect(result.components).toBe(1);
    expect(JSON.parse(readFileSync(result.artifact, "utf8"))).toEqual(fixture);
    expect(calls[0].args).toContain("sbom");
    expect(calls[0].args).toContain("--sbom-format=cyclonedx");
    expect(calls[0].args).not.toContain("--sbom-output");
  });

  it("generates a separate Trivy filesystem CycloneDX inventory", (t) => {
    const cwd = tempDir(t);
    const result = generateTrivyFsSbom({
      cwd,
      artifactDir: join(cwd, "artifacts"),
      runCommand: fakeTrivy(() => trivyFixture([])),
    });
    expect(result.artifact).toBe(join(cwd, "artifacts", "sbom-trivy-fs-cyclonedx.json"));
    expect(JSON.parse(readFileSync(result.artifact, "utf8")).bomFormat).toBe("CycloneDX");
  });

  it("keeps npm and Trivy inventories separate when all source SBOMs are requested", (t) => {
    const cwd = tempDir(t);
    const runCommand = (command, args) => {
      if (String(command).includes("npm") || args.includes("sbom")) {
        return { status: 0, stdout: JSON.stringify(cycloneDxFixture()), stderr: "" };
      }
      return fakeTrivy(() => trivyFixture([]))(command, args);
    };
    const result = generateSbom({
      scope: "all",
      cwd,
      artifactDir: join(cwd, "artifacts"),
      runCommand,
    });
    expect(result.artifacts).toEqual([
      join(cwd, "artifacts", "sbom-npm-cyclonedx.json"),
      join(cwd, "artifacts", "sbom-trivy-fs-cyclonedx.json"),
    ]);
    expect(result.artifacts[0]).not.toBe(result.artifacts[1]);
  });
});

describe("Trivy severity gates", () => {
  it("fails a filesystem scan on fixed CRITICAL findings and still reports HIGH findings", (t) => {
    const cwd = tempDir(t);
    const report = trivyFixture([
      finding("CRITICAL", "1.0.1", "CVE-2026-0001"),
      finding("HIGH", "1.0.2", "CVE-2026-0002"),
    ]);
    const result = scanFilesystem({
      cwd,
      artifactDir: join(cwd, "artifacts"),
      runCommand: fakeTrivy(() => report),
    });
    expect(result.ok).toBe(false);
    expect(result.counts).toMatchObject({ critical: 1, high: 1, fixedCritical: 1 });
    expect(result.findings.map((entry) => entry.id)).toEqual(["CVE-2026-0001", "CVE-2026-0002"]);
    expect(existsSync(join(cwd, "artifacts", "trivy-fs-summary.json"))).toBe(true);
  });

  it("reports an unfixed CRITICAL without treating it as a fixed-finding gate failure", (t) => {
    const cwd = tempDir(t);
    const result = scanFilesystem({
      cwd,
      artifactDir: join(cwd, "artifacts"),
      runCommand: fakeTrivy(() => trivyFixture([finding("CRITICAL", "")])),
    });
    expect(result.ok).toBe(true);
    expect(result.counts).toMatchObject({ critical: 1, fixedCritical: 0, unfixedCritical: 1 });
  });

  it("accepts a clean Trivy result that omits the empty Vulnerabilities field", (t) => {
    const cwd = tempDir(t);
    const cleanReport = {
      SchemaVersion: 2,
      ArtifactName: "fixture",
      ArtifactType: "filesystem",
      Results: [{ Target: "clean-lockfile", Class: "lang-pkgs", Type: "npm" }],
    };
    const result = scanFilesystem({
      cwd,
      artifactDir: join(cwd, "artifacts"),
      runCommand: fakeTrivy(() => cleanReport),
    });
    expect(result.ok).toBe(true);
    expect(result.counts).toMatchObject({ critical: 0, high: 0, fixedCritical: 0 });
  });

  it("fails image scans only for fixed CRITICAL OS findings, not language-library findings", (t) => {
    const cwd = tempDir(t);
    const calls = [];
    const runCommand = (command, args) => {
      calls.push({ command, args });
      if (String(command).includes("docker")) return { status: 0, stdout: "[]", stderr: "" };
      const image = args.at(-1);
      const report = image.includes("backend")
        ? trivyFixture([finding("CRITICAL", "1.0.1")], "os-pkgs")
        : trivyFixture([finding("CRITICAL", "1.0.1")], "library");
      return fakeTrivy(() => report)(command, args);
    };
    const result = scanImages({
      images: ["backend:test", "frontend:test"],
      artifactDir: join(cwd, "artifacts"),
      runCommand,
    });
    expect(result.ok).toBe(false);
    expect(result.images.backend.ok).toBe(false);
    expect(result.images.frontend.ok).toBe(true);
    expect(result.images.backend.counts.fixedCriticalOs).toBe(1);
    expect(result.images.frontend.counts.fixedCriticalOs).toBe(0);
    expect(existsSync(join(cwd, "artifacts", "sbom-backend-image-cyclonedx.json"))).toBe(true);
    expect(existsSync(join(cwd, "artifacts", "sbom-frontend-image-cyclonedx.json"))).toBe(true);
    expect(calls.some((call) => call.args[0] === "image" && call.args[1] === "inspect")).toBe(true);
  });
});

describe("govulncheck", () => {
  it("derives the Go floor from go.mod and rejects an older local toolchain", () => {
    expect(parseGoDirective("module vmr-agent\n\ngo 1.27\n")).toBe("1.27");
    expect(compareGoVersions("1.27.4", "1.27")).toBe(true);
    expect(compareGoVersions("1.26.9", "1.27")).toBe(false);
  });

  it("runs from the Go module at the repository floor and preserves its verdict artifact", (t) => {
    const root = tempDir(t);
    const moduleDir = join(root, "agent", "supervisor");
    const artifactDir = join(root, "artifacts");
    mkdirSync(moduleDir, { recursive: true });
    writeFileSync(join(moduleDir, "go.mod"), "module vmr-agent\n\ngo 1.27\n", "utf8");
    const calls = [];
    const result = runGovulncheck({
      moduleDir,
      artifactDir,
      runCommand: (command, args, options) => {
        calls.push({ command, args, options });
        if (args[0] === "version") {
          return { status: 0, stdout: "go version go1.27.4 windows/amd64\n", stderr: "" };
        }
        return { status: 0, stdout: "No vulnerabilities found.\n", stderr: "" };
      },
    });
    expect(result.ok).toBe(true);
    expect(result.floor).toBe("1.27");
    expect(readFileSync(result.artifact, "utf8")).toContain("No vulnerabilities found.");
    expect(calls[1].args).toEqual([
      "run",
      "golang.org/x/vuln/cmd/govulncheck@v1.10.0",
      "./...",
    ]);
    expect(calls[1].options.cwd).toBe(moduleDir);
  });

  it("returns a failing verdict when govulncheck reports vulnerable packages", (t) => {
    const root = tempDir(t);
    const moduleDir = join(root, "agent", "supervisor");
    mkdirSync(moduleDir, { recursive: true });
    writeFileSync(join(moduleDir, "go.mod"), "module vmr-agent\n\ngo 1.27\n", "utf8");
    const result = runGovulncheck({
      moduleDir,
      artifactDir: join(root, "artifacts"),
      runCommand: (_command, args) =>
        args[0] === "version"
          ? { status: 0, stdout: "go version go1.27.4 linux/amd64\n", stderr: "" }
          : { status: 3, stdout: "Vulnerability found\n", stderr: "" },
    });
    expect(result.ok).toBe(false);
  });
});

describe("supply-chain workflow", () => {
  const workflow = () => yaml.load(readFileSync(join(repo, ".github", "workflows", "supply-chain.yml"), "utf8"));
  const steps = (job) => job.steps ?? [];

  it("runs on push, pull request, nightly schedule and manual dispatch with read-only permissions", () => {
    const wf = workflow();
    expect(wf.permissions.contents).toBe("read");
    expect(wf.on).toHaveProperty("push");
    expect(wf.on).toHaveProperty("pull_request");
    expect(wf.on).toHaveProperty("schedule");
    expect(wf.on).toHaveProperty("workflow_dispatch");
    expect(wf.on.schedule[0].cron).toMatch(/^\d+ \d+ \* \* \*$/);
  });

  it("uploads the full npm audit even when the critical gate fails", () => {
    const job = workflow().jobs["npm-audit"];
    expect(steps(job).some((step) => step.run === "npm run audit:security")).toBe(true);
    const upload = steps(job).find((step) => String(step.uses).startsWith("actions/upload-artifact@"));
    expect(upload.if).toBe("always()");
    expect(upload.with.path).toContain("npm-audit.json");
  });

  it("uses go.mod as the Go toolchain floor and executes the root govulncheck command", () => {
    const job = workflow().jobs["go-vulnerabilities"];
    const setupGo = steps(job).find((step) => String(step.uses).startsWith("actions/setup-go@"));
    expect(setupGo.with["go-version-file"]).toBe("agent/supervisor/go.mod");
    expect(steps(job).some((step) => step.run === "npm run audit:go")).toBe(true);
  });

  it("builds both application images and always uploads filesystem and image evidence", () => {
    const wf = workflow();
    const fsSteps = steps(wf.jobs["filesystem"]);
    expect(fsSteps.some((step) => step.run === "npm run sbom")).toBe(true);
    expect(fsSteps.some((step) => step.run === "npm run scan:fs")).toBe(true);

    const imageSteps = steps(wf.jobs.images);
    const builds = imageSteps.filter((step) => String(step.run).includes("docker build"));
    expect(builds.some((step) => String(step.run).includes("backend/Dockerfile"))).toBe(true);
    expect(builds.some((step) => String(step.run).includes("frontend/Dockerfile"))).toBe(true);
    expect(imageSteps.some((step) => step.run === "npm run scan:images")).toBe(true);

    for (const job of [wf.jobs.filesystem, wf.jobs.images]) {
      const upload = steps(job).find((step) => String(step.uses).startsWith("actions/upload-artifact@"));
      expect(upload.if).toBe("always()");
      expect(upload.with.path).toContain("artifacts/supply-chain/");
    }
  });
});
