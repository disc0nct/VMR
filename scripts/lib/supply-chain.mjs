import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
export const DEFAULT_ARTIFACT_DIR = join(REPO_ROOT, "artifacts", "supply-chain");
const MAX_TOOL_OUTPUT = 64 * 1024 * 1024;

export class SupplyChainError extends Error {
  constructor(message) {
    super(message);
    this.name = "SupplyChainError";
  }
}

export function resolveArtifactDir(value = process.env.VMR_SUPPLY_CHAIN_ARTIFACT_DIR) {
  if (!value) return DEFAULT_ARTIFACT_DIR;
  return resolve(REPO_ROOT, value);
}

export function ensureArtifactDir(artifactDir = resolveArtifactDir()) {
  mkdirSync(artifactDir, { recursive: true });
  return artifactDir;
}

/**
 * npm is a JavaScript entry point, not a native executable. Running it through
 * the current Node avoids Windows'.cmd' quoting rules and keeps the audit/SBOM
 * arguments byte-for-byte intact.
 */
export function npmInvocation(env = process.env, execPath = process.execPath) {
  if (env.npm_execpath && existsSync(env.npm_execpath)) {
    return [execPath, [env.npm_execpath]];
  }
  const adjacent = join(dirname(execPath), "node_modules", "npm", "bin", "npm-cli.js");
  if (existsSync(adjacent)) return [execPath, [adjacent]];
  return [process.platform === "win32" ? "npm.cmd" : "npm", []];
}

export function runTool(
  command,
  args,
  {
    cwd = REPO_ROOT,
    env = process.env,
    allowFailure = false,
    missingHint = "Install the required tool and ensure it is on PATH.",
  } = {},
) {
  const result = spawnSync(command, args, {
    cwd,
    env,
    encoding: "utf8",
    maxBuffer: MAX_TOOL_OUTPUT,
    windowsHide: true,
    shell: /\.(cmd|bat)$/i.test(command),
  });
  if (result.error) {
    const detail = result.error.code === "ENOENT" ? "was not found on PATH" : result.error.message;
    throw new SupplyChainError(`${command} ${detail}. ${missingHint}`);
  }
  if (!allowFailure && result.status !== 0) {
    const output = (result.stderr || result.stdout || "no diagnostic output").trim();
    throw new SupplyChainError(
      `${command} ${args.join(" ")} failed with exit code ${result.status}: ${output}`,
    );
  }
  return result;
}

export function writeTextArtifact(path, content) {
  writeFileSync(path, content ?? "", "utf8");
  return path;
}

export function writeJsonArtifact(path, value) {
  return writeTextArtifact(path, `${JSON.stringify(value, null, 2)}\n`);
}

export function parseJsonArtifact(raw, label, artifact) {
  try {
    return JSON.parse(raw);
  } catch (error) {
    throw new SupplyChainError(
      `${label} did not produce valid JSON (${error.message}). Raw output: ${artifact}`,
    );
  }
}

export function readJsonArtifact(path, label) {
  return parseJsonArtifact(readFileSync(path, "utf8"), label, path);
}

export function assertCycloneDX(document, label, artifact) {
  if (document?.bomFormat !== "CycloneDX" || !Array.isArray(document.components)) {
    throw new SupplyChainError(`${label} is not a CycloneDX JSON BOM: ${artifact}`);
  }
  return document;
}

export function assertTrivyReport(document, label, artifact) {
  if (
    typeof document?.SchemaVersion !== "number" ||
    !Array.isArray(document.Results) ||
    document.Results.some(
      (result) =>
        result.Vulnerabilities != null && !Array.isArray(result.Vulnerabilities),
    )
  ) {
    throw new SupplyChainError(`${label} is not a Trivy JSON report: ${artifact}`);
  }
  return document;
}

export function summarizeTrivy(report, { osOnly = false } = {}) {
  assertTrivyReport(report, "Trivy", "the generated report");
  const findings = [];
  const counts = {
    high: 0,
    critical: 0,
    fixedHigh: 0,
    fixedCritical: 0,
    fixedCriticalOs: 0,
    unfixedCritical: 0,
  };

  for (const result of report.Results) {
    const klass = String(result.Class ?? "").toLowerCase();
    for (const vulnerability of result.Vulnerabilities ?? []) {
      const severity = String(vulnerability.Severity ?? "").toUpperCase();
      if (severity !== "HIGH" && severity !== "CRITICAL") continue;
      const fixedVersion = String(vulnerability.FixedVersion ?? "").trim();
      const fixed = fixedVersion.length > 0;
      const isOs = klass === "os-pkgs";
      const entry = {
        id: String(vulnerability.VulnerabilityID ?? "unknown"),
        severity,
        package: String(vulnerability.PkgName ?? "unknown"),
        installedVersion: String(vulnerability.InstalledVersion ?? "unknown"),
        fixedVersion,
        fixed,
        target: String(result.Target ?? "unknown"),
        class: klass || "unknown",
      };
      findings.push(entry);
      counts[severity.toLowerCase()] += 1;
      if (fixed && severity === "HIGH") counts.fixedHigh += 1;
      if (fixed && severity === "CRITICAL") {
        counts.fixedCritical += 1;
        if (isOs) counts.fixedCriticalOs += 1;
      }
      if (!fixed && severity === "CRITICAL") counts.unfixedCritical += 1;
    }
  }

  const gateCount = osOnly ? counts.fixedCriticalOs : counts.fixedCritical;
  return { ok: gateCount === 0, counts, findings };
}

export function formatTrivyFindings(findings) {
  if (findings.length === 0) return "No HIGH or CRITICAL findings.";
  return findings
    .map(
      (entry) =>
        `${entry.severity} ${entry.id} ${entry.package}@${entry.installedVersion} ` +
        `fixed=${entry.fixed ? entry.fixedVersion : "no"} target=${entry.target}`,
    )
    .join("\n");
}

export function isMainModule(importMetaUrl) {
  if (!process.argv[1]) return false;
  return resolve(process.argv[1]) === fileURLToPath(importMetaUrl);
}

export function reportFailure(error) {
  console.error(`Supply-chain check failed: ${error.message}`);
  process.exitCode = 1;
}
