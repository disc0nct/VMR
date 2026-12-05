import { join } from "node:path";
import {
  REPO_ROOT,
  SupplyChainError,
  assertTrivyReport,
  ensureArtifactDir,
  formatTrivyFindings,
  isMainModule,
  parseJsonArtifact,
  readJsonArtifact,
  reportFailure,
  resolveArtifactDir,
  runTool,
  summarizeTrivy,
  writeJsonArtifact,
} from "./lib/supply-chain.mjs";

export function scanFilesystem({
  cwd = REPO_ROOT,
  artifactDir = resolveArtifactDir(),
  env = process.env,
  runCommand = runTool,
} = {}) {
  ensureArtifactDir(artifactDir);
  const artifact = join(artifactDir, "trivy-fs.json");
  const summaryArtifact = join(artifactDir, "trivy-fs-summary.json");
  const result = runCommand(
    "trivy",
    [
      "fs",
      "--format",
      "json",
      "--output",
      artifact,
      "--scanners",
      "vuln",
      "--severity",
      "HIGH,CRITICAL",
      "--skip-dirs",
      "artifacts",
      "--exit-code",
      "0",
      ".",
    ],
    {
      cwd,
      env,
      allowFailure: true,
      missingHint: "Install Trivy and ensure the trivy executable is on PATH.",
    },
  );
  if (result.status !== 0) {
    throw new SupplyChainError(
      `Trivy filesystem scan failed with exit code ${result.status}: ` +
        `${(result.stderr || result.stdout || "no diagnostic output").trim()}`,
    );
  }
  const report = assertTrivyReport(
    readJsonArtifact(artifact, "Trivy filesystem report"),
    "Trivy filesystem report",
    artifact,
  );
  const summary = summarizeTrivy(report);
  writeJsonArtifact(summaryArtifact, {
    gate: "fixed CRITICAL findings",
    artifact,
    ...summary,
  });
  return { ...summary, artifact, summaryArtifact };
}

function main() {
  const result = scanFilesystem();
  console.log(
    `Trivy filesystem: critical=${result.counts.critical} high=${result.counts.high} ` +
      `fixedCritical=${result.counts.fixedCritical} unfixedCritical=${result.counts.unfixedCritical}`,
  );
  console.log(formatTrivyFindings(result.findings));
  console.log(`JSON report: ${result.artifact}`);
  if (!result.ok) {
    console.error("Fixed CRITICAL filesystem findings remain; the gate is red.");
    process.exitCode = 1;
  }
}

if (isMainModule(import.meta.url)) {
  try {
    main();
  } catch (error) {
    reportFailure(error);
  }
}
