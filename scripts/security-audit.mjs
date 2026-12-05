import { join } from "node:path";
import {
  REPO_ROOT,
  SupplyChainError,
  ensureArtifactDir,
  isMainModule,
  npmInvocation,
  parseJsonArtifact,
  reportFailure,
  resolveArtifactDir,
  runTool,
  writeTextArtifact,
} from "./lib/supply-chain.mjs";

const SEVERITIES = ["info", "low", "moderate", "high", "critical"];

export function summarizeAudit(report) {
  if (report?.error) {
    throw new SupplyChainError(`npm audit service error: ${JSON.stringify(report.error)}`);
  }
  const raw = report?.metadata?.vulnerabilities;
  if (!raw || typeof raw !== "object") {
    throw new SupplyChainError("npm audit JSON has no metadata.vulnerabilities count.");
  }
  const counts = Object.fromEntries(SEVERITIES.map((severity) => [severity, Number(raw[severity] ?? 0)]));
  counts.total = Number(
    raw.total ?? SEVERITIES.reduce((total, severity) => total + counts[severity], 0),
  );
  return { ok: counts.critical === 0, counts };
}

export function runSecurityAudit({
  cwd = REPO_ROOT,
  artifactDir = resolveArtifactDir(),
  env = process.env,
  runCommand = runTool,
} = {}) {
  ensureArtifactDir(artifactDir);
  const artifact = join(artifactDir, "npm-audit.json");
  const stderrArtifact = join(artifactDir, "npm-audit.stderr.txt");
  const [command, prefix] = npmInvocation(env);
  const args = [
    ...prefix,
    "audit",
    "--omit=dev",
    "--audit-level=critical",
    "--package-lock-only",
    "--json",
  ];
  const result = runCommand(command, args, {
    cwd,
    env,
    allowFailure: true,
    missingHint: "Install Node.js with npm and run this command from the repository root.",
  });
  if (result.error) {
    throw new SupplyChainError(
      `npm is required but could not be executed (${result.error.message}). ` +
        "Install Node.js with npm and run this command from the repository root.",
    );
  }
  writeTextArtifact(artifact, result.stdout ?? "");
  if (result.stderr) writeTextArtifact(stderrArtifact, result.stderr);
  if (!String(result.stdout ?? "").trim()) {
    throw new SupplyChainError(
      `npm audit produced no JSON report (exit ${result.status ?? "unknown"}). See ${stderrArtifact}.`,
    );
  }
  const report = parseJsonArtifact(result.stdout, "npm audit", artifact);
  const summary = summarizeAudit(report);
  const ok = summary.ok && result.status === 0;
  if (summary.ok && result.status !== 0) {
    throw new SupplyChainError(
      `npm audit exited ${result.status} without a critical advisory. See ${artifact} and ${stderrArtifact}.`,
    );
  }
  return { ...summary, ok, status: result.status, artifact, stderrArtifact };
}

function main() {
  const result = runSecurityAudit();
  const { counts } = result;
  console.log(
    `npm production audit: critical=${counts.critical} high=${counts.high} ` +
      `moderate=${counts.moderate} low=${counts.low} total=${counts.total}`,
  );
  console.log(`Full audit JSON: ${result.artifact}`);
  if (!result.ok) {
    console.error("Critical production advisories remain; the full report includes every severity.");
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
