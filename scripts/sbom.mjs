import { join } from "node:path";
import {
  REPO_ROOT,
  SupplyChainError,
  assertCycloneDX,
  ensureArtifactDir,
  isMainModule,
  npmInvocation,
  parseJsonArtifact,
  readJsonArtifact,
  reportFailure,
  resolveArtifactDir,
  runTool,
  writeTextArtifact,
} from "./lib/supply-chain.mjs";

function common({ cwd, artifactDir, env, runCommand }) {
  return {
    cwd: cwd ?? REPO_ROOT,
    artifactDir: ensureArtifactDir(artifactDir ?? resolveArtifactDir()),
    env: env ?? process.env,
    runCommand: runCommand ?? runTool,
  };
}

export function generateNpmSbom(options = {}) {
  const { cwd, artifactDir, env, runCommand } = common(options);
  const artifact = join(artifactDir, "sbom-npm-cyclonedx.json");
  const [command, prefix] = npmInvocation(env);
  const result = runCommand(
    command,
    [...prefix, "sbom", "--sbom-format=cyclonedx"],
    {
      cwd,
      env,
      missingHint: "Install Node.js with npm 11+ and run this command from the repository root.",
    },
  );
  writeTextArtifact(artifact, result.stdout ?? "");
  const document = parseJsonArtifact(result.stdout ?? "", "npm sbom", artifact);
  assertCycloneDX(document, "npm sbom", artifact);
  return { artifact, components: document.components.length };
}

export function generateTrivyFsSbom(options = {}) {
  const { cwd, artifactDir, env, runCommand } = common(options);
  const artifact = join(artifactDir, "sbom-trivy-fs-cyclonedx.json");
  runCommand(
    "trivy",
    [
      "fs",
      "--format",
      "cyclonedx",
      "--output",
      artifact,
      "--scanners",
      "vuln",
      "--skip-dirs",
      "artifacts",
      "--exit-code",
      "0",
      ".",
    ],
    {
      cwd,
      env,
      missingHint: "Install Trivy and ensure the trivy executable is on PATH.",
    },
  );
  const document = readJsonArtifact(artifact, "Trivy filesystem SBOM");
  assertCycloneDX(document, "Trivy filesystem SBOM", artifact);
  return { artifact, components: document.components.length };
}

export function generateSbom({ scope = "all", ...options } = {}) {
  if (!["all", "npm", "trivy-fs"].includes(scope)) {
    throw new SupplyChainError(
      `Unknown SBOM scope ${JSON.stringify(scope)}. Use one of: all, npm, trivy-fs.`,
    );
  }
  const generated = [];
  if (scope === "all" || scope === "npm") generated.push(generateNpmSbom(options));
  if (scope === "all" || scope === "trivy-fs") generated.push(generateTrivyFsSbom(options));
  return { scope, artifacts: generated.map((entry) => entry.artifact), generated };
}

function main() {
  const scope = process.argv[2] ?? "all";
  const result = generateSbom({ scope });
  console.log(`SBOM scope: ${result.scope}`);
  for (const entry of result.generated) {
    console.log(`${entry.artifact}: ${entry.components} component(s)`);
  }
  console.log("These are separate inventories; they have not been merged or deduplicated.");
}

if (isMainModule(import.meta.url)) {
  try {
    main();
  } catch (error) {
    reportFailure(error);
  }
}
