import { join } from "node:path";
import {
  REPO_ROOT,
  SupplyChainError,
  assertCycloneDX,
  assertTrivyReport,
  ensureArtifactDir,
  formatTrivyFindings,
  isMainModule,
  readJsonArtifact,
  reportFailure,
  resolveArtifactDir,
  runTool,
  summarizeTrivy,
  writeJsonArtifact,
} from "./lib/supply-chain.mjs";

const DEFAULT_IMAGES = {
  backend: process.env.VMR_BACKEND_IMAGE ?? "vmr-backend:scan",
  frontend: process.env.VMR_FRONTEND_IMAGE ?? "vmr-frontend:scan",
};

export function scanImages({
  images = [DEFAULT_IMAGES.backend, DEFAULT_IMAGES.frontend],
  artifactDir = resolveArtifactDir(),
  env = process.env,
  cwd = REPO_ROOT,
  runCommand = runTool,
} = {}) {
  if (!Array.isArray(images) || images.length !== 2 || images.some((image) => !image)) {
    throw new SupplyChainError(
      "Two image references are required: backend and frontend. Set VMR_BACKEND_IMAGE and VMR_FRONTEND_IMAGE or pass both arguments.",
    );
  }
  ensureArtifactDir(artifactDir);
  const labels = ["backend", "frontend"];
  for (const image of images) {
    runCommand("docker", ["image", "inspect", image], {
      cwd,
      env,
      missingHint:
        "Install Docker Desktop/Engine, build both images, then rerun npm run scan:images.",
    });
  }

  const scanned = {};
  for (const [index, label] of labels.entries()) {
    const image = images[index];
    const artifact = join(artifactDir, `trivy-${label}-image.json`);
    const sbomArtifact = join(artifactDir, `sbom-${label}-image-cyclonedx.json`);
    const result = runCommand(
      "trivy",
      [
        "image",
        "--format",
        "json",
        "--output",
        artifact,
        "--scanners",
        "vuln",
        "--severity",
        "HIGH,CRITICAL",
        "--exit-code",
        "0",
        image,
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
        `Trivy image scan for ${image} failed with exit code ${result.status}: ` +
          `${(result.stderr || result.stdout || "no diagnostic output").trim()}`,
      );
    }
    const report = assertTrivyReport(
      readJsonArtifact(artifact, `Trivy ${label} image report`),
      `Trivy ${label} image report`,
      artifact,
    );
    const summary = summarizeTrivy(report, { osOnly: true });

    runCommand(
      "trivy",
      [
        "image",
        "--format",
        "cyclonedx",
        "--output",
        sbomArtifact,
        "--scanners",
        "vuln",
        image,
      ],
      {
        cwd,
        env,
        missingHint: "Install Trivy and ensure the trivy executable is on PATH.",
      },
    );
    assertCycloneDX(
      readJsonArtifact(sbomArtifact, `Trivy ${label} image SBOM`),
      `Trivy ${label} image SBOM`,
      sbomArtifact,
    );
    scanned[label] = { image, artifact, sbomArtifact, ...summary };
  }

  const summaryArtifact = join(artifactDir, "image-scan-summary.json");
  const ok = Object.values(scanned).every((entry) => entry.ok);
  writeJsonArtifact(summaryArtifact, {
    gate: "fixed CRITICAL OS findings",
    generatedAt: new Date().toISOString(),
    ok,
    images: scanned,
  });
  return { ok, images: scanned, summaryArtifact };
}

function main() {
  const positional = process.argv.slice(2);
  const images = positional.length > 0 ? positional : undefined;
  const result = scanImages({ images });
  for (const [label, entry] of Object.entries(result.images)) {
    console.log(
      `Trivy ${label} image: critical=${entry.counts.critical} high=${entry.counts.high} ` +
        `fixedCriticalOs=${entry.counts.fixedCriticalOs} fixedCriticalNonOs=${entry.counts.fixedCritical - entry.counts.fixedCriticalOs}`,
    );
    console.log(formatTrivyFindings(entry.findings));
    console.log(`JSON report: ${entry.artifact}`);
    console.log(`CycloneDX SBOM: ${entry.sbomArtifact}`);
  }
  if (!result.ok) {
    console.error("Fixed CRITICAL OS findings remain in an application image; the gate is red.");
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
