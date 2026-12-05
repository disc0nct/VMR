import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  REPO_ROOT,
  SupplyChainError,
  ensureArtifactDir,
  isMainModule,
  reportFailure,
  resolveArtifactDir,
  runTool,
  writeTextArtifact,
} from "./lib/supply-chain.mjs";

export const GOVULNCHECK_PACKAGE = "golang.org/x/vuln/cmd/govulncheck@v1.10.0";

export function parseGoDirective(goMod) {
  const match = /^go\s+(\d+\.\d+(?:\.\d+)?)\s*$/m.exec(goMod);
  if (!match) throw new SupplyChainError("agent/supervisor/go.mod has no parseable go directive.");
  return match[1];
}

function versionParts(version) {
  const parts = String(version).split(".").map(Number);
  if (parts.some((part) => !Number.isInteger(part))) {
    throw new SupplyChainError(`Cannot compare Go version ${JSON.stringify(version)}.`);
  }
  return [parts[0] ?? 0, parts[1] ?? 0, parts[2] ?? 0];
}

export function compareGoVersions(actual, floor) {
  const left = versionParts(actual);
  const right = versionParts(floor);
  for (let index = 0; index < 3; index += 1) {
    if (left[index] !== right[index]) return left[index] > right[index];
  }
  return true;
}

export function runGovulncheck({
  moduleDir = join(REPO_ROOT, "agent", "supervisor"),
  artifactDir = resolveArtifactDir(),
  env = process.env,
  runCommand = runTool,
} = {}) {
  ensureArtifactDir(artifactDir);
  const floor = parseGoDirective(readFileSync(join(moduleDir, "go.mod"), "utf8"));
  const versionResult = runCommand("go", ["version"], {
    cwd: moduleDir,
    env,
    missingHint:
      "Install the Go version declared by agent/supervisor/go.mod and ensure go is on PATH.",
  });
  const versionMatch = /go version go(\d+\.\d+(?:\.\d+)?)/.exec(versionResult.stdout ?? "");
  if (!versionMatch) {
    throw new SupplyChainError(`Could not parse go version output: ${versionResult.stdout}`);
  }
  const toolchain = versionMatch[1];
  if (!compareGoVersions(toolchain, floor)) {
    throw new SupplyChainError(
      `Local Go ${toolchain} is older than the repository floor ${floor}. Install Go ${floor}+ and rerun.`,
    );
  }

  const artifact = join(artifactDir, "govulncheck.txt");
  const result = runCommand("go", ["run", GOVULNCHECK_PACKAGE, "./..."], {
    cwd: moduleDir,
    env,
    allowFailure: true,
    missingHint:
      "Install the Go version declared by agent/supervisor/go.mod and ensure go is on PATH.",
  });
  writeTextArtifact(artifact, result.stdout ?? "");
  if (result.stderr) writeTextArtifact(`${artifact}.stderr.txt`, result.stderr);
  return {
    ok: result.status === 0,
    status: result.status,
    floor,
    toolchain,
    artifact,
  };
}

function main() {
  const result = runGovulncheck();
  console.log(
    `govulncheck: Go floor=${result.floor} toolchain=${result.toolchain} status=${result.status}`,
  );
  console.log(`Output artifact: ${result.artifact}`);
  if (!result.ok) {
    console.error(
      "govulncheck failed or found a reachable vulnerability; inspect the output artifact.",
    );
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
