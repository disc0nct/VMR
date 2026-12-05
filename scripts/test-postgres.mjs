#!/usr/bin/env node
/**
 * PostgreSQL parity gate.
 *
 * The backend suite deliberately treats PostgreSQL as optional on a laptop. This
 * wrapper makes it mandatory instead: an explicit VMR_TEST_POSTGRES_URL wins;
 * otherwise an isolated one-off instance of the EXISTING compose postgres service
 * is started with generated credentials on a free loopback port. No production
 * credential, compose project, volume, or dev.db is adopted.
 */
import { spawn } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, posix, resolve, win32 } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "..");
const composeFile = join(repoRoot, "docker-compose.yml");
const testFiles = [
  "tests/migration-provider.test.ts",
  "tests/postgres-migration-wiring.test.ts",
  "tests/migrate-postgres.test.ts",
  "src/worker/be-059-lease-missing-pg.test.ts",
];
const setupInstructions =
  "Set VMR_TEST_POSTGRES_URL to a disposable PostgreSQL 16+ database " +
  "(postgresql://<test-user>:<test-password>@127.0.0.1:<port>/<test-db>), " +
  "or install/start Docker with Compose v2 and rerun npm run test:pg. " +
  "DATABASE_URL and POSTGRES_PASSWORD are never used as test-server fallbacks.";

function errorText(error) {
  return error instanceof Error ? error.message : String(error);
}

function exitStatus(result) {
  if (typeof result.status === "number") return result.status;
  return 1;
}

function defaultNpmCli() {
  const candidates = [
    process.env.npm_execpath,
    join(dirname(process.execPath), "node_modules", "npm", "bin", "npm-cli.js"),
    "/usr/local/lib/node_modules/npm/bin/npm-cli.js",
    "/usr/lib/node_modules/npm/bin/npm-cli.js",
  ].filter(Boolean);
  const found = candidates.find((candidate) => existsSync(candidate));
  if (!found) {
    throw new Error(`npm's CLI entry could not be found. Run this command through npm (npm run test:pg). ${setupInstructions}`);
  }
  return found;
}

/** The real process boundary; tests replace only this external operation. */
function spawnCommand(command, args, { cwd, env, timeoutMs = 300_000, signal, ignoreAbort = false } = {}) {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(command, args, {
      cwd,
      env,
      windowsHide: true,
      stdio: "inherit",
    });
    let settled = false;
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (signal && !ignoreAbort) signal.removeEventListener("abort", abort);
      fn(value);
    };
    const abort = () => child.kill();
    const timer = setTimeout(() => {
      child.kill();
      finish(reject, new Error(`${command} did not finish within ${timeoutMs} ms`));
    }, timeoutMs);
    if (signal && !ignoreAbort) {
      if (signal.aborted) {
        child.kill();
        finish(reject, new Error("PostgreSQL parity run was interrupted"));
      } else {
        signal.addEventListener("abort", abort, { once: true });
      }
    }
    child.once("error", (error) => finish(reject, error));
    child.once("close", (status, signalName) => finish(resolvePromise, { status, signal: signalName }));
  });
}

function allocateLoopbackPort() {
  return new Promise((resolvePromise, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close((error) => error ? reject(error) : resolvePromise(port));
    });
  });
}

function sleep(ms) {
  return new Promise((resolvePromise) => setTimeout(resolvePromise, ms));
}

function explicitPostgresUrl(env) {
  const supplied = String(env.VMR_TEST_POSTGRES_URL ?? "").trim();
  if (!supplied) return null;
  let url;
  try {
    url = new URL(supplied);
  } catch (error) {
    throw new Error(`VMR_TEST_POSTGRES_URL is not a valid URL: ${errorText(error)}. ${setupInstructions}`);
  }
  if (url.protocol !== "postgresql:" && url.protocol !== "postgres:") {
    throw new Error(`VMR_TEST_POSTGRES_URL must use postgresql:// or postgres://, not ${url.protocol}. ${setupInstructions}`);
  }
  if (!url.hostname || !url.pathname || url.pathname === "/") {
    throw new Error(`VMR_TEST_POSTGRES_URL must name a host and a disposable database. ${setupInstructions}`);
  }
  return supplied;
}

/** Open a real connection and read the server version before any test process starts. */
async function preflightPostgres(url) {
  const require = createRequire(join(repoRoot, "backend", "package.json"));
  const { Client } = require("pg");
  const client = new Client({ connectionString: url, connectionTimeoutMillis: 5_000 });
  try {
    await client.connect();
    const result = await client.query("SHOW server_version_num");
    const serverVersionNum = Number(result.rows[0]?.server_version_num);
    if (!Number.isInteger(serverVersionNum)) throw new Error("the server did not return a numeric server_version_num");
    return { serverVersionNum };
  } catch (error) {
    throw new Error(`PostgreSQL preflight failed: ${errorText(error)}. ${setupInstructions}`);
  } finally {
    await client.end().catch(() => undefined);
  }
}

function sqliteUrlFor(root, databaseName) {
  return `file:${join(root, "backend", "prisma", databaseName).replace(/\\/g, "/")}`;
}

async function requireSuccess(run, label, command, args, options) {
  const result = await run(command, args, options);
  if (result.status !== 0) {
    throw new Error(`${label} failed with exit code ${exitStatus(result)}${result.signal ? ` (signal ${result.signal})` : ""}.`);
  }
}

async function startComposePostgres({ env, run, allocatePort, waitSleep, signal, log, onOwned }) {
  try {
    await requireSuccess(run, "Docker Compose availability check", "docker", ["compose", "version"], {
      cwd: repoRoot,
      env,
      timeoutMs: 30_000,
      signal,
    });
  } catch (error) {
    throw new Error(`Docker with Compose v2 is required when VMR_TEST_POSTGRES_URL is unset: ${errorText(error)}. ${setupInstructions}`);
  }

  const port = await allocatePort();
  const project = `vmr-pg-test-${randomUUID()}`;
  const container = `${project}-postgres`;
  const password = randomBytes(24).toString("base64url");
  const dockerEnv = {
    ...env,
    COMPOSE_PROJECT_NAME: project,
    POSTGRES_USER: "vmr_test",
    POSTGRES_PASSWORD: password,
    POSTGRES_DB: "vmr_test",
    VMR_PG_HOST_PORT: String(port),
  };
  const composeArgs = ["--project-name", project, "--file", composeFile];
  const owned = { project, container, password, port, composeArgs, env: dockerEnv };
  // Publish ownership BEFORE `run`: a command can create the container and then
  // fail, and the caller's finally must still remove that partial resource.
  onOwned(owned);

  // A unique project gives this run its own pgdata volume. `run` reuses the
  // existing service's image, port mapping and volume while -e replaces its
  // literal user/database for this one-off container only.
  await requireSuccess(run, "Disposable PostgreSQL startup", "docker", [
    ...composeArgs,
    "run",
    "--detach",
    "--service-ports",
    "--name",
    container,
    "--env",
    "POSTGRES_USER=vmr_test",
    "--env",
    "POSTGRES_DB=vmr_test",
    "postgres",
  ], {
    cwd: repoRoot,
    env: dockerEnv,
    timeoutMs: 180_000,
    signal,
  });

  const deadline = Date.now() + 180_000;
  while (Date.now() < deadline) {
    const probe = await run("docker", ["exec", container, "pg_isready", "-U", "vmr_test", "-d", "vmr_test"], {
      cwd: repoRoot,
      env: dockerEnv,
      timeoutMs: 15_000,
      signal,
    });
    if (probe.status === 0) {
      const url = `postgresql://vmr_test:${encodeURIComponent(password)}@127.0.0.1:${port}/vmr_test`;
      log(`Started disposable PostgreSQL project ${project} on 127.0.0.1:${port}.`);
      return { url, owned };
    }
    await waitSleep(1_000);
  }

  // Logs are diagnostic only; the health timeout remains a hard failure.
  await run("docker", ["logs", container], {
    cwd: repoRoot,
    env: dockerEnv,
    timeoutMs: 15_000,
    ignoreAbort: true,
  }).catch(() => ({ status: 1 }));
  throw new Error(`Disposable PostgreSQL did not become healthy within 180 seconds. Check the Docker logs above. ${setupInstructions}`);
}

async function safeRun(run, command, args, options) {
  try {
    return await run(command, args, options);
  } catch (error) {
    return { status: null, error };
  }
}

async function cleanupComposePostgres({ owned, run, signal }) {
  const failures = [];
  const options = {
    cwd: repoRoot,
    env: owned.env,
    timeoutMs: 120_000,
    ignoreAbort: true,
  };

  const removed = await safeRun(run, "docker", ["rm", "--force", owned.container], options);
  if (removed.status !== 0) {
    // A failed startup may never have created the container. Distinguish that
    // harmless case from a container that still exists; never call it clean on
    // an unavailable Docker daemon either.
    const inspected = await safeRun(run, "docker", ["container", "inspect", owned.container], options);
    if (inspected.status === 0) failures.push(`container ${owned.container} still exists`);
    else if (inspected.error) failures.push(`could not verify container removal: ${errorText(inspected.error)}`);
  }

  const down = await safeRun(run, "docker", [...owned.composeArgs, "down", "--volumes", "--remove-orphans"], options);
  if (down.status !== 0) {
    failures.push(`compose cleanup exited ${exitStatus(down)}${down.error ? `: ${errorText(down.error)}` : ""}`);
  }
  if (failures.length) throw new Error(`Disposable PostgreSQL cleanup failed: ${failures.join("; ")}.`);
}

export function normalizedResultPath(root, value, platform = process.platform) {
  const paths = platform === "win32" ? win32 : posix;
  // Resolve ALWAYS, including an absolute input. On Windows `C:/...` is
  // absolute but keeps forward slashes unless path.resolve normalises it; the
  // real Vitest JSON reporter emits that shape.
  const absolute = paths.resolve(root, String(value));
  return platform === "win32" ? absolute.toLowerCase() : absolute;
}

/** A zero Vitest exit is not enough: every selected file must really execute. */
export function verifyTestReport(reportPath, root, { platform = process.platform } = {}) {
  if (!existsSync(reportPath)) throw new Error("Vitest produced no machine-readable result report; parity is unverified.");
  let report;
  try {
    report = JSON.parse(readFileSync(reportPath, "utf8"));
  } catch (error) {
    throw new Error(`Vitest's result report is invalid JSON: ${errorText(error)}.`);
  }
  if (!report || !Array.isArray(report.testResults)) throw new Error("Vitest's result report has no testResults array.");
  if (!Number.isInteger(report.numTotalTests) || report.numTotalTests <= 0) {
    throw new Error("PostgreSQL parity discovered no tests; an empty run is not a pass.");
  }
  if (report.numPendingTests > 0 || report.numTodoTests > 0) {
    throw new Error(`PostgreSQL parity contained ${report.numPendingTests} skipped/pending and ${report.numTodoTests} todo tests; none are allowed.`);
  }
  if (report.success !== true || report.numFailedTests > 0) throw new Error("Vitest reported a failed PostgreSQL parity run.");

  const paths = platform === "win32" ? win32 : posix;
  const backend = paths.join(root, "backend");
  for (const relative of testFiles) {
    const expected = normalizedResultPath(backend, relative, platform);
    const matches = report.testResults.filter((entry) => normalizedResultPath(backend, entry?.name, platform) === expected);
    if (!matches.length) throw new Error(`PostgreSQL parity result report is missing ${relative}.`);
    for (const entry of matches) {
      if (!Array.isArray(entry.assertionResults) || entry.assertionResults.length === 0) {
        throw new Error(`${relative} discovered no tests; an empty file is not parity coverage.`);
      }
      const notPassed = entry.assertionResults.filter((assertion) => assertion?.status !== "passed");
      if (notPassed.length) {
        const states = [...new Set(notPassed.map((assertion) => assertion?.status || "unknown"))].join(", ");
        throw new Error(`${relative} contained skipped/pending/non-passing tests (${states}); none are allowed.`);
      }
    }
  }
}

/**
 * @param {object} [options]
 * @param {NodeJS.ProcessEnv} [options.env]
 * @param {Function} [options.run] External process seam used by the contract tests.
 * @returns {Promise<{exitCode:number, source:string, concerns:string[]}>}
 */
export async function runPostgresParity({
  env = process.env,
  run = spawnCommand,
  preflight = preflightPostgres,
  allocatePort = allocateLoopbackPort,
  waitSleep = sleep,
  npmCliPath = defaultNpmCli(),
  rootDir = repoRoot,
  tempRoot = tmpdir(),
  log = console.log,
  signal,
} = {}) {
  const concerns = [];
  let exitCode = 0;
  let source = "external";
  let owned = null;
  let temporaryDirectory = null;
  const backend = join(rootDir, "backend");

  try {
    const suppliedUrl = explicitPostgresUrl(env);
    let postgresUrl = suppliedUrl;
    if (!postgresUrl) {
      source = "docker";
      const started = await startComposePostgres({
        env,
        run,
        allocatePort,
        waitSleep,
        signal,
        log,
        onOwned: (resource) => { owned = resource; },
      });
      postgresUrl = started.url;
    } else {
      log("Using the explicit VMR_TEST_POSTGRES_URL; no Docker resources will be started or stopped.");
    }

    const checked = await preflight(postgresUrl);
    const serverVersionNum = Number(checked?.serverVersionNum);
    if (!Number.isInteger(serverVersionNum) || serverVersionNum < 160000) {
      throw new Error(`PostgreSQL 16+ is required for parity; server_version_num=${Number.isFinite(serverVersionNum) ? serverVersionNum : "unknown"}. ${setupInstructions}`);
    }
    log(`PostgreSQL preflight passed (server_version_num=${serverVersionNum}).`);

    temporaryDirectory = mkdtempSync(join(tempRoot, "vmr-postgres-parity-"));
    const reportPath = join(temporaryDirectory, "vitest-results.json");
    const databaseName = `test-pg-${randomUUID()}.db`;
    const testEnv = {
      ...env,
      VMR_TEST_POSTGRES_URL: postgresUrl,
      VMR_REQUIRE_POSTGRES: "1",
      VMR_TEST_DB: databaseName,
      DATABASE_URL: sqliteUrlFor(rootDir, databaseName),
    };
    delete testEnv.VMR_MIGRATION_POSTGRES_URL;
    const npmOptions = { cwd: rootDir, env: testEnv, timeoutMs: 300_000, signal };

    await requireSuccess(run, "SQLite Prisma client generation", process.execPath, [
      npmCliPath,
      "--workspace",
      "backend",
      "run",
      "prisma:generate:sqlite",
    ], npmOptions);
    await requireSuccess(run, "Isolated test-input provisioning", process.execPath, [
      npmCliPath,
      "--workspace",
      "backend",
      "run",
      "test:provision",
      "--",
      "--ci",
    ], npmOptions);

    const testResult = await run(process.execPath, [
      npmCliPath,
      "--workspace",
      "backend",
      "exec",
      "--",
      "vitest",
      "run",
      ...testFiles,
      "--fileParallelism=false",
      "--passWithNoTests=false",
      "--reporter=default",
      "--reporter=json",
      `--outputFile=${reportPath}`,
    ], { ...npmOptions, timeoutMs: 30 * 60_000 });

    if (testResult.status !== 0) {
      exitCode = exitStatus(testResult);
      concerns.push(`PostgreSQL parity tests failed with exit code ${exitCode}${testResult.signal ? ` (signal ${testResult.signal})` : ""}.`);
    } else {
      try {
        verifyTestReport(reportPath, rootDir);
      } catch (error) {
        exitCode = 1;
        concerns.push(errorText(error));
      }
    }
  } catch (error) {
    exitCode = 1;
    concerns.push(errorText(error));
  } finally {
    if (owned) {
      try {
        await cleanupComposePostgres({ owned, run, signal });
      } catch (error) {
        concerns.push(errorText(error));
        if (exitCode === 0) exitCode = 1;
      }
    }
    if (temporaryDirectory) {
      try {
        rmSync(temporaryDirectory, { recursive: true, force: true });
      } catch (error) {
        concerns.push(`Could not remove temporary parity report directory: ${errorText(error)}.`);
        if (exitCode === 0) exitCode = 1;
      }
    }
  }

  return { exitCode, source, concerns };
}

async function main() {
  const controller = new AbortController();
  const interrupt = () => controller.abort();
  process.once("SIGINT", interrupt);
  process.once("SIGTERM", interrupt);
  try {
    const result = await runPostgresParity({ signal: controller.signal });
    for (const concern of result.concerns) console.error(`[test:pg] ${concern}`);
    process.exitCode = result.exitCode;
  } finally {
    process.removeListener("SIGINT", interrupt);
    process.removeListener("SIGTERM", interrupt);
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    console.error(`[test:pg] ${errorText(error)}`);
    process.exitCode = 1;
  });
}
