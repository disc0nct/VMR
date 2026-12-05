import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { test } from "node:test";

const repo = resolve(import.meta.dirname, "..");
const scriptUrl = pathToFileURL(join(repo, "scripts", "test-postgres.mjs")).href;
const targetFiles = [
  "tests/migration-provider.test.ts",
  "tests/postgres-migration-wiring.test.ts",
  "tests/migrate-postgres.test.ts",
  "src/worker/be-059-lease-missing-pg.test.ts",
];
const externalUrl = "postgresql://external_test:external_secret@127.0.0.1:55441/external_test";

async function runner() {
  return import(scriptUrl);
}

function report({ pending = false, empty = false } = {}) {
  if (empty) {
    return {
      numTotalTests: 0,
      numPassedTests: 0,
      numFailedTests: 0,
      numPendingTests: 0,
      numTodoTests: 0,
      success: true,
      testResults: [],
    };
  }
  return {
    numTotalTestSuites: 3,
    numPassedTestSuites: pending ? 2 : 3,
    numFailedTestSuites: pending ? 1 : 0,
    numPendingTestSuites: 0,
    numTotalTests: 3,
    numPassedTests: pending ? 2 : 3,
    numFailedTests: 0,
    numPendingTests: pending ? 1 : 0,
    numTodoTests: 0,
    success: !pending,
    testResults: targetFiles.map((file, index) => ({
      name: join(repo, "backend", file),
      status: pending && index === 0 ? "failed" : "passed",
      assertionResults: [{
        fullName: `${file} executes its contract`,
        title: "executes its contract",
        status: pending && index === 0 ? "pending" : "passed",
      }],
    })),
  };
}

function outputFileFrom(args) {
  const inline = args.find((arg) => arg.startsWith("--outputFile="));
  if (inline) return inline.slice("--outputFile=".length);
  const index = args.indexOf("--outputFile");
  return index >= 0 ? args[index + 1] : null;
}

function isVitestCall(call) {
  return call.args.includes("vitest") || call.args.some((arg) => arg.endsWith("vitest.mjs"));
}

function optionValue(args, ...names) {
  for (const name of names) {
    const index = args.indexOf(name);
    if (index >= 0) return args[index + 1];
    const inline = args.find((arg) => arg.startsWith(`${name}=`));
    if (inline) return inline.slice(name.length + 1);
  }
  return null;
}

function harness({ env = {}, behave, allocatePort = async () => 55439, preflight, tempRoot } = {}) {
  const calls = [];
  const preflights = [];
  const temp = tempRoot || mkdtempSync(join(tmpdir(), "vmr-pg-contract-"));
  const defaultBehavior = (call) => {
    if (call.command === "docker") {
      if (call.args.includes("version")) return { status: 0 };
      if (call.args.includes("pg_isready")) return { status: 0 };
      return { status: 0 };
    }
    if (isVitestCall(call)) {
      const outputFile = outputFileFrom(call.args);
      assert.ok(outputFile, "the real Vitest invocation must request a machine-readable result file");
      writeFileSync(outputFile, JSON.stringify(report()), "utf8");
    }
    return { status: 0 };
  };
  return {
    tempRoot: temp,
    calls,
    preflights,
    async runWith(runBehavior = defaultBehavior) {
      const { runPostgresParity } = await runner();
      try {
        return await runPostgresParity({
          env,
          rootDir: repo,
          npmCliPath: join(repo, "node_modules", "npm", "bin", "npm-cli.js"),
          tempRoot: temp,
          allocatePort,
          preflight: async (url) => {
            preflights.push(url);
            return preflight ? preflight(url) : { serverVersionNum: 160016 };
          },
          sleep: async () => {},
          log: () => {},
          run: async (command, args, options) => {
            const call = { command, args, options };
            calls.push(call);
            const result = await (behave || runBehavior)(call);
            assert.equal(typeof result.status, "number", `fake command returned no numeric exit status: ${command} ${args.join(" ")}`);
            return result;
          },
        });
      } finally {
        rmSync(temp, { recursive: true, force: true });
      }
    },
  };
}

test("an explicit test URL is preserved, PostgreSQL is mandatory, and every parity file runs without skip eligibility", async () => {
  const h = harness({
    env: {
      VMR_TEST_POSTGRES_URL: externalUrl,
      VMR_REQUIRE_POSTGRES: "0",
      DATABASE_URL: "postgresql://operator:operator_secret@production.invalid/vmr",
      POSTGRES_PASSWORD: "operator_secret",
    },
  });
  const result = await h.runWith();

  assert.equal(result.exitCode, 0, result.concerns.join("\n"));
  assert.deepEqual(h.preflights, [externalUrl], "the real server preflight must receive the selected URL before Vitest");
  assert.equal(h.calls.some((call) => call.command === "docker"), false, "an external test server must not start or stop Docker resources");
  const vitest = h.calls.find(isVitestCall);
  assert.ok(vitest, "the parity tests did not run");
  assert.equal(vitest.options.env.VMR_TEST_POSTGRES_URL, externalUrl);
  assert.equal(vitest.options.env.VMR_REQUIRE_POSTGRES, "1");
  assert.match(String(vitest.options.env.DATABASE_URL), /^file:.*test-pg-[a-f0-9-]+\.db$/, "the backend fixture must use this run's isolated SQLite lane, never an ambient production URL");
  assert.doesNotMatch(String(vitest.options.env.DATABASE_URL), /operator_secret|dev\.db/);
  assert.match(String(vitest.options.env.VMR_TEST_DB), /^test-pg-[a-f0-9-]+\.db$/);
  assert.notEqual(vitest.options.env.VMR_TEST_DB, "dev.db");
  for (const file of targetFiles) assert.ok(vitest.args.includes(file), `parity file was not selected: ${file}`);
  assert.ok(vitest.args.includes("--fileParallelism=false"));
  assert.ok(vitest.args.includes("--passWithNoTests=false"));
  assert.equal(h.calls.some((call) => call.args.includes("down")), false, "an external server must be left running");
  assert.equal(existsSync(h.tempRoot), false, "the runner leaked its temporary result directory");
});

test("Docker mode starts the existing postgres service in an isolated project with generated test-only credentials and cleans up that project", async () => {
  let readinessChecks = 0;
  const h = harness({
    env: {
      POSTGRES_PASSWORD: "operator_secret",
      COMPOSE_PROJECT_NAME: "vmr",
      VMR_PG_HOST_PORT: "5432",
    },
    allocatePort: async () => 55439,
    behave: (call) => {
      if (call.command === "docker" && call.args.includes("pg_isready")) {
        readinessChecks += 1;
        return { status: readinessChecks === 1 ? 1 : 0 };
      }
      if (call.command === "docker" && call.args.includes("version")) return { status: 0 };
      if (isVitestCall(call)) {
        writeFileSync(outputFileFrom(call.args), JSON.stringify(report()), "utf8");
      }
      return { status: 0 };
    },
  });
  const result = await h.runWith();

  assert.equal(result.exitCode, 0, result.concerns.join("\n"));
  assert.equal(result.source, "docker");
  assert.ok(readinessChecks >= 2, "the runner did not wait through a not-ready response");
  const start = h.calls.find((call) => call.command === "docker" && call.args.includes("run") && call.args.includes("postgres"));
  assert.ok(start, "the existing compose postgres service was not started");
  const project = optionValue(start.args, "--project-name", "-p");
  const container = optionValue(start.args, "--name");
  assert.match(project, /^vmr-pg-test-[a-f0-9-]+$/);
  assert.notEqual(project, "vmr", "the operator's existing compose project must never be adopted");
  assert.ok(container);
  assert.ok(start.args.includes("--service-ports"));
  assert.equal(start.options.env.VMR_PG_HOST_PORT, "55439");
  assert.equal(start.options.env.POSTGRES_USER, "vmr_test");
  assert.equal(start.options.env.POSTGRES_DB, "vmr_test");
  assert.notEqual(start.options.env.POSTGRES_PASSWORD, "operator_secret");
  assert.ok(start.options.env.POSTGRES_PASSWORD.length >= 16);

  const vitest = h.calls.find(isVitestCall);
  assert.ok(vitest);
  const url = new URL(vitest.options.env.VMR_TEST_POSTGRES_URL);
  assert.equal(url.protocol, "postgresql:");
  assert.equal(url.hostname, "127.0.0.1");
  assert.equal(url.port, "55439");
  assert.equal(url.username, "vmr_test");
  assert.equal(url.pathname, "/vmr_test");
  assert.equal(decodeURIComponent(url.password), start.options.env.POSTGRES_PASSWORD);
  assert.deepEqual(h.preflights, [vitest.options.env.VMR_TEST_POSTGRES_URL], "the started server must pass a real connection/version preflight before Vitest");
  assert.equal(vitest.options.env.VMR_REQUIRE_POSTGRES, "1");

  const removed = h.calls.find((call) => call.command === "docker" && call.args.includes("rm"));
  assert.ok(removed, "the started container was not explicitly removed");
  assert.ok(removed.args.includes(container));
  const down = h.calls.find((call) => call.command === "docker" && call.args.includes("down"));
  assert.ok(down, "the started project's database volume was not removed");
  assert.equal(optionValue(down.args, "--project-name", "-p"), project);
  assert.ok(down.args.includes("--volumes"));
  assert.equal(h.calls.at(-1), down, "cleanup must happen after the test process exits");
});

test("a malformed explicit URL fails before Docker or tests and never falls back to DATABASE_URL", async () => {
  const h = harness({ env: { VMR_TEST_POSTGRES_URL: "file:./dev.db", DATABASE_URL: externalUrl } });
  const result = await h.runWith();

  assert.notEqual(result.exitCode, 0);
  assert.match(result.concerns.join("\n"), /VMR_TEST_POSTGRES_URL/);
  assert.match(result.concerns.join("\n"), /postgres/i);
  assert.equal(h.calls.length, 0, "a SQLite/production fallback reached a command");
});

test("no external URL and no Docker runtime is a hard failure with setup instructions, not a skipped test", async () => {
  const h = harness({
    env: { DATABASE_URL: "postgresql://operator:operator_secret@production.invalid/vmr" },
    behave: () => { throw Object.assign(new Error("spawn docker ENOENT"), { code: "ENOENT" }); },
  });
  const result = await h.runWith();

  assert.notEqual(result.exitCode, 0);
  assert.match(result.concerns.join("\n"), /VMR_TEST_POSTGRES_URL/);
  assert.match(result.concerns.join("\n"), /Docker/);
  assert.equal(h.calls.some(isVitestCall), false, "a missing runtime silently ran the tests");
  assert.equal(h.calls.some((call) => call.args.includes("down")), false, "the runner claimed a Docker resource it never started");
});

test("an unreachable external server fails the real preflight before npm or Vitest", async () => {
  const h = harness({
    env: { VMR_TEST_POSTGRES_URL: externalUrl },
    preflight: async () => { throw new Error("connect ECONNREFUSED 127.0.0.1:55441"); },
  });
  const result = await h.runWith();

  assert.notEqual(result.exitCode, 0);
  assert.match(result.concerns.join("\n"), /PostgreSQL 16\+|preflight|connect/i);
  assert.equal(h.calls.some(isVitestCall), false, "Vitest ran before the real server preflight");
  assert.equal(h.calls.some((call) => call.args.includes("prisma:generate:sqlite")), false, "Prisma generation ran before the real server preflight");
});

test("a server older than PostgreSQL 16 is rejected before tests", async () => {
  const h = harness({
    env: { VMR_TEST_POSTGRES_URL: externalUrl },
    preflight: async () => ({ serverVersionNum: 150013 }),
  });
  const result = await h.runWith();

  assert.notEqual(result.exitCode, 0);
  assert.match(result.concerns.join("\n"), /160000|PostgreSQL 16\+/);
  assert.equal(h.calls.some(isVitestCall), false);
});

test("a failed test exit code survives cleanup unchanged", async () => {
  const h = harness({
    env: { VMR_TEST_POSTGRES_URL: externalUrl },
    behave: (call) => isVitestCall(call) ? { status: 23 } : { status: 0 },
  });
  const result = await h.runWith();
  assert.equal(result.exitCode, 23);
});

test("Docker cleanup still runs after a failed test and preserves that failure", async () => {
  const h = harness({
    env: {},
    behave: (call) => {
      if (call.command === "docker" && call.args.includes("version")) return { status: 0 };
      if (isVitestCall(call)) return { status: 17 };
      return { status: 0 };
    },
  });
  const result = await h.runWith();

  assert.equal(result.exitCode, 17);
  const down = h.calls.find((call) => call.command === "docker" && call.args.includes("down"));
  assert.ok(down, "a failing test bypassed the finally cleanup");
  assert.ok(down.args.includes("--volumes"));
});

test("a failed Docker start is cleaned up and never reaches npm or Vitest", async () => {
  const h = harness({
    env: {},
    behave: (call) => {
      if (call.command === "docker" && call.args.includes("version")) return { status: 0 };
      if (call.command === "docker" && call.args.includes("run")) return { status: 1 };
      if (call.command === "docker" && call.args.includes("rm")) return { status: 1 };
      if (call.command === "docker" && call.args.includes("inspect")) return { status: 1 };
      return { status: 0 };
    },
  });
  const result = await h.runWith();

  assert.notEqual(result.exitCode, 0);
  assert.equal(h.calls.some(isVitestCall), false);
  assert.ok(h.calls.some((call) => call.command === "docker" && call.args.includes("down")), "a partially started project was not cleaned up");
});

test("a zero-exit Vitest report containing a skipped test is rejected", async () => {
  const h = harness({
    env: { VMR_TEST_POSTGRES_URL: externalUrl },
    behave: (call) => {
      if (isVitestCall(call)) writeFileSync(outputFileFrom(call.args), JSON.stringify(report({ pending: true })), "utf8");
      return { status: 0 };
    },
  });
  const result = await h.runWith();

  assert.notEqual(result.exitCode, 0, "a skipped PostgreSQL gate was accepted as a pass");
  assert.match(result.concerns.join("\n"), /skip|pending/i);
});

test("a zero-exit Vitest run that discovered no tests is rejected", async () => {
  const h = harness({
    env: { VMR_TEST_POSTGRES_URL: externalUrl },
    behave: (call) => {
      if (isVitestCall(call)) writeFileSync(outputFileFrom(call.args), JSON.stringify(report({ empty: true })), "utf8");
      return { status: 0 };
    },
  });
  const result = await h.runWith();

  assert.notEqual(result.exitCode, 0, "an empty parity run was accepted as a pass");
  assert.match(result.concerns.join("\n"), /no tests|zero|empty/i);
});

test("a zero-exit Vitest run without its result report is rejected", async () => {
  const h = harness({ env: { VMR_TEST_POSTGRES_URL: externalUrl } });
  const result = await h.runWith((call) => ({ status: isVitestCall(call) ? 0 : 0 }));

  assert.notEqual(result.exitCode, 0, "missing evidence was accepted as a pass");
  assert.match(result.concerns.join("\n"), /report|result|evidence/i);
});

test("cleanup failure turns a green test run into a failure and is reported", async () => {
  const h = harness({
    env: {},
    behave: (call) => {
      if (call.command === "docker" && call.args.includes("version")) return { status: 0 };
      if (call.command === "docker" && call.args.includes("rm")) return { status: 1 };
      if (call.command === "docker" && call.args.includes("inspect")) return { status: 0 };
      if (call.command === "docker" && call.args.includes("down")) return { status: 1 };
      if (isVitestCall(call)) writeFileSync(outputFileFrom(call.args), JSON.stringify(report()), "utf8");
      return { status: 0 };
    },
  });
  const result = await h.runWith();

  assert.notEqual(result.exitCode, 0, "a leaked disposable database was reported as a clean run");
  assert.match(result.concerns.join("\n"), /cleanup/i);
});

test("a real Vitest report shape with Windows forward-slash paths is accepted", async () => {
  const dir = mkdtempSync(join(tmpdir(), "vmr-pg-report-win-"));
  try {
    const { verifyTestReport } = await runner();
    const value = report();
    value.testResults = targetFiles.map((file, index) => ({
      ...value.testResults[index],
      name: `C:/work/repo/backend/${file}`,
    }));
    const file = join(dir, "vitest.json");
    writeFileSync(file, JSON.stringify(value), "utf8");
    assert.doesNotThrow(() => verifyTestReport(file, "C:\\work\\repo", { platform: "win32" }));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a real Vitest report shape with Linux absolute paths is accepted", async () => {
  const dir = mkdtempSync(join(tmpdir(), "vmr-pg-report-linux-"));
  try {
    const { verifyTestReport } = await runner();
    const value = report();
    value.testResults = targetFiles.map((file, index) => ({
      ...value.testResults[index],
      name: `/work/repo/backend/${file}`,
    }));
    const file = join(dir, "vitest.json");
    writeFileSync(file, JSON.stringify(value), "utf8");
    assert.doesNotThrow(() => verifyTestReport(file, "/work/repo", { platform: "linux" }));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a malformed result report is rejected and its temporary file is removed", async () => {
  const h = harness({ env: { VMR_TEST_POSTGRES_URL: externalUrl } });
  let reportPath;
  const result = await h.runWith((call) => {
    if (isVitestCall(call)) {
      reportPath = outputFileFrom(call.args);
      writeFileSync(reportPath, "{not-json", "utf8");
    }
    return { status: 0 };
  });

  assert.notEqual(result.exitCode, 0, "malformed test evidence was accepted as a pass");
  assert.match(result.concerns.join("\n"), /report|result|evidence|json/i);
  assert.ok(reportPath);
  assert.equal(existsSync(reportPath), false, "the malformed machine-readable report survived cleanup");
});
