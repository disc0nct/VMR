import { describe, expect, it } from "vitest";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
/**
 * C3 regression: the PostgreSQL deployment must actually have a migration path.
 *
 * backend/scripts/migrate-postgres.ts - the runner that creates the
 * CommandNonce / CommandResultReceipt / DeviceResultKey tables and their
 * indexes - was referenced by NOTHING: not by any package.json script, not by
 * docker-compose.yml, and backend/Dockerfile never COPYed scripts/ nor ran a
 * migration. backend/tsconfig.json has rootDir "src" with an include that
 * covers only the src tree, so the runner was not even compiled into dist.
 *
 * The result: `docker compose up` against PostgreSQL produced a database with
 * none of those tables, so every dispatch 500s and every device result 401s.
 * Remediation is entirely non-functional in Docker.
 *
 * These assertions deliberately look at the REAL build output and the REAL
 * deployment files rather than grepping for a script name. The coherence
 * matters more than any single line: a compiled-but-not-copied runner, a copied
 * runner that is shadowed by the compose bind mount, or an entrypoint that
 * ignores a migration failure all reproduce the same outage.
 */

// Resolved from THIS FILE, never from process.cwd(). The file lives in backend/tests/, so the
// two answers disagree the moment vitest is invoked from the repo root - which the root
// vitest.config.js explicitly invites, and which is why the root run exists at all.
//
// MEASURED: `npx vitest run` from the repo root made `read(backend, "Dockerfile")` resolve to
// <repoRoot>/Dockerfile, a file this repository does not have (the only two are
// backend/Dockerfile and frontend/Dockerfile), and the suite died with
//
//     ENOENT: no such file or directory, open '.../Dockerfile'
//
// while the identical run from backend/ passed. A suite that only works from one directory is a
// suite the root config cannot collect, and the failure names a Dockerfile rather than the cwd
// assumption, so it reads as a repository problem instead of the one it is. This repository has
// been bitten by cwd assumptions more than once; the module-level path in stale-test-db.ts
// carries the same rule for the same reason.
const backend = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const repoRoot = resolve(backend, "..");
const migrationDir = join(backend, "prisma", "postgres-migrations");
const baselineName = "20260924000000_baseline";
const runnerSource = join(backend, "scripts", "migrate-postgres.ts");

function read(...parts: string[]): string {
  // Normalize CRLF so the line-anchored assertions below mean what they say on
  // a Windows checkout as well as in the Linux container build.
  return readFileSync(join(...parts), "utf8").replace(/\r\n/g, "\n");
}

/** Run the real TypeScript compiler over a project, with no shell involved. */
// A real `tsc -p tsconfig.scripts.json` emit, not a config assertion. That
// takes ~4-5s on an idle machine, which sits directly on vitest's 5s default
// timeout - so under full-suite load (or with sibling lanes compiling at the
// same time) this test failed on CLOCK TIME while the build was fine. Measured:
// the file passes in isolation in 5.6s total. Budget generously rather than
// leave a load-dependent flake in the one suite that proves C3's runner is
// genuine build output.
const COMPILE_TIMEOUT_MS = 180_000;

function compileScriptsProject(outDir: string): void {
  const tsc = join(repoRoot, "node_modules", "typescript", "bin", "tsc");
  expect(existsSync(tsc), `typescript compiler not found at ${tsc}`).toBe(true);
  execFileSync(process.execPath, [tsc, "-p", "tsconfig.scripts.json", "--outDir", outDir], {
    cwd: backend,
    stdio: "pipe",
    encoding: "utf8",
  });
}

describe("C3: the PostgreSQL migration runner is real build output", () => {
  it("is present as source and is picked up by the typecheck project", () => {
    expect(existsSync(runnerSource)).toBe(true);
    const check = JSON.parse(read(backend, "tsconfig.check.json"));
    expect(check.include).toContain("scripts/**/*.ts");
  });

  it("compiles into a build artifact that actually exports the runner CLI", () => {
    // Emit the scripts project for real, into a throwaway directory, so this
    // asserts the build WORKS rather than that a config file mentions a path.
    const out = mkdtempSync(join(tmpdir(), "vmr-c3-emit-"));
    try {
      compileScriptsProject(out);
      const emitted = join(out, "migrate-postgres.js");
      expect(existsSync(emitted), `${emitted} was not emitted`).toBe(true);
      // The normal src build must stay src-only: widening include/rootDir to
      // reach scripts/ would drag every script into dist/main.js's output.
      expect(existsSync(join(out, "main.js"))).toBe(false);
      expect(existsSync(join(out, "src", "main.js"))).toBe(false);    } finally {
      rmSync(out, { recursive: true, force: true });
    }
  }, COMPILE_TIMEOUT_MS);

  it("exposes a working runMigrationCli from the compiled artifact", async () => {
    const out = mkdtempSync(join(tmpdir(), "vmr-c3-emit-cli-"));
    try {
      compileScriptsProject(out);
      const emitted = join(out, "migrate-postgres.js");
      const mod: any = await import(pathToFileURL(emitted).href);
      expect(typeof mod.runMigrationCli).toBe("function");
      expect(typeof mod.migratePostgres).toBe("function");
      // Real behaviour of the compiled runner, not a symbol check: a bad URL is
      // refused BEFORE any connection, with a non-zero exit.
      const logs: string[] = [];
      const originalError = console.error;
      console.error = (...args: unknown[]) => { logs.push(String(args[0])); };
      let code: number | undefined;
      try {
        code = await mod.runMigrationCli(["--database-url", "not-a-postgres-url", "--dir", migrationDir, "--baseline", join(migrationDir, baselineName, "migration.sql")]);
      } finally {
        console.error = originalError;
      }
      expect(code).toBe(1);
      expect(logs.join("\n")).toContain("MIGRATION_ARGUMENTS_INVALID");
    } finally {
      rmSync(out, { recursive: true, force: true });
    }
  }, COMPILE_TIMEOUT_MS);

  it("has a package.json script that runs the compiled runner", () => {
    const pkg = JSON.parse(read(backend, "package.json"));
    expect(pkg.scripts["build:scripts"]).toBeTruthy();
    const migrate = pkg.scripts["prisma:migrate:postgres"];
    expect(migrate, "package.json must expose an explicit postgres migration script").toBeTruthy();
    expect(migrate).toContain("dist-scripts/migrate-postgres.js");
    // The build must produce it, otherwise the script points at nothing.
    expect(pkg.scripts.build).toContain("build:scripts");
  });
});

describe("C3: the Docker image carries the runner", () => {
  const dockerfile = read(backend, "Dockerfile");

  // WHY THE PATHS BELOW ARE DERIVED FROM THE DECLARED BUILD CONTEXT, NOT RESTATED.
  //
  // This test asserted the literal spellings `COPY scripts ./scripts` and
  // `COPY tsconfig.scripts.json ./`. Those were correct while the build context was
  // `./backend`, and became WRONG the moment OP-010 moved it to the repository ROOT - where an
  // unprefixed `scripts` does not resolve at all, because the only `scripts` directory is
  // `backend/scripts`. The Dockerfile was fixed to `COPY backend/scripts ./scripts`, which is
  // correct, and this assertion was left behind asserting the spelling that no longer works.
  //
  // So the failure was real and the test was stale, which is the harder of the two to notice: the
  // test was named "the Docker image carries the runner" and it was asserting that the image could
  // not be built. A restated path is a second answer for one question, and the question here is
  // "where does the context start" - so it is asked ONCE, from `docker-compose.yml`, and the
  // prefix is computed from the answer.
  //
  // `scripts/documentation-contract.test.mjs` already checks the same property from the other side
  // (every COPY source must be reachable under the declared context, with a positive control that
  // the same predicate finds sources MISSING under a `./backend` context). Two gates on one quantity
  // is not redundancy if they read it differently - which is exactly what had happened here.

  /** The context `docker-compose.yml` declares for the backend image, e.g. "." or "./backend". */
  function declaredContext(): string {
    const compose = read(repoRoot, "docker-compose.yml");
    const m = compose.match(/context:\s*(\S+?),\s*dockerfile:\s*backend\/Dockerfile/);
    expect(
      m,
      "could not read the backend build context out of docker-compose.yml - a test that cannot " +
        "find the fact it depends on must fail, not default to an assumption",
    ).toBeTruthy();
    return m![1].replace(/^["']|["']$/g, "");
  }

  /** The COPY source spelling this context requires for a file under `backend/`. */
  function copySourceFor(backendRelative: string): RegExp {
    const ctx = declaredContext();
    const prefix = ctx === "." || ctx === "./" ? "backend/" : "";
    const escaped = (prefix + backendRelative).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return new RegExp(`^COPY ${escaped} `, "m");
  }

  it("copies the scripts source, the scripts tsconfig, and builds the runner", () => {
    expect(dockerfile).toMatch(copySourceFor("scripts"));
    expect(dockerfile).toMatch(copySourceFor("tsconfig.scripts.json"));
    expect(dockerfile).toMatch(/^RUN npx tsc -p tsconfig\.scripts\.json$/m);
  });

  it("runs the backend through an entrypoint that migrates first and fails closed", () => {
    // ENTRYPOINT (not CMD) is what guarantees ordering for any override.
    expect(dockerfile).toMatch(/^ENTRYPOINT \["\/usr\/local\/bin\/vmr-entrypoint\.sh"\]$/m);
    expect(dockerfile).toMatch(/^CMD \["node", "dist\/main\.js"\]$/m);
    expect(dockerfile).toMatch(/^COPY backend\/docker-entrypoint\.sh \/usr\/local\/bin\/vmr-entrypoint\.sh$/m);
    expect(dockerfile).toMatch(/^RUN chmod \+x \/usr\/local\/bin\/vmr-entrypoint\.sh$/m);
  });

  it("migrates before exec, and a migration failure stops the container", () => {
    const entrypoint = read(backend, "docker-entrypoint.sh");
    const lines = entrypoint.split("\n");
    // The runner INVOCATION (not the variable that names it) must be ordered
    // ahead of the server start.
    const invokeAt = lines.findIndex((line) => /^\s*node "\$\{RUNNER\}"/.test(line));
    const execAt = lines.findIndex((line) => /^\s*exec "\$@"/.test(line));
    expect(invokeAt, "the entrypoint must actually invoke the compiled migration runner").toBeGreaterThan(-1);
    expect(execAt, "the entrypoint must exec the container command").toBeGreaterThan(-1);
    expect(invokeAt).toBeLessThan(execAt);
    // `set -eu`: an unset DATABASE_URL aborts, and any non-zero migration exit
    // aborts too. `|| true` here would start a half-migrated backend, which is
    // the outage this whole change exists to prevent.
    expect(lines.some((line) => line.trim() === "set -eu")).toBe(true);
    expect(entrypoint).not.toMatch(/migrate-postgres\.js[^\n]*\|\|\s*true/);
    expect(entrypoint).not.toMatch(/migrate-postgres\.js[^\n]*;\s*node\s/);
    // The invocation passes all three arguments the runner requires.
    const invocation = lines.slice(invokeAt, execAt).join("\n");
    expect(invocation).toContain("--database-url");
    expect(invocation).toContain("--dir");
    expect(invocation).toContain("--baseline");
    // It points at the migrations the image actually ships, and at the real
    // baseline the runner insists on.
    expect(entrypoint).toContain("/app/prisma/postgres-migrations");
    expect(entrypoint).toContain("/app/dist-scripts/migrate-postgres.js");
    expect(entrypoint).toContain(`${baselineName}/migration.sql`);
  });
});

describe("C3: compose does not bypass the migration", () => {
  const compose = read(repoRoot, "docker-compose.yml");

  function backendService(): string {
    const lines = compose.split("\n");
    const start = lines.findIndex((line) => /^ {2}backend:$/.test(line));
    expect(start, "docker-compose.yml must define the backend service").toBeGreaterThan(-1);
    const end = lines.findIndex((line, index) => index > start && /^ {2}[a-zA-Z]/.test(line));
    return lines.slice(start, end === -1 ? lines.length : end).join("\n");
  }

  it("does not override the entrypoint or command that runs the migration", () => {
    const service = backendService();
    // A `command:` override would replace CMD but keep ENTRYPOINT (the migration
    // would still run); an `entrypoint:` override would remove it entirely.
    expect(service).not.toMatch(/^\s{4}entrypoint:/m);
    expect(service).not.toMatch(/migrate-postgres/);
  });

  it("keeps the compiled runner visible through the ./backend bind mount", () => {
    // ./backend:/app shadows every image path under /app, which is exactly why
    // /app/dist already needed its own anonymous volume. dist-scripts is the
    // same story: without a volume entry the fresh clone has no dist-scripts/
    // and the migration fails with MODULE_NOT_FOUND at container start.
    const volumes = backendService().match(/^\s{4}volumes: \[(.*)\]$/m);
    expect(volumes, "the backend service must declare its volumes list").toBeTruthy();
    const entries = volumes![1].split(",").map((part) => part.trim());
    expect(entries).toContain("/app/dist");
    expect(entries).toContain("/app/dist-scripts");
  });

  it("waits for a healthy PostgreSQL before the migration runs", () => {
    const service = backendService();
    expect(service).toMatch(/depends_on:\s*\n\s*postgres:\s*\{\s*condition:\s*service_healthy\s*\}/);
  });
});
