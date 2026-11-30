/**
 * P2 Task 30 — THE BOOT ORDER, PROVEN WITHOUT DOCKER.
 *
 * Run: npx vitest run scripts/compose-bootstrap.contract.test.mjs
 *
 * What was wrong (the defect class this file exists to close):
 *   - docker-compose.yml had no migration PHASE. The API's schema was created by
 *     its own container entrypoint, so the API was published, its port bound and
 *     its health endpoint answering while the schema was still being built - the
 *     exact window in which every command dispatch 500s and every device result
 *     401s. `frontend` then waited on `service_started`, i.e. on the API
 *     container existing, not on the API working.
 *   - setup-onprem.sh started the whole stack in one `up -d` and only afterwards
 *     ran its own migrate step, and it did so from INSIDE the already-running
 *     backend container.
 *   - Nothing in the stack had a healthcheck, so there was no health edge for
 *     anything to gate on.
 *
 * How this file proves the fix, with no Docker anywhere:
 *   1. docker-compose.yml is PARSED (js-yaml) and the BOOT GRAPH is asserted as
 *      a graph: a one-shot migrate job, a completion edge into the API, health
 *      edges after it, and an acyclic order. This is the deployment MODEL, not a
 *      grep for a string.
 *   2. The declared healthcheck of each service is EXECUTED - the shipped
 *      `node -e` program, run for real, against real listeners that answer 200,
 *      500, and nothing at all. A declared probe that exits 0 against a broken
 *      service is decoration, and this is what catches that.
 *   3. backend/docker-entrypoint.sh is EXECUTED with a recording stub in place
 *      of `node`: the migration must run BEFORE the application command, and a
 *      failed migration must stop the application from starting at all.
 *   4. setup-onprem.sh is EXECUTED for real in a throwaway sandbox with the
 *      privileged commands stubbed, and the ORDER OF THE DOCKER CALLS it makes
 *      is asserted: migrate completes before the application is ever started,
 *      and a failed migration stops the installer before it starts anything.
 *
 * Docker is deliberately not required and never invoked: a test that needs a
 * live compose stack is a test that cannot fail on a developer box, and this
 * campaign has no Docker.
 */
import { describe, expect, it } from "vitest";
import { spawn, spawnSync } from "node:child_process";
import { createServer } from "node:http";
import { createServer as createTlsServer } from "node:https";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const repo = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (path) => readFileSync(join(repo, path), "utf8");
const yaml = require("js-yaml");

// ---------------------------------------------------------------------------
// The deployment model
// ---------------------------------------------------------------------------
const model = () => yaml.load(read("docker-compose.yml"));

const dependsOn = (compose, service) => compose.services?.[service]?.depends_on ?? {};
const conditionOf = (compose, service, dep) => {
  const edge = dependsOn(compose, service)[dep];
  if (edge == null) return null;
  return typeof edge === "string" ? edge : edge.condition;
};
const healthcheckOf = (compose, service) => compose.services?.[service]?.healthcheck ?? null;

/** Every service the operator/agent reaches, i.e. the ones that must be gated. */
const APP_SERVICES = ["backend", "frontend", "console-tls"];

/**
 * Topological order of the boot graph, restricted to `depends_on` edges.
 * Returns null when the graph contains a cycle - which for a readiness graph
 * means an unsatisfiable wait, and is the thing "without a circular readiness
 * dependency" is about.
 */
function bootOrder(compose) {
  const names = Object.keys(compose.services ?? {});
  const state = new Map();
  const order = [];
  const cycles = [];
  const visit = (name, trail) => {
    if (state.get(name) === "done") return;
    if (state.get(name) === "open") {
      cycles.push([...trail, name].join(" -> "));
      return;
    }
    state.set(name, "open");
    for (const dep of Object.keys(dependsOn(compose, name))) {
      if (names.includes(dep)) visit(dep, [...trail, name]);
    }
    state.set(name, "done");
    order.push(name);
  };
  for (const name of names) visit(name, []);
  return { order, cycles };
}

describe("the compose boot graph migrates before the application starts", () => {
  it("declares a one-shot migration job that depends on a HEALTHY postgres", () => {
    const compose = model();
    const migrate = compose.services?.migrate;
    expect(migrate, "there must be a dedicated migration phase, not a side effect of the API container").toBeTruthy();
    // A job, not a service that stays up: it must not be restarted into a loop.
    expect(String(migrate.restart)).toBe("no");
    expect(conditionOf(compose, "migrate", "postgres")).toBe("service_healthy");
    // It must publish nothing: it is a migration, not an access path.
    expect(migrate.ports ?? []).toHaveLength(0);
  });

  it("the migration job runs the SAME migration code path the API image would, not a second implementation", () => {
    const compose = model();
    const migrate = compose.services.migrate;
    // Overriding `entrypoint` here would DELETE the migration step the image
    // already performs (backend/Dockerfile ENTRYPOINT -> vmr-entrypoint.sh).
    expect(migrate.entrypoint, "the migrate service must not override the image entrypoint that applies the migrations").toBeUndefined();
    // `command` is only what the entrypoint execs AFTER migrating, so it must be
    // something that exits immediately: a server here would hang the boot.
    const command = migrate.command;
    expect(Array.isArray(command)).toBe(true);
    expect(command.join(" ")).toMatch(/^(true|\/bin\/true)$/);
    // The entrypoint refuses to migrate without a database, so the job has to
    // carry the same DATABASE_URL the API uses.
    const env = migrate.environment ?? {};
    expect(String(env.DATABASE_URL)).toContain("postgres://");
    expect(String(env.DATABASE_URL)).toContain("@postgres:5432/");
  });

  it("the API does not start until the migration job has exited successfully", () => {
    const compose = model();
    expect(
      conditionOf(compose, "backend", "migrate"),
      "the API must wait for the migration JOB to complete, not merely for the job container to start",
    ).toBe("service_completed_successfully");
  });

  it("the console waits for a HEALTHY API, not for an API container to exist", () => {
    const compose = model();
    expect(
      conditionOf(compose, "frontend", "backend"),
      "the console used to depend on `service_started`, which is true while the API is still failing to bind",
    ).toBe("service_healthy");
  });

  it("every application service has a health signal for the next edge to gate on", () => {
    const compose = model();
    for (const service of ["backend", "frontend"]) {
      const hc = healthcheckOf(compose, service);
      expect(hc, `${service} has dependents that gate on service_healthy, so ${service} must define a healthcheck`).toBeTruthy();
      expect(Array.isArray(hc.test) && hc.test[0]).toBe("CMD");
      expect(hc.test[1]).toBe("node");
      expect(hc.test[2]).toBe("-e");
      expect(hc.test[3]).toContain("process.exit");
      expect(hc.interval).toBeTruthy();
      expect(hc.retries).toBeGreaterThan(0);
    }
  });

  it("the API healthcheck follows the scheme the container actually serves", () => {
    // backend/src/main.ts serves HTTPS on :3001 whenever TLS_CERT_PATH is set.
    // A probe hard-coded to http:// reports a perfectly healthy TLS deployment
    // as unhealthy forever, and the console then never starts.
    const compose = model();
    const probe = healthcheckOf(compose, "backend").test[3];
    expect(probe).toMatch(/TLS_CERT_PATH/);
    expect(probe).toMatch(/'https':'http'/);
  });

  it("the healthcheck probes the real readiness surface of each service, on its own published port", () => {
    const compose = model();
    const published = (service, target) =>
      (compose.services[service].ports ?? [])
        .flatMap((p) => String(p).split("/")[0].split(":"))
        .includes(String(target));
    expect(published("backend", 3001)).toBe(true);
    expect(published("frontend", 3000)).toBe(true);
    expect(healthcheckOf(compose, "backend").test[3]).toContain(":3001/health");
    expect(healthcheckOf(compose, "frontend").test[3]).toContain(":3000/login");
  });

  it("the boot order is acyclic and puts the migration ahead of the whole application", () => {
    const compose = model();
    const { order, cycles } = bootOrder(compose);
    expect(cycles, `a circular readiness wait can never be satisfied: ${cycles.join(" | ")}`).toEqual([]);
    const at = (name) => order.indexOf(name);
    expect(at("postgres")).toBeGreaterThanOrEqual(0);
    expect(at("migrate")).toBeGreaterThan(at("postgres"));
    for (const service of APP_SERVICES) {
      if (!compose.services[service]) continue;
      expect(at(service), `${service} must start after the migration job`).toBeGreaterThan(at("migrate"));
    }
    expect(at("frontend")).toBeGreaterThan(at("backend"));
    // The migration job must not wait on anything it is supposed to prepare.
    for (const dep of Object.keys(dependsOn(compose, "migrate"))) {
      expect(APP_SERVICES, `migrate must not depend on ${dep}: that is a circular readiness wait`).not.toContain(dep);
    }
  });
});

// ---------------------------------------------------------------------------
// The declared healthcheck, executed for real
// ---------------------------------------------------------------------------
/** A disposable listener on 127.0.0.1, answering `status` for /health and 200 HTML otherwise. */
function startProbeServer({ status = 200, body = '{"status":"ok"}', tls = false, material = null } = {}) {
  const handler = (req, res) => {
    if (req.url === "/health") {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(body);
      return;
    }
    res.writeHead(status === 200 ? 200 : status, { "Content-Type": "text/html" });
    res.end("<html>ok</html>");
  };
  const server = tls ? createTlsServer(material, handler) : createServer(handler);
  return new Promise((resolvePromise) => {
    server.listen(0, "127.0.0.1", () => {
      resolvePromise({ server, port: server.address().port, close: () => new Promise((r) => server.close(r)) });
    });
  });
}

let selfSignedCache;
let selfSignedError = "";
/**
 * A throwaway self-signed certificate, minted with openssl into TEMP. The
 * repository ships no key material (correctly), and the point of this fixture is
 * only to give the https branch of a probe something real to talk to.
 *
 * openssl is resolved THROUGH the POSIX shell, not off PATH: on Windows the only
 * openssl is Git-for-Windows' native openssl.exe, which is not on the Windows
 * PATH but is on the shell's - the same shell the installer gates already drive.
 */
function readSelfSigned() {
  if (selfSignedCache !== undefined) return selfSignedCache;
  selfSignedCache = null;
  selfSignedError = "no POSIX shell available";
  if (!POSIX_SH) return selfSignedCache;
  const dir = mkdtempSync(join(tmpdir(), "vmr-t30-tls-"));
  const key = join(dir, "k.pem");
  const cert = join(dir, "c.pem");
  const res = spawnSync(
    POSIX_SH,
    [
      "-c",
      [
        // MSYS2 rewrites any argument that looks like a POSIX path, which turns
        // `-subj /CN=127.0.0.1` into a path. Opt out, exactly as the installer
        // sandbox does.
        'export MSYS2_ARG_CONV_EXCL="*" MSYS_NO_PATHCONV=1',
        // Relative output names, written from inside the directory: a native
        // Windows openssl.exe cannot open an MSYS `/c/...` path once path
        // conversion is off, and there is nothing to convert here.
        `cd "${posixPath(dir)}" || exit 1`,
        [
          "openssl req -x509 -newkey rsa:2048 -days 1 -nodes -subj /CN=127.0.0.1",
          "-addext subjectAltName=IP:127.0.0.1",
          "-keyout k.pem -out c.pem",
        ].join(" "),
      ].join("\n"),
    ],
    { encoding: "utf8", timeout: 120_000 },
  );
  if (res.error) selfSignedError = String(res.error);
  else if (res.status !== 0) selfSignedError = `openssl exited ${res.status}: ${(res.stderr || "").trim().slice(-400)}`;
  else if (!existsSync(cert) || !existsSync(key)) selfSignedError = "openssl exited 0 but wrote no certificate";
  else selfSignedCache = { key: readFileSync(key), cert: readFileSync(cert) };
  rmSync(dir, { recursive: true, force: true });
  return selfSignedCache;
}

/**
 * Run a compose healthcheck program for real, on a disposable port. The ONLY
 * substitution is the literal port number (the shipped program hardcodes its
 * container port, which is asserted separately above); the program text is the
 * one docker-compose.yml ships.
 *
 * ASYNC on purpose: the probe talks to a listener owned by THIS process, and a
 * synchronous spawn would block the event loop that has to answer it.
 */
function runHealthcheck(compose, service, port, env = {}) {
  const program = healthcheckOf(compose, service).test[3].replace(/127\.0\.0\.1:\d+/, `127.0.0.1:${port}`);
  const declaredEnv = compose.services[service].environment ?? {};
  const resolved = {};
  for (const [k, v] of Object.entries(declaredEnv)) {
    // Compose interpolation for the handful of forms this file uses.
    resolved[k] = String(v)
      .replace(/\$\{([A-Za-z_][A-Za-z0-9_]*):-\}/g, "")
      .replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g, "");
  }
  return new Promise((resolvePromise) => {
    const child = spawn(process.execPath, ["-e", program], {
      env: { ...process.env, ...resolved, ...env, NODE_TLS_REJECT_UNAUTHORIZED: "0" },
    });
    let stderr = "";
    child.stderr.on("data", (d) => {
      stderr += String(d);
    });
    const kill = setTimeout(() => child.kill(), 30_000);
    child.on("close", (code) => {
      clearTimeout(kill);
      resolvePromise({ status: code, stderr });
    });
  });
}

describe("the declared healthcheck is a real gate, not decoration", () => {
  const compose = model();

  it("passes only when the service answers its readiness signal", async () => {
    const good = await startProbeServer({ status: 200 });
    try {
      const backend = await runHealthcheck(compose, "backend", good.port);
      const frontend = await runHealthcheck(compose, "frontend", good.port);
      expect(backend.status, `the API probe must pass against a healthy API: ${backend.stderr}`).toBe(0);
      expect(frontend.status, `the console probe must pass against a healthy console: ${frontend.stderr}`).toBe(0);
    } finally {
      await good.close();
    }
  });

  it("fails when the service answers 500 - a listener is not health", async () => {
    const broken = await startProbeServer({ status: 500 });
    try {
      const result = await runHealthcheck(compose, "backend", broken.port);
      expect(result.status, "an API that answers 500 is not healthy, however loudly it is listening").not.toBe(0);
    } finally {
      await broken.close();
    }
  });

  it("fails when the service is not listening at all", async () => {
    // A port nothing ever bound: the shape of "the container started and then
    // died", which `service_started` used to report as success.
    const probe = await startProbeServer({ status: 200 });
    const deadPort = probe.port;
    await probe.close();
    expect((await runHealthcheck(compose, "backend", deadPort)).status).not.toBe(0);
  });

  it("follows the container into HTTPS when TLS is configured", async () => {
    const material = readSelfSigned();
    expect(material, `openssl is required to mint the disposable TLS fixture (it ships with the node base image and the Git-for-Windows shell these gates already use): ${selfSignedError}`).not.toBeNull();
    const tls = await startProbeServer({ status: 200, tls: true, material });
    try {
      const withTls = await runHealthcheck(compose, "backend", tls.port, { TLS_CERT_PATH: "/tls/vmr.crt", TLS_KEY_PATH: "/tls/vmr.key" });
      const withoutTls = await runHealthcheck(compose, "backend", tls.port, { TLS_CERT_PATH: "", TLS_KEY_PATH: "" });
      expect(withTls.status, `a TLS deployment must report healthy to its own healthcheck: ${withTls.stderr}`).toBe(0);
      expect(withoutTls.status, "the probe must not silently pass against a TLS listener in plain-HTTP mode").not.toBe(0);
    } finally {
      await tls.close();
    }
  });
});

// ---------------------------------------------------------------------------
// The migration entrypoint, executed for real
// ---------------------------------------------------------------------------
const POSIX_SH = (() => {
  if (spawnSync("sh", ["-c", "command -v bash"], { encoding: "utf8" }).status === 0) return "sh";
  for (const bash of ["bash", "C:\\Program Files\\Git\\bin\\bash.exe"]) {
    if (spawnSync(bash, ["-c", "echo $BASH_VERSION"], { encoding: "utf8" }).status === 0) return bash;
  }
  return null;
})();

const posixPath = (p) => {
  const abs = resolve(p).replace(/\\/g, "/");
  return /^[A-Za-z]:/.test(abs) ? `/${abs[0].toLowerCase()}${abs.slice(2)}` : abs;
};

/** Run the real entrypoint with a recording `node` stub in front of it. */
function runEntrypoint({ runnerExit = 0, env = {} } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "vmr-t30-entrypoint-"));
  const bin = join(dir, "bin");
  mkdirSync(bin);
  const log = join(dir, "calls.log");
  const script = [`#!/bin/sh`, `echo "node $*" >> ${posixPath(log)}`, `exit ${runnerExit}`, ``].join("\n");
  writeFileSync(join(bin, "node"), script, { mode: 0o755 });
  // The image ships the migration runner at /app/dist-scripts; this checkout has
  // no /app, so the runner is pointed at a real file in TEMP. The MIGRATION
  // DIRECTORY and BASELINE are left at the image defaults, because those are
  // what this test is about.
  const runner = join(dir, "migrate-postgres.js");
  writeFileSync(runner, "// disposable stand-in\n", "utf8");
  try {
    const res = spawnSync(
      POSIX_SH,
      [
        "-c",
        [
          `export PATH="${posixPath(bin)}:$PATH"`,
          // The application command, recorded so "did the app start?" is observable.
          `exec 9>>${posixPath(log)}`,
          `sh "$ENTRYPOINT" sh -c 'echo APP-STARTED >&9'`,
        ].join("\n"),
      ],
      {
        encoding: "utf8",
        timeout: 60_000,
        env: {
          ...process.env,
          ENTRYPOINT: posixPath(join(repo, "backend", "docker-entrypoint.sh")),
          DATABASE_URL: "postgres://vmr:secret@postgres:5432/vmr",
          VMR_PG_MIGRATION_RUNNER: posixPath(runner),
          ...env,
        },
      },
    );
    const calls = existsSync(log) ? readFileSync(log, "utf8").split(/\r?\n/).filter(Boolean) : [];
    return { status: res.status, stdout: res.stdout || "", stderr: res.stderr || "", calls };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("the migration phase is fail-closed: a failed migration prevents the app from starting", () => {
  it("applies the migration BEFORE the application command, then runs the application", () => {
    const run = runEntrypoint({ runnerExit: 0 });
    expect(run.status).toBe(0);
    const migrationAt = run.calls.findIndex((l) => l.startsWith("node ") && l.includes("migrate-postgres"));
    const appAt = run.calls.findIndex((l) => l.includes("APP-STARTED"));
    expect(migrationAt, `the migration runner must be invoked: ${run.calls.join(" | ")}`).toBeGreaterThanOrEqual(0);
    expect(appAt).toBeGreaterThan(migrationAt);
    // With the schema's real defaults: the runner, the migration directory and
    // the ordered baseline. A job that omitted the baseline would apply the
    // incremental migrations on an empty database.
    const migration = run.calls[migrationAt];
    expect(migration).toContain("--database-url");
    expect(migration).toContain("postgres://vmr:secret@postgres:5432/vmr");
    expect(migration).toMatch(/--dir\s+\S*postgres-migrations/);
    expect(migration).toMatch(/--baseline\s+\S*20260924000000_baseline\/migration\.sql/);
  });

  it("a failed migration exits nonzero and never starts the application", () => {
    const run = runEntrypoint({ runnerExit: 1 });
    expect(run.status, "a half-migrated database must not be served").not.toBe(0);
    expect(run.calls.some((l) => l.includes("APP-STARTED")), "the application must not start on a failed migration").toBe(false);
  });

  it("refuses to start at all without a DATABASE_URL, rather than serving an unmigrated database", () => {
    const run = runEntrypoint({ runnerExit: 0, env: { DATABASE_URL: "" } });
    expect(run.status).not.toBe(0);
    expect(run.calls.some((l) => l.includes("APP-STARTED"))).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// The installer, executed for real: the order it asks Docker for
// ---------------------------------------------------------------------------
function writeStub(dir, name, body) {
  writeFileSync(join(dir, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 });
}

/**
 * A disposable repo root with the REAL installer and the REAL compose file, and
 * stubs for everything privileged. `docker` records every call it receives, so
 * the ORDER the installer asks for the stack in is directly observable.
 */
function makeSandbox() {
  const dir = mkdtempSync(join(tmpdir(), "vmr-t30-installer-"));
  const stubs = join(dir, "stubs");
  mkdirSync(stubs);
  mkdirSync(join(dir, "backend"));
  mkdirSync(join(dir, "frontend"));
  cpSync(join(repo, "setup-onprem.sh"), join(dir, "setup-onprem.sh"));
  cpSync(join(repo, "docker-compose.yml"), join(dir, "docker-compose.yml"));
  const log = join(dir, "calls.log");

  writeStub(stubs, "id", "echo 0");
  for (const cmd of ["apt-get", "systemctl", "usermod", "ufw", "ansible-galaxy", "git"]) {
    writeStub(stubs, cmd, `echo "$0 $*" >> "$CALL_LOG"\nexit 0`);
  }
  writeStub(
    stubs,
    "docker",
    [
      'echo "docker $*" >> "$CALL_LOG"',
      'if [ "$1" = "compose" ] && [ "$2" = "version" ]; then echo "Docker Compose version v2.29.0"; exit 0; fi',
      // `compose ps -q minio` must answer, or the installer skips its bucket
      // bootstrap and never gets that far.
      'if [ "$1" = "compose" ] && [ "$2" = "ps" ] && [ "$3" = "-q" ]; then echo "sandbox-minio-id"; exit 0; fi',
      // The migration JOB. This is the one step the installer must not be able
      // to skip, so its failure is injectable to prove the abort.
      'for a in "$@"; do if [ "$a" = "migrate" ]; then exit "${STUB_MIGRATE_EXIT:-0}"; fi; done',
      'exit 0',
    ].join("\n"),
  );
  writeStub(stubs, "curl", ['echo "curl $*" >> "$CALL_LOG"', 'if [ -n "$CURL_EXIT" ]; then exit "$CURL_EXIT"; fi', "exit 0"].join("\n"));
  writeStub(stubs, "sudo", 'shift; exec "$@"');
  // Git-for-Windows (MSYS2) shim: the native openssl.exe cannot read MSYS paths,
  // so path-looking arguments are translated with cygpath. openssl's
  // `-subj /CN=host` has one slash and is deliberately left alone. On Linux this
  // stub is simply not used.
  const OPENSSL_SHIM = `out=""
for a in "$@"; do
  case "$a" in
    /?*/*) w=$(cygpath -w "$a" 2>/dev/null || true); if [ -n "$w" ]; then a="$w"; fi ;;
  esac
  out="$out
$a"
done
set -f
old=$IFS
IFS="
"
set -- $out
IFS=$old
exec openssl.exe "$@"`;
  // The shim exists only for Git-for-Windows (MSYS2), where the real openssl is
  // a native binary that cannot read MSYS paths. On Linux the real openssl is
  // already on PATH and must be used directly.
  if (process.platform === "win32") writeStub(stubs, "openssl", OPENSSL_SHIM);

  writeFileSync(
    join(dir, "run.sh"),
    [
      "#!/bin/sh",
      `export PATH="${posixPath(stubs)}:$PATH"`,
      `export CALL_LOG="${posixPath(log)}"`,
      'export MSYS2_ARG_CONV_EXCL="*"',
      "export MSYS_NO_PATHCONV=1",
      `exec bash "${posixPath(join(dir, "setup-onprem.sh"))}" "$@"`,
      "",
    ].join("\n"),
    { mode: 0o755 },
  );

  const calls = () => (existsSync(log) ? readFileSync(log, "utf8").split(/\r?\n/).filter(Boolean) : []);
  const composeCalls = () =>
    calls()
      .map((l, index) => ({ line: l, index }))
      .filter((c) => /(^|\/)docker\s/.test(c.line) && c.line.includes(" compose "));

  /** Classify one `docker compose ...` call by the SERVICES it names. */
  const classify = (line) => {
    const after = line.slice(line.indexOf(" compose ") + " compose ".length).split(" ");
    const upAt = after.indexOf("up");
    if (upAt < 0) return { kind: "other", services: [] };
    const services = after.slice(upAt + 1).filter((a) => a && !a.startsWith("-"));
    if (services.length === 0) return { kind: "up:app", services: [] };
    if (services.includes("migrate")) return { kind: "up:migrate", services };
    return { kind: "up:infra", services };
  };

  return {
    dir,
    envFile: join(dir, ".env"),
    calls,
    composeCalls,
    steps: () => composeCalls().map((c) => ({ ...classify(c.line), raw: c.line })),
    firstIndex: (kind) => composeCalls().find((c) => classify(c.line).kind === kind)?.index ?? -1,
    has: (needle) => calls().some((l) => l.includes(needle)),
  };
}

function runInstaller(sandbox, { args = [], env = {}, timeout = 300_000 } = {}) {
  const res = spawnSync(POSIX_SH, [posixPath(join(sandbox.dir, "run.sh")), ...args], {
    encoding: "utf8",
    timeout,
    env: { ...process.env, ...env },
  });
  return { status: res.status, stdout: res.stdout || "", stderr: res.stderr || "" };
}

const describeIfNoShell = POSIX_SH ? describe : describe.skip;

describeIfNoShell("the on-prem installer migrates BEFORE it starts the application", () => {
  it("runs the migration job to completion, and only then starts the application", () => {
    const sandbox = makeSandbox();
    try {
      const run = runInstaller(sandbox, { args: ["--no-docker", "--dev"] });
      expect(run.status, `installer failed:\n${run.stdout}\n${run.stderr}`).toBe(0);

      const steps = sandbox.steps();
      const migrateAt = sandbox.firstIndex("up:migrate");
      const appAt = sandbox.firstIndex("up:app");
      expect(migrateAt, `the installer must run the migration job:\n${steps.map((s) => s.raw).join("\n")}`).toBeGreaterThanOrEqual(0);
      expect(appAt, "the installer must start the application at all").toBeGreaterThanOrEqual(0);
      expect(
        migrateAt,
        "the application was started BEFORE the migrations were applied: the API serves an unmigrated database in that window",
      ).toBeLessThan(appAt);

      // The infrastructure has to be up before the migration can run against it.
      expect(sandbox.firstIndex("up:infra")).toBeGreaterThanOrEqual(0);
      expect(sandbox.firstIndex("up:infra")).toBeLessThan(migrateAt);

      // And the seed still happens, against the now-running application -
      // otherwise the operator gets a migrated database with no accounts.
      const seedAt = sandbox.calls().findIndex((l) => l.includes("src/seed.ts"));
      expect(seedAt).toBeGreaterThan(appAt);
      expect(run.stdout).toMatch(/VMR ON-PREM READY/);
      // The banner is EARNED: both public origins were probed first.
      expect(run.stdout).toMatch(/Health checks passed/);
    } finally {
      rmSync(sandbox.dir, { recursive: true, force: true });
    }
  });

  it("a FAILED migration stops the installer, and no application is ever started", () => {
    const sandbox = makeSandbox();
    try {
      const run = runInstaller(sandbox, { args: ["--no-docker", "--dev"], env: { STUB_MIGRATE_EXIT: "1" } });
      expect(run.status, "a failed migration must not be reported as a finished install").not.toBe(0);
      expect(sandbox.firstIndex("up:app"), "the application must not be started on top of a failed migration").toBe(-1);
      expect(run.stdout, "a failed install must never print the READY banner").not.toMatch(/VMR ON-PREM READY/);
      expect(run.stdout + run.stderr).toMatch(/migrat/i);
    } finally {
      rmSync(sandbox.dir, { recursive: true, force: true });
    }
  });

  it("provisions a build-context filter the daemon will actually read", () => {
    // The installer used to write backend/.dockerignore AND
    // frontend/.dockerignore. Both images build with `context: .` (OP-010), so
    // docker reads exactly ONE file: the one at the context root. Writing two
    // per-workspace files made the installer's "creates .dockerignore so builds
    // are clean" claim true of nothing - the whole repository, including this
    // deployment's .env and tls/vmr.key, went to the daemon.
    //
    // Asserted on what the install target CONTAINS after a real run, not on what
    // the script's text says: this is an observable of the install, and a string
    // search in the source could be satisfied by a comment.
    const sandbox = makeSandbox();
    try {
      const run = runInstaller(sandbox, { args: ["--no-docker", "--dev"] });
      expect(run.status, `installer failed:\n${run.stdout}\n${run.stderr}`).toBe(0);

      const root = join(sandbox.dir, ".dockerignore");
      expect(existsSync(root), `the install target has no .dockerignore at its root. The installer used to write ` +
        `backend/.dockerignore and frontend/.dockerignore, neither of which docker can read for a \`context: .\` ` +
        `build, so the whole repository - including this deployment's .env and tls/vmr.key - went to the daemon:\n${run.stdout}`).toBe(true);

      // POSITIVE CONTROL, in the same test: the file must be a working filter,
      // not an empty placeholder. Reading it back is the only way to know.
      const rules = readFileSync(root, "utf8").split(/\r?\n/).map((l) => l.trim());
      expect(rules.length, "the .dockerignore the installer wrote is empty").toBeGreaterThan(3);
      expect(rules, "the .dockerignore the installer wrote does not exclude node_modules").toContain("node_modules");
      expect(rules, "the .dockerignore the installer wrote does not exclude the TLS private key").toContain("tls");

      // And the two files that could never have worked must be gone, so a later
      // reader does not believe they are the build-context filter.
      for (const dead of [join(sandbox.dir, "backend", ".dockerignore"), join(sandbox.dir, "frontend", ".dockerignore")]) {
        expect(existsSync(dead), `${dead} was written; docker cannot read it, and its presence implies the build context is filtered when it is not`).toBe(false);
      }
    } finally {
      rmSync(sandbox.dir, { recursive: true, force: true });
    }
  });

  it("REFUSES an install whose build context still carries key material", () => {
    // The absence defect has to be REPORTED. A filter that is silently too loose
    // is the same defect one level down: the build succeeds, four minutes later,
    // with a private key in a layer.
    const sandbox = makeSandbox();
    try {
      // A filter that drops the credential and key-material rules - the shape
      // "someone trimmed the .dockerignore" produces.
      writeFileSync(join(sandbox.dir, ".dockerignore"), "node_modules\n.git\n*.db\n", "utf8");
      const run = runInstaller(sandbox, { args: ["--no-docker", "--dev"] });
      expect(run.status, "an install whose build context carries tls/vmr.key must not be reported as finished").not.toBe(0);
      expect(run.stdout + run.stderr, "the refusal must NAME what is missing from the build context").toMatch(/tls/);
      expect(run.stdout, "a refused install must never print the READY banner").not.toMatch(/VMR ON-PREM READY/);
    } finally {
      rmSync(sandbox.dir, { recursive: true, force: true });
    }
  });

  it("a health check that never passes is a failed install, not a READY banner", async () => {
    const sandbox = makeSandbox();
    try {
      const run = runInstaller(sandbox, { args: ["--no-docker", "--dev"], env: { CURL_EXIT: "7" } });
      expect(run.status, "an install that cannot serve its own origin must exit nonzero").not.toBe(0);
      expect(run.stdout, "a failed health check must never print the READY banner").not.toMatch(/VMR ON-PREM READY/);
      expect(run.stdout + run.stderr).toMatch(/HEALTH CHECKS FAILED/);
    } finally {
      rmSync(sandbox.dir, { recursive: true, force: true });
    }
    // The real wait is 60 x 2s per endpoint, twice: this gate is slow on
    // purpose, because "retry until it answers" is the production behaviour.
  }, 600_000);
});
