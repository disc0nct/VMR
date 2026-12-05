/**
 * Deterministic console fixture for the Playwright specs.
 *
 * HTTP ONLY by design: every step below is a request the console itself can
 * make (login, create a device, push an inventory, push a posture audit, poll
 * the ingest job). Nothing here imports Prisma, reads `dev.db`, needs a Trivy
 * database, or mints a certificate, so the same code runs against a laptop
 * stack and against the CI job's disposable database.
 *
 * WRITES ARE GATED. `VMR_E2E_FIXTURES=1` is the only thing that may create a
 * device, push an inventory or push a posture audit. Without it the module
 * still logs in and DISCOVERS the data, and every helper throws a readable
 * error when it is missing - it never skips, and it never quietly passes on an
 * empty fleet.
 *
 * The fixture is REUSED, not recreated: one `e2e-linux-fixture` host, addressed
 * by hostname. Re-running the suite therefore does not grow the fleet, and a
 * findings/posture row that a previous run left behind is still a valid row.
 */
import type { APIRequestContext } from "@playwright/test";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { getApiBase } from "../../components/api";

export const ADMIN = { email: "admin@vmr.local", password: "Admin123!" };
export const VIEWER = { email: "viewer@vmr.local", password: "Viewer123!" };

/** Stable identities. The CVEs are in a year no intel feed can carry, so the
 *  fixture cannot inherit KEV status (and its two-approval rule) from a seed. */
export const FIXTURE_HOSTNAME = "e2e-linux-fixture";
export const FINDING_ONE = { cveId: "CVE-2099-0001", pkg: "vmr-e2e-lib", installed: "1.0.0", fixed: "2.0.0" };
export const FINDING_TWO = { cveId: "CVE-2099-0002", pkg: "vmr-e2e-util", installed: "1.0.0", fixed: "1.5.0" };
export const POSTURE_CHECK_ID = "KRNL-5820";

const FIXTURES_ENABLED = process.env.VMR_E2E_FIXTURES === "1";
const API = getApiBase();

/** The login guard allows 5 attempts per identity per 5 minutes; a run of 33
 *  specs across six files locks itself out if every file logs in. One real
 *  login per identity is reused for the whole run: an in-memory map for the
 *  file, and a temp-file cache for the other files (Playwright gives each
 *  spec file its own module instance). The password hash is part of the cache
 *  key, so a password change cannot reuse a token minted for the old one. */
const tokens = new Map<string, string>();

function tokenFile(email: string, password: string): string {
  const key = createHash("sha256").update(`${API}|${email}|${password}`).digest("hex").slice(0, 20);
  return join(tmpdir(), `vmr-e2e-login-${key}.json`);
}

function cachedToken(file: string): string | null {
  try {
    const { token } = JSON.parse(readFileSync(file, "utf8")) as { token?: string };
    if (!token) return null;
    const payload = token.split(".")[1];
    const exp = payload ? (JSON.parse(Buffer.from(payload, "base64url").toString()) as { exp?: number }).exp : undefined;
    return typeof exp === "number" && exp > Date.now() / 1000 + 60 ? token : null;
  } catch {
    return null;
  }
}

export type FixtureFinding = {
  id: string;
  cveId: string;
  pkg: string;
  targetVersion: string;
  status: string;
};

export type ConsoleFixture = {
  token: string;
  deviceId: string;
  hostname: string;
  findings: FixtureFinding[];
  postureAuditId: string;
  postureCheckId: string;
};

export class FixtureRefused extends Error {
  constructor(message: string) {
    super(message);
    this.name = "FixtureRefused";
  }
}

function enabledMessage(step: string): string {
  return (
    `${step} needs fixture data, but the console fixture was not provisioned. ` +
    `Set VMR_E2E_FIXTURES=1 for the run (CI sets it in the e2e job) so the ` +
    `fixture may create the e2e host, its inventory and its posture audit. ` +
    `This is a hard failure: an empty fleet must never satisfy a UI assertion.`
  );
}

/** The global limiter (100 req/min per user) and the login guard both answer
 *  429 with retryAfterSeconds. A 33-spec run brushes the user limit, so the
 *  fixture's own calls back off and retry instead of failing provisioning on
 *  a transient bucket. Browser-side calls are the page's own business. */
const wrappedRequests = new WeakSet<object>();
function withRetry429(request: APIRequestContext): APIRequestContext {
  if (wrappedRequests.has(request)) return request;
  const wrapped = new Proxy(request, {
    get(target, prop) {
      const value = Reflect.get(target, prop, target);
      if (prop === "get" || prop === "post" || prop === "put" || prop === "delete" || prop === "patch") {
        return async (...args: any[]) => {
          for (let attempt = 0; ; attempt++) {
            const response = await (value as (...a: any[]) => Promise<any>).apply(target, args);
            if (response.status() !== 429 || attempt >= 3) return response;
            let waitMs = 6000;
            try {
              const payload = JSON.parse(await response.text());
              waitMs = Math.min(65_000, Math.max(1, Number(payload.retryAfterSeconds) || 5) * 1000 + 1000);
            } catch {}
            await new Promise((resolve) => setTimeout(resolve, waitMs));
          }
        };
      }
      return typeof value === "function" ? (value as (...a: any[]) => any).bind(target) : value;
    },
  }) as APIRequestContext;
  wrappedRequests.add(wrapped);
  return wrapped;
}

async function body<T>(response: Awaited<ReturnType<APIRequestContext["get"]>>, step: string): Promise<T> {
  if (!response.ok()) {
    const text = await response.text().catch(() => "");
    throw new FixtureRefused(`${step} failed: HTTP ${response.status()} ${text.slice(0, 400)}`);
  }
  return (await response.json()) as T;
}

export async function login(
  request: APIRequestContext,
  credentials: { email: string; password: string } = ADMIN,
): Promise<string> {
  request = withRetry429(request);
  const key = credentials.email.toLowerCase();
  const cached = tokens.get(key) ?? cachedToken(tokenFile(credentials.email, credentials.password));
  if (cached) {
    // A cached token can belong to a DIFFERENT backend/database (the stack
    // was rebuilt or swapped since it was minted): it is then rejected with
    // 401 "user removed". Probe it once; a valid token costs one request and
    // a stale one is evicted instead of poisoning every later call.
    const probe = await request.get(`${API}/auth/me`, { headers: auth(cached) });
    if (probe.ok()) {
      tokens.set(key, cached);
      return cached;
    }
    tokens.delete(key);
    try {
      const { unlinkSync } = await import("node:fs");
      unlinkSync(tokenFile(credentials.email, credentials.password));
    } catch {}
  }
  const response = await request.post(`${API}/auth/login`, { data: credentials });
  const payload = await body<{ token?: string }>(response, `login for ${credentials.email}`);
  if (!payload.token) throw new FixtureRefused(`login for ${credentials.email} returned no token`);
  tokens.set(key, payload.token);
  writeFileSync(tokenFile(credentials.email, credentials.password), JSON.stringify({ token: payload.token }), {
    mode: 0o600,
  });
  return payload.token;
}

function auth(token: string): Record<string, string> {
  return { Authorization: `Bearer ${token}` };
}

async function findDevice(
  request: APIRequestContext,
  token: string,
  hostname: string,
): Promise<{ id: string; hostname: string } | null> {
  const response = await request.get(`${API}/devices?q=${encodeURIComponent(hostname)}`, {
    headers: auth(token),
  });
  const payload = await body<{ devices?: any[] }>(response, `device lookup for ${hostname}`);
  const match = (payload.devices ?? []).find((d) => String(d.hostname) === hostname);
  return match ? { id: String(match.id), hostname: String(match.hostname) } : null;
}

async function ensureDevice(
  request: APIRequestContext,
  token: string,
): Promise<{ id: string; hostname: string }> {
  const existing = await findDevice(request, token, FIXTURE_HOSTNAME);
  if (existing) {
    if (FIXTURES_ENABLED) {
      // The host is reused across runs; pin the EOL identity every time so a
      // device left by an older fixture (or a manual run) cannot sit outside
      // the lifecycle page's at-risk scope.
      const update = await request.put(`${API}/devices/${encodeURIComponent(existing.id)}`, {
        headers: auth(token),
        data: { os: "Ubuntu", osVersion: "18.04", group: "e2e", criticality: 2 },
      });
      await body(update, "fixture device identity update");
    }
    return existing;
  }
  if (!FIXTURES_ENABLED) throw new FixtureRefused(enabledMessage(`Device ${FIXTURE_HOSTNAME}`));

  const response = await request.post(`${API}/devices`, {
    headers: auth(token),
    data: {
      hostname: FIXTURE_HOSTNAME,
      os: "Ubuntu",
      osVersion: "18.04",
      arch: "x64",
      group: "e2e",
      criticality: 2,
    },
  });
  const payload = await body<{ device?: { id?: string; hostname?: string } }>(response, "device creation");
  if (!payload.device?.id) throw new FixtureRefused("device creation returned no device id");
  return { id: String(payload.device.id), hostname: String(payload.device.hostname || FIXTURE_HOSTNAME) };
}

/**
 * Poll the ingest job to a terminal state. The production path acks with 202 +
 * jobId; `VMR_SYNC_INGEST=1` (and the test env) runs it inline and answers 200,
 * in which case there is nothing to poll.
 */
async function awaitIngest(
  request: APIRequestContext,
  token: string,
  deviceId: string,
  accepted: { jobId?: string } | null,
  step: string,
): Promise<void> {
  if (!accepted?.jobId) return;
  const deadline = Date.now() + 90_000;
  let last = "no answer";
  while (Date.now() < deadline) {
    const response = await request.get(`${API}/devices/ingest/${encodeURIComponent(accepted.jobId)}`, {
      headers: auth(token),
    });
    if (response.ok()) {
      const payload = (await response.json().catch(() => ({}))) as { job?: { status?: string; lastError?: string } };
      const status = String(payload.job?.status || "");
      if (status === "done") return;
      if (status === "dead") {
        throw new FixtureRefused(`${step}: ingest job ${accepted.jobId} died: ${payload.job?.lastError || "no reason reported"}`);
      }
      last = status || "unknown";
    } else {
      last = `HTTP ${response.status()}`;
    }
    await new Promise((resolve) => setTimeout(resolve, 300));
  }
  throw new FixtureRefused(`${step}: ingest job ${accepted.jobId} did not finish within 90s (last: ${last})`);
}

async function pushInventory(request: APIRequestContext, token: string, deviceId: string): Promise<void> {
  // Reused on every provisioned run: the ingest is idempotent per (device, CVE)
  // and it refreshes lastSeen, which also keeps the host's liveness honest.
  const response = await request.post(`${API}/devices/${deviceId}/inventory`, {
    headers: auth(token),
    data: {
      hostname: FIXTURE_HOSTNAME,
      os: "Ubuntu",
      osVersion: "18.04",
      arch: "x64",
      criticality: 2,
      agentVersion: "e2e-fixture",
      collectors: {
        software: [
          { name: FINDING_ONE.pkg, version: FINDING_ONE.installed, vendor: "dpkg" },
          { name: FINDING_TWO.pkg, version: FINDING_TWO.installed, vendor: "dpkg" },
        ],
        managers: { apt: true, dpkg: true },
        trivy: [
          {
            cve: FINDING_ONE.cveId,
            pkg: FINDING_ONE.pkg,
            installed: FINDING_ONE.installed,
            fixed: FINDING_ONE.fixed,
            cvss: 9.8,
            severity: "CRITICAL",
            title: "e2e fixture: vulnerable fixture library",
            description: "Deterministic e2e fixture row. Not a real advisory.",
            target: FIXTURE_HOSTNAME,
            kev: false,
          },
          {
            cve: FINDING_TWO.cveId,
            pkg: FINDING_TWO.pkg,
            installed: FINDING_TWO.installed,
            fixed: FINDING_TWO.fixed,
            cvss: 7.5,
            severity: "HIGH",
            title: "e2e fixture: vulnerable fixture utility",
            description: "Deterministic e2e fixture row. Not a real advisory.",
            target: FIXTURE_HOSTNAME,
            kev: false,
          },
        ],
      },
    },
  });
  if (response.status() !== 200 && response.status() !== 202) {
    await body(response, "inventory push"); // throws with the server's reason
  }
  const accepted = response.status() === 202 ? ((await response.json()) as { jobId?: string }) : null;
  await awaitIngest(request, token, deviceId, accepted, "inventory push");
}

async function readFindings(request: APIRequestContext, token: string, deviceId: string): Promise<FixtureFinding[]> {
  const response = await request.get(`${API}/findings?deviceId=${encodeURIComponent(deviceId)}&limit=100`, {
    headers: auth(token),
  });
  const payload = await body<{ findings?: any[] }>(response, "finding read");
  const wanted = new Map([
    [FINDING_ONE.cveId, FINDING_ONE],
    [FINDING_TWO.cveId, FINDING_TWO],
  ]);
  const out: FixtureFinding[] = [];
  for (const finding of payload.findings ?? []) {
    const cveId = String(finding?.vulnerability?.cveId || finding?.cveId || "");
    const spec = wanted.get(cveId);
    if (!spec || !finding?.id) continue;
    out.push({
      id: String(finding.id),
      cveId,
      pkg: spec.pkg,
      targetVersion: spec.fixed,
      status: String(finding.status || ""),
    });
  }
  return out;
}

async function pushPosture(request: APIRequestContext, token: string, deviceId: string): Promise<string> {
  const response = await request.post(`${API}/devices/${deviceId}/posture`, {
    headers: auth(token),
    data: {
      tool: "lynis",
      toolVersion: "3.0.9-e2e",
      score: 68,
      passed: 30,
      failed: 1,
      warned: 2,
      hostname: FIXTURE_HOSTNAME,
      osName: "Ubuntu 18.04",
      // Fresh per run: the server refuses a report older than 48h.
      auditedAt: new Date().toISOString(),
      findings: [
        {
          checkId: POSTURE_CHECK_ID,
          title: "e2e fixture: core dumps are enabled",
          severity: "high",
          status: "fail",
          cisId: "1.5.1",
          detail: "Deterministic e2e fixture check.",
          suggestion: "Disable core dumps (fixture text).",
        },
        {
          checkId: "AUTH-9328",
          title: "e2e fixture: default umask is loose",
          severity: "medium",
          status: "warn",
          cisId: "5.4.3",
          detail: "Deterministic e2e fixture check.",
          suggestion: "Set UMASK 027 (fixture text).",
        },
      ],
    },
  });
  const payload = await body<{ auditId?: string; stored?: number }>(response, "posture push");
  if (!payload.auditId) throw new FixtureRefused("posture push returned no auditId");
  if (!payload.stored) throw new FixtureRefused("posture push stored zero findings");
  return String(payload.auditId);
}

async function readPosture(
  request: APIRequestContext,
  token: string,
  deviceId: string,
): Promise<{ auditId: string; checkId: string }> {
  const response = await request.get(`${API}/devices/${deviceId}/posture`, { headers: auth(token) });
  const payload = await body<any>(response, "posture read");
  if (payload?.skipped || !payload?.id) {
    throw new FixtureRefused(enabledMessage("A posture audit for the e2e host"));
  }
  const ids = new Set((payload.findings ?? []).map((f: any) => String(f.checkId)));
  if (!ids.has(POSTURE_CHECK_ID)) {
    throw new FixtureRefused(`posture audit ${payload.id} does not contain ${POSTURE_CHECK_ID}`);
  }
  return { auditId: String(payload.id), checkId: POSTURE_CHECK_ID };
}

let provisioning: Promise<ConsoleFixture> | null = null;

/**
 * Provision (when allowed) or discover (always) the fixture, then prove the
 * data is really there. Throws rather than returning a null.
 */
export function ensureConsoleFixture(request: APIRequestContext): Promise<ConsoleFixture> {
  if (!provisioning) {
    provisioning = (async () => {
      request = withRetry429(request);
      const token = await login(request);
      const device = await ensureDevice(request, token);
      if (FIXTURES_ENABLED) await pushInventory(request, token, device.id);

      const findings = await readFindings(request, token, device.id);
      if (!findings.length) throw new FixtureRefused(enabledMessage("Open fixture findings"));

      let posture: { auditId: string; checkId: string };
      if (FIXTURES_ENABLED) {
        const auditId = await pushPosture(request, token, device.id);
        posture = { auditId, checkId: POSTURE_CHECK_ID };
        // Prove the write is readable through the same endpoint the page uses.
        const readBack = await readPosture(request, token, device.id);
        if (readBack.auditId !== auditId) {
          throw new FixtureRefused(`posture read returned audit ${readBack.auditId}, expected ${auditId}`);
        }
        posture = readBack;
      } else {
        posture = await readPosture(request, token, device.id);
      }

      return {
        token,
        deviceId: device.id,
        hostname: device.hostname,
        findings,
        postureAuditId: posture.auditId,
        postureCheckId: posture.checkId,
      };
    })().catch((error) => {
      // A failed provision must be retryable from the next spec, not cached.
      provisioning = null;
      throw error;
    });
  }
  return provisioning;
}

/** Sign the browser in exactly the way the console does. */
export async function signInBrowser(
  page: import("@playwright/test").Page,
  token: string,
  role = "SuperAdmin",
  email = ADMIN.email,
): Promise<void> {
  const front = process.env.PLAYWRIGHT_BASE_URL || "http://localhost:3000";
  await page.goto(`${front}/login`);
  await page.evaluate(
    ([t, r, e]) => {
      localStorage.setItem("vmr_token", t as string);
      localStorage.setItem("vmr_user", JSON.stringify({ email: e, role: r }));
      // The findings table defaults to the grouped view, where a CVE id lives
      // only in a collapsed child row. Specs assert the finding itself, so the
      // fixture pins the flat view (a real persisted user preference).
      localStorage.setItem("vmr-findings-view", "flat");
      document.cookie = `vmr_token=${t}; path=/`;
    },
    [token, role, email] as [string, string, string],
  );
}

export type RemediationFixture = {
  taskId: string;
  status: string;
  cveId: string;
  pkg: string;
  created: boolean;
};

/**
 * Create (or re-find) one remediation for the fixture host and approve it.
 *
 * The create is always ATTEMPTED, so the route really runs on every suite:
 *   - 201 -> a fresh task;
 *   - 409 DUPLICATE_OPEN_TASK -> the previous run already queued this finding,
 *     which is the same deterministic state, so the open task is fetched by
 *     the queue endpoint rather than inventing a second one.
 * Then a `pending_approval` task is approved once. The fixture CVE is not KEV
 * and the host is criticality 2, so one approval is the complete rule.
 */
let remediationAttempt = 0;

export async function createOrReuseRemediation(
  request: APIRequestContext,
  fixture: ConsoleFixture,
  findingIndex = 0,
): Promise<RemediationFixture> {
  request = withRetry429(request);
  const finding = fixture.findings[findingIndex] ?? fixture.findings[0];
  // A fresh key per attempt, so the create path really runs on every suite;
  // a fixed key would replay the first 201/409 for 24h and prove nothing.
  const idempotencyKey = `e2e-ui-${Date.now()}-${++remediationAttempt}-${finding.cveId}`;
  const post = await request.post(`${API}/remediations`, {
    headers: {
      ...auth(fixture.token),
      "Idempotency-Key": idempotencyKey,
    },
    data: {
      deviceId: fixture.deviceId,
      findingId: finding.id,
      action: "pkg_update",
      params: { pkg: finding.pkg, targetVersion: finding.targetVersion, cve: finding.cveId },
    },
  });

  let task: any;
  if (post.status() === 201) {
    task = (await post.json()).task;
  } else if (post.status() === 409) {
    const conflict = (await post.json().catch(() => ({}))) as { code?: string };
    if (conflict.code !== "DUPLICATE_OPEN_TASK") {
      throw new FixtureRefused(`remediation create was refused: HTTP 409 ${JSON.stringify(conflict)}`);
    }
    const list = await request.get(
      `${API}/remediations?deviceId=${encodeURIComponent(fixture.deviceId)}&limit=200`,
      { headers: auth(fixture.token) },
    );
    const open = await body<{ tasks?: any[] }>(list, "open remediation read");
    const openStatuses = new Set(["pending_approval", "scheduled", "dispatched", "executing"]);
    task = (open.tasks ?? []).find(
      (t) => String(t.findingId) === finding.id && openStatuses.has(String(t.status)),
    );
    if (!task) throw new FixtureRefused("the creation was refused as a duplicate but no open task was found");
  } else {
    const text = await post.text().catch(() => "");
    throw new FixtureRefused(`remediation create failed: HTTP ${post.status()} ${text.slice(0, 400)}`);
  }

  if (!task?.id) throw new FixtureRefused("remediation create returned no task id");
  const created = post.status() === 201;

  let status = String(task.status || "");
  if (status === "pending_approval") {
    const approve = await request.post(`${API}/remediations/${encodeURIComponent(task.id)}/approve`, {
      headers: auth(fixture.token),
      data: {},
    });
    const approved = await body<any>(approve, "remediation approve");
    if (!approved?.task) throw new FixtureRefused("remediation approve returned no task");
    task = approved.task;
    status = String(task.status || "");
    if (status === "pending_approval") {
      throw new FixtureRefused(
        `remediation ${task.id} still needs a second approval (${approved.reason || "unknown reason"}); ` +
          `the fixture is supposed to avoid KEV/critical-asset findings`,
      );
    }
  }

  return {
    taskId: String(task.id),
    status,
    cveId: finding.cveId,
    pkg: finding.pkg,
    created,
  };
}
