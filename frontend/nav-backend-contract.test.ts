/**
 * THE NAV'S RULES vs THE BACKEND'S PER-ROUTE READ GATES.
 *
 * A comment claiming to mirror a backend route is not evidence that it does.
 * This repo has shipped at least six restated expressions that then drifted,
 * and the nav's own comment above its role arrays was one of them: it
 * asserted "backend lifecycle reads are Analyst+ and 403 Auditor/Viewer,
 * so Lifecycle stays OPS-only here too", which happened to be true. The next
 * edit to a route could have falsified it with nothing to notice, because
 * nothing compared the two sides.
 *
 * So this file does the comparing, in the only direction that matters for an
 * authorization gate: **the console is never WIDER than the server.** For every
 * page, every GET the page actually reads is extracted from the real route
 * source, the most restrictive of them is the set of roles the backend admits,
 * and the roles the console admits must be a subset. Add a `requireRole` to a
 * route and this goes red; widen a PERM_MAP row past what a route allows and
 * this goes red.
 *
 * IT IS NOT A SUBSTRING TEST. `expect(src).toContain(...)` proves a string
 * exists somewhere in a file and passes for the wrong reason. This reads a
 * STRUCTURED answer out of the routes — comment-stripped source, a bounded
 * scan of one registration, `requireRole(...CONST)` resolved against the
 * const in the same file — and set-compares it against the live table. The
 * same discipline `agent/supervisor/redaction_contract_test.go` uses, and for
 * the same reason: a vitest process cannot execute the backend, so the
 * comparison is only possible from this side, and a derived or empty
 * vocabulary would make the gate vacuous. Hence SELF-TEST below, which runs
 * the extractor against sources built to defeat it.
 *
 * WHAT IS DELIBERATELY NOT CHECKED: the per-CONTROL gates (the CSV export
 * button, `PUT /settings`, the posture POSTs' buttons). Those are separate
 * rows with separate reasons, checked by the suites that own the controls; this
 * file is about whether you can REACH the page at all.
 */
import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as shell from "./components/shell";
import { canViewPage } from "./components/rbac";

/**
 * The nav's gate declaration, read through the module namespace rather than a
 * named import ON PURPOSE. A named import makes the whole file a COLLECTION
 * error when the export is absent — and a collection error is not evidence, it
 * is a crash: this file's revert-proof was a crash on the first attempt and
 * had to be rebuilt. Reading it off the namespace means the absence becomes a
 * NAMED assertion failure in a test body, which is what a revert-proof has to
 * be. The assertion below also states WHY: without one exported declaration
 * there is no single list of gates to compare against the backend at all.
 */
const NAV = (shell as { NAV?: Array<{ href: string; label: string; action?: string | null }> }).NAV;
const nav = (): NonNullable<typeof NAV> => {
  expect(NAV, "components/shell.tsx does not export NAV — the nav has no single gate declaration to check, so this contract cannot hold").toBeDefined();
  return NAV!;
};

const FRONTEND_DIR = path.dirname(fileURLToPath(import.meta.url));
const BACKEND_SRC = path.join(FRONTEND_DIR, "..", "backend", "src");

const ALL_ROLES = ["SuperAdmin", "TenantAdmin", "Analyst", "Operator", "Auditor", "Viewer"] as const;
type Role = (typeof ALL_ROLES)[number];

/* ------------------------------------------------------------------ *
 * The extractor. Strict: it throws rather than returning a default, so a
 * renamed route or a changed spelling is a FAILURE and never a silent pass.
 * ------------------------------------------------------------------ */

/**
 * Remove `//` and block comments WITHOUT being fooled by a `//` inside a
 * string. The naive `src.replace(/\/\/.*$/gm, "")` would eat half a route
 * file the moment a URL appeared in a string literal, and would leave a
 * commented-out `requireRole(...)` looking like a live gate — which is the
 * exact failure this file exists to prevent, one level down.
 */
function stripComments(src: string): string {
  let out = "";
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    if (c === "'" || c === '"' || c === "`") {
      const quote = c;
      out += c;
      i++;
      while (i < n) {
        if (src[i] === "\\") { out += src[i] + (src[i + 1] ?? ""); i += 2; continue; }
        out += src[i];
        if (src[i] === quote) { i++; break; }
        i++;
      }
      continue;
    }
    if (c === "/" && src[i + 1] === "/") {
      while (i < n && src[i] !== "\n") i++;
      continue;
    }
    if (c === "/" && src[i + 1] === "*") {
      i += 2;
      while (i < n && !(src[i] === "*" && src[i + 1] === "/")) i++;
      i += 2;
      continue;
    }
    out += c;
    i++;
  }
  return out;
}

const readSource = (rel: string): string => {
  const abs = path.join(BACKEND_SRC, rel);
  if (!fs.existsSync(abs)) {
    throw new Error(
      `nav-backend-contract: cannot read ${abs}. This gate REFUSES to pass without the backend sources — ` +
        `an absent backend would make every "the console is not wider than the server" claim below vacuous.`,
    );
  }
  return stripComments(fs.readFileSync(abs, "utf-8"));
};

/** `const NAME = ['A', 'B']` -> ["A","B"]. Throws if there is no such array. */
function constRoleList(src: string, name: string): string[] {
  const m = new RegExp(`^\\s*const\\s+${name}\\s*=\\s*\\[([^\\]]*)\\]`, "m").exec(src);
  if (!m) throw new Error(`nav-backend-contract: no \`const ${name} = [...]\` in the source`);
  const roles = m[1].split(",").map((s) => s.trim().replace(/^['"`]|['"`]$/g, "")).filter(Boolean);
  if (roles.length === 0) throw new Error(`nav-backend-contract: \`const ${name}\` is empty`);
  return roles;
}

/** The role list a `requireRole(...)` call names, resolving `...SOME_CONST`. */
function resolveRequireRole(src: string, call: string): string[] {
  const spread = /^\s*\.\.\.([A-Z_][A-Z0-9_]*)\s*,?\s*$/.exec(call);
  if (spread) return constRoleList(src, spread[1]);
  const roles = call.split(",").map((s) => s.trim().replace(/^['"`]|['"`]$/g, "")).filter(Boolean);
  if (roles.length === 0) throw new Error(`nav-backend-contract: unparsable requireRole(${call})`);
  return roles;
}

/**
 * The roles a `router.get('/path', ...)` registration admits, or `null` when
 * it carries no `requireRole` at all — which, given main.ts's global gate
 * (`if (req.method === 'GET') return next()`), means any authenticated role.
 *
 * The scan is BOUNDED: from this registration to the next `Router.<verb>(` in
 * the file, so a `requireRole` belonging to a different route cannot be
 * attributed to this one.
 */
function routeGate(rel: string, router: string, verb: string, routePath: string): string[] | null {
  const src = readSource(rel);
  const callRe = new RegExp(`\\b${router}\\.${verb}\\(\\s*['"\`]${routePath.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}['"\`]`, "g");
  const hits: number[] = [];
  for (let m = callRe.exec(src); m; m = callRe.exec(src)) hits.push(m.index);
  if (hits.length === 0) {
    throw new Error(
      `nav-backend-contract: no \`${router}.${verb}('${routePath}')\` in backend/src/${rel}. ` +
        `The route was renamed or the mount moved — re-verify the gate instead of letting this pass.`,
    );
  }
  if (hits.length > 1) {
    throw new Error(`nav-backend-contract: ${router}.${verb}('${routePath}') is registered ${hits.length} times in ${rel}`);
  }
  const start = hits[0];
  const nextRoute = new RegExp(`\\b${router}\\.(?:get|post|put|patch|delete|use)\\(`).exec(src.slice(start + 1));
  const window = nextRoute ? src.slice(start + 1, start + 1 + nextRoute.index) : src.slice(start);
  const gates: string[] = [];
  for (const m of window.matchAll(/requireRole\(([^)]*)\)/g)) {
    for (const role of resolveRequireRole(src, m[1])) gates.push(role);
  }
  return gates.length ? Array.from(new Set(gates)) : null;
}

/**
 * The roles the USERS console is gated with, read out of the ROUTER.
 *
 * P0 / BE-052. This used to be `mountGate('/api/v1/users')`, which scanned
 * main.ts's `app.use(...)` arguments for a `requireRole`. That gate was
 * REMOVED — it was the only mount-time role guard left in the file, it lived at
 * a distance from the routes it protected, and deleting it removed the whole
 * user-management authorization with every test green (5 files / 69 tests /
 * exit 0). The gate is now `usersRouter.use('/', asyncHandler(authRequired),
 * requireRole('SuperAdmin'))` inside the router, so the extractor reads it
 * there.
 *
 * The window matters as much as the location: `routeGate` bounds the scan at the
 * NEXT `usersRouter.<verb>(` registration, so a `requireRole` belonging to a
 * different route cannot be attributed to this one, and the main.ts mount is
 * still asserted to exist separately — a mount that vanished would now fail the
 * "the console is never wider than the backend" sweep on a different axis
 * rather than silently changing what this returns.
 */
function usersConsoleGate(): string[] {
  const gate = routeGate("modules/users/routes.ts", "usersRouter", "use", "/");
  if (!gate) {
    throw new Error(
      "nav-backend-contract: usersRouter.use('/') carries no requireRole — the users console is " +
        "ungated. Per-P0/BE-052 that gate belongs INSIDE the router; do not put it back on the " +
        "mount in main.ts, where deleting it is invisible.",
    );
  }
  return gate as string[];
}

/* ------------------------------------------------------------------ *
 * The declaration: which GETs each page actually reads.
 * ------------------------------------------------------------------ */

type Ref = { rel: string; router: string; path: string };
const R = (rel: string, router: string, p: string): Ref => ({ rel, router, path: p });

const LIFECYCLE: Ref[] = [R("modules/lifecycle/routes.ts", "lifecycleRouter", "/summary"), R("modules/lifecycle/routes.ts", "lifecycleRouter", "/"), R("modules/lifecycle/routes.ts", "lifecycleRouter", "/exceptions")];
const POLICY: Ref[] = [R("modules/policy/routes.ts", "policyRouter", "/")];
const INTEGRATION: Ref[] = [R("modules/integration/routes.ts", "integrationRouter", "/dispatches"), R("modules/integration/routes.ts", "integrationRouter", "/logs"), R("modules/integration/routes.ts", "integrationRouter", "/n8n/workflow")];
const SETTINGS: Ref[] = [R("modules/settings/routes.ts", "settingsRouter", "/"), R("modules/settings/routes.ts", "settingsRouter", "/trivy")];
const AUDIT: Ref[] = [R("modules/audit/routes.ts", "auditRouter", "/"), R("modules/audit/routes.ts", "auditRouter", "/verify")];

/** Every GET a page reads on load, by href. `/users` is a router-wide gate. */
const PAGE_READS: Record<string, Ref[] | null> = {
  "/": [R("modules/report/routes.ts", "reportRouter", "/summary"), R("modules/report/routes.ts", "reportRouter", "/trends"), R("modules/vuln/routes.ts", "vulnRouter", "/"), R("modules/remediation/routes.ts", "remediationRouter", "/"), R("modules/inventory/routes.ts", "inventoryRouter", "/")],
  "/findings": [R("modules/vuln/routes.ts", "vulnRouter", "/"), R("modules/inventory/routes.ts", "inventoryRouter", "/"), R("modules/report/routes.ts", "reportRouter", "/evidence/:deviceId/:findingId/diff")],
  "/remediations": [R("modules/remediation/routes.ts", "remediationRouter", "/"), R("modules/remediation/routes.ts", "remediationRouter", "/digest"), R("modules/remediation/routes.ts", "remediationRouter", "/counts"), R("modules/vuln/routes.ts", "vulnRouter", "/"), R("modules/inventory/routes.ts", "inventoryRouter", "/"), ...SETTINGS],
  "/posture": [R("modules/posture/routes.ts", "postureRouter", "/findings"), R("modules/posture/routes.ts", "postureRouter", "/remediations")],
  "/devices": [R("modules/inventory/routes.ts", "inventoryRouter", "/")],
  "/scans": [R("modules/scan/routes.ts", "scanRouter", "/"), R("modules/inventory/routes.ts", "inventoryRouter", "/")],
  "/status": [R("modules/status/routes.ts", "statusRouter", "/")],
  "/eol": LIFECYCLE,
  "/policies": POLICY,
  "/audit": AUDIT,
  "/reports": [R("modules/report/routes.ts", "reportRouter", "/summary"), R("modules/report/routes.ts", "reportRouter", "/compliance"), R("modules/report/routes.ts", "reportRouter", "/trends"), R("modules/inventory/routes.ts", "inventoryRouter", "/")],
  "/integrations": INTEGRATION,
  "/settings": SETTINGS,
  "/users": null,
};

/** The roles the backend admits for a page: the most restrictive of its GETs. */
function backendAdmits(refs: Ref[]): Role[] {
  let admitted: Role[] = [...ALL_ROLES];
  for (const ref of refs) {
    const gate = routeGate(ref.rel, ref.router, "get", ref.path);
    const allowed = (gate ?? [...ALL_ROLES]) as Role[];
    // Also catch a gate naming a role outside the six — a silent one is a hole.
    for (const role of gate ?? []) {
      if (!ALL_ROLES.includes(role as Role)) throw new Error(`nav-backend-contract: ${ref.router}('${ref.path}') names an unknown role ${role}`);
    }
    admitted = admitted.filter((r) => allowed.includes(r));
  }
  return admitted;
}

const navItem = (href: string) => {
  const item = nav().find((n) => n.href === href);
  if (!item) throw new Error(`nav-backend-contract: no nav entry for ${href}`);
  return item;
};

/* ------------------------------------------------------------------ *
 * Self-test: the extractor against sources built to defeat it.
 * Without this, an extractor that returned `null` for everything would make
 * every check below pass for the wrong reason.
 * ------------------------------------------------------------------ */

describe("self-test — the extractor cannot be fooled", () => {
  const decoy = [
    "// requireRole('Auditor') in a line comment must not count",
    "/* requireRole('Viewer') in a block comment must not count */",
    "const NOTE = 'a url // like this in a string must not start a comment';",
    "const TEMPLATE = `a // template`;",
  ].join("\n");

  it("ignores requireRole in comments and // inside strings", () => {
    const src = ["r.get('/x');", ...decoy.split("\n")].join("\n");
    expect(routeGateIn("t.ts", "r", "get", "/x", src), "a commented-out requireRole was read as a live gate").toBeNull();
  });

  it("finds a real requireRole past a decoy", () => {
    const src = [decoy, "r.get('/x', requireRole('SuperAdmin', 'Analyst'));"].join("\n");
    expect(routeGateIn("t.ts", "r", "get", "/x", src)).toEqual(["SuperAdmin", "Analyst"]);
  });

  it("resolves requireRole(...CONST) against the const in the same file", () => {
    const src = [
      "const READ_ROLES = ['SuperAdmin', 'TenantAdmin', 'Operator', 'Analyst'] as const;",
      "r.get('/x', requireRole(...READ_ROLES));",
    ].join("\n");
    expect(routeGateIn("t.ts", "r", "get", "/x", src)).toEqual(["SuperAdmin", "TenantAdmin", "Operator", "Analyst"]);
  });

  it("does not attribute one route's gate to the next route", () => {
    const src = ["r.get('/a', requireRole('SuperAdmin'));", "r.get('/b');"].join("\n");
    expect(routeGateIn("t.ts", "r", "get", "/b", src), "the /a gate leaked onto /b").toBeNull();
    expect(routeGateIn("t.ts", "r", "get", "/a", src)).toEqual(["SuperAdmin"]);
  });

  it("does not match a path that merely STARTS with the one it was asked for", () => {
    const src = ["r.get('/:id', requireRole('SuperAdmin'));"].join("\n");
    // `/` must not be found inside `/:id` — a wrong-path match here would let
    // a gated detail route stand in for an ungated list route.
    expect(() => routeGateIn("t.ts", "r", "get", "/", src)).toThrow(/no `r\.get\('\/'\)/);
  });

  it("throws on an unresolvable const rather than returning an empty gate", () => {
    const src = ["r.get('/x', requireRole(...NOT_DECLARED));"].join("\n");
    expect(() => routeGateIn("t.ts", "r", "get", "/x", src)).toThrow(/NOT_DECLARED/);
  });

  it("throws on a route that is not registered at all", () => {
    expect(() => routeGateIn("t.ts", "r", "get", "/gone", "r.get('/x');")).toThrow(/no `r\.get\('\/gone'\)/);
  });
});

/**
 * `routeGate` against an in-memory source, for the self-test only.
 *
 * It runs the SAME comment stripper the real path runs, deliberately: an
 * earlier version of this file skipped it and the first self-test caught it —
 * `requireRole('Auditor')` inside a `//` comment came back as a live gate,
 * which is the precise failure this whole file exists to prevent, one level
 * down. A test double that is easier than the real thing tests nothing.
 */
function routeGateIn(file: string, router: string, verb: string, routePath: string, raw: string): string[] | null {
  const src = stripComments(raw);
  const callRe = new RegExp(`\\b${router}\\.${verb}\\(\\s*['"\`]${routePath.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}['"\`]`, "g");
  const hits: number[] = [];
  for (let m = callRe.exec(src); m; m = callRe.exec(src)) hits.push(m.index);
  if (hits.length === 0) throw new Error(`no \`${router}.${verb}('${routePath}')\` in ${file}`);
  if (hits.length > 1) throw new Error(`${router}.${verb}('${routePath}') is registered ${hits.length} times in ${file}`);
  const start = hits[0];
  const nextRoute = new RegExp(`\\b${router}\\.(?:get|post|put|patch|delete|use)\\(`).exec(src.slice(start + 1));
  const window = nextRoute ? src.slice(start + 1, start + 1 + nextRoute.index) : src.slice(start);
  const gates: string[] = [];
  for (const m of window.matchAll(/requireRole\(([^)]*)\)/g)) {
    for (const role of resolveRequireRole(src, m[1])) gates.push(role);
  }
  return gates.length ? Array.from(new Set(gates)) : null;
}

/* ------------------------------------------------------------------ *
 * The contract.
 * ------------------------------------------------------------------ */

describe("the console is never WIDER than the backend on any page", () => {
  // A SUBSET check, not an equality: a page may legitimately be withheld from a
  // role the server would serve (three of them are, by stated policy), but
  // showing a page to a role the server refuses is a client-side hole. Only
  // that direction is a security claim; the other is a product one.
  // Driven by the DECLARATION (a literal in this file) and not by `NAV`, so
  // collection never touches the nav: an absent export must fail inside a
  // test body, not while the file is being collected.
  it.each(Object.keys(PAGE_READS))("%s", (href) => {
    const item = navItem(href);
    const declared = PAGE_READS[href];
    expect(Object.prototype.hasOwnProperty.call(PAGE_READS, href), `${href} has no declared backend reads — a new nav entry must declare them`).toBe(true);

    // `/users` is gated by ONE `requireRole` applied to the whole router
    // (modules/users/routes.ts, since P0 / BE-052), not per route, so its
    // admitted set comes from there.
    const backend: Role[] = declared === null ? usersConsoleGate() as Role[] : backendAdmits(declared);
    expect(backend.length, `${href}: the extractor admitted NO role, which would make the subset check vacuous`).toBeGreaterThan(0);

    const shown: Role[] = ALL_ROLES.filter((role) => canViewPage(role, item.action));
    expect(shown.length, `${href}: the console shows it to nobody at all`).toBeGreaterThan(0);

    for (const role of shown) {
      expect(backend, `${role} is shown ${href}, but the backend does not admit them for it — the console is WIDER than the server`).toContain(role);
    }
  });

  it("and it is not vacuous: pages are withheld from a role the backend admits", () => {
    // If narrowing ever stopped being the policy, this would go red and the
    // check above would have quietly become an equality test.
    const withheld: string[] = [];
    for (const item of nav()) {
      const declared = PAGE_READS[item.href];
      const backend: Role[] = declared === null ? usersConsoleGate() as Role[] : backendAdmits(declared);
      for (const role of ALL_ROLES) {
        if (backend.includes(role) && !canViewPage(role, item.action)) withheld.push(`${item.href}/${role}`);
      }
    }
    expect(withheld.sort()).toEqual([
      "/audit/Viewer", "/integrations/Auditor", "/integrations/Viewer",
      "/policies/Auditor", "/policies/Viewer",
      "/settings/Auditor", "/settings/Viewer",
      "/status/Auditor", "/status/Viewer",
    ]);
  });
});

describe("view_lifecycle is a MIRROR, and is set-equal in both directions", () => {
  // Not a subset check: this row claims to restate the lifecycle GET gate, so
  // a WIDENING on either side is a bug rather than a policy change. Both
  // directions are asserted because "console ⊆ backend" alone would pass on a
  // row that had been narrowed for no reason.
  it("is a mirror of every lifecycle GET the PAGE reads, in both directions", () => {
    for (const ref of LIFECYCLE) {
      const gate = routeGate(ref.rel, ref.router, "get", ref.path);
      expect(gate, `${ref.router}('${ref.path}') no longer carries a role gate — the console comment claiming 403 for Auditor/Viewer is now false`).not.toBeNull();
      for (const role of ALL_ROLES) {
        expect(canViewPage(role, "view_lifecycle"), `${ref.router}('${ref.path}') / ${role}`).toBe((gate as string[]).includes(role));
      }
    }
  });

  it("every OTHER read on lifecycleRouter is no wider than the page, so no one gets a data endpoint without the page", () => {
    // The three declared reads are what the page fetches; the router serves
    // more, and the extras are genuinely NARROWER — the MSU kb-fetch polls are
    // `requireRole(...WRITE_ROLES)` against lifecycle's OWN WRITE_ROLES
    // (SuperAdmin/TenantAdmin/Operator, no Analyst), because they are job
    // status for an air-gap transfer, not lifecycle data.
    //
    // So the invariant here is the OTHER direction from the page's: a role
    // that can read a lifecycle endpoint must also be able to see Lifecycle.
    // The page gate being wider than a route the page never fetches is not a
    // hole, and asserting equality over every read (as this file did first)
    // fails for exactly that reason — which is the failure mode it exists to
    // make visible: a comment quietly generalising.
    const pageAdmitted = ALL_ROLES.filter((role) => canViewPage(role, "view_lifecycle"));
    const src = readSource("modules/lifecycle/routes.ts");
    const paths = [...src.matchAll(/lifecycleRouter\.get\(\s*'([^']*)'/g)].map((m) => m[1]);
    expect(paths.length, "no lifecycle GETs found — the extractor is looking at nothing").toBeGreaterThan(0);
    expect(paths.length, "the lifecycle GET enumeration found fewer routes than LIFECYCLE declares").toBeGreaterThanOrEqual(LIFECYCLE.length);

    for (const p of paths) {
      const gate = routeGate("modules/lifecycle/routes.ts", "lifecycleRouter", "get", p);
      for (const role of (gate ?? []) as Role[]) {
        expect(pageAdmitted, `${role} can read lifecycle ${p} but is not shown the Lifecycle page`).toContain(role);
      }
    }
  });

  it("the narrower reads stay narrower, so nobody is told the whole router is Analyst+", () => {
    for (const p of ["/kb-fetch/job/:jobId", "/kb-fetch/:kb"]) {
      const gate = routeGate("modules/lifecycle/routes.ts", "lifecycleRouter", "get", p);
      expect(gate, `${p} lost its gate`).not.toBeNull();
      expect((gate as string[]).includes("Analyst"), `${p} is Analyst+ now; the lifecycle comment listing narrower reads is stale`).toBe(false);
    }
  });
});

describe("the three withheld pages are withheld BY POLICY, and the policy is provably narrower than the server", () => {
  it.each([
    ["/policies", "view_policies", POLICY],
    ["/integrations", "view_integrations", INTEGRATION],
    ["/settings", "view_settings", SETTINGS],
  ])("%s: the server admits a read-only role and the console still does not show it", (href, action, refs) => {
    // The claim in PERM_MAP is "the backend has no role gate here". Proved, not
    // asserted: if a gate ever appears, this fails and the comment's claim is
    // what has to change, not the test.
    for (const ref of refs as Ref[]) {
      expect(routeGate(ref.rel, ref.router, "get", ref.path), `${ref.router}('${ref.path}') gained a role gate; the stated policy must be re-decided`).toBeNull();
    }
    // And the policy is real, not an accident of the extractor: the console
    // refuses both read-only roles while the server would have served them.
    for (const role of ["Auditor", "Viewer"] as Role[]) {
      expect(canViewPage(role, action), `${role} is shown ${href}, so the policy is not in force`).toBe(false);
      expect(backendAdmits(refs as Ref[]), `${role} is refused by the backend on ${href}`).toContain(role);
    }
  });
});

describe("posture_remediate mirrors the gate the posture POSTs actually sit behind", () => {
  const POSTS: Ref[] = [
    R("modules/posture/routes.ts", "postureRouter", "/devices/:id/audit-request"),
    R("modules/posture/routes.ts", "postureRouter", "/devices/:id/remediations"),
    R("modules/posture/routes.ts", "postureRouter", "/remediations/:id/approve"),
    R("modules/posture/routes.ts", "postureRouter", "/remediations/:id/reject"),
  ];

  it("none of the four POSTs carries a route-level gate, so the global write gate decides", () => {
    for (const ref of POSTS) {
      expect(routeGate(ref.rel, ref.router, "post", ref.path), `${ref.router}('${ref.path}') grew a route-level gate; the row must be re-derived`).toBeNull();
    }
  });

  it("the row is set-equal to main.ts's WRITE_ROLES, in both directions", () => {
    const writeRoles = constRoleList(readSource("main.ts"), "WRITE_ROLES");
    expect(writeRoles.length, "WRITE_ROLES parsed empty, which would make the comparison vacuous").toBeGreaterThan(0);
    for (const role of ALL_ROLES) {
      expect(canViewPage(role, "posture_remediate"), `${role} / WRITE_ROLES`).toBe(writeRoles.includes(role));
    }
  });

  it("the global gate really is 'GET passes, everything else needs WRITE_ROLES'", () => {
    // The inference the row above rests on: an ungated POST is decided by
    // main.ts, not by the route. If that shape changed, the row's stated
    // reason would be false.
    const src = readSource("main.ts");
    expect(src).toMatch(/if \(req\.method === 'GET'\) return next\(\)/);
    expect(src).toMatch(/requireRole\(\.\.\.WRITE_ROLES\)\(req, res, next\)/);
  });
});

describe("edit_device_context mirrors PUT /devices/:id behind the global write gate", () => {
  const PUT_DEV: Ref = R("modules/inventory/device-management.ts", "deviceManagementRouter", "/:id");

  it("the PUT carries no route-level gate, so the global write gate decides", () => {
    expect(routeGate(PUT_DEV.rel, PUT_DEV.router, "put", PUT_DEV.path), "PUT /devices/:id grew a route-level gate; the row must be re-derived").toBeNull();
  });

  it("the row is set-equal to main.ts's WRITE_ROLES, in both directions", () => {
    const writeRoles = constRoleList(readSource("main.ts"), "WRITE_ROLES");
    expect(writeRoles.length, "WRITE_ROLES parsed empty, which would make the comparison vacuous").toBeGreaterThan(0);
    for (const role of ALL_ROLES) {
      expect(canViewPage(role, "edit_device_context"), `${role} / WRITE_ROLES`).toBe(writeRoles.includes(role));
    }
  });
});

describe("lifecycle_exception mirrors the two lifecycle exception POSTs, which are gated NARROWER than the global write gate", () => {
  /* THE ROW THIS EXISTED TO BE ABOUT.
   *
   * `app/eol/page.tsx` gated its "Approve" button and its "Request an
   * exception" control on `can("approve")` — the REMEDIATION queue's row, which
   * is Analyst+ because that route sits behind main.ts's global WRITE_ROLES. But
   * both controls POST to `/lifecycle/exceptions*`, and lifecycleRouter carries
   * its OWN `WRITE_ROLES` that omits Analyst, which both registrations sit
   * behind. An Analyst was therefore offered a live control that 403s.
   *
   * The previous comment in the page said "Operator+ — matches backend
   * WRITE_ROLES for exceptions", i.e. the comment was RIGHT and the code under
   * it was wrong. The comment is now gone (a corrected comment is still a second
   * copy) and the answer lives in PERM_MAP as its own row, checked here against
   * the routes rather than against prose.
   */
  const POSTS: Ref[] = [
    R("modules/lifecycle/routes.ts", "lifecycleRouter", "/exceptions"),
    R("modules/lifecycle/routes.ts", "lifecycleRouter", "/exceptions/:id/approve"),
  ];

  it("both POSTs carry a route-level gate, and it is not main.ts's global gate", () => {
    for (const ref of POSTS) {
      const gate = routeGate(ref.rel, ref.router, "post", ref.path);
      expect(gate, `${ref.router}.post('${ref.path}') carries no route-level gate — the row must be re-derived, not assumed`).not.toBeNull();
      expect(gate, `${ref.router}.post('${ref.path}') parsed an empty gate, which would make the comparison below vacuous`).not.toEqual([]);
      // An Analyst appearing here would make the console NARROWER than the
      // server — a control the server allows, hidden. That is the other
      // direction of the same drift, and it is a product bug, not a security one.
      expect((gate as string[]).includes("Analyst"), `${ref.path} now admits an Analyst; PERM_MAP.lifecycle_exception and the EOL page must both be re-decided`).toBe(false);
    }
  });

  it("the row is set-equal to that gate, in BOTH directions, for both routes", () => {
    for (const ref of POSTS) {
      const gate = routeGate(ref.rel, ref.router, "post", ref.path) as string[];
      for (const role of ALL_ROLES) {
        expect(canViewPage(role, "lifecycle_exception"), `${ref.router}.post('${ref.path}') admits ${role}`).toBe(gate.includes(role));
      }
    }
  });

  it("the two role arrays really are different, so the row is not main.ts's WRITE_ROLES again", () => {
    // The whole reason this is a separate row rather than `approve`. If the two
    // arrays were equal, every assertion above would be satisfied by any row
    // that equals main.ts's global gate, and the EOL page's original bug would
    // be back with a green test beside it.
    const globalWrite = constRoleList(readSource("main.ts"), "WRITE_ROLES");
    const lifecycleWrite = constRoleList(readSource("modules/lifecycle/routes.ts"), "WRITE_ROLES");
    expect(globalWrite.length, "main.ts's WRITE_ROLES parsed empty, which would make this comparison vacuous").toBeGreaterThan(0);
    expect(lifecycleWrite.length, "lifecycle's WRITE_ROLES parsed empty, which would make this comparison vacuous").toBeGreaterThan(0);
    expect([...lifecycleWrite].sort(), "lifecycle's WRITE_ROLES is now main.ts's — re-decide whether this row is still needed").not.toEqual([...globalWrite].sort());
    expect(lifecycleWrite, "lifecycle's WRITE_ROLES now admits an Analyst").not.toContain("Analyst");
    expect(globalWrite, "main.ts's WRITE_ROLES no longer admits an Analyst, so `approve` is no longer the right row for EOL either — re-verify this whole finding").toContain("Analyst");
    // And the row the EOL page used to ask, stated positively, so this test
    // fails if somebody "fixes" the EOL gate back to `approve` and the array
    // comparison above has not caught it.
    expect(canViewPage("Analyst", "approve"), "`approve` is no longer Analyst+, so the EOL page's original gate was accidentally right").toBe(true);
    expect(canViewPage("Analyst", "lifecycle_exception"), "the row is not narrower than `approve`, so the EOL page's original gate was harmless").toBe(false);
  });

  it("the route manifest's own '(Operator+)' description agrees with the gate", () => {
    // A second, independent witness: the backend's self-description. If the gate
    // moved and this string did not, the extractor would still pass and the
    // manifest would be lying to the next reader.
    const src = readSource("modules/lifecycle/routes.ts");
    expect(src, "the lifecycle manifest no longer describes the exception routes").toMatch(/Create a per-device EOL exception \(Operator\+\)/);
    expect(src, "the lifecycle manifest no longer describes the approve route").toMatch(/Second-human quorum approval \(Operator\+\)/);
  });
});

describe("the Users console is gated by the ROUTER, and both of its rows match it", () => {
  it("the gate is a real, non-empty registration inside modules/users/routes.ts", () => {
    // The extraction target itself is asserted, so "the gate parsed empty" can
    // never quietly become "the console is admitted by nobody" and pass the
    // subset checks below for the wrong reason.
    const gate = usersConsoleGate();
    expect(gate.length, "the users router gate parsed empty").toBeGreaterThan(0);
    for (const role of gate) {
      expect(ALL_ROLES, `the users router gate names an unknown role ${role}`).toContain(role);
    }
  });

  it("and it is NOT back on the mount in main.ts, which is where BE-052 found it", () => {
    // The reason the gate moved: a mount-time guard is a convention a second
    // mount can drop silently. `app.use('/api/v1/users', …, requireRole(…))`
    // must therefore no longer parse, and the mount must still exist — so this
    // fails both if someone restores the old shape and if someone deletes the
    // route entirely.
    //
    // The window is bounded at the NEXT `app.use(` rather than at a fixed
    // character count, so a `requireRole` belonging to a different mount — or a
    // comment that happens to mention one — cannot be read as this mount's
    // gate. That is the same discipline `routeGate` applies to registrations,
    // and without it this assertion would be a tripwire on its neighbours.
    const src = readSource("main.ts");
    const m = /app\.use\(\s*['"`]\/api\/v1\/users['"`]/.exec(src);
    expect(m, "main.ts no longer mounts /api/v1/users at all").toBeTruthy();
    const next = /app\.use\(/.exec(src.slice(m!.index + 1));
    const window = next ? src.slice(m!.index, m!.index + 1 + next.index) : src.slice(m!.index);
    expect(
      /requireRole\(/.test(window),
      "the users guard is back on the mount in main.ts — it belongs inside the router, where it " +
        "cannot be dropped by adding a second mount (P0 / BE-052)",
    ).toBe(false);
  });

  it.each(["create_user", "manage_users"])("%s is set-equal to the router gate, in both directions", (action) => {
    // BOTH rows, because the console asks two questions of one server rule: the
    // page gate (`manage_users`) and the Create form / nav item (`create_user`).
    // Both are set-equal rather than subset-only, so a WIDENING on either side
    // is a named failure instead of a permission the server would refuse.
    const gate = usersConsoleGate();
    for (const role of ALL_ROLES) {
      expect(canViewPage(role, action), `users router gate / ${role}`).toBe(gate.includes(role));
    }
    // The two rows agree today — they share one array in rbac.tsx — and this is
    // the assertion that says so, so a future split has to be a decision.
    expect(
      canViewPage("TenantAdmin", "manage_users"),
      "manage_users and create_user must not diverge without a decision: the server gates both the same way",
    ).toBe(canViewPage("TenantAdmin", "create_user"));
  });
});

describe("the declaration covers the nav", () => {
  it("every nav href has declared backend reads, and no declaration is unused", () => {
    for (const item of nav()) {
      expect(Object.prototype.hasOwnProperty.call(PAGE_READS, item.href), `${item.href} has no declared backend reads`).toBe(true);
    }
    for (const href of Object.keys(PAGE_READS)) {
      expect(nav().some((n) => n.href === href), `${href} is declared but is not a nav page`).toBe(true);
    }
  });

  it("every page declared with reads actually reads something", () => {
    for (const [href, refs] of Object.entries(PAGE_READS)) {
      if (refs === null) continue;
      expect(refs.length, `${href} declares no reads`).toBeGreaterThan(0);
    }
  });
});
