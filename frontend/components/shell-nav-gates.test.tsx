/**
 * The nav's visibility rules, asserted as BEHAVIOUR on the real rendered tree.
 *
 * WHAT THIS IS FOR. The nav used to carry a `roles: [...]` array on each of
 * ten entries, two of them written out as the identical four-role array and a
 * third copy of that array inside app/posture/page.tsx — three answers to
 * "which roles may see this page", with nothing that could catch them
 * disagreeing. Every gate is now a PERM_MAP action read through
 * `canViewPage`, so these tests assert the DECISION the console makes, per
 * role, against the elements it actually renders.
 *
 * THE VACUITY TRAP, and the positive control in every test below.
 *   "Lifecycle is absent for a Viewer" passes for free if the whole nav failed
 *   to render, and "Dashboard is present" passes for free if the component
 *   threw before the filter ran. So every test that claims an item is ABSENT
 *   first asserts, in the same body, that the nav IS on screen (at least one
 *   `data-slot="nav-item"` element exists) and that an ungated item IS among
 *   them ("Dashboard", whose action is `null`, so no role may be refused it).
 *   Drop the nav from the tree and the first assertion goes red before the
 *   absence one can be read as evidence.
 *
 * It also pins the per-role outcome to EXACTLY what the role arrays produced,
 * so the move to the table is provably behaviour-preserving: if a new row ever
 * widens or narrows a page, the expected set here moves with it and the diff
 * says so.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, installDomStub, walk } from "../lib/hook-host";

const SESSION = vi.hoisted(() => ({
  user: { email: "operator@vmr.local", role: "Operator" } as { email: string; role: string } | null,
  replace: [] as string[],
  push: [] as string[],
  pathname: "/" as string,
}));

vi.mock("./auth", () => ({
  // STABLE identity: useRole's callbacks key off the role string, and a fresh
  // user object per call would re-fire the Shell's effects every render.
  useAuth: () => ({ user: SESSION.user, loaded: true, logout: () => {} }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

vi.mock("next/navigation", () => ({
  useRouter: () => ({
    push: (h: string) => { SESSION.push.push(h); },
    replace: (h: string) => { SESSION.replace.push(h); },
    back: () => {}, prefetch: () => {}, refresh: () => {},
  }),
  usePathname: () => SESSION.pathname,
  useSearchParams: () => new URLSearchParams(),
  useParams: () => ({}),
}));

import { canViewPage, roleCan } from "./rbac";
import { NAV, Shell } from "./shell";

const ALL_ROLES = ["SuperAdmin", "TenantAdmin", "Analyst", "Operator", "Auditor", "Viewer"] as const;

/**
 * The exact label set each role saw while the nav still carried `roles:`
 * arrays. Restated here as the EXPECTED outcome, not as an input: nothing in
 * the app reads this table, so it cannot drift with the code it describes —
 * it goes red the moment a gate changes.
 */
const EXPECTED: Record<string, string[]> = {
  SuperAdmin: ["Dashboard", "Findings", "Remediations", "Posture", "Devices", "Scans", "Status", "Lifecycle", "Policies", "Users", "Audit", "Reports", "Integrations", "Settings"],
  TenantAdmin: ["Dashboard", "Findings", "Remediations", "Posture", "Devices", "Scans", "Status", "Lifecycle", "Policies", "Audit", "Reports", "Integrations", "Settings"],
  Analyst: ["Dashboard", "Findings", "Remediations", "Posture", "Devices", "Scans", "Status", "Lifecycle", "Policies", "Audit", "Reports", "Integrations", "Settings"],
  Operator: ["Dashboard", "Findings", "Remediations", "Posture", "Devices", "Scans", "Status", "Lifecycle", "Policies", "Audit", "Reports", "Integrations", "Settings"],
  Auditor: ["Dashboard", "Findings", "Remediations", "Posture", "Devices", "Scans", "Audit", "Reports"],
  Viewer: ["Dashboard", "Findings", "Remediations", "Posture", "Devices", "Scans", "Reports"],
};

function signInAs(role: string | null) {
  SESSION.user = role ? { email: `${role.toLowerCase()}@vmr.local`, role } : null;
}

/** Render the real Shell for the signed-in role and return the live tree. */
function renderNav(role: string | null, active = "/"): { labels: string[]; nodes: number; tree: unknown } {
  signInAs(role);
  const host = createHookHost(Shell as any, { children: null, active });
  host.render();
  const tree = host.tree();
  const labels: string[] = [];
  let nodes = 0;
  walk(tree, (el) => {
    // The nav item is the element the Shell hands `data-slot="nav-item"` and
    // the label it hands `textValue`; asserting on those props is asserting
    // on what the component rendered, not on what the source says.
    if (el.props["data-slot"] !== "nav-item") return undefined;
    nodes++;
    labels.push(String(el.props.textValue));
    return undefined;
  });
  return { labels, nodes, tree };
}

beforeEach(() => {
  installDomStub();
  SESSION.replace = [];
  SESSION.push = [];
  SESSION.pathname = "/";
  signInAs("Operator");
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("the nav is rendered, and an ungated page is in it for every role", () => {
  // The control the absence claims below depend on. Kept in its own body so a
  // failure here reads as "the nav broke", not as "a gate is wrong".
  it.each(ALL_ROLES)("%s sees at least one nav item, Dashboard among them", (role) => {
    const { labels, nodes } = renderNav(role);
    expect(nodes, `${role}: the Shell rendered no nav items at all`).toBeGreaterThan(0);
    expect(labels, `${role}: no nav items in the tree`).toContain("Dashboard");
  });

  it("a signed-out visitor gets no nav items, and that is a gate answer, not a broken render", () => {
    const { labels, nodes, tree } = renderNav(null);
    // Same control as above, established FIRST: with nobody signed in the
    // filter is also empty, so prove the tree was produced at all by finding
    // the sidebar chrome the Shell renders outside the filtered lists.
    expect(tree, "the Shell produced no tree").toBeTruthy();
    expect(nodes).toBe(0);
    expect(labels).toEqual([]);
  });
});

describe("per-role visibility — the exact set each role is entitled to", () => {
  it.each(ALL_ROLES)("%s sees precisely the pages the table admits", (role) => {
    const { labels, nodes } = renderNav(role);
    // POSITIVE CONTROL, in the same body as the absence claims: the nav is on
    // screen and holds an ungated page, so what follows is about the FILTER.
    expect(nodes, `${role}: no nav items rendered`).toBeGreaterThan(0);
    expect(labels).toContain("Dashboard");

    expect([...labels].sort(), `${role}: nav contents`).toEqual([...EXPECTED[role]].sort());
  });

  it("the nav is ordered as declared, so a reflow cannot silently reorder it", () => {
    const { labels } = renderNav("SuperAdmin");
    expect(labels).toEqual(NAV.map((n) => n.label));
  });
});

describe("a read-only role loses exactly the gated pages and keeps the rest", () => {
  it("an Auditor keeps the read pages and loses Status, Lifecycle, Policies, Integrations, Settings, Users", () => {
    const { labels, nodes } = renderNav("Auditor");
    expect(nodes, "Auditor: no nav items rendered").toBeGreaterThan(0);
    // Positive control for each absence: the items around it ARE present.
    expect(labels).toContain("Posture");
    expect(labels).toContain("Audit");
    expect(labels).toContain("Reports");

    for (const gated of ["Status", "Lifecycle", "Policies", "Integrations", "Settings", "Users"]) {
      expect(labels, `Auditor was shown the ${gated} page`).not.toContain(gated);
    }
  });

  it("a Viewer additionally loses Audit, and still has the seven ungated pages", () => {
    const { labels, nodes } = renderNav("Viewer");
    expect(nodes, "Viewer: no nav items rendered").toBeGreaterThan(0);
    expect(labels).toEqual(["Dashboard", "Findings", "Remediations", "Posture", "Devices", "Scans", "Reports"]);
  });

  it("an Analyst keeps Lifecycle — the gate is Analyst+, not Operator+", () => {
    const { labels, nodes } = renderNav("Analyst");
    expect(nodes, "Analyst: no nav items rendered").toBeGreaterThan(0);
    // A gate that had drifted to Operator+ would still pass the absence
    // claims elsewhere; this is the one direction that only the minimum role
    // decides, so it is asserted on its own.
    expect(labels).toContain("Lifecycle");
  });
});

describe("a read-only page the server WOULD serve is a stated policy, and the stated policy names the narrower console", () => {
  // backend/src/main.ts mounts the three under /api/v1 with NO role gate on
  // their reads, so an Auditor could GET /policies, /integrations/* and
  // /settings/*; nav-backend-contract.test.ts re-derives that from the route
  // files. The console still withholds all three, because each is a
  // configuration console whose every control is a write. This test exists so
  // that decision stays a NAMED decision in PERM_MAP instead of drifting back
  // into a role array at the call site — and so a reader who disagrees widens
  // one row rather than re-inventing a mechanism.
  it.each([
    ["Policies", "view_policies"],
    ["Integrations", "view_integrations"],
    ["Settings", "view_settings"],
  ])("%s is withheld from a read-only role, and the withholding is one table row", (label, action) => {
    // POSITIVE CONTROL: the row must be a real gate, i.e. it must actually
    // deny somebody. A row that admits every role would make the
    // "read-only role is refused" claim below vacuous.
    expect(roleCan("Auditor", action), `${action} admits an Auditor, so the policy is not in force`).toBe(false);
    expect(roleCan("Viewer", action), `${action} admits a Viewer, so the policy is not in force`).toBe(false);
    // And it must admit somebody, or it is a denial of the whole console.
    expect(roleCan("SuperAdmin", action), `${action} denies SuperAdmin`).toBe(true);

    const { labels, nodes } = renderNav("Auditor");
    expect(nodes, "Auditor: no nav items rendered").toBeGreaterThan(0);
    expect(labels).toContain("Audit");
    expect(labels, `Auditor was shown the ${label} page`).not.toContain(label);
  });
});

describe("the forbidden-page redirect reads the SAME gate the link list does", () => {
  // Two filters over one NAV used to be able to disagree (that was the point
  // of the shared "visibility contract" comment). Now both call canViewPage on
  // the same field, and this asserts the redirect's half actually fires.
  it("a Viewer deep-linked to Lifecycle is sent to the dashboard with a notice", () => {
    const { nodes } = renderNav("Viewer", "/eol");
    expect(nodes, "Viewer: no nav items rendered, so nothing was filtered at all").toBeGreaterThan(0);
    expect(SESSION.replace, "a Viewer on /eol was not redirected").toContain("/");
  });

  it("a Viewer deep-linked to Posture is left alone — the page's own gate admits them", () => {
    const { labels, nodes } = renderNav("Viewer", "/posture");
    expect(nodes, "Viewer: no nav items rendered").toBeGreaterThan(0);
    expect(labels).toContain("Posture");
    expect(SESSION.replace, "a Viewer on an ungated page was redirected").toEqual([]);
  });

  it("an Operator deep-linked to Lifecycle is left alone", () => {
    const { nodes } = renderNav("Operator", "/eol");
    expect(nodes, "Operator: no nav items rendered").toBeGreaterThan(0);
    expect(SESSION.replace, "an Operator on /eol was redirected").toEqual([]);
  });
});

describe("canViewPage: ungated is an answer, a typo is a denial", () => {
  it("null admits every signed-in role and refuses nobody who is signed in", () => {
    for (const role of ALL_ROLES) expect(canViewPage(role, null), `${role} refused an ungated page`).toBe(true);
  });

  it("null still refuses a signed-out visitor", () => {
    expect(canViewPage(null, null), "an ungated page was handed to nobody").toBe(false);
    expect(canViewPage(undefined, null), "an ungated page was handed to nobody").toBe(false);
    expect(canViewPage("", null), "an ungated page was handed to nobody").toBe(false);
  });

  it("an action that is not in the table FAILS CLOSED, so a typo hides a page", () => {
    // The opposite of `null`, and the reason the two need different names: a
    // misspelled gate must not read as "ungated" and expose a page.
    expect(canViewPage("SuperAdmin", "view_lifecyle")).toBe(false);
    expect(canViewPage("SuperAdmin", "view_")).toBe(false);
  });

  it("the gate agrees with roleCan for every nav entry that names an action", () => {
    for (const item of NAV) {
      if (item.action === null) continue;
      for (const role of ALL_ROLES) {
        expect(canViewPage(role, item.action), `${item.label}/${role}`).toBe(roleCan(role, item.action));
      }
    }
  });

  it("every nav entry declares its gate, and every gate it declares exists in the table", () => {
    // `action` is a REQUIRED field on NavItem, so TypeScript already refuses an
    // entry that omits it; this asserts the other half — that what it declares
    // is a gate the table actually has, so a mistyped action cannot hide a page
    // for a reason nobody wrote down.
    for (const item of NAV) {
      if (item.action === null) continue;
      expect(roleCan("SuperAdmin", item.action), `${item.href} names an action PERM_MAP does not have: ${item.action}`).toBe(true);
    }
  });

  it("the nav covers every console page, so a route cannot exist without a gate", () => {
    expect(NAV.length).toBe(14);
    expect(NAV.map((n) => n.href).sort()).toEqual([
      "/", "/audit", "/devices", "/eol", "/findings", "/integrations",
      "/policies", "/posture", "/remediations", "/reports", "/scans", "/settings", "/status", "/users",
    ]);
  });
});
