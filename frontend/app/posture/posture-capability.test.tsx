/**
 * The Posture page's action gate and the sentence printed beside a refused
 * control — both read from PERM_MAP instead of a second copy of the backend's
 * WRITE_ROLES list.
 *
 * WHAT WAS WRONG. The page computed `canAct` as
 * `is(...["SuperAdmin","TenantAdmin","Analyst","Operator"])` — the same
 * four-role array the nav carried, restated — and then hand-wrote "requires
 * Operator+" beside every refused control. Two separate answers to two
 * questions, and the second one was FALSE: every POST this page makes
 * (`/posture/devices/:id/audit-request`, `/posture/devices/:id/remediations`,
 * `/posture/remediations/:id/approve`, `/posture/remediations/:id/reject`)
 * carries no route-level requireRole, so main.ts's global write gate applies
 * and the minimum is ANALYST. The copy named Operator — a role the server does
 * not require — for the only two roles that could ever read it.
 *
 * THE VACUITY TRAP, and the control in every test below. "A Viewer sees no
 * Remediate button" passes for free if the page threw, if the fetch never
 * resolved, or if the table never rendered. So each test first establishes
 * that the page DID paint its data (the host card and the finding row are in
 * the tree) and — for the allowed-role cases — that the control it then claims
 * is missing really was a control: the same assertion run as an Analyst must
 * find it. A gate that denied everybody, or a page that rendered nothing, both
 * go red here instead of reading as a pass.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHookHost, findNode, installDomStub, nodeText, treeHasText } from "../../lib/hook-host";

const USER = vi.hoisted(() => ({ current: { email: "operator@vmr.local", role: "Operator" } as { email: string; role: string } }));
vi.mock("../../components/auth", () => ({
  // STABLE identity: a fresh object per call changes useCapability's dep array
  // and re-fires the page's load effect.
  useAuth: () => ({ user: USER.current, loaded: true }),
  AuthProvider: ({ children }: any) => children,
  getToken: () => "test-token",
  authHeaders: () => ({}),
  notifyAuthChange: () => {},
}));

vi.mock("../../components/api", async () => {
  const actual = await vi.importActual<any>("../../components/api");
  return { ...actual, fetchApi: vi.fn(), fetchRaw: vi.fn() };
});

import { fetchApi, fetchRaw } from "../../components/api";
import { capabilityFor, roleCan } from "../../components/rbac";
import PosturePage from "./page";

const api = vi.mocked(fetchApi);
const raw = vi.mocked(fetchRaw);

const host1 = {
  deviceId: "dev-a", hostname: "HOST-A", score: 91, grade: "A", tool: "lynis",
  toolVersion: "2.0.17", lastAuditAt: "2026-09-01T00:00:00.000Z", failedCount: 0, warnedCount: 1,
};
const finding = {
  findingId: "f-1", deviceId: "dev-a", hostname: "HOST-A", checkId: "SSH-7408",
  title: "TCP keepalive", status: "warn", cisId: "CIS-9.2", catalogued: true,
  auditedAt: "2026-09-01T00:00:00.000Z", remediation: null,
};

/** Render (so the load effect starts), drain microtasks, render again. */
async function paint(): Promise<{ tree: unknown; host: any }> {
  const host = createHookHost(PosturePage, {});
  host.render();
  for (let i = 0; i < 12; i++) await Promise.resolve();
  host.render();
  return { tree: host.tree(), host };
}

/** A control the page rendered, addressed by its visible label. */
function control(tree: unknown, label: string): unknown {
  const el = findNode(tree, (e) => typeof e.props.onClick === "function" && nodeText(e).trim() === label);
  if (!el) throw new Error(`posture page: no onClick control labelled "${label}"`);
  return el;
}
const hasControl = (tree: unknown, label: string): boolean =>
  !!findNode(tree, (e) => typeof e.props.onClick === "function" && nodeText(e).trim() === label);

/** The page painted its data — the control for every "nothing was shown" claim. */
function paintedData(tree: unknown): boolean {
  return treeHasText(tree, /HOST-A/) && treeHasText(tree, /SSH-7408/);
}

beforeEach(() => {
  installDomStub();
  api.mockReset();
  raw.mockReset();
  USER.current = { email: "operator@vmr.local", role: "Operator" };
  api.mockImplementation(async (path: string): Promise<any> => {
    if (String(path).startsWith("/posture/findings")) {
      return { findings: [finding], total: 1, devices: [host1], skippedHosts: [] };
    }
    if (String(path).startsWith("/posture/remediations")) return { remediations: [] };
    return {};
  });
  raw.mockImplementation(async () => ({ ok: true, json: async () => ({}) }) as any);
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("the Analyst is the minimum role, so the copy must never name Operator", () => {
  it("posture_remediate is Analyst+ — the global write gate, not an Operator-only route", () => {
    // The four POSTs carry no route-level requireRole (posture/routes.ts
    // imports none), so main.ts's WRITE_ROLES applies: Analyst+.
    expect(roleCan("Analyst", "posture_remediate"), "the table denies an Analyst a POST the server allows").toBe(true);
    expect(roleCan("Auditor", "posture_remediate")).toBe(false);
    expect(roleCan("Viewer", "posture_remediate")).toBe(false);
    expect(capabilityFor("Viewer", "posture_remediate").needs).toBe("Analyst");
  });

  it("an Analyst gets the live controls and no refusal sentence", async () => {
    USER.current = { email: "analyst@vmr.local", role: "Analyst" };
    const { tree, host } = await paint();
    try {
      // POSITIVE CONTROL: the page painted, and the control this role is
      // entitled to is really there. Without it, "no refusal sentence" would
      // pass on a page that rendered nothing at all.
      expect(paintedData(tree), "the Analyst's page painted no data to check").toBe(true);
      expect(hasControl(tree, "Run audit now"), "the Analyst was given no audit-request control").toBe(true);
      expect(hasControl(tree, "Remediate"), "the Analyst was given no Remediate control").toBe(true);

      // `reason` is empty when the action is allowed, so a refusal sentence
      // cannot be painted beside a working control.
      expect(capabilityFor("Analyst", "posture_remediate").reason).toBe("");
      expect(treeHasText(tree, /Requires /), "a refusal sentence was painted for a role the table allows").toBe(false);
      expect(treeHasText(tree, /requires Operator/i), "the old hand-written copy is still on the page").toBe(false);
    } finally {
      host.unmount();
    }
  });
});

describe("a read-only role gets the data, the explanation, and no live control", () => {
  it.each(["Auditor", "Viewer"])("%s is refused with the REAL minimum role named", async (role) => {
    USER.current = { email: `${role.toLowerCase()}@vmr.local`, role };
    const { tree, host } = await paint();
    try {
      // POSITIVE CONTROL: the page rendered its rows. A page that threw, or a
      // fetch that never resolved, would show none of these — so the absence
      // claims below are evidence and not a blank page.
      expect(paintedData(tree), `${role}: the page painted no data, so there was nothing to gate`).toBe(true);
      expect(hasControl(tree, "Run audit now"), `${role} was handed a live audit-request control`).toBe(false);
      expect(hasControl(tree, "Remediate"), `${role} was handed a live Remediate control`).toBe(false);

      // The explanation is the table's, word for word — including the role
      // name, which was the drift: an Auditor used to be told "requires
      // Operator+" for an action an Analyst may take.
      const expected = capabilityFor(role, "posture_remediate").reason;
      expect(expected, "the table produced no refusal sentence to look for").not.toBe("");
      expect(treeHasText(tree, expected), `${role} was not shown the table's refusal sentence`).toBe(true);
      // The role clause, read off the TABLE rather than typed here: the composed
      // sentence is "Requires the <Role> role - you are signed in as <role>", and
      // a literal missing the article is a fourth copy of the same fact that
      // fails the moment the composition gains a word.
      expect(treeHasText(tree, new RegExp(`Requires the ${capabilityFor(role, "posture_remediate").needs} role`)), `${role} was not told the minimum is an Analyst`).toBe(true);
      expect(treeHasText(tree, /requires Operator/i), `${role} was told Operator is needed; the server needs Analyst`).toBe(false);
    } finally {
      host.unmount();
    }
  });

  it("the explanation is per-row, so a screen reader is told WHICH row is read-only", async () => {
    USER.current = { email: "viewer@vmr.local", role: "Viewer" };
    const { tree, host } = await paint();
    try {
      expect(paintedData(tree), "no data rendered").toBe(true);
      expect(treeHasText(tree, /read-only SSH-7408 on HOST-A/i), "the finding row is not named in its refusal").toBe(true);
      expect(treeHasText(tree, /read-only HOST-A/i), "the host row is not named in its refusal").toBe(true);
    } finally {
      host.unmount();
    }
  });
});

describe("a refusal sentence is never painted for a role the table allows", () => {
  // `reason` is empty when allowed, so this is a property of the table rather
  // than of the page: it is what makes "a control that works is never labelled
  // with a requirement that does not apply" true by construction.
  it.each(["SuperAdmin", "TenantAdmin", "Analyst", "Operator"])("%s gets an empty reason", (role) => {
    expect(capabilityFor(role, "posture_remediate").reason, `${role} got a refusal sentence for an allowed action`).toBe("");
    expect(roleCan(role, "posture_remediate")).toBe(true);
  });

  it("and a refusal sentence for everyone the table refuses", () => {
    for (const role of ["Auditor", "Viewer", null]) {
      expect(capabilityFor(role, "posture_remediate").reason, `${role} got no refusal sentence`).not.toBe("");
      expect(roleCan(role, "posture_remediate")).toBe(false);
    }
  });
});
