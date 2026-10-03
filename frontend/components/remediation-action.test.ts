import { describe, it, expect, vi, afterEach } from "vitest";
import { pickRemediationAction, isKernelPinnedName } from "./format";
import { submitRemediationTask } from "./remediation-actions";
import { dispatchOutcome } from "../lib/remediation-contract";

// Round-6: version-named kernel packages (linux-headers-5.15.0-46-generic)
// cannot be apt-upgraded - the only honest remediation is REMOVING the
// superseded package (purge). pickRemediationAction must route them there so
// the UI's Remediate button creates the right action instead of a doomed
// pkg_update.

describe("isKernelPinnedName", () => {
  it("matches version-named kernel families only", () => {
    expect(isKernelPinnedName("linux-headers-5.15.0-46-generic")).toBe(true);
    expect(isKernelPinnedName("linux-image-6.2.0-39-generic")).toBe(true);
    expect(isKernelPinnedName("linux-modules-extra-5.15.0-46-generic")).toBe(true);
    expect(isKernelPinnedName("linux-hwe-5.15-headers-5.15.0-46")).toBe(true); // QA F7.2 split shape
    expect(isKernelPinnedName("linux-headers-5.15.0-46-generic-hwe-20.04")).toBe(true);
    expect(isKernelPinnedName("linux-hwe-tools-5.15")).toBe(false);
    expect(isKernelPinnedName("linux-headers-generic")).toBe(false);
    expect(isKernelPinnedName("linux-lts-xenial-headers-generic")).toBe(false);
    expect(isKernelPinnedName("openssl")).toBe(false);
  });
});

describe("pickRemediationAction kernel purge routing", () => {
  it("routes pinned kernel packages to software_remove with purge", () => {
    const f = {
      evidenceJson: { software: { name: "linux-headers-5.15.0-46-generic", version: "5.15.0-46.49", vendor: "debian" } },
      vulnerability: { fixedVersion: "5.15.0-138.148~20.04.1" },
    };
    const r = pickRemediationAction(f);
    expect(r?.action).toBe("software_remove");
    expect(r?.pkg).toBe("linux-headers-5.15.0-46-generic");
    expect((r as any)?.purge).toBe(true);
  });
  it("non-kernel debian packages still pkg_update", () => {
    const f = { evidenceJson: { software: { name: "libssl1.1", version: "1.1.1f", vendor: "debian" } }, vulnerability: { fixedVersion: "1.1.1f-1ubuntu2.8" } };
    expect(pickRemediationAction(f)?.action).toBe("pkg_update");
  });
  it("refuses (null) when no real package exists: OS labels and lockfile targets never become action pkgs", () => {
    const osLabel = { evidenceJson: { os: { product: "windows", release: "7" }, pkg: "Windows 7 (7601)", target: "/" }, vulnerability: { fixedVersion: "none" } };
    expect(pickRemediationAction(osLabel)).toBeNull();
    const lock = { evidenceJson: { scanner: "trivy", pkg: "poetry.lock", target: "poetry.lock" }, vulnerability: {} };
    expect(pickRemediationAction(lock)).toBeNull();
  });
  it("pins the FIRST fixed version for every action (multi-fix lists are not installable)", () => {
    const f = { evidenceJson: { software: { name: "openssl", version: "1.0" } }, vulnerability: { fixedVersion: "2.0.6, 1.26.17" } };
    expect(pickRemediationAction(f)?.targetVersion).toBe("2.0.6");
    const none = { evidenceJson: { software: { name: "openssl", version: "1.0" } }, vulnerability: { fixedVersion: "None" } };
    expect(pickRemediationAction(none)?.targetVersion).toBe("latest");
  });
});

describe("pickRemediationAction vendor routing", () => {
  it("routes correlation pip findings (vendor pip, no trivy target) to pip_update", () => {
    const f = {
      evidenceJson: { software: { name: "tornado", version: "6.1", vendor: "pip", arch: "x86_64" }, matchedAlias: true },
      vulnerability: { fixedVersion: "6.5.6" },
    };
    const r = pickRemediationAction(f);
    expect(r?.action).toBe("pip_update");
    expect(r?.pkg).toBe("tornado");
    expect(r?.targetVersion).toBe("6.5.6");
  });
  it("routes correlation npm findings (vendor npm, no target) to npm_update", () => {
    const f = {
      evidenceJson: { software: { name: "lodash", version: "4.17.20", vendor: "npm" } },
      vulnerability: { fixedVersion: "4.17.21" },
    };
    const r = pickRemediationAction(f);
    expect(r?.action).toBe("npm_update");
    expect(r?.pkg).toBe("lodash");
  });
  it("trivy pip target rows still pip_update; debian vendor still pkg_update", () => {
    const pip = { evidenceJson: { software: { name: "requests", version: "2.28.0" }, target: "usr/local/lib/python3.8/dist-packages" }, vulnerability: { fixedVersion: "2.32.0" } };
    expect(pickRemediationAction(pip)?.action).toBe("pip_update");
    const deb = { evidenceJson: { software: { name: "curl", version: "7.68.0", vendor: "debian" }, target: "curl_7.68.0_amd64.deb" }, vulnerability: { fixedVersion: "7.68.0-1ubuntu2.25" } };
    expect(pickRemediationAction(deb)?.action).toBe("pkg_update");
  });
});

// Fix #5: HeroUI v3 buttons fire onPress (RAC press semantics: pointer +
// keyboard). Raw onClick on a HeroUI Button misses Space-key activation.
//
// WHY THIS IS NOT A SOURCE SCAN ANY MORE. The previous version of this block
// read four files and asserted they contained strings — including
// `expect(src).toContain("onPress={reset}")`, which AGENTS.md names as THE
// worked example of an unfailable assertion. A substring proves a spelling is
// somewhere in a file: delete the handler and the JSDoc line that mentions
// `onPress` still satisfies it, and the one assertion that reads like a
// guarantee here ("not.toContain onClick={reset}") is a claim about a spelling
// too.
//
// So each call site is now exercised THROUGH THE PRESS PATH, which is the
// actual contract. A control wired only to `onClick` has no `onPress` prop at
// all, so the lookup that finds the control fails and the test goes red — the
// Space-key regression cannot survive these. Where a press must also change
// something, the change is read back out of the re-rendered tree.
//
// The one claim that could NOT be made behavioural is the `@deprecated` JSDoc on
// RefreshButton's `onClick` passthrough. A deprecation tag is documentation, not
// behaviour, and a substring check for it is the unfailable shape all over again
// (it survives the handler being deleted). It is DELIBERATELY not asserted, and
// what replaces it is the behaviour the tag describes — the passthrough still
// works, so no unmigrated call site is broken by the deprecation.
// The scans page's own refresh/retry controls are the fourth half of this
// contract. They are asserted in scans-pagination.test.ts, which already mounts
// that page against a real server: two mounts of the same page in two files would
// be two harnesses for one claim, and the second would be the one that rots.
import AppError from "../app/error";
import { childrenOf, createHookHost, installDomStub, nodeText } from "../lib/hook-host";
import { RefreshButton } from "./ui";

/**
 * Every element in the tree — INCLUDING the root, which `walk` does not visit.
 *
 * `walk` starts at the children of its argument, so a control that IS the
 * component's whole return value (`RefreshButton` returns a single `HeroButton`)
 * is invisible to it. Searching a leaf component through `walk` finds nothing
 * and the failure reads as "no such control" rather than as "you looked in the
 * wrong place".
 *
 * ITERATIVE, and cycle-safe. A recursive version of this blew the stack on the
 * KB modal: React element graphs in the wild are not guaranteed acyclic (a prop
 * can hold a reference back up), and a walker that dies with a RangeError
 * reports "the test crashed", not "the control you wanted is at depth N". A
 * `seen` set makes a repeat visit a no-op, so a shared subtree is walked once.
 */
function allElements(root: unknown): any[] {
  const out: any[] = [];
  const seen = new Set<unknown>();
  const stack: unknown[] = [root];
  while (stack.length) {
    const node = stack.pop();
    if (!node || typeof node !== "object" || (node as any).props === undefined) continue;
    if (seen.has(node)) continue;
    seen.add(node);
    out.push(node);
    stack.push(...childrenOf(node));
  }
  return out;
}

/** Does anything below `node` match? Used to pick the INNERMOST match. */
function hasMatchBelow(node: unknown, pred: (el: any) => boolean, seen = new Set<unknown>()): boolean {
  for (const c of childrenOf(node)) {
    if (!c || typeof c !== "object" || (c as any).props === undefined) continue;
    if (seen.has(c)) continue;
    seen.add(c);
    if (pred(c)) return true;
    if (hasMatchBelow(c, pred, seen)) return true;
  }
  return false;
}

/**
 * The innermost rendered control carrying the given visible text.
 *
 * Innermost, because the label also appears in every ancestor — a wrapper `div`
 * around a button reads as the same string — and a THROW when nothing matches,
 * because a control that is absent must read as a failure with a reason rather
 * than as `undefined` flowing into a comparison that passes.
 */
function controlByText(tree: unknown, label: string | RegExp): any {
  const pred = (el: any) => {
    const t = nodeText(el).trim();
    return typeof label === "string" ? t === label : label.test(t);
  };
  const hits = allElements(tree).filter((el) => pred(el) && !hasMatchBelow(el, pred));
  if (hits.length === 0) throw new Error(`no rendered control matched ${String(label)}`);
  return hits[0];
}

/** The press handler of a control, or a thrown error naming what it does have. */
function pressHandler(control: any, what: string): () => void {
  const fn = control?.props?.onPress;
  if (typeof fn !== "function") {
    // Only handlers that are actually WIRED, so the message cannot claim a
    // control "carries onPress" when the prop is present and undefined — which
    // is exactly the shape a half-finished migration leaves behind.
    const wired = Object.entries(control?.props ?? {})
      .filter(([k, v]) => /^on[A-Z]/.test(k) && typeof v === "function")
      .map(([k]) => k);
    throw new Error(
      `${what} has no usable onPress; the handlers it wires are [${wired.join(", ")}] — a control wired only to onClick misses keyboard activation`,
    );
  }
  return fn;
}

describe("HeroUI activation is onPress, not onClick (fix #5)", () => {
  it("the error boundary's retry control activates through the press path", () => {
    // `app/error.tsx` is a leaf, so its real rendered tree is enough: find the
    // control, press it, require that `reset` ran.
    installDomStub();
    const reset = vi.fn();
    const host = createHookHost(AppError as any, { error: { message: "something broke" }, reset });
    host.render();
    host.unmount();

    // POSITIVE CONTROL: the boundary painted its real heading, so the control
    // below is on screen rather than the test searching an empty tree.
    expect(nodeText(host.tree())).toContain("Something went wrong");

    const button = controlByText(host.tree(), "Retry");
    expect(button.props.onClick, "the retry control must not also be wired to raw onClick").toBeUndefined();
    pressHandler(button, "the error boundary retry control")();
    expect(reset, "pressing Retry must call the boundary's reset").toHaveBeenCalledTimes(1);
  });

  it("the shared RefreshButton fires the caller's onPress, and keeps the deprecated onClick working", () => {
    // The documented contract of the deprecation: onPress is the way, onClick is
    // a passthrough that still works so unmigrated call sites are not broken.
    // Both halves are exercised, so a future "cleanup" that drops the passthrough
    // — the exact thing the deprecation warns against — goes red.
    installDomStub();
    const onPress = vi.fn();
    const onClick = vi.fn();

    const modern = createHookHost(RefreshButton as any, { onPress });
    modern.render();
    pressHandler(controlByText(modern.tree(), "Refresh"), "RefreshButton")();
    expect(onPress, "the shared button must fire the caller's onPress").toHaveBeenCalledTimes(1);

    const legacy = createHookHost(RefreshButton as any, { onClick });
    legacy.render();
    const control = controlByText(legacy.tree(), "Refresh");
    expect(typeof control.props.onClick, "the deprecated passthrough must still be forwarded").toBe("function");
    control.props.onClick();
    expect(onClick, "an unmigrated onClick call site must keep working").toHaveBeenCalledTimes(1);
  });

  it("the KB modal's show-all toggle changes the list through the press path", async () => {
    // The modal moved from app/findings/page.tsx to the shared
    // components/remediate-kb-modal.tsx (the dashboard opens the same one), so
    // the contract is asserted at its current home.
    //
    // Driven through a REAL lookup response with one compatible and one
    // non-compatible article, so the "show all" control actually renders — it is
    // conditional on there being something hidden. The press is then required to
    // change the painted summary: the state change, not the prop name.
    const host = mountKbModal();
    await pumpKb(host);

    // POSITIVE CONTROL: the ranked list is on screen and the toggle is the real
    // one, so the press below is not being delivered to nothing.
    expect(nodeText(host.tree())).toContain("1 of 2 compatible");
    const toggle = controlByText(host.tree(), /^show all 2$/);
    expect(toggle.props.onClick, "the show-all toggle must not be wired to raw onClick").toBeUndefined();

    host.act(() => pressHandler(toggle, "the KB show-all toggle")());

    // The state really changed: the summary now reports every published article.
    expect(nodeText(host.tree())).toContain("2 KB(s) published for this CVE");
    expect(nodeText(host.tree())).not.toContain("1 of 2 compatible");
  });

  it("the KB modal's clear control drops the pre-selected KB through the press path", async () => {
    const host = mountKbModal();
    await pumpKb(host);

    // POSITIVE CONTROL: the best match arrives pre-selected, so Create is enabled
    // and "clearing" has something to clear.
    const create = () => controlByText(host.tree(), "Create task");
    expect(create().props.isDisabled, "the pre-selected best KB must enable Create").toBe(false);

    const clear = controlByText(host.tree(), "clear");
    expect(clear.props.onClick, "the clear control must not be wired to raw onClick").toBeUndefined();
    host.act(() => pressHandler(clear, "the KB clear control")());

    expect(create().props.isDisabled, "clearing the selection must disable Create").toBe(true);
  });
});

/* ── the KB modal's mount ─────────────────────────────────────────────────── */

import { RemediateKbModal } from "./remediate-kb-modal";

/** One compatible article (no match info) and one that is not, so something IS hidden. */
const KB_LOOKUP = {
  kbs: ["5034441", "5034442"],
  catalogued: [],
  source: "nvd",
  articles: [{ kb: "5034441" }, { kb: "5034442", match: "other" }],
  bestKb: "5034441",
};

function mountKbModal(): any {
  // `fetchApi` goes through the global `fetch`, so the transport is stubbed
  // rather than the module. That matters here: `vi.mock("./api")` would also
  // replace the client `submitRemediationTask` uses, and those tests below stub
  // global `fetch` and read the POST body off it. Stubbing the transport keeps
  // one seam for the whole file instead of two that can shadow each other.
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: any) => {
      const url = String(input?.url ?? input);
      if (url.includes("/lifecycle/kb-lookup/")) {
        return jsonResponse(KB_LOOKUP);
      }
      return jsonResponse({});
    }),
  );
  return createHookHost(RemediateKbModal as any, {
    finding: {
      id: "f-os",
      deviceId: "dev-1",
      vulnerability: { cveId: "CVE-2015-1635" },
      evidenceJson: { os: { fullBuild: "7601", fixedBuild: "26100" } },
    },
    canAct: true,
    onClose: () => {},
    onCreated: () => {},
  });
}

/** A Response-shaped stand-in: `fetchApi` reads `ok`, `status` and `json()`. */
function jsonResponse(body: unknown): any {
  return {
    ok: true,
    status: 200,
    headers: { get: () => "application/json" },
    json: async () => body,
  };
}

async function pumpKb(host: any, rounds = 16): Promise<void> {
  host.render();
  for (let i = 0; i < rounds; i++) await Promise.resolve();
  host.render();
}

// Unverified-disk honesty: dispatches riding the legacy disk default must say
// so in the operator flash (server sends precheck.unverified).
// BEHAVIOURAL: the page delegates to dispatchOutcome(), so assert what the
// console SAYS. The previous version asserted two substrings inside
// app/remediations/page.tsx — it passed for the wrong reason (ANY file
// containing those strings satisfied it) and went red the moment the logic was
// extracted to the shared contract module.
describe("dispatch unverified-disk notice", () => {
  it("a live dispatch on the legacy disk default says nothing extra", () => {
    const out = dispatchOutcome({ task: { id: "t1" }, dispatched: true, simulated: false }, 200);
    expect(out.kind).toBe("live");
    expect(out.message).toMatch(/Dispatch started/);
    expect(out.message).not.toMatch(/disk space is unverified/);
  });

  it("a live dispatch flagged precheck.unverified carries the warning", () => {
    const out = dispatchOutcome(
      { task: { id: "t1" }, dispatched: true, simulated: false, precheck: { diskFreeGb: 1, unverified: true } },
      200,
    );
    expect(out.kind).toBe("live");
    expect(out.message).toMatch(/disk space is unverified/);
  });
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  delete (globalThis as any).window;
});

// Shared submit routing (dashboard + findings consistency): the dashboard bug
// posted OS findings as pkg_update with the CVE id as `pkg` (server 400
// INVALID_PKG). These pin the contract at the helper both pages delegate to.
describe("submitRemediationTask routing", () => {
  const posted: any[] = [];
  const stubFetch = () =>
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_u: string, init: any) => {
        posted.push(JSON.parse(String(init?.body || "{}")));
        return { ok: true, status: 200, json: async () => ({ task: { id: "t1" } }) } as any;
      })
    );

  it("OS finding without a KB pick throws client-side (no doomed POST)", async () => {
    stubFetch();
    const f = {
      id: "f-os",
      deviceId: "d1",
      vulnerability: { cveId: "CVE-2015-1635" },
      evidenceJson: { os: { fullBuild: "7601", fixedBuild: "*" } },
    };
    await expect(submitRemediationTask(f)).rejects.toThrow(/Remediate KB/);
    expect(posted.length).toBe(0);
  });

  it("OS finding with KB override posts patch_install", async () => {
    posted.length = 0;
    stubFetch();
    const f = {
      id: "f-os",
      deviceId: "d1",
      vulnerability: { cveId: "CVE-2015-1635" },
      evidenceJson: { os: { fullBuild: "7601", fixedBuild: "26100" } },
    };
    await submitRemediationTask(f, "5034441");
    expect(posted.length).toBe(1);
    expect(posted[0].action).toBe("patch_install");
    expect(posted[0].params.kb).toBe("5034441");
  });

  it("package finding posts pkg_update with the derived package", async () => {
    posted.length = 0;
    stubFetch();
    const f = {
      id: "f-pkg",
      deviceId: "d1",
      vulnerability: { cveId: "CVE-2024-3094", fixedVersion: "3.0.14" },
      evidenceJson: { software: { name: "openssl", version: "3.0.2" } },
    };
    await submitRemediationTask(f);
    expect(posted.length).toBe(1);
    expect(posted[0].action).toBe("pkg_update");
    expect(posted[0].params.pkg).toBe("openssl");
  });
});
