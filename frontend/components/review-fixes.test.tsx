import { describe, it, expect, vi, afterEach } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// Task 3 (frontend quality) — red-green regression net. Mix of behavioral
// tests (fetchApi cookie/401 contract, pure format helpers) and static source
// assertions (repo precedent: auth-watchdog.test.ts, fixes.test.ts item 8,
// widgets.test.tsx) for UI-structure fixes that need no jsdom.

const here = path.dirname(fileURLToPath(import.meta.url));
const read = (...segs: string[]) => fs.readFileSync(path.join(here, ...segs), "utf-8");
const appPage = (...segs: string[]) => read("..", "app", ...segs);

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  delete (globalThis as any).window;
});

describe("fetchApi cookie + 401 contract (finding 2)", () => {
  it("sends credentials:include so the HttpOnly vmr_token cookie travels", async () => {
    const calls: any[] = [];
    vi.stubGlobal("fetch", vi.fn(async (_u: string, init: any) => {
      calls.push(init);
      return { ok: true, status: 200, json: async () => ({}) } as any;
    }));
    const api = await import("./api");
    await api.fetchApi("/scans");
    expect(calls[0]?.credentials).toBe("include");
  });

  it("redirects to /login?next= on 401 and still throws", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => ({
      ok: false, status: 401, statusText: "Unauthorized",
      json: async () => ({ error: "unauthorized" }),
    }) as any));
    const assign = vi.fn();
    const dispatchEvent = vi.fn();
    const store: Record<string, string> = { vmr_token: "stale", vmr_user: "{}" };
    (globalThis as any).window = {
      __VMR_API_URL: "",
      location: { pathname: "/findings", search: "?kev=true", assign },
      dispatchEvent,
    };
    (globalThis as any).localStorage = {
      getItem: (k: string) => store[k] ?? null,
      setItem: (k: string, v: string) => { store[k] = v; },
      removeItem: (k: string) => { delete store[k]; },
    };
    const api = await import("./api");
    await expect(api.fetchApi("/findings")).rejects.toThrow();
    expect(assign).toHaveBeenCalledTimes(1);
    expect(String(assign.mock.calls[0][0])).toMatch(/^\/login\?next=/);
    expect(String(assign.mock.calls[0][0])).toContain(encodeURIComponent("/findings"));
    // P2: the dead credential is dropped and listeners fire before redirect.
    expect(store.vmr_token).toBeUndefined();
    expect(store.vmr_user).toBeUndefined();
    expect(dispatchEvent).toHaveBeenCalledTimes(1);
    delete (globalThis as any).localStorage;
  });

  it("no page uses bare fetch for API data (fetchApi/fetchRaw only)", () => {
    // Auth flows are exempt by design: login + the session watchdog must read
    // 401s WITHOUT navigating away (they ARE the login flow / logout call).
    const exempt = new Set(["login", "auth.tsx", "api.ts"]);
    const hits: string[] = [];
    const walk = (dir: string) => {
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        const p = path.join(dir, e.name);
        if (e.isDirectory()) { walk(p); continue; }
        if (!/\.(tsx?|jsx?)$/.test(e.name) || /\.test\./.test(e.name)) continue;
        const rel = path.relative(path.join(here, ".."), p);
        if (rel.split(path.sep).includes("login")) continue;
        if (exempt.has(e.name)) continue;
        const src = fs.readFileSync(p, "utf-8");
        // Bare fetch( — but not fetchApi(/fetchRaw( (word-boundary lookbehind)
        // and not prose ("paginated fetch (" in comments has a space; real
        // calls never do).
        const re = /(^|[^A-Za-z0-9_$])fetch\(/gm;
        let m: RegExpExecArray | null;
        while ((m = re.exec(src))) {
          const line = src.slice(0, m.index).split("\n").length;
          hits.push(`${rel}:${line}`);
        }
      }
    };
    walk(path.join(here, "..", "app"));
    walk(here);
    expect(hits).toEqual([]);
  });
});

describe("shared status color map (finding 12)", () => {
  it("statusChipColor covers finding + task vocabularies", async () => {
    const { statusChipColor } = await import("./format");
    expect(statusChipColor("verified")).toBe("success");
    expect(statusChipColor("verified_fixed")).toBe("success");
    expect(statusChipColor("success")).toBe("success");
    expect(statusChipColor("failed")).toBe("danger");
    expect(statusChipColor("verify_failed")).toBe("danger");
    expect(statusChipColor("rejected")).toBe("danger");
    expect(statusChipColor("pending_approval")).toBe("warning");
    expect(statusChipColor("in_progress")).toBe("warning");
    expect(statusChipColor("open")).toBe("warning");
    expect(statusChipColor("scheduled")).toBe("accent");
    expect(statusChipColor("dispatched")).toBe("accent");
    expect(statusChipColor("dismissed")).toBe("default");
    expect(statusChipColor("bogus_status")).toBe("default");
  });
});

describe("slaDue null guard (finding 8)", () => {
  it("slaDueLabel renders — for missing/invalid, a date for real input", async () => {
    const { slaDueLabel } = await import("./format");
    expect(slaDueLabel(null)).toBe("—");
    expect(slaDueLabel(undefined)).toBe("—");
    expect(slaDueLabel("")).toBe("—");
    expect(slaDueLabel("not-a-date")).toBe("—");
    expect(slaDueLabel("2026-03-01T00:00:00.000Z")).toContain("2026");
  });

  it("FindingStream never renders new Date(f.slaDue) unguarded", () => {
    const src = read("widgets.tsx");
    const start = src.indexOf("export function FindingStream");
    const block = src.slice(start, src.indexOf("export function RemediationKanban"));
    expect(block).toContain("slaDueLabel");
    expect(block).not.toContain("new Date(f.slaDue).toLocaleDateString()");
  });
});

describe("findings single-flight remediate (finding 3)", () => {
  it("handleRemediate is guarded by remBusyId with isPending on the button", () => {
    const src = appPage("findings", "page.tsx");
    expect(src).toContain("remBusyId");
    expect(src).toMatch(/if\s*\(\s*remBusyId/);
    expect(src).toMatch(/isPending=\{remBusyId === /);
  });

  it("openEvidence is race-guarded (request id or AbortController)", () => {
    const src = appPage("findings", "page.tsx");
    const start = src.indexOf("async function openEvidence");
    expect(start).toBeGreaterThan(-1);
    const block = src.slice(start, start + 2000);
    expect(block).toMatch(/evReq|AbortController|requestId|alive/);
  });
});

describe("abort-safe effects (finding 4)", () => {
  it("EolPosture adopts the AbortController + sig.aborted pattern", () => {
    const src = read("widgets.tsx");
    const start = src.indexOf("export function EolPosture");
    // Structural end anchor: the next function defined in the file. (The
    // shared ErrorState lives in ui.tsx — there is no local ErrorStateInline,
    // so anchoring on it yields -1 and a silently mis-sliced block.)
    const end = src.indexOf("function EmptyStateCompact");
    expect(start).toBeGreaterThan(-1);
    expect(end).toBeGreaterThan(start);
    const block = src.slice(start, end);
    expect(block).toContain("AbortController");
    expect(block).toMatch(/sig\.aborted|signal\.aborted/);
  });

  it("dashboard loadAll adopts the AbortController + sig.aborted pattern", () => {
    const src = appPage("page.tsx");
    expect(src).toContain("AbortController");
    expect(src).toMatch(/sig\.aborted|signal\.aborted/);
  });
});

describe("shared ErrorState (finding 6)", () => {
  it("components/ui exports one ErrorState (HeroUI Alert + retry, onPress)", () => {
    const src = read("ui.tsx");
    expect(src).toContain("export function ErrorState");
    const start = src.indexOf("export function ErrorState");
    const block = src.slice(start, start + 1200);
    expect(block).toContain("Alert");
    expect(block).toContain("onPress={onRetry}");
  });

  it("dashboard + findings + remediations import it instead of local copies", () => {
    for (const segs of [["..", "app", "page.tsx"], ["..", "app", "findings", "page.tsx"], ["..", "app", "remediations", "page.tsx"]] as string[][]) {
      const src = read(...segs);
      expect(src, segs.join("/")).not.toMatch(/function ErrorState\(\{ message/);
    }
  });
});

describe("small fixes (findings 1, 7, 9, 10, 11)", () => {
  it("policies create() never bricks the form (try/catch/finally resets setCreating)", () => {
    const src = appPage("policies", "page.tsx");
    const start = src.indexOf("async function create(");
    const block = src.slice(start, start + 1500);
    expect(block).toContain("try");
    expect(block).toContain("catch");
    expect(block).toContain("finally");
    expect(block).toContain("setCreating(false)");
  });

  it("login has no unreachable if(!r.status) branch", () => {
    expect(appPage("login", "page.tsx")).not.toContain("if (!r.status)");
  });

  it("no window keydown Esc closers remain (HeroUI overlays handle Esc)", () => {
    const files = [
      appPage("findings", "page.tsx"),
      appPage("remediations", "page.tsx"),
      appPage("devices", "[id]", "page.tsx"),
      read("eol-exception-modal.tsx"),
    ];
    for (const src of files) {
      expect(src).not.toContain('addEventListener("keydown"');
      expect(src).not.toContain("addEventListener('keydown'");
    }
  });

  it("maintenance-calendar computes cronNextOccurrences inside useMemo, not render", () => {
    const src = read("maintenance-calendar.tsx");
    const memoStart = src.indexOf("const grid = useMemo");
    expect(memoStart).toBeGreaterThan(-1);
    const memoEnd = src.indexOf("}, [groups, windows])");
    const memo = src.slice(memoStart, memoEnd);
    expect(memo).toContain("cronNextOccurrences");
    // The render cell must consume memoized data, not call the helper.
    const render = src.slice(memoEnd);
    expect(render).not.toContain("cronNextOccurrences(");
  });

  it("enroll wizard one-liners use the tokenEnv form (no ?token= URLs)", () => {
    const src = read("enroll-wizard.tsx");
    expect(src).not.toContain("?token=${");
    expect(src).not.toContain("?token=' +");
    expect(src).toContain("VMR_ENROLL_TOKEN");
  });
});
