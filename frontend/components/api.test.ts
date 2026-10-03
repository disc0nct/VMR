import { afterEach, describe, expect, it, vi } from "vitest";
import { API_CONTRACT_ERROR_CODE, describeApiFailure, fetchApi, fetchNoContent, isApiContractError, requireArrayBody, requireArrayField } from "./api";

// Fix #1: API base must be read lazily per request, not frozen at import.
// /runtime-config.js (strategy=beforeInteractive) sets window.__VMR_API_URL
// AFTER api.ts is evaluated during the race; an eager `export const API`
// keeps pointing at localhost in prod images.
describe("api base lazy getter (fix #1)", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("getApiBase honors window.__VMR_API_URL set AFTER import", async () => {
    const api = await import("./api");
    expect(typeof api.getApiBase).toBe("function");
    // Simulate the beforeInteractive race: runtime config lands late.
    (globalThis as any).window = { __VMR_API_URL: "https://prod-vmr:3001/api/v1/" };
    expect(api.getApiBase()).toBe("https://prod-vmr:3001/api/v1");
    delete (globalThis as any).window;
  });

  it("API export stays getter-compatible (late runtime override visible via template concat)", async () => {
    const api = await import("./api");
    (globalThis as any).window = { __VMR_API_URL: "https://late:3001/api/v1" };
    // All call sites use `${API}/path` — this must reflect the late value.
    expect(`${(api as any).API}/auth/me`).toBe("https://late:3001/api/v1/auth/me");
    delete (globalThis as any).window;
  });

  it("precedence: runtime > build-time env > localhost fallback, trailing slash trimmed", async () => {
    const api = await import("./api");
    delete (globalThis as any).window;
    delete process.env.NEXT_PUBLIC_API_URL;
    expect(api.getApiBase()).toBe("http://localhost:3001/api/v1");
    process.env.NEXT_PUBLIC_API_URL = "https://build:3001/api/v1/";
    expect(api.getApiBase()).toBe("https://build:3001/api/v1");
    (globalThis as any).window = { __VMR_API_URL: "https://rt:3001/api/v1///" };
    // Only ONE trailing slash is trimmed by contract; multi-slash stays explicit.
    expect(api.getApiBase()).toBe("https://rt:3001/api/v1///".replace(/\/$/, ""));
    delete (globalThis as any).window;
    delete process.env.NEXT_PUBLIC_API_URL;
  });

  it("fetchApi reads the base per request (late override used for the URL)", async () => {
    const api = await import("./api");
    const seen: string[] = [];
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      seen.push(String(url));
      return { ok: true, json: async () => ({}) } as any;
    }));
    (globalThis as any).window = { __VMR_API_URL: "https://per-req:3001/api/v1" };
    await api.fetchApi("/auth/me");
    expect(seen[0]).toBe("https://per-req:3001/api/v1/auth/me");
    delete (globalThis as any).window;
  });
});

/* ================================================================== *
 * The successful-response contract.
 *
 * These drive the REAL fetchApi/fetchNoContent over a stubbed global `fetch`
 * that answers with real `Response` objects, so the status, the content-type
 * header and the parse all come from the same code the browser runs. Nothing
 * here reads the source file.
 *
 * The defect this pins: the old success path was `res.json().catch(() =>
 * undefined)`, so a 2xx whose body was not JSON resolved to `undefined` and
 * every caller dereferenced it — an HTML proxy error page, a truncated
 * response or a misrouted `text/plain` "OK" all read as a healthy empty page.
 * ================================================================== */

/** A real Response, so `status`, `headers` and `json()` behave as in a browser. */
function respond(body: string, init?: { status?: number; contentType?: string | null }): Response {
  const status = init?.status ?? 200;
  const contentType = init?.contentType === undefined ? "application/json; charset=utf-8" : init.contentType;
  const headers: Record<string, string> = {};
  // A 204 is not allowed to carry a body or a content-type; Node's Response
  // enforces that, and the contract is more honest about it than a stub.
  if (contentType !== null && status !== 204) headers["content-type"] = contentType;
  return new Response(status === 204 || body === "" ? null : body, { status, headers });
}

function stubFetch(fn: (url: string) => Response | Promise<Response>) {
  vi.stubGlobal("fetch", vi.fn(async (url: unknown) => fn(String(url))));
}

/** The rejection a JSON route is required to produce. */
async function contractRejection(p: Promise<unknown>): Promise<Error & { code?: string; status?: number; message: string; details?: any }> {
  try {
    await p;
  } catch (e) {
    return e as Error & { code?: string; details?: any };
  }
  throw new Error("expected the call to reject, but it resolved");
}

describe("fetchApi rejects a successful response it cannot read", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    delete (globalThis as any).window;
  });

  it.each([
    ["an empty 200 body", "", 200],
    ["a 200 body that is not JSON", "not-json", 200],
    ["a 200 body of JSON null", "null", 200],
    ["a 200 body that is truncated JSON", '{"users":[{"email":"a@b.c"', 200],
    ["a 200 body that is an HTML fragment", "<h1>gateway timeout</h1>", 200],
  ])("rejects %s instead of resolving undefined", async (_label, body, status) => {
    stubFetch(() => respond(body, { status }));
    const e = await contractRejection(fetchApi("/users"));
    expect(e.code).toBe(API_CONTRACT_ERROR_CODE);
    expect(isApiContractError(e)).toBe(true);
  });

  it("rejects a 200 whose body is an HTML page, and names the content type", async () => {
    // The operationally important case: a reverse proxy in front of the API
    // answers 200 OK with its own error page, and the console used to call that
    // a page with no users.
    stubFetch(() => respond("<!doctype html><html><body><h1>502 Bad Gateway</h1></body></html>", { contentType: "text/html; charset=utf-8" }));
    const e = await contractRejection(fetchApi("/users"));
    expect(e.code).toBe(API_CONTRACT_ERROR_CODE);
    expect(e.message).toContain("text/html");
    expect(e.details.httpStatus).toBe(200);
    expect(e.details.path).toBe("/users");
  });

  it("rejects a 200 text/plain OK from a misrouted request", async () => {
    stubFetch(() => respond("OK", { contentType: "text/plain" }));
    const e = await contractRejection(fetchApi("/users"));
    expect(e.code).toBe(API_CONTRACT_ERROR_CODE);
    expect(e.message).toMatch(/text\/plain/);
  });

  it("never repeats the response body — a proxy page can carry a secret", async () => {
    const secret = "vmr_token=eyJhbGciOi.LEAKED-IN-THE-BODY";
    stubFetch(() => respond(`<html>${secret}</html>`, { contentType: "text/html" }));
    const e = await contractRejection(fetchApi("/users"));
    expect(e.message).not.toContain(secret);
    expect(JSON.stringify(e.details)).not.toContain(secret);
  });

  it("resolves a real JSON body, including an explicitly empty list", async () => {
    stubFetch(() => respond(JSON.stringify({ users: [], total: 0, roles: [], source: "db" })));
    await expect(fetchApi("/users")).resolves.toEqual({ users: [], total: 0, roles: [], source: "db" });
  });

  it("accepts the reset-preview's explicit JSON 200 — it is not a no-content route", async () => {
    // settings/routes.ts: `res.json({ devices, agents, software, findings, tasks, remediations, scans })`.
    const preview = { devices: 3, agents: 2, software: 40, findings: 7, tasks: 1, remediations: 1, scans: 0 };
    stubFetch(() => respond(JSON.stringify(preview)));
    await expect(fetchApi("/settings/reset-preview")).resolves.toEqual(preview);
  });

  it("rejects a 204 from a JSON route, because every caller would dereference undefined", async () => {
    stubFetch(() => respond("", { status: 204 }));
    const e = await contractRejection(fetchApi("/users"));
    expect(e.code).toBe(API_CONTRACT_ERROR_CODE);
    expect(e.message).toMatch(/no content/i);
  });

  it("keeps the non-2xx envelope intact: status, code and details still ride along", async () => {
    stubFetch(() => new Response(JSON.stringify({ error: "Email already exists", code: "CONFLICT", details: { field: "email" } }), {
      status: 409,
      statusText: "Conflict",
      headers: { "content-type": "application/json" },
    }));
    const e = await contractRejection(fetchApi("/users", { method: "POST", json: { email: "a@b.c" } }));
    expect(e.code).toBe("CONFLICT");
    expect(e.status).toBe(409);
    expect(e.message).toBe("Email already exists");
    expect(e.details).toEqual({ field: "email" });
    // ...and a refusal is NOT a contract error, so the two never get confused.
    expect(isApiContractError(e)).toBe(false);
  });
});

describe("fetchNoContent is reserved for a declared 204-only route", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    delete (globalThis as any).window;
  });

  it("resolves on a 204", async () => {
    stubFetch(() => respond("", { status: 204 }));
    await expect(fetchNoContent("/some/declared-204")).resolves.toEqual({ ok: true });
  });

  it("resolves on a 2xx whose body is empty, so a gateway rewriting 204 to 200 is tolerated", async () => {
    stubFetch(() => respond("", { contentType: null }));
    await expect(fetchNoContent("/some/declared-204")).resolves.toEqual({ ok: true });
  });

  it("rejects a 204-only route that quietly starts sending a body", async () => {
    stubFetch(() => respond(JSON.stringify({ ok: true })));
    const e = await contractRejection(fetchNoContent("/some/declared-204"));
    expect(e.code).toBe(API_CONTRACT_ERROR_CODE);
    expect(e.message).toMatch(/204-only/i);
  });

  it("rejects a JSON 200 route routed through it by mistake — reset-preview is JSON", async () => {
    stubFetch(() => respond(JSON.stringify({ devices: 1, findings: 0 })));
    const e = await contractRejection(fetchNoContent("/settings/reset-preview"));
    expect(e.code).toBe(API_CONTRACT_ERROR_CODE);
  });

  it("still throws the server's refusal envelope, and bounces a 401", async () => {
    const assign = vi.fn();
    (globalThis as any).window = {
      __VMR_API_URL: "http://localhost:3001/api/v1",
      location: { pathname: "/settings", search: "", assign },
      dispatchEvent: vi.fn(),
    };
    stubFetch(() => new Response(JSON.stringify({ error: "nope", code: "FORBIDDEN" }), { status: 403, statusText: "Forbidden", headers: { "content-type": "application/json" } }));
    const e = await contractRejection(fetchNoContent("/some/declared-204"));
    expect(e.status).toBe(403);
    expect(e.code).toBe("FORBIDDEN");
    expect(assign).not.toHaveBeenCalled();
  });
});

describe("the minimum shape a list route promises", () => {
  it("accepts an explicitly empty list — that is a real answer", () => {
    expect(requireArrayField({ users: [] }, "users", "/users")).toEqual([]);
  });

  it("rejects a missing key instead of reading it as an empty list", () => {
    // `{}` is the body a broken transport produces, and `d.users || []` turned
    // it into "No users found" — a claim, not an absence.
    expect(() => requireArrayField({}, "users", "/users")).toThrowError(/contract/i);
    try {
      requireArrayField({}, "users", "/users");
    } catch (e) {
      expect((e as { code?: string }).code).toBe(API_CONTRACT_ERROR_CODE);
    }
  });

  it.each([
    ["null", null],
    ["a string", "users"],
    ["a number", 7],
    ["an object", { id: "u1" }],
  ])("rejects a ${0} where a list was promised", (_label, value) => {
    expect(() => requireArrayField({ users: value }, "users", "/users")).toThrowError(/contract/i);
  });

  it("rejects a non-object body for a keyed route", () => {
    expect(() => requireArrayField([{ id: "u1" }], "users", "/users")).toThrowError(/contract/i);
    expect(() => requireArrayField(undefined, "users", "/users")).toThrowError(/contract/i);
  });

  it("accepts a bare list body and rejects anything else", () => {
    expect(requireArrayBody([{ deviceId: "d1" }], "/lifecycle/horizons")).toEqual([{ deviceId: "d1" }]);
    expect(() => requireArrayBody({ horizons: [] }, "/lifecycle/horizons")).toThrowError(/contract/i);
    expect(() => requireArrayBody("[]", "/lifecycle/horizons")).toThrowError(/contract/i);
    expect(() => requireArrayBody(0, "/lifecycle/horizons")).toThrowError(/contract/i);
  });

  it("reads a JSON scalar at the transport and refuses it at the shape, not the other way round", async () => {
    // Two layers, deliberately: fetchApi owns "is this a JSON body", the guard
    // owns "is this what this route promises". A bare number parses, so
    // refusing it in fetchApi would reject a shape the transport did read.
    stubFetch(() => respond("0"));
    await expect(fetchApi("/lifecycle/horizons")).resolves.toBe(0);
    expect(() => requireArrayBody(0, "/lifecycle/horizons")).toThrowError(/contract/i);
  });

  it("names the route and the shape in the message, never the value", () => {
    let message = "";
    try {
      requireArrayField({ users: "top-secret-value" }, "users", "/users");
    } catch (e) {
      message = String((e as Error).message);
    }
    expect(message).toContain("/users");
    expect(message).toContain("a string");
    expect(message).not.toContain("top-secret-value");
  });
});

describe("describeApiFailure", () => {
  it("keeps a contract rejection's own diagnostic message", async () => {
    stubFetch(() => respond("<html>502</html>", { contentType: "text/html" }));
    const e = await contractRejection(fetchApi("/users"));
    expect(describeApiFailure(e)).toBe(e.message);
    expect(describeApiFailure(e)).toMatch(/not an empty result/i);
  });

  it("names the status for a refusal and the fallback for a transport failure", () => {
    expect(describeApiFailure({ status: 409, message: "Email already exists" })).toBe("Failed (409): Email already exists");
    expect(describeApiFailure(new TypeError("fetch failed"), "Cannot reach the API.")).toBe("Cannot reach the API.");
  });
});
