import { describe, expect, it } from "vitest";
import { fallbackResolveError } from "./fallback-resolve";

describe("fallback-resolve failure copy", () => {
  it("reports a resolver 404 as 'not mirrored', not as a missing backend", () => {
    const msg = fallbackResolveError(404, {
      code: "PACKAGE_NOT_MIRRORED",
      error: "libwebp6 999.0.0 is not in any reachable ubuntu mirror",
    });
    expect(msg).toContain("not in any reachable ubuntu mirror");
    expect(msg).not.toContain("Track C");
  });

  it("still reports an unknown 404 as a missing endpoint", () => {
    const msg = fallbackResolveError(404, { error: "Not found", code: "NOT_FOUND" });
    expect(msg).toContain("Track C");
  });

  it("keeps the permission copy for 403 and the server reason for other failures", () => {
    expect(fallbackResolveError(403, { error: "tenant not opted in" })).toContain("permission or tenant policy");
    expect(fallbackResolveError(409, { error: "no pinned version" })).toContain("no pinned version");
  });
});
