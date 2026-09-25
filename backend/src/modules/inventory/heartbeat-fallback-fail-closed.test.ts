/**
 * P0 regression: the DB-unavailable heartbeat fallback must not deliver commands.
 *
 * AG-001 replaced the legacy `{id, action, params, payloadHash, signature}`
 * command shape with a canonical signed CommandEnvelopeV1, and the Go agent's
 * decoder now REFUSES anything that is not one. The DB-unavailable heartbeat
 * fallback in modules/inventory/routes.ts still built that legacy shape, so a
 * degraded database would hand the agent a command it is built to reject -
 * turning a transient outage into a silent no-delivery.
 *
 * A degraded database must not become a path for delivering unsigned work. The
 * fallback ships no commands; the task stays `dispatched` and is signed on the
 * next healthy heartbeat.
 */
import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const routesSrc = fs.readFileSync(path.join(here, "routes.ts"), "utf8");

describe("heartbeat DB-unavailable fallback", () => {
  it("does not build the removed legacy command shape", () => {
    // The legacy shape is identified by an `id:` key inside a command literal
    // that also carries paramsJson/payloadHash/signature.
    expect(routesSrc).not.toMatch(/\{\s*id:\s*t\.id\s*,\s*action:\s*t\.action\s*,\s*params:\s*t\.paramsJson/);
    expect(routesSrc).not.toMatch(/commands\.push\(\.\.\.pending\.map/);
  });

  it("does not return unsigned command objects from the fallback", () => {
    // Any command literal pushed into the fallback `commands` array must come
    // from a signed envelope, never from a raw task row.
    const fallback = routesSrc.slice(routesSrc.indexOf("Fallback: check in-memory tasks"));
    const window = fallback.slice(0, 1200);
    expect(window).not.toContain("payloadHash: t.payloadHash");
    expect(window).not.toContain("signature: t.signature");
  });

  it("still reports health from the fallback (it is not a 500)", () => {
    expect(routesSrc).toContain("source: 'fallback'");
  });
});
