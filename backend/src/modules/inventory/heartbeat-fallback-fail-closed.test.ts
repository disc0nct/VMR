/**
 * Regression: a DB outage must not become a path for delivering unsigned work.
 *
 * AG-001 replaced the legacy `{id, action, params, payloadHash, signature}`
 * command shape with a canonical signed CommandEnvelopeV1, and the Go agent's
 * decodeCommandEnvelope REFUSES anything that is not one. A degraded path that
 * built the legacy shape turned a transient database outage into a silent
 * no-delivery: the route answered 200, the agent dropped the command, and
 * nothing said so. The same applies to a degraded path that invented a
 * "temporary" signature nobody signed.
 *
 * A command is only ever delivered as a genuinely signed envelope from a
 * producer with a working command store. With the database down that is
 * impossible, so the answer is refusal.
 *
 * This file is BEHAVIOURAL, and it produces the outage for real: `DATABASE_URL`
 * is unset before main.js is imported, so `isDbAvailable()` takes its genuine
 * first branch and the app runs in the degraded mode it would actually run in.
 * Nothing is stubbed.
 *
 * The previous version of this test was a source-text scan with three defects,
 * all of which let it pass while the bug was live:
 *
 *   1. its first regex was pinned to a variable name the production code does
 *      not use (`paramsJson: t.paramsJson` never appears in routes.ts), so that
 *      assertion could not have failed;
 *   2. its two "window" assertions were vacuous - `indexOf` returns -1 for an
 *      absent string and `slice(-1)` yields a 1-character string, and neither a
 *      -1 index nor a 1-character window can fail a `.not.toContain`;
 *   3. it never exercised the fallback at all, only the file's bytes.
 */
import { describe, expect, it, beforeAll, afterAll } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";

let app: any;
const JWT_SECRET = process.env.JWT_SECRET || "dev_only_change_me_32_chars_min";
const op = () => `Bearer ${jwt.sign({ sub: "test-operator", email: "operator@test.local", role: "Operator", tenantId: "t_default" }, JWT_SECRET, { expiresIn: "1h" })}`;

/** Devices the inventory fallback store seeds itself. */
const FALLBACK_DEVICES = ["dev_001", "dev_002", "dev_003"];

// Vitest's config sets DATABASE_URL for the throwaway test DB. Unsetting it is
// exactly the degraded state under test: isDbAvailable() returns false on its
// first line and the app runs without a database.
//
// The unset MUST be scoped to this file's setup/teardown and NOT done at module
// scope: `process.env` is shared across the whole worker, and fileParallelism:
// false runs every file in ONE process. A module-scope delete leaks into every
// file ordered after this one, `isDbAvailable()` starts returning false for all
// of them, and suites with DB fixtures cascade on foreign-key violations. (This
// happened, and it looked like seven unrelated failures.) beforeAll runs before
// main.js is imported; afterAll puts the value back.
let savedDatabaseUrl: string | undefined;

beforeAll(async () => {
  savedDatabaseUrl = process.env.DATABASE_URL;
  delete process.env.DATABASE_URL;
  ({ app } = await import("../../main.js"));
  const { isDbAvailable } = await import("../../lib/prisma.js");
  // Prove the degraded mode is genuinely in effect before asserting on it.
  expect(await isDbAvailable(), "this suite only means something with the database unavailable").toBe(false);
});

afterAll(() => {
  if (savedDatabaseUrl === undefined) delete process.env.DATABASE_URL;
  else process.env.DATABASE_URL = savedDatabaseUrl;
});

describe("heartbeat with the database unavailable", () => {
  it("never returns a command, for any seeded or unknown device", async () => {
    for (const deviceId of [...FALLBACK_DEVICES, "dev_definitely_not_registered_zz"]) {
      const res = await request(app)
        .post(`/api/v1/agents/${deviceId}/heartbeat`)
        .set("Authorization", op())
        .send({ status: "online" });
      // Whatever the status is, it must not be a 200 carrying commands. Today the
      // device-identity gate in main.ts refuses first (503 DB_UNAVAILABLE),
      // because a command result cannot be attributed to a device without the
      // database. That is the correct fail-closed outcome and the reason the
      // route's own fallback is unreachable for a mutating agent path.
      expect(res.status, `${deviceId}: ${JSON.stringify(res.body)}`).not.toBe(200);
      const body = JSON.stringify(res.body || {});
      // No legacy shape, no envelope, no "temporary" signature: nothing an
      // agent could execute, and nothing that looks like a proof.
      expect(body, deviceId).not.toContain("payloadHash");
      expect(body, deviceId).not.toContain("ed25519:");
      expect(body, deviceId).not.toContain("uninstall_agent");
      expect(body, deviceId).not.toContain("dryRun");
      // The refusal is explicit and machine-readable, never a silent success.
      expect(res.body?.code, deviceId).toBe("DB_UNAVAILABLE");
    }
  });

  it("refuses the long-poll form too, so a waiting agent is not handed a command", async () => {
    const res = await request(app)
      .post(`/api/v1/agents/${FALLBACK_DEVICES[0]}/heartbeat`)
      .query({ wait: 1000 })
      .set("Authorization", op())
      .send({ status: "online" });
    expect(res.status).toBe(503);
    expect(res.body?.code).toBe("DB_UNAVAILABLE");
    expect(JSON.stringify(res.body)).not.toContain("payloadHash");
  });

  it("does not accept a result post either (the result path is the forgery window)", async () => {
    // The reason the gate refuses while the DB is down: a task id cannot be
    // resolved to a device, so an accepted result could not be attributed.
    const res = await request(app)
      .post("/api/v1/remediations/some-task-id/result")
      .set("Authorization", op())
      .send({ exitCode: 0, stdout: "forged success" });
    expect(res.status).toBe(503);
    expect(res.body?.code).toBe("DB_UNAVAILABLE");
  });

  it("still serves console reads from the in-memory fallback (it is not a 500)", async () => {
    const res = await request(app).get("/api/v1/devices").set("Authorization", op());
    // A read-only surface stays available during an outage; that is the point
    // of the fallback stores. What it must never do is MUTATE anything.
    expect(res.status).toBe(200);
    expect(Array.isArray(res.body?.devices || res.body)).toBe(true);
  });

  it("a read after an inventory push shows the push mutated nothing", async () => {
    const before = await request(app).get("/api/v1/devices").set("Authorization", op());
    const softwareBefore = JSON.stringify((before.body?.devices || []).map((d: any) => d.software || []));

    // An inventory push is a mutating agent path, so it is refused for the same
    // reason a command would be.
    const push = await request(app)
      .post(`/api/v1/agents/${FALLBACK_DEVICES[0]}/inventory`)
      .set("Authorization", op())
      .send({ os: "Linux", osVersion: "22.04", arch: "x64", collectors: { software: [{ name: "must-not-persist", version: "1.0" }] } });
    expect(push.status).toBe(503);

    const after = await request(app).get("/api/v1/devices").set("Authorization", op());
    const softwareAfter = JSON.stringify((after.body?.devices || []).map((d: any) => d.software || []));
    expect(softwareAfter).toBe(softwareBefore);
  });
});
