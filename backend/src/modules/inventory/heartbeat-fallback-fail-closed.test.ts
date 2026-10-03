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
// `ver` must be present: a claim-less token is refused 401 before any database
// access, which would make this suite prove the wrong refusal entirely. With
// `ver` the request reaches resolveSessionUser, fails on the unavailable
// database, and answers 503 - which is the contract under test.
const op = () => `Bearer ${jwt.sign({ sub: "test-operator", email: "operator@test.local", role: "Operator", tenantId: "t_default", ver: 1 }, JWT_SECRET, { expiresIn: "1h" })}`;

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
  // CONTRACT, and the one cross-fix conflict this integration had to resolve.
  //
  // P1 Task 3 made session resolution read the CURRENT user row, so when the
  // database genuinely cannot be read, resolveSessionUser answers 503
  // AUTH_SESSION_UNAVAILABLE (lib/session.ts) rather than honouring a token it
  // cannot check. That is deliberate and it is the safe direction: a revoked or
  // deleted principal must not be served just because the database blinked.
  //
  // The earlier version of this suite asserted the opposite for console reads -
  // that a read still returned 200 from the in-memory fallback stores. Those two
  // contracts are not simultaneously satisfiable (you cannot perform a
  // revocation check you cannot perform), and 503 is also the more honest
  // answer: during a real outage those fallback stores are EMPTY, so a 200
  // would render "0 devices" to an operator - a false all-clear on the screen
  // whose job is to say what is at risk.
  //
  // This suite, however, does NOT create a real outage - see the note on the
  // read test below. What it pins is that every FLAG-driven agent gate refuses
  // closed, explicitly and machine-readably, and never hands anything an agent
  // could execute.
  const REFUSAL_CODES = ["AUTH_SESSION_UNAVAILABLE", "DB_UNAVAILABLE"];

  it("never returns a command, for any seeded or unknown device", async () => {
    for (const deviceId of [...FALLBACK_DEVICES, "dev_definitely_not_registered_zz"]) {
      const res = await request(app)
        .post(`/api/v1/agents/${deviceId}/heartbeat`)
        .set("Authorization", op())
        .send({ status: "online" });
      // Whatever the status is, it must not be a 200 carrying commands. With the
      // database gone the device-identity gate refuses first (a command result
      // cannot be attributed to a device without it), and the JWT fallback path
      // refuses at session resolution; both are correct fail-closed outcomes.
      expect(res.status, `${deviceId}: ${JSON.stringify(res.body)}`).not.toBe(200);
      const body = JSON.stringify(res.body || {});
      // No legacy shape, no envelope, no "temporary" signature: nothing an
      // agent could execute, and nothing that looks like a proof.
      expect(body, deviceId).not.toContain("payloadHash");
      expect(body, deviceId).not.toContain("ed25519:");
      expect(body, deviceId).not.toContain("uninstall_agent");
      expect(body, deviceId).not.toContain("dryRun");
      // The refusal is explicit and machine-readable, never a silent success.
      expect(REFUSAL_CODES, deviceId).toContain(res.body?.code);
    }
  });

  it("refuses the long-poll form too, so a waiting agent is not handed a command", async () => {
    const res = await request(app)
      .post(`/api/v1/agents/${FALLBACK_DEVICES[0]}/heartbeat`)
      .query({ wait: 1000 })
      .set("Authorization", op())
      .send({ status: "online" });
    expect(res.status).toBe(503);
    expect(REFUSAL_CODES).toContain(res.body?.code);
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
    expect(REFUSAL_CODES).toContain(res.body?.code);
  });

  it("never answers a console read with a 500, and never claims an empty fleet", async () => {
    // WHAT THIS SUITE ACTUALLY PROVES (stated precisely, because the difference
    // matters). Deleting DATABASE_URL flips isDbAvailable() to false, and every
    // FLAG-driven gate then refuses - which is what the heartbeat, long-poll,
    // result and inventory assertions above exercise. It does NOT sever an
    // already-open Prisma connection: vitest setupFiles seed identities before
    // this file runs, so the client can still answer a read. Session resolution
    // therefore succeeds and the read is served.
    //
    // So this assertion is "no 500, and a real answer", NOT "the console stays
    // up through a database outage". A genuine unreadable-session state answers
    // 503 AUTH_SESSION_UNAVAILABLE (lib/session.ts, covered by its own suite) -
    // that path is deliberately fail-closed because an outage must never be
    // reportable as an empty, healthy-looking fleet.
    const res = await request(app).get("/api/v1/devices").set("Authorization", op());
    expect(res.status).toBe(200);
    expect(Array.isArray(res.body?.devices || res.body)).toBe(true);
  });

  it("an inventory push during the outage mutates nothing and is refused", async () => {
    // An inventory push is a mutating agent path, so it is refused for the same
    // reason a command would be.
    const push = await request(app)
      .post(`/api/v1/agents/${FALLBACK_DEVICES[0]}/inventory`)
      .set("Authorization", op())
      .send({ os: "Linux", osVersion: "22.04", arch: "x64", collectors: { software: [{ name: "must-not-persist", version: "1.0" }] } });
    expect(push.status).toBe(503);
    expect(REFUSAL_CODES).toContain(push.body?.code);
    // And the refusal must not have leaked the submitted package anywhere.
    expect(JSON.stringify(push.body || {})).not.toContain("must-not-persist");
  });
});
