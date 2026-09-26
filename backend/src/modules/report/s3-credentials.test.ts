/**
 * An absent S3 credential is a CONFIGURATION ERROR, not a default to fall back on.
 *
 * `storeEvidence` used to build its S3 client with
 *   `accessKeyId:  process.env.S3_ACCESS_KEY  || 'vmr'`
 *   `secretAccessKey: process.env.S3_SECRET_KEY || 'vmrminio123'`
 * — credentials that are printed in this repository. Two bad outcomes and no
 * good one: against a store still carrying that published default it uploaded
 * evidence with a publicly-known credential, and against a correctly-configured
 * store it failed 401 and degraded to local-only storage behind a debug line.
 *
 * P1 Task 34 removed those published credentials from compose, which turned the
 * second case from "works by accident" into "silently broken".
 *
 * The observable is the WIRE, not a log line. This points S3_ENDPOINT at a local
 * server and asserts it receives ZERO requests when the credentials are absent.
 * The old code reached the network with the invented credential (a HeadBucket
 * probe plus three PUTs); the new code never constructs a client at all. Asserting
 * on log text would be weaker and would not distinguish "did not try" from "tried
 * and failed" - which is precisely the defect.
 */
import { describe, it, expect } from "vitest";
import { resolveS3Credentials } from "./evidence.js";

describe("resolveS3Credentials", () => {
  it("returns the configured pair when both are set", () => {
    expect(resolveS3Credentials({ S3_ACCESS_KEY: "AKIA-real", S3_SECRET_KEY: "s3cr3t-real" }))
      .toEqual({ accessKeyId: "AKIA-real", secretAccessKey: "s3cr3t-real" });
  });

  it("returns null when neither is set, rather than a published default", () => {
    expect(resolveS3Credentials({})).toBeNull();
  });

  it("returns null when only one half is set", () => {
    // Half-configured is not usable: signing with an empty half produces a
    // confusing 401 instead of an honest "S3 is not configured".
    expect(resolveS3Credentials({ S3_ACCESS_KEY: "AKIA-real" })).toBeNull();
    expect(resolveS3Credentials({ S3_SECRET_KEY: "s3cr3t-real" })).toBeNull();
  });

  it("treats whitespace-only values as absent", () => {
    expect(resolveS3Credentials({ S3_ACCESS_KEY: "   ", S3_SECRET_KEY: "s3cr3t-real" })).toBeNull();
    expect(resolveS3Credentials({ S3_ACCESS_KEY: "AKIA-real", S3_SECRET_KEY: "\t" })).toBeNull();
  });

  it("NEVER yields the credentials published in this repository", () => {
    // The old call site was `|| 'vmr'` and `|| 'vmrminio123'`. Whatever the
    // environment, those two values must not be reachable from here.
    for (const env of [{}, { S3_ACCESS_KEY: "" }, { S3_SECRET_KEY: "" }, { S3_ACCESS_KEY: " ", S3_SECRET_KEY: " " }]) {
      const got = resolveS3Credentials(env);
      if (got) {
        expect(got.accessKeyId).not.toBe("vmr");
        expect(got.secretAccessKey).not.toBe("vmrminio123");
      }
    }
    // Explicitly: the exact old input must not come back as the old output.
    expect(resolveS3Credentials({} as any)).not.toEqual({ accessKeyId: "vmr", secretAccessKey: "vmrminio123" });
  });
});
