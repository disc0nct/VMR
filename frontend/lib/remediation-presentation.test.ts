import { describe, expect, it } from "vitest";
import { humanVerification, paramsOf, taskAttentionReason } from "./remediation-presentation";

describe("remediation presentation", () => {
  it("parses task params and refuses malformed JSON as an empty object", () => {
    expect(paramsOf({ paramsJson: JSON.stringify({ pkg: "openssl" }) })).toEqual({ pkg: "openssl" });
    expect(paramsOf({ paramsJson: "not-json" })).toEqual({});
    expect(paramsOf({ paramsJson: { kb: "KB123" } })).toEqual({ kb: "KB123" });
  });

  it("explains version verification in both directions", () => {
    expect(humanVerification({ method: "version-compare", compare: 1, installedVersion: "2.0", targetVersion: "1.0" }))
      .toMatchObject({ ok: true });
    expect(humanVerification({ method: "version-compare", compare: -1, installedVersion: "1.0", targetVersion: "2.0" }))
      .toMatchObject({ ok: false });
  });

  it("distinguishes software removal from package absence on install tasks", () => {
    expect(humanVerification({ method: "software-removed", softwareMissing: true, evidenceSoftwareName: "openssl" }, "software_remove")?.text)
      .toContain("was removed");
    expect(humanVerification({ method: "software-removed", softwareMissing: true, evidenceSoftwareName: "openssl" }, "pkg_update")?.text)
      .toContain("package-absent");
  });

  it("takes a direct task reason before the digest rollup", () => {
    const digest = { needsAttention: [{ taskId: "t1", reason: "digest reason" }] };
    expect(taskAttentionReason({ id: "t1", attentionReason: "direct reason" }, digest)).toBe("direct reason");
    expect(taskAttentionReason({ id: "t1", needsAttention: true }, digest)).toBe("digest reason");
    expect(taskAttentionReason({ id: "t1" }, digest)).toBe("digest reason");
    expect(taskAttentionReason({ id: "t2" }, digest)).toBeNull();
  });
});
