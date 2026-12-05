import { describe, expect, it } from "vitest";
import { buildFindingTree, countCollapsedRows } from "./findings-table";

const row = (id: string, deviceId: string, pkg: string, riskScore: number, status = "open") => ({
  id,
  deviceId,
  status,
  riskScore,
  evidenceJson: { software: { name: pkg, version: "1.0" } },
  device: { hostname: `HOST-${deviceId}` },
  vulnerability: { cveId: `CVE-${id}`, kev: id === "b" },
});

describe("finding package tree", () => {
  it("collapses same-package findings on one device while keeping separate hosts apart", () => {
    const rows = [
      row("a", "d1", "openssl", 40),
      row("b", "d1", "openssl", 90),
      row("c", "d2", "openssl", 55),
      row("d", "d1", "curl", 70),
    ];
    const tree = buildFindingTree(rows, {});
    expect(countCollapsedRows(rows)).toBe(3);
    expect(tree.map((n) => n.id)).toEqual(["pkg:d1::openssl", "c", "d"]);
    expect(tree[0].group).toMatchObject({ count: 2, maxRisk: 90, kev: true, openCount: 2 });
    expect(tree[0].children.map((n) => n.finding.id)).toEqual(["a", "b"]);
    expect(tree[1].finding?.id).toBe("c");
    expect(tree[2].group).toBeNull();
  });

  it("counts settled findings as closed in the group summary", () => {
    const rows = [row("a", "d1", "openssl", 40, "verified_fixed"), row("b", "d1", "openssl", 90, "dismissed")];
    expect(buildFindingTree(rows, {})[0].group?.openCount).toBe(0);
  });
});
