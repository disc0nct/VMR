import { describe, expect, it } from "vitest";
import { extractKbs } from "./kb-lookup.js";

describe("extractKbs", () => {
  it("extracts from support.microsoft.com/help URLs", () => {
    const text = "https://support.microsoft.com/help/5003646 https://support.microsoft.com/help/4474419";
    expect(extractKbs(text)).toEqual(["5003646", "4474419"]);
  });
  it("extracts bare KB tokens", () => {
    expect(extractKbs("Patch with KB4474419 or kb5034441 resolves the issue")).toEqual(["4474419", "5034441"]);
  });
  it("returns empty for no KB references", () => {
    expect(extractKbs("https://example.com/nothing-here")).toEqual([]);
  });
  it("deduplicates", () => {
    expect(extractKbs("KB123456 and also KB123456 again")).toEqual(["123456"]);
  });
});
