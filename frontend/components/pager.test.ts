import { afterEach, describe, expect, it } from "vitest";
import { createHookHost, walk } from "../lib/hook-host";
import { Pager, pagerSizes, pageWindow } from "./pager.js";

/**
 * The Pager is shared by Findings, Remediations, Audit, Posture, Scans and the
 * device page. Posture defaults to 20 rows; the option list was 10/15/25/50/100,
 * so its Select rendered "Select an item" while 20 rows were on screen. These
 * specs pin the derived list rather than the markup: a Select that cannot name
 * its own value is the defect, and it is not visible in a string-render test.
 */
describe("pagerSizes", () => {
  it("includes a default size the shared list does not contain", () => {
    expect(pagerSizes([10, 15, 25, 50, 100], 20)).toEqual([10, 15, 20, 25, 50, 100]);
  });

  it("keeps the list unchanged when the active size is already offered", () => {
    expect(pagerSizes([10, 15, 25, 50, 100], 15)).toEqual([10, 15, 25, 50, 100]);
  });

  it("does not duplicate the active size", () => {
    expect(pagerSizes([5, 10], 5)).toEqual([5, 10]);
  });

  it("drops impossible sizes rather than rendering an empty option", () => {
    expect(pagerSizes([10, 0, -5, Number.NaN], 20)).toEqual([10, 20]);
  });
});

describe("pageWindow", () => {
  it("lists every page when there are seven or fewer", () => {
    expect(pageWindow(1, 1)).toEqual([1]);
    expect(pageWindow(3, 7)).toEqual([1, 2, 3, 4, 5, 6, 7]);
  });

  it("keeps the current page reachable in a long ledger", () => {
    expect(pageWindow(2, 290)).toEqual([1, 2, 3, "…", 289, 290]);
  });
});

/**
 * The helper above can be perfect while the COMPONENT still ignores it - the
 * shipped bug was exactly a Select whose option list did not contain its own
 * value, and reverting the component to `pageSizes.map` would leave every
 * helper test green. This renders the real component and reads the real
 * `ListBox.Item` ids the Select is given.
 */
const pagerHost = (pageSize: number) =>
  createHookHost(Pager, {
    page: 1,
    totalPages: 4,
    pageSize,
    total: 66,
    onPage: () => {},
    onPageSize: () => {},
  });

const optionIds = (host: ReturnType<typeof pagerHost>): string[] => {
  const ids: string[] = [];
  walk(host.tree(), (el) => {
    const props = el.props as Record<string, unknown>;
    if (typeof props?.id === "string" && typeof props?.textValue === "string") ids.push(props.id);
  });
  return ids;
};

let active: ReturnType<typeof pagerHost> | null = null;
afterEach(() => {
  active?.unmount();
  active = null;
});

describe("Pager wiring", () => {
  it("offers the Posture default (20) as a selectable option", () => {
    active = pagerHost(20);
    active.render();
    expect(optionIds(active).sort((a, b) => Number(a) - Number(b))).toEqual(["10", "15", "20", "25", "50", "100"]);
  });

  it("offers the default list unchanged for a size it already contains", () => {
    active = pagerHost(15);
    active.render();
    expect(optionIds(active).sort((a, b) => Number(a) - Number(b))).toEqual(["10", "15", "25", "50", "100"]);
  });
});
