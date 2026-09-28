/**
 * FE-041 — the hook host's `""` blind spot, refused instead of returned.
 *
 * `nodeText` descends `props.children`, so its answer is the CALLER's children.
 * This host invokes the page and never mounts the rest, so over a HeroUI v3
 * component element it answers `""` for text the browser really paints — the
 * component renders its own copy out of props. `expect("").not.toContain(x)`
 * over such a subtree is green forever, which is worse than no test because it
 * is reported as evidence.
 *
 * Every refusal below is asserted against a fixture that is FIRST shown to
 * exist and to hold the text in question, in the same test. A refusal that
 * fires because nothing rendered would pass all of them.
 */
import { describe, expect, it } from "vitest";
import { memo, type ReactNode } from "react";
import { Chip } from "@heroui/react";
import {
  UnrenderedSubtree,
  allText,
  createHookHost,
  findNode,
  nodeText,
  provesTextAbsent,
  renderedText,
  unrenderedSubtreeReason,
} from "./hook-host";

/**
 * A DELEGATING component, written out rather than borrowed: it renders `label`,
 * and the host never invokes it, so its element's `props.children` is undefined
 * and `nodeText` over it is `""`.
 */
function Delegating(props: { label?: string; children?: ReactNode }) {
  return <span>{props.label ?? props.children}</span>;
}

/** The same component behind `memo`, so its element type is an OBJECT. */
const MemoDelegating = memo(function MemoDelegating(props: { label?: string }) {
  return <span>{props.label}</span>;
});

/** A component handed its content in a SLOT prop, never in `children`. */
function Slotted(props: { children?: ReactNode; actions?: ReactNode }) {
  return <div>{props.children}{props.actions}</div>;
}

/** A page whose visible text is ONLY inside a component this host never runs. */
function DelegatedPage() {
  return (
    <div className="page">
      <Delegating label="PAINTED-BY-THE-COMPONENT" />
    </div>
  );
}

/** An unknown attribute on a host element, as a slot prop would be. */
const HOST_SLOT_PROPS = {
  actions: <b className="never-painted">SLOT</b>,
} as unknown as React.HTMLAttributes<HTMLSpanElement>;

describe("renderedText refuses a '' it cannot prove", () => {
  it("throws for a component the host never invoked, and says which one", () => {
    const host = createHookHost(DelegatedPage, {});
    host.render();

    // ---- POSITIVE CONTROL. The thing under test EXISTS and carries the text
    // the host cannot see. Without these three lines every assertion below
    // would also pass on a fixture that rendered nothing at all.
    const el = findNode(host.tree(), (e) => e.type === Delegating);
    expect(el, "the delegating element must be in the page's own output").toBeTruthy();
    expect((el as { props: { label?: string } }).props.label).toBe("PAINTED-BY-THE-COMPONENT");

    // The defect, stated as a fact about the permissive reader: it cannot see
    // text the browser paints.
    expect(nodeText(el!), "nodeText must still answer '' over an uninvoked component").toBe("");

    // The refusal.
    expect(() => renderedText(el!)).toThrow(UnrenderedSubtree);
    // ...and it is actionable: it names the component it could not expand.
    expect(() => renderedText(el!)).toThrow(/<Delegating>/);
  });

  it("does NOT throw for a subtree this host really did render empty", () => {
    // The refusal is worthless if it fires on real emptiness, and this repo has
    // 1,172 measured reads that are genuinely "" over host markup. Five shapes
    // of genuinely-empty output, every one of which a browser paints as nothing.
    function EmptyPage() {
      return (
        <div className="page">
          <span className="no-children" />
          <span className="empty-array">{[]}</span>
          <span className="null-child">{null}</span>
          <span className="whitespace-only">{"   "}</span>
          <span className="nested-empty">
            <b className="inner">{[]}</b>
          </span>
        </div>
      );
    }
    const host = createHookHost(EmptyPage, {});
    host.render();

    for (const cls of ["no-children", "empty-array", "null-child", "whitespace-only", "nested-empty"]) {
      const el = findNode(host.tree(), (e) => e.props.className === cls);
      // Positive control per shape: it is in the page's real output.
      expect(el, `the "${cls}" element must be rendered`).toBeTruthy();
      // The discriminator judges on the TRIMMED read, because a browser paints
      // a whitespace-only child as nothing - and `renderedText` must hand back
      // exactly the string `nodeText` would, untrimmed, or it is a second lie.
      expect(nodeText(el!).trim(), `"${cls}" is genuinely empty`).toBe("");
      // And the refusal stays out of it.
      expect(unrenderedSubtreeReason(el!), `"${cls}" is provably empty, so there is nothing to refuse`).toBeNull();
      expect(renderedText(el!), `"${cls}" must answer without refusing`).toBe(nodeText(el!));
    }
  });

  it("does NOT throw for a Fragment, whose text IS its children", () => {
    // The built-in shapes the discriminator must NOT read as components. A
    // React Fragment's element type is a SYMBOL, not a function, and its output
    // is exactly `props.children` - which this host's walk already reads. Read
    // as a component, an empty `<>{[]}</>` is refused, and refusing a subtree
    // whose text is fully determined is how a guard gets switched off by the
    // first legitimate case. Same for a host element holding a fragment.
    function Page() {
      return (
        <div className="page">
          <>
            <span className="empty-fragment">{[]}</span>
          </>
          <span className="fragment-host">
            <>
              <span className="inner-empty">{[]}</span>
            </>
          </span>
        </div>
      );
    }
    const host = createHookHost(Page, {});
    host.render();

    for (const cls of ["empty-fragment", "fragment-host"]) {
      const el = findNode(host.tree(), (e) => e.props.className === cls);
      expect(el, `the "${cls}" element must be rendered`).toBeTruthy();
      expect(nodeText(el!).trim(), `"${cls}" is genuinely empty`).toBe("");
      expect(unrenderedSubtreeReason(el!), `"${cls}" holds only a fragment, so its text is known`).toBeNull();
      expect(renderedText(el!), `"${cls}" must answer "" without refusing`).toBe("");
    }
    // Positive control: a fragment that DOES carry text reads it, and a
    // fragment wrapping a delegating component is still refused - the
    // transparency is about the fragment, not about what it wraps.
    function MixedPage() {
      return (
        <div className="page">
          <>
            <span className="frag-text">FRAGMENT-TEXT</span>
          </>
          <>
            <Delegating label="HIDDEN-IN-COMPONENT" />
          </>
        </div>
      );
    }
    const mixed = createHookHost(MixedPage, {});
    mixed.render();
    const frag = findNode(mixed.tree(), (e) => e.props.className === "frag-text");
    expect(frag, "the fragment's text element must be rendered").toBeTruthy();
    expect(renderedText(frag!)).toBe("FRAGMENT-TEXT");
    const wrapping = findNode(mixed.tree(), (e) => e.type === Delegating);
    expect(wrapping, "the delegating element inside the fragment must be rendered").toBeTruthy();
    expect(() => renderedText(wrapping!)).toThrow(/<Delegating>/);
  });

  it("does NOT throw for a HOST element holding only a slot prop's children", () => {
    // The measured 1,172 legitimate empties are host markup, and a host element
    // is fully determined by its children — `actions={...}` on a `div` is an
    // unknown attribute, not content, so a browser paints nothing. Refusing
    // here is how a guard gets switched off by the first legitimate case.
    function Page() {
      return (
        <div className="page">
          {/* `actions` is not a span attribute; it is spread in as an unknown
              attribute, which is exactly what a host element does with a prop it
              has never heard of. Typed through a helper because TSX refuses the
              literal, and the refusal would be about types, not about the tree. */}
          <span className="host-slot" {...HOST_SLOT_PROPS} />
        </div>
      );
    }
    const host = createHookHost(Page, {});
    host.render();
    const el = findNode(host.tree(), (e) => e.props.className === "host-slot");
    expect(el, "the slot-bearing host element must be rendered").toBeTruthy();
    expect(nodeText(el!), "a div paints its children, and it has none").toBe("");
    expect(renderedText(el!)).toBe("");
    // The slot child is a separate element in the tree, which is exactly why
    // the wider reader can see it and the narrow one cannot.
    expect(findNode(host.tree(), (e) => e.props.className === "never-painted")).toBeTruthy();
    expect(allText(host.tree())).toContain("SLOT");
  });

  it("answers the text a delegating component was GIVEN as children", () => {
    // A component element is not automatically unanswerable: what the CALLER
    // passed as children really is what that subtree holds, and reading it is
    // the whole point of the host. Refusing here would be over-strict and would
    // push authors onto the less informative prop assertions.
    function Page() {
      return (
        <div className="page">
          <Delegating label="IGNORED-LABEL">VISIBLE-CHILD-TEXT</Delegating>
        </div>
      );
    }
    const host = createHookHost(Page, {});
    host.render();
    const el = findNode(host.tree(), (e) => e.type === Delegating);
    expect(el, "the delegating element must be in the page's own output").toBeTruthy();
    expect(nodeText(el!)).toBe("VISIBLE-CHILD-TEXT");
    expect(unrenderedSubtreeReason(el!), "a non-empty read is proven text and is never refused").toBeNull();
    expect(renderedText(el!)).toBe("VISIBLE-CHILD-TEXT");
  });

  it("sees a component element whose type is an OBJECT, not a function", () => {
    // Load-bearing. HeroUI v3 exports components wrapped in memo/forwardRef, so
    // a discriminator written as `typeof type === "function"` sees no component
    // at all here and every HeroUI-shaped refusal silently evaporates — green
    // forever, which is the defect this file exists to prevent.
    function Page() {
      return (
        <div className="page">
          <MemoDelegating label="MEMO-PAINTED" />
        </div>
      );
    }
    const host = createHookHost(Page, {});
    host.render();
    const el = findNode(host.tree(), (e) => e.type === MemoDelegating);
    // Positive control: the memo-wrapped element is really in the output, and
    // its type really is an object, so this is not the function case again.
    expect(el, "the memo element must be in the page's own output").toBeTruthy();
    expect(typeof (el as { type: unknown }).type).toBe("object");
    expect(nodeText(el!), "nodeText cannot see a component's own output").toBe("");
    expect(() => renderedText(el!)).toThrow(/<MemoDelegating>/);
  });

  it("sees a real HeroUI v3 component element", () => {
    // The library the defect is actually about. `Chip` is a childless component
    // in this page, so the browser paints a chip with no text — the case the
    // refusal cannot tell from a delegating one, which is the stated limit of
    // the discriminator and is documented on `renderedText`.
    function Page() {
      return (
        <div className="page">
          {/* `children={null}` is how TSX spells "a Chip with no text": the prop
              is required, and `null` is a `ReactNode`. It leaves the element a
              childless component, which is the case in question. */}
          <Chip color="warning" size="sm">{null}</Chip>
        </div>
      );
    }
    const host = createHookHost(Page, {});
    host.render();
    const chip = findNode(host.tree(), (e) => e.type === Chip);
    expect(chip, "the Chip element must be in the page's own output").toBeTruthy();
    expect(nodeText(chip!), "a childless Chip has no children for nodeText to read").toBe("");
    expect(() => renderedText(chip!)).toThrow(UnrenderedSubtree);
    expect(() => renderedText(chip!)).toThrow(/Chip/);
  });

  it("sees a component that was handed its content in a SLOT prop", () => {
    // The receiver is demonstrably NOT empty: the wider reader finds its text,
    // one prop away from `children`. A "" here is a proven blind spot, not an
    // unknown, which is the strongest form of FE-041.
    function Page() {
      return (
        <div className="page">
          <Slotted actions={<b className="slotted">SLOT-TEXT</b>} />
        </div>
      );
    }
    const host = createHookHost(Page, {});
    host.render();
    const receiver = findNode(host.tree(), (e) => e.type === Slotted);
    const slotted = findNode(host.tree(), (e) => e.props.className === "slotted");
    // Positive control: the slot content is really in the page's output, and
    // the wider reader really does reach it.
    expect(slotted, "the slot child must be in the page's own output").toBeTruthy();
    expect(allText(host.tree())).toContain("SLOT-TEXT");
    expect(receiver, "the slot-bearing component must be in the page's own output").toBeTruthy();

    expect(nodeText(receiver!), "nodeText never walked the `actions` prop").toBe("");
    expect(() => renderedText(receiver!)).toThrow(/<Slotted>/);
  });
});

describe("provesTextAbsent refuses an absence it cannot support", () => {
  it("throws when the tree paints no text this host can see", () => {
    const host = createHookHost(DelegatedPage, {});
    host.render();

    // ---- POSITIVE CONTROL. The text really is on the page — in a prop the
    // narrow reader cannot see — so the refusal below is about the unreadable
    // tree, not about an empty fixture.
    const el = findNode(host.tree(), (e) => e.type === Delegating);
    expect(el, "the delegating element must be in the page's own output").toBeTruthy();
    expect((el as { props: { label?: string } }).props.label).toBe("PAINTED-BY-THE-COMPONENT");
    expect(nodeText(host.tree()).trim(), "nothing in this tree is readable as text").toBe("");

    expect(() => provesTextAbsent(host.tree(), "PAINTED-BY-THE-COMPONENT")).toThrow(UnrenderedSubtree);
    expect(() => provesTextAbsent(host.tree(), "PAINTED-BY-THE-COMPONENT")).toThrow(/positive/);
  });

  it("throws on a tree that rendered nothing at all", () => {
    // The degenerate fixture, which is how a whole page silently stops painting:
    // "I did not find the reason" is true of it and means nothing.
    function BlankPage() {
      return null;
    }
    const host = createHookHost(BlankPage, {});
    host.render();
    expect(nodeText(host.tree()), "a component returning null paints nothing").toBe("");
    expect(() => provesTextAbsent(host.tree(), "ANYTHING-AT-ALL")).toThrow(UnrenderedSubtree);
  });

  it("answers for a tree the host CAN read, in both directions", () => {
    // The positive control the two refusals above are measured against: with
    // readable text present, presence and absence are both decidable, and the
    // same calls stop throwing.
    function Page() {
      return (
        <div className="page">
          <span className="readable">PAINTED-AS-CHILDREN</span>
          <Delegating label="PAINTED-BY-THE-COMPONENT" />
        </div>
      );
    }
    const host = createHookHost(Page, {});
    host.render();

    // Positive control: the readable text is where the host says it is.
    const span = findNode(host.tree(), (e) => e.props.className === "readable");
    expect(span, "the readable span must be rendered").toBeTruthy();
    expect(nodeText(span!)).toBe("PAINTED-AS-CHILDREN");
    expect(nodeText(host.tree())).toContain("PAINTED-AS-CHILDREN");

    // Presence: the string is there, so absence is false and nothing throws.
    expect(provesTextAbsent(host.tree(), "PAINTED-AS-CHILDREN")).toBe(false);
    // Absence: a different string is not there, and the tree's readability is
    // what makes that a fact rather than a shrug.
    expect(provesTextAbsent(host.tree(), "NEVER-ON-SCREEN")).toBe(true);
  });
});
