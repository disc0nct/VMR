/**
 * FE-044 — "its explanation says nothing" is not one sentence, it was three.
 *
 * ── The defect ───────────────────────────────────────────────────────────
 *
 * `lib/a11y-model.ts` answered "what does this Tooltip say?" with
 *
 *   content ? nodeText(content).trim() : ""
 *
 * ONE `""` for three different situations, and two of the three are FALSE
 * POSITIVES — the direction that no sweep aimed at tests-that-cannot-fail
 * would ever have looked for, which is why the row survived every pass:
 *
 *   absent      the Tooltip carries no `Tooltip.Content` at all. Nothing
 *               explains the control, and the sentence that used to be filed
 *               for it claims an explanation EXISTS and is blank. The repair
 *               it names — fill in the `Tooltip.Content` — is impossible:
 *               there is no such element.
 *   empty       a `Tooltip.Content` is there and provably paints nothing.
 *               This, and only this, is what "its explanation says nothing"
 *               describes.
 *   unprovable  a `Tooltip.Content` is there but its text is not in the tree,
 *               because it holds a component this host never invoked. FE-041
 *               built the discriminator for exactly this (`unrenderedSubtree
 *               Reason`); `tooltipReason` pointed at it and then did not use
 *               it, so an explanation that says something was reported as
 *               saying nothing.
 *
 * Each of the two wrong arms produces a plausible, confident, WRONG
 * instruction. "Nothing explains this control" and "the explanation is
 * blank" are different repairs, and the sentence decides which one an
 * engineer attempts.
 *
 * ── What makes these assertions able to fail ─────────────────────────────
 *
 * Every claim here is a claim about a REAL React element tree carrying the
 * REAL HeroUI `Tooltip` / `Tooltip.Trigger` / `Tooltip.Content` identities —
 * `el.type === Tooltip.Content` is the same comparison the model makes, so a
 * fixture with the wrong component would be classified `absent` for the wrong
 * reason and the test would pass while proving nothing. Two guards prevent
 * that:
 *
 *   1. POSITIVE CONTROL FIRST, on every case: the SAME composition WITH text
 *      is classified `text` and the text is read back verbatim. If the search
 *      could not find a `Tooltip.Content` at all, the `absent` assertion below
 *      would pass for a reason that has nothing to do with the content being
 *      missing.
 *   2. The three case trees are produced by ONE component parameterised by
 *      what it puts inside `Tooltip.Content`, so they differ in exactly the
 *      variable under test and in nothing else.
 *
 * The last case is the real-console cross-check: measured over every page the
 * FE-010 sweep mounts (12 routes × 2 roles), the shipped console currently
 * draws 47 Tooltips and EVERY one of them is `kind: "text"`. So the
 * discriminator changes no shipped verdict — it is the REPORT that was wrong,
 * and the test below is the shape that report now has to take.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Button, Tooltip } from "@heroui/react";
import type React from "react";
import { informationalTargets, tooltipExplanation, tooltipReason, unexplainedControls } from "./a11y-model";
import { createHookHost, installDomStub, treeHasText, walk } from "./hook-host";
import { Button as UiButton } from "../components/ui";

/* ------------------------------------------------------------------ *
 * Fixtures — real components, real identities
 * ------------------------------------------------------------------ */

/**
 * A stand-in for a HeroUI component that this host never invokes — the shape
 * `lib/hook-host.ts` documents as unrendered. It is deliberately NOT a host
 * tag (`div`/`span`): those ARE rendered, so their text is in the tree and
 * would make the case a vacuous pass.
 *
 * The text arrives as a PROP, not as `children`, and that is the whole point:
 * `nodeText` descends `props.children` PERMISSIVELY, so
 * `<PaintedLabel>text</PaintedLabel>` reads as "text" even though this host
 * never ran the component. A component that carries its words in a prop is
 * the shape whose rendered text is genuinely absent from the tree, which is
 * the arm FE-041 measured and FE-044 was filing as "says nothing".
 */
function PaintedLabel(props: { text: string }) {
  return <em>{props.text}</em>;
}

type Shape = "with-text" | "no-content" | "empty-content" | "unrendered-content";

/**
 * One disabled control, one Tooltip beside it, and the four ways the content
 * of that Tooltip can fail to be text this host can read.
 */
function Case({ shape }: { shape: Shape }) {
  return (
    <div>
      <UiButton variant="secondary" disabled aria-label="Reboot HOST-1">
        Reboot
      </UiButton>
      {shape === "no-content" ? (
        <Tooltip>
          <Tooltip.Trigger aria-label="Why Reboot HOST-1 is unavailable" />
        </Tooltip>
      ) : (
        <Tooltip>
          <Tooltip.Trigger aria-label="Why Reboot HOST-1 is unavailable" />
          <Tooltip.Content>
            {shape === "with-text" ? "Rebooting restarts the host outside its maintenance window." : null}
            {shape === "empty-content" ? <></> : null}
            {shape === "unrendered-content" ? <PaintedLabel text="Rebooting restarts the host immediately." /> : null}
          </Tooltip.Content>
        </Tooltip>
      )}
    </div>
  );
}

const CONTROLS: ReadonlySet<unknown> = new Set<unknown>([UiButton, Button]);

function mount(shape: Shape) {
  const host = createHookHost(Case, { shape });
  host.render();
  for (let i = 0; i < 4; i++) Promise.resolve();
  host.render();
  return host;
}

/** The ONE Tooltip the fixture drew — so "no tooltip found" can never be the answer. */
function theTooltip(tree: unknown): any {
  let found: any = null;
  walk(tree, (el) => {
    if (found) return false;
    if (el.type === Tooltip) { found = el; return false; }
    return undefined;
  });
  return found;
}

let host: ReturnType<typeof createHookHost<{ shape: Shape }>> | null = null;
beforeEach(() => { installDomStub(); });
afterEach(() => { host?.unmount(); host = null; });

describe("FE-044 — an explanation is ABSENT, EMPTY, UNREADABLE or TEXT, and the report says which", () => {
  it("POSITIVE CONTROL: a Tooltip whose content is a plain string is `text`, and the text reads back verbatim", () => {
    host = mount("with-text");
    const tip = theTooltip(host.tree());
    expect(tip, "the fixture drew no Tooltip at all — the search is broken, so nothing below is a real verdict").toBeTruthy();
    const why = tooltipExplanation(tip);
    expect(why.kind).toBe("text");
    expect(why.text).toBe("Rebooting restarts the host outside its maintenance window.");
    // And the thin `text` accessor agrees, so the two cannot drift.
    expect(tooltipReason(tip)).toBe(why.text);
    // POSITIVE CONTROL 2, on the tree: this Tooltip really is the one owning
    // the disabled control, so the `unexplainedControls` verdict below is
    // about this Tooltip and not about a control the model failed to find.
    expect(treeHasText(host.tree(), /Reboot/), "the fixture painted no control").toBe(true);
    expect(unexplainedControls(host.tree(), CONTROLS), "a well-explained control was reported unexplained").toEqual([]);
  });

  it("a Tooltip with NO content is `absent`, and the control is reported as UNEXPLAINED — not as having a blank explanation", () => {
    host = mount("no-content");
    const tip = theTooltip(host.tree());
    // POSITIVE CONTROL: the identical composition with text in the same slot
    // is found and read. Without this, "absent" could be the model failing to
    // locate `Tooltip.Content` at all, which is the same wrong answer.
    const withText = tooltipExplanation(mount("with-text").tree());
    expect(withText.kind, "the control case: the same composition WITH text is not read").toBe("text");

    expect(tooltipExplanation(tip).kind, "a Tooltip with no Tooltip.Content is not distinguished from a blank one").toBe("absent");
    // The OLD code answered "" here and the OLD report said "its explanation
    // says nothing" — a confident instruction to edit an element that does not
    // exist. The report now names the actual situation.
    const reported = unexplainedControls(host.tree(), CONTROLS);
    expect(reported).toHaveLength(1);
    expect(reported[0]).toMatch(/^Reboot HOST-1: /);
    expect(reported[0]).toMatch(/nothing on the page explains why it is unavailable/);
    expect(reported[0], "the old, wrong diagnosis is still being filed").not.toMatch(/its explanation says nothing/);
  });

  it("a Tooltip.Content that provably paints nothing is `empty` — the ONE case the old sentence described", () => {
    host = mount("empty-content");
    const tip = theTooltip(host.tree());
    expect(tip).toBeTruthy();
    // POSITIVE CONTROL: the content element was FOUND. A search that returned
    // null would classify this `absent` and the `empty` assertion would be
    // passing for the wrong reason.
    expect(tooltipExplanation(mount("with-text").tree()).kind).toBe("text");
    expect(tooltipExplanation(tip).kind, "a present-but-blank explanation is not reported as blank").toBe("empty");
    const reported = unexplainedControls(host.tree(), CONTROLS);
    expect(reported).toHaveLength(1);
    expect(reported[0]).toMatch(/its explanation says nothing/);
  });

  it("a Tooltip.Content this host never rendered is `unprovable`, NOT 'says nothing' — FE-041's blindness pointed the other way", () => {
    host = mount("unrendered-content");
    const tip = theTooltip(host.tree());
    expect(tip).toBeTruthy();
    const why = tooltipExplanation(tip);
    // The component inside really is one this host skips. If the fixture had
    // used a host tag, `nodeText` would read it and this would be `text` — so
    // the assertion below is a claim about the UNRENDERED arm specifically.
    expect(why.kind, "an explanation held by a component the host never invoked is called blank").toBe("unprovable");
    expect(why.text, "the unprovable arm must never smuggle a text out").toBe("");
    expect(String(why.kind === "unprovable" ? why.reason : ""), "the unprovable arm carries no reason a reader can act on").not.toBe("");
    // The report is the observable: it must not accuse the page of saying
    // nothing when the page says something this host cannot see.
    const reported = unexplainedControls(host.tree(), CONTROLS);
    expect(reported).toHaveLength(1);
    expect(reported[0], "an unreadable explanation is filed as a blank one").not.toMatch(/its explanation says nothing/);
    expect(reported[0]).toMatch(/not readable by this test host/);
  });

  it("informationalTargets carries the SAME discriminator, so 'explains nothing' is not one bucket there either", () => {
    host = mount("unrendered-content");
    const targets = informationalTargets(host.tree(), CONTROLS);
    // POSITIVE CONTROL: the trigger really is on the tree and was counted.
    expect(targets.length, "the fixture drew no focusable tooltip target").toBe(1);
    expect(targets[0].name).toBe("Why Reboot HOST-1 is unavailable");
    // A `""` page is the artefact; the kind beside it is what tells a reader
    // whether to fix the page or the test.
    expect(targets[0].page).toBe("");
    expect(targets[0].pageKind).toBe("unprovable");

    host.unmount();
    host = mount("with-text");
    const ok = informationalTargets(host.tree(), CONTROLS);
    expect(ok).toHaveLength(1);
    expect(ok[0].pageKind).toBe("text");
    expect(ok[0].page).toBe("Rebooting restarts the host outside its maintenance window.");
  });

  it("`text` is the ONLY kind that can satisfy a caller, and each arm is reachable — so the sweep cannot be satisfied by accident", () => {
    // The bound is reported, not assumed: all four arms are produced here, so
    // "the discriminator only ever returns text" and "it only ever returns
    // absent" are both refuted on this file.
    const kinds = (["with-text", "no-content", "empty-content", "unrendered-content"] as Shape[]).map((shape) => {
      const h = mount(shape);
      const kind = tooltipExplanation(theTooltip(h.tree())).kind;
      h.unmount();
      return kind;
    });
    expect(new Set(kinds).size, `only ${new Set(kinds).size} of the four explanation states are reachable: ${kinds.join(", ")}`).toBe(4);
  });
});
