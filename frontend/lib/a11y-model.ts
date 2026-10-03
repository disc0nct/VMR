/**
 * TEST-ONLY model of what a keyboard and a screen reader meet on a page.
 *
 * Sibling to `lib/hook-host.ts` and for the same reason: the workspace has no
 * DOM in vitest, so the only way to talk about focus, accessible names and the
 * tab order is to read them off the page's real element tree. Those rules were
 * needed by two suites (app/accessible-actions.test.tsx and
 * components/disabled-focus.test.ts) and a restated copy is how a cross-file
 * invariant silently forks, so they live here once.
 *
 * Every rule is traceable to installed code, not to a guess about a component:
 *
 *  - `Tooltip.Trigger` is focusable. @heroui/react's
 *    `dist/components/tooltip/tooltip.js` renders its own `div` with
 *    `role: "button"` and spreads `useFocusable`'s props, which carry
 *    `tabIndex: 0` for a non-disabled trigger. The page never writes those
 *    props, so a props-only scan would miss it and pass for the wrong reason.
 *
 *  - a DISABLED control is out of the tab order entirely. That is the reason
 *    an unavailable action needs a separate explanation target, and why
 *    counting the disabled control as reachable would be a lie a browser does
 *    not tell.
 *
 *  - a CLOSED overlay contributes nothing. HeroUI's Modal/Drawer/AlertDialog
 *    portal their children only while open, but the hook host does not mount
 *    child components — so a closed dialog's buttons are visible in the element
 *    tree and are not in the document. Counting them would put "Triage" and
 *    "Cancel" in the tab order for a dialog nobody opened, which no browser
 *    ever produces.
 *
 * Imported by tests only and by no page, so it never reaches a bundle.
 */
import { AlertDialog, Drawer, Modal, Tooltip } from "@heroui/react";
import { findNode, nodeText, unrenderedSubtreeReason, walk } from "./hook-host";

/** Overlay ROOTS — the element that owns `isOpen` and portals its children. */
const OVERLAY_ROOTS = new Set<unknown>([
  Modal.Backdrop, Modal, Drawer.Backdrop, Drawer, AlertDialog, AlertDialog.Dialog,
]);

/**
 * A subtree under a closed overlay is not in the document.
 *
 * Only a root that CARRIES `isOpen` can be judged, and that qualification is
 * load-bearing. Every overlay in this console is composed
 * `<X.Backdrop isOpen={…}><X.Container><X.Dialog>…`, so the open state lives
 * on the Backdrop and the inner `X.Dialog` has no `isOpen` prop at all. Pruning
 * on "isOpen is not literally true" therefore pruned the Dialog even when the
 * Backdrop above it was open — a dialog nobody opened and a dialog that IS open
 * became indistinguishable, and every control inside an open dialog was
 * invisible to `controlsIn` and `tabOrder`. A closed dialog is still pruned,
 * by the Backdrop that actually knows.
 */
export function isClosedOverlay(el: any): boolean {
  if (!OVERLAY_ROOTS.has(el.type)) return false;
  if (!("isOpen" in el.props)) return false;
  return el.props.isOpen !== true;
}

export function isDisabledElement(el: any): boolean {
  return el.props.isDisabled === true || el.props.disabled === true;
}

/** True when the element takes keyboard focus on its own. */
export function isFocusableElement(el: any, controlTypes: ReadonlySet<unknown>): boolean {
  if (el.type === Tooltip.Trigger) return true; // HeroUI adds role=button + tabIndex
  if (typeof el.props.tabIndex === "number" && el.props.tabIndex >= 0) return true;
  if (controlTypes.has(el.type)) return true; // renders a native <button>/<a>/[role=switch]
  if (el.props.role === "button" || el.props.role === "link") return true;
  return false;
}

/** What a screen reader announces: aria-label wins, else the element's text. */
export function accessibleName(el: any): string {
  const aria = el.props["aria-label"];
  if (typeof aria === "string" && aria.trim()) return aria.trim();
  return nodeText(el).trim();
}

export type TabStop = { el: any; name: string; control: boolean };

/**
 * The page's tab sequence, in document order, as the browser would walk it.
 *
 * `controlTypes` is the set of component types that render a real control on
 * this page (a Button from `components/ui` and a Button from `@heroui/react`
 * are different identities, and a page may use either).
 */
export function tabOrder(tree: unknown, controlTypes: ReadonlySet<unknown>): TabStop[] {
  const out: TabStop[] = [];
  walk(tree, (el) => {
    if (isClosedOverlay(el)) return false;
    if (isDisabledElement(el)) return undefined;
    if (!isFocusableElement(el, controlTypes)) return undefined;
    const control = controlTypes.has(el.type);
    out.push({ el, name: accessibleName(el), control });
    return undefined;
  });
  return out;
}

/** Every control the page painted, disabled ones included, closed overlays pruned. */
export function controlsIn(tree: unknown, controlTypes: ReadonlySet<unknown>): any[] {
  const out: any[] = [];
  walk(tree, (el) => {
    if (isClosedOverlay(el)) return false;
    if (controlTypes.has(el.type)) out.push(el);
    return undefined;
  });
  return out;
}

/** Every focusable wrapper (a HeroUI tooltip trigger, or a hand-added tabIndex) that has a control inside it. */
export function nestedControlOffenders(
  tree: unknown,
  controlTypes: ReadonlySet<unknown>,
): string[] {
  const offenders: string[] = [];
  walk(tree, (el) => {
    if (isClosedOverlay(el)) return false;
    const heroTrigger = el.type === Tooltip.Trigger;
    const handFocusable = typeof el.props.tabIndex === "number" && el.props.tabIndex >= 0;
    if (!heroTrigger && !handFocusable) return undefined;
    const inner: any[] = [];
    walk(el, (node) => {
      if (node === el) return undefined;
      if (controlTypes.has(node.type)) inner.push(node);
      return undefined;
    });
    if (inner.length) {
      const what = heroTrigger ? "Tooltip.Trigger" : `<${(el.type as { name?: string } | undefined)?.name || "element"} tabIndex>`;
      offenders.push(`${what} > ${inner.map((c) => accessibleName(c) || "<unnamed>").join(" + ")}`);
    }
    return undefined;
  });
  return offenders;
}

/**
 * The Tooltip that explains a given control — whichever composition the page
 * used.
 *
 * Correct today:  `<span> <Button disabled/> <Tooltip>…</Tooltip> </span>`
 *                 (the explanation is a SIBLING of the control)
 * Legacy:         <Tooltip> <Tooltip.Trigger> <span> <Button disabled/> </span> </Tooltip.Trigger> …
 *                 (the explanation's trigger is an ANCESTOR of the control)
 *
 * Walking ancestors alone finds only the legacy shape, so the control's
 * IMMEDIATE PARENT's subtree is searched too — otherwise the current shape
 * reads as "this disabled control has no explanation at all".
 *
 * ONE level, and that bound is load-bearing rather than incidental. An
 * unbounded climb reaches a Card that holds several actions, so a control with
 * no explanation of its own gets credited with a SIBLING ACTION's tooltip:
 * the settings console's "Trigger all" reason was being reported as the
 * reason for an unrelated switch in the same card, which silently weakens
 * every "nothing is unexplained" claim built on this function.
 */
export function owningTooltip(tree: unknown, el: any): any | null {
  const parents = new Map<any, any>();
  walk(tree, (node, parent) => { parents.set(node, parent); return undefined; });
  const parent = parents.get(el) ?? null;
  if (parent) {
    const sibling = findNode(parent, (node) => node.type === Tooltip);
    if (sibling) return sibling;
  }
  for (let cur = parent; cur; cur = parents.get(cur) ?? null) {
    if (cur.type === Tooltip) return cur;
  }
  return null;
}

/* ------------------------------------------------------------------ *
 * The explanation, as a DISCRIMINATED value (FE-044)
 *
 * This used to be `content ? nodeText(content).trim() : ""` — one `""` for
 * three different situations, and the two wrong ones are FALSE POSITIVES:
 *
 *   1. ABSENT     the Tooltip carries no `Tooltip.Content` at all. Nothing
 *                 explains this control, and the sentence that used to be
 *                 filed for it — "its explanation says nothing" — accuses an
 *                 explanation of existing and being blank. An engineer sent
 *                 to fill in a `Tooltip.Content` that was never written finds
 *                 no such element.
 *   2. EMPTY      a `Tooltip.Content` is there and it provably paints nothing.
 *                 This is the ONLY case that sentence describes.
 *   3. UNPROVABLE a `Tooltip.Content` is there but its text is not in the
 *                 tree, because it holds a component this host never invoked.
 *                 `nodeText` answers "" for it and the blank-explanation
 *                 sentence reads as a finding about a page that is fine —
 *                 the FE-041 blindness pointed the other way (a vacuous
 *                 pass), which is why it escaped every sweep aimed at tests
 *                 that cannot fail.
 *
 * A refusal needs a DIFFERENT discriminator from FE-041's for exactly the
 * reason above: an explanation that genuinely IS absent has to stay
 * expressible, and so does one that is present and blank. Collapsing them
 * into "" loses the difference between "add an explanation" and "fix the
 * sentence", which are different work.
 *
 * `text` is the PROVEN text on every arm, so a caller that only wants the
 * string keeps working; `kind` is what tells the three apart. The
 * `unprovable` arm is deliberately over-strict in the same direction as
 * `unrenderedSubtreeReason`: a CHILDLESS `<Tooltip.Content/>` is refused
 * rather than accepted as `empty`, because an explanation that must be
 * proven absent before it is called blank is the right trade for a claim
 * about what an operator was told.
 * ------------------------------------------------------------------ */
export type TooltipExplanation =
  | { kind: "absent"; text: "" }
  | { kind: "empty"; text: "" }
  | { kind: "unprovable"; text: ""; reason: string }
  | { kind: "text"; text: string };

export function tooltipExplanation(tooltip: unknown): TooltipExplanation {
  const content = findNode(tooltip as any, (el) => el.type === Tooltip.Content);
  if (!content) return { kind: "absent", text: "" };
  const text = nodeText(content).trim();
  if (text !== "") return { kind: "text", text };
  // The provability question is asked of the content's CHILDREN, not of the
  // `Tooltip.Content` element: the browser does render that element (it is
  // what carries the text), and `nodeText` has already read straight through
  // it — `nodeText(content)` IS `nodeText(content.props.children)`. Passing
  // the element itself made `skippedComponents` see `Tooltip.Content` — a
  // component, by definition never invoked here — and answered `unprovable`
  // for EVERY tooltip, which is the opposite failure: it would have made the
  // blank-explanation finding impossible to report at all.
  const reason = unrenderedSubtreeReason(content.props.children);
  if (reason) return { kind: "unprovable", text: "", reason };
  return { kind: "empty", text: "" };
}

/**
 * The PROVEN reason text behind a Tooltip, or "".
 *
 * A thin `text` accessor over `tooltipExplanation`, kept because most call
 * sites only want the string. Anything that reports a DIAGNOSIS must read
 * `tooltipExplanation(...).kind` instead: a bare "" cannot tell the three
 * ways of saying nothing apart, and that difference is FE-044.
 */
export function tooltipReason(tooltip: unknown): string {
  return tooltipExplanation(tooltip).text;
}

/**
 * Every focusable thing on the page that is NOT a control, with its name.
 *
 * A `Tooltip.Trigger` is the only focusable non-control this console draws, and
 * HeroUI gives it `role="button"` and a tabIndex whether or not anyone named
 * it. So the shape a keyboard meets is "a button" announcing nothing — a blank
 * stop. The rules above count tab stops and check they are NAMESD, but a page
 * can pass both of those with every informational tooltip unnamed, which is
 * what the audit log, the evidence diff and the fleet-status chips did.
 *
 * `named: false` is the finding. `page` is the reason that target can be
 * reached, so an operator reading this list knows WHICH of them the tooltip
 * text belongs to, and `pageKind` says which of the four ways of carrying no
 * text applies (FE-044) — a `""` page is a real problem in one of them and
 * an artefact of the test host in the others.
 */
export function informationalTargets(
  tree: unknown,
  controlTypes: ReadonlySet<unknown>,
): { name: string; named: boolean; page: string; pageKind: TooltipExplanation["kind"] | "no-tooltip" }[] {
  const out: { name: string; named: boolean; page: string; pageKind: TooltipExplanation["kind"] | "no-tooltip" }[] = [];
  walk(tree, (el) => {
    if (isClosedOverlay(el)) return false;
    if (isDisabledElement(el)) return undefined;
    if (!isFocusableElement(el, controlTypes)) return undefined;
    if (controlTypes.has(el.type)) return undefined;
    // A `Tooltip.Trigger`, and nothing else. This is the shape that CARRIES an
    // explanation, so it is the shape that has to announce one. Two other
    // focusable things exist on these pages and are correctly excluded: a RAC
    // `Select.Trigger` (a real control this model does not know about) and a
    // deliberately focusable scroll region, which a page marks `tabIndex={0}`
    // so a scrolled-out tab can be scrolled TO and which explains nothing
    // because it is not an explanation. `nestedControlOffenders` is where a
    // hand-added `tabIndex` IS a defect — wrapped around a control.
    if (el.type !== Tooltip.Trigger) return undefined;
    const page = owningTooltip(tree, el);
    // FE-044: `page` alone answers "" for a Tooltip with no content AND for a
    // Tooltip whose content this host never rendered, and a sweep that reads
    // only `page` reports both as "explains nothing". `pageKind` is the
    // discriminator, carried beside the text rather than instead of it, so a
    // caller that only wants the string is unchanged and a caller making a
    // claim about it can say WHICH nothing it found.
    const explanation = page ? tooltipExplanation(page) : null;
    out.push({
      name: accessibleName(el),
      named: !!accessibleName(el),
      page: explanation ? explanation.text : "",
      pageKind: explanation ? explanation.kind : "no-tooltip",
    });
    return undefined;
  });
  return out;
}

/**
 * Every control the page drew that a keyboard canNOT reach, and whether
 * something explains it.
 *
 * `explains` is the three-part check the finding is actually about, so it is
 * written once here rather than restated per suite:
 *
 *   - an explanation EXISTS (a Tooltip owns it, by composition), and
 *   - it says something (`tooltipExplanation` is `kind: "text"`), and
 *   - something FOCUSABLE can open it.
 *
 * A Tooltip whose `Tooltip.Content` is empty satisfies none of the interesting
 * half: the control is drawn, something appears to explain it, and nothing is
 * said. That is the "an absence, not wrong code" class — it is only visible in
 * the rendered tree, which is why this reads the tree.
 *
 * FE-044, and the reason this function branches on `kind` rather than on a
 * truthy string: "no `Tooltip.Content`" and "a `Tooltip.Content` this host
 * cannot read" are BOTH `""` and NEITHER is "its explanation says nothing".
 * The first wants a NEW explanation; the second wants a different test. Filed
 * under the blank-explanation sentence they send a reader to edit an element
 * that either does not exist or does say something, and because the sentence
 * is plausible neither mistake is obvious in a report. Each gets its own
 * line here, so the offence is legible from the finding alone.
 *
 * A DISABLED control is out of the tab order, so a control that is not in the
 * tab order AND is not in the page is not a candidate; callers pass a tree and
 * a control-type set and get the list of offenders back.
 */
export function unexplainedControls(
  tree: unknown,
  controlTypes: ReadonlySet<unknown>,
): string[] {
  const out: string[] = [];
  for (const el of controlsIn(tree, controlTypes)) {
    if (!isDisabledElement(el)) continue;
    const name = accessibleName(el) || "<unnamed action>";
    const tooltip = owningTooltip(tree, el);
    if (!tooltip) {
      out.push(`${name}: nothing on the page explains why it is unavailable`);
      continue;
    }
    const why = tooltipExplanation(tooltip);
    if (why.kind === "absent") {
      out.push(`${name}: nothing on the page explains why it is unavailable (the Tooltip beside it has no content at all)`);
      continue;
    }
    if (why.kind === "unprovable") {
      out.push(`${name}: its explanation is not readable by this test host — ${why.reason}`);
      continue;
    }
    if (why.kind === "empty") {
      out.push(`${name}: its explanation says nothing`);
      continue;
    }
    let reachable = false;
    walk(tooltip, (node) => {
      if (reachable) return false;
      if (node.type === Tooltip.Trigger && isFocusableElement(node, new Set())) { reachable = true; return false; }
      return undefined;
    });
    if (!reachable) out.push(`${name}: the reason sits somewhere a keyboard cannot reach`);
  }
  return out;
}
