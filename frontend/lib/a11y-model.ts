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
import { findNode, nodeText, walk } from "./hook-host";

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

/** The reason text behind a Tooltip, or "" when it has none. */
export function tooltipReason(tooltip: any): string {
  const content = findNode(tooltip, (el) => el.type === Tooltip.Content);
  return content ? nodeText(content).trim() : "";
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
 * text belongs to.
 */
export function informationalTargets(
  tree: unknown,
  controlTypes: ReadonlySet<unknown>,
): { name: string; named: boolean; page: string }[] {
  const out: { name: string; named: boolean; page: string }[] = [];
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
    out.push({
      name: accessibleName(el),
      named: !!accessibleName(el),
      page: page ? tooltipReason(page) : "",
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
 *   - it says something (`tooltipReason` is non-empty), and
 *   - something FOCUSABLE can open it.
 *
 * A Tooltip whose `Tooltip.Content` is empty satisfies none of the interesting
 * half: the control is drawn, something appears to explain it, and nothing is
 * said. That is the "an absence, not wrong code" class — it is only visible in
 * the rendered tree, which is why this reads the tree.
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
    if (!tooltipReason(tooltip)) {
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
