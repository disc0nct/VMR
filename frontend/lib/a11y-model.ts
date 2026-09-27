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

/** A subtree under a closed overlay is not in the document. */
export function isClosedOverlay(el: any): boolean {
  return OVERLAY_ROOTS.has(el.type) && el.props.isOpen !== true;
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
 * Walking ancestors alone finds only the legacy shape, so each level is also
 * searched for a Tooltip in its own subtree — otherwise the current shape reads
 * as "this disabled control has no explanation at all".
 */
export function owningTooltip(tree: unknown, el: any): any | null {
  const parents = new Map<any, any>();
  walk(tree, (node, parent) => { parents.set(node, parent); return undefined; });
  for (let cur = parents.get(el) ?? null; cur; cur = parents.get(cur) ?? null) {
    if (cur.type === Tooltip) return cur;
    const inner = findNode(cur, (node) => node.type === Tooltip);
    if (inner) return inner;
  }
  return null;
}

/** The reason text behind a Tooltip, or "" when it has none. */
export function tooltipReason(tooltip: any): string {
  const content = findNode(tooltip, (el) => el.type === Tooltip.Content);
  return content ? nodeText(content).trim() : "";
}
