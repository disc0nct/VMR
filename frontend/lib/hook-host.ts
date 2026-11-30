/**
 * TEST-ONLY React host.
 *
 * This repo has no DOM in its vitest environment (no jsdom / happy-dom /
 * @testing-library anywhere in the workspace, and `vitest.config.ts` runs in
 * the default `node` environment), so the existing UI suites are either SSR
 * smoke tests or pure-logic tests. That is not enough for a state-machine bug
 * like per-keystroke requests, a stale slow response winning a race, or a URL
 * transition leaving filters applied - those only exist in effects, and SSR
 * never runs `useEffect`.
 *
 * So this file drives the REAL components with the REAL hook semantics
 * (useState / useRef / useMemo / useCallback / useEffect / useLayoutEffect,
 * dep-array re-run rules, effect cleanups) by installing a hook dispatcher
 * into React's client-internals slot, and it hands the test the component's
 * real (unrendered) element tree so handlers can be invoked exactly as the
 * browser would - `props.onChange` on the page's own real controls.
 *
 * Deliberate limits, so nobody mistakes it for a real renderer:
 *   - The returned element tree is NOT mounted: child components (HeroUI,
 *     recharts) are never invoked, because there is nothing to mount them
 *     into. The top-level page component and ONE declared "seam" component
 *     (see `seam` below) are the only components that run.
 *   - Context is not tracked, so a page under test must be driven with the
 *     app's context hooks mocked (the suites mock `components/auth`).
 *   - The DOM is a stub with just enough surface for effects that touch
 *     `document` / `window` / `localStorage` not to throw.
 *
 * It is imported by tests only and by no page, so it never reaches a bundle.
 *
 * One obligation comes with that limit, and it is enforced here rather than
 * left to the reader: `nodeText` answers with the CALLER's children, so over a
 * component element it reports "" for anything the component itself would
 * paint. `renderedText` and `provesTextAbsent` REFUSE rather than return such a
 * ""; `nodeText` stays permissive because it is also the search predicate, and
 * see their doc comments for the measurement that decided it.
 */
import React from "react";

const internals = (React as unknown as {
  __CLIENT_INTERNALS_DO_NOT_USE_OR_WARN_USERS_THEY_CANNOT_UPGRADE?: { H: unknown };
}).__CLIENT_INTERNALS_DO_NOT_USE_OR_WARN_USERS_THEY_CANNOT_UPGRADE;

function depsChanged(prev: unknown[] | null, next: unknown[] | undefined): boolean {
  if (prev === null) return true;
  if (!next) return true; // no dep array: re-run on every render, like React
  if (prev.length !== next.length) return true;
  return next.some((d, i) => !Object.is(d, prev[i]));
}

/* ------------------------------------------------------------------ *
 * Minimal DOM stub
 * ------------------------------------------------------------------ */

export function installDomStub(): void {
  const g = globalThis as Record<string, unknown>;
  if (g.__vmrHookHostDom) return;
  const store = new Map<string, string>();
  const localStorage = {
    getItem: (k: string) => (store.has(k) ? store.get(k)! : null),
    setItem: (k: string, v: string) => { store.set(k, String(v)); },
    removeItem: (k: string) => { store.delete(k); },
    clear: () => store.clear(),
    key: (i: number) => [...store.keys()][i] ?? null,
    get length() { return store.size; },
  };
  const classList = { toggle: () => {}, add: () => {}, remove: () => {}, contains: () => false };
  const element = () => ({
    scrollTop: 0,
    scrollHeight: 0,
    scrollWidth: 0,
    clientHeight: 0,
    style: {},
    classList,
    dataset: {},
    children: [] as unknown[],
    setAttribute: () => {},
    getAttribute: () => null,
    appendChild: () => {},
    removeChild: () => {},
    addEventListener: () => {},
    removeEventListener: () => {},
    focus: () => {},
  });
  g.__vmrHookHostDom = true;
  g.localStorage = localStorage;
  g.document = {
    documentElement: { ...element(), classList },
    body: element(),
    querySelector: () => null,
    querySelectorAll: () => [],
    getElementById: () => null,
    createElement: element,
    addEventListener: () => {},
    removeEventListener: () => {},
  };
  // The element CONSTRUCTORS. react-aria feature-detects the environment once, and a `window`
  // being present is enough for it to conclude it is in a browser - at which point
  // `useFocusVisible` reads `window.HTMLElement.prototype` to subclass it. Without this the read
  // is `undefined.prototype` and any renderToString of a react-aria Disclosure (HeroUI
  // `Accordion`, `Tooltip`, `ScrollShadow`) throws "Cannot read properties of undefined (reading
  // 'prototype')" - FE-042. The hazard was LATENT and FILE-ORDER dependent: it only threw after
  // a hooked component had mounted in the same file, so `charts-smoke.test.tsx` and
  // `evidence-diff.test.tsx` passed only because neither mounts a hook. Providing the constructors
  // removes the order dependency, so an unrelated edit to either file can no longer turn the suite
  // red for a reason that has nothing to do with the edit.
  //
  // A real class rather than a hand-rolled `{ prototype: {} }`, deliberately: react-aria subclasses
  // HTMLElement to capture focus and blur, so a fake would satisfy the existence check and then
  // fail on something deeper. An empty class is the honest minimum - a real constructor with a
  // real prototype object, which is all this read needs.
  class StubElement {}
  // `Element` and `Node` are here for the same reason as `HTMLElement`: each is a constructor
  // whose `.prototype` is dereferenced during feature detection, and each is one more read that
  // would otherwise throw for a reason unrelated to the test's subject.
  const constructors = { HTMLElement: StubElement, Element: StubElement, Node: StubElement };

  const win: Record<string, unknown> = {
    scrollY: 0,
    scrollTo: () => {},
    localStorage,
    document: g.document,
    location: { search: "", href: "http://localhost:3000/", pathname: "/" },
    matchMedia: () => ({ matches: false, addEventListener: () => {}, removeEventListener: () => {} }),
    addEventListener: () => {},
    removeEventListener: () => {},
    ...constructors,
  };
  g.window = win;
  g.matchMedia = win.matchMedia;
  // Also on the global, not only on the window: react-aria checks `typeof HTMLElement` in bare
  // form on some paths and `window.HTMLElement` on others, and the stub is the only environment
  // these tests have. Assigning both is the fix; a fix that only half-lands leaves a hazard that
  // only appears on whichever code path was not covered.
  g.HTMLElement = StubElement;
  g.Element = StubElement;
  g.Node = StubElement;
  // Pages call rAF for post-action scrolling; Node has no such global, and an
  // effect that touches it must not fail the test for that reason alone.
  if (typeof (g as { requestAnimationFrame?: unknown }).requestAnimationFrame !== "function") {
    g.requestAnimationFrame = (cb: (t: number) => void) => setTimeout(() => cb(0), 0) as unknown as number;
    g.cancelAnimationFrame = (h: number) => clearTimeout(h as unknown as NodeJS.Timeout);
  }
}

/* ------------------------------------------------------------------ *
 * Element-tree helpers (the page's real output, unrendered)
 * ------------------------------------------------------------------ */

type El = { type: unknown; key?: unknown; props: Record<string, unknown> & { children?: unknown } };

function isEl(node: unknown): node is El {
  return !!node && typeof node === "object" && (node as El).props !== undefined && "type" in (node as object);
}

/** One level of children, flattened through nested arrays; empty slots dropped. */
function flattenNodes(node: unknown): unknown[] {
  if (Array.isArray(node)) return node.flatMap(flattenNodes);
  if (node == null || typeof node === "boolean") return [];
  return [node];
}

/**
 * The immediate child nodes of `node`, across EVERY prop that holds nodes -
 * not just `children`. The list pages put real controls in slots like
 * `<Card actions={<Select .../>}>` and pass elements as props such as
 * `icon={...}`, so a children-only walk would miss controls that are plainly
 * on screen.
 *
 * Exported for table-shaped output: a weekly grid's row is only meaningful as
 * an ORDERED list of its cells, and the order lives in the parent's props -
 * `findNode` searches by predicate and cannot address "the third cell".
 */
export function childrenOf(node: unknown): unknown[] {
  if (!isEl(node)) return flattenNodes(node);
  const out: unknown[] = [];
  for (const key of Object.keys(node.props)) {
    const value = (node.props as Record<string, unknown>)[key];
    if (Array.isArray(value)) out.push(...flattenNodes(value));
    else if (isEl(value)) out.push(value);
  }
  return out;
}

/**
 * Depth-first walk of the real element tree, with parent links available.
 *
 * The `parent` argument is the parent OF THE ELEMENT BEING VISITED, and it is
 * the root for the root's own direct children. It used to be `null` there:
 * `step(root, null)` passed its own `parent` down to the children it found,
 * so every node at depth 1 was recorded as parentless while depth 2 and below
 * were correct. `owningTooltip` builds its parent map from this walk and
 * returns `null` for a control that sits directly under the element it was
 * handed — so a disabled control whose explanation is a Tooltip SIBLING in the
 * same container was reported as "nothing on the page explains why it is
 * unavailable", which is false and, because the report is plausible, not
 * obviously so. It only bites at depth 1, which is why a console whose
 * controls are all nested deeper never saw it.
 */
export function walk(root: unknown, visit: (el: El, parent: El | null) => boolean | void): void {
  const step = (node: unknown, parent: El | null) => {
    for (const child of childrenOf(node)) {
      if (isEl(child)) {
        if (visit(child, parent) !== false) step(child, child);
      }
    }
  };
  // The root is the parent of its own children; `root` is `unknown` because a
  // subtree can be handed to `walk` unrooted, so the cast is checked here
  // rather than asserted at the call site.
  step(root, (isEl(root) ? root : null) as El | null);
}

export function findNode(root: unknown, pred: (el: El) => boolean): El | null {
  let hit: El | null = null;
  walk(root, (el) => {
    if (hit) return false;
    if (pred(el)) { hit = el; return false; }
    return undefined;
  });
  return hit;
}

/** All string/number descendants of a node, concatenated. */
export function nodeText(node: unknown): string {
  if (node == null || typeof node === "boolean") return "";
  if (Array.isArray(node)) return node.map(nodeText).join("");
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (isEl(node)) return nodeText(node.props.children);
  return "";
}

/* ------------------------------------------------------------------ *
 * The blind spot, refused rather than returned as ""
 * ------------------------------------------------------------------ */

/**
 * Why a subtree's `""` is UNPROVABLE, or `null` when it is provable.
 *
 * `nodeText` descends `props.children`, so its answer is the CALLER's children.
 * This host invokes one component (the page) and never mounts the rest, so for
 * any element whose `type` is not a host tag the browser's own text is
 * something the host never saw - HeroUI v3 hands it over in props
 * (`<Table.Column>` with only `allowsSorting`, `<Chip>` with only a label) or
 * behind a render-prop child. `""` over such a subtree cannot be told apart
 * from "this component really paints nothing", and `expect("").not.toContain(x)`
 * over it is green forever. That is FE-041.
 *
 * Decidable from the tree alone, with no list of components to drift:
 *   - a NON-EMPTY read is proven text and returns `null`, whatever the shape;
 *   - an empty read over pure host markup (`<div/>`, `<span>{[]}</span>`) is
 *     genuinely empty and returns `null` - this host rendered every node in it,
 *     INCLUDING when that markup carries event handlers, which paint nothing;
 *   - an empty read is only unprovable when expanding the subtree would have
 *     required invoking something this host did not invoke: a component
 *     element, or a function the tree will CALL to produce content. A React
 *     built-in with a SYMBOL type (Fragment, Provider) is not one of those -
 *     its text IS its `children`, which the walk already read. Neither is an
 *     event handler: see `skippedComponents` for why, and for the measurement
 *     that decided it.
 */
export function unrenderedSubtreeReason(node: unknown): string | null {
  if (nodeText(node).trim() !== "") return null;
  const skipped = skippedComponents(node);
  if (skipped.length === 0) return null;
  const what = skipped.length === 1 ? `${skipped[0]} was` : `${skipped.join(", ")} were`;
  return (
    `nodeText returned "" but ${what} never invoked by this host, so its rendered ` +
    `text is not in the tree. "" here cannot be told apart from "this subtree ` +
    `really paints nothing" - assert the component's own props (aria-label, ` +
    `label, message, textValue) or render that component as a seam instead.`
  );
}

/** Thrown by `renderedText`; carries the subtree so a test can name it. */
export class UnrenderedSubtree extends Error {
  readonly node: unknown;
  constructor(reason: string, node: unknown) {
    super(reason);
    this.name = "UnrenderedSubtree";
    this.node = node;
  }
}

/**
 * `nodeText`, but it REFUSES to answer "" for a subtree it cannot prove was
 * rendered. Use it instead of `nodeText` wherever the text is the CLAIM.
 *
 * `nodeText` stays permissive on purpose and must keep doing so: it is also the
 * search predicate (`findNode(tree, e => nodeText(e).trim() === label)`), where
 * "" is the correct and necessary answer for every element that is not the one
 * being looked for. Measured over this repo's whole frontend suite - 14,598
 * text reads, 4,109 of them "" - refusing inside `nodeText` would have broken
 * 3,650 correct answers across 23 search sites in 15 files. The refusal belongs
 * on a subtree the test has already SELECTED, which is what this is for.
 *
 * KNOWN LIMIT, stated because it is the price of the discriminator and not a
 * detail: a CHILDLESS component element is refused too. `<Chip color="warning"/>`
 * really does paint no text, and no reading of the element tree can tell that
 * from `<Chip label="High"/>`, which paints "High" the host never sees. The
 * discriminator is "cannot prove", not "is wrong", so it refuses both. That is
 * why this is opt-in per claim rather than a change to `nodeText`, and why the
 * refusal message points the author at the component's own props.
 */
export function renderedText(node: unknown): string {
  const reason = unrenderedSubtreeReason(node);
  if (reason) throw new UnrenderedSubtree(reason, node);
  return nodeText(node);
}

/**
 * `true` only when `want` is genuinely absent from `root` - never a `""` answer
 * standing in for "not found".
 *
 * The obligation a negative text claim carries: absence is evidence only if the
 * same read can also produce presence. If the tree paints no text at all, then
 * every `nodeText`-based search over it is answering "" for everything, and
 * "I did not find it" carries no information - so this refuses rather than
 * returning `true`. A tree that paints something is proof the search mechanism
 * works, and a miss is then a real miss.
 */
export function provesTextAbsent(root: unknown, want: string | RegExp): boolean {
  const re = matcher(want);
  if (re.test(allText(root))) return false;
  if (!paintsText(root)) {
    throw new UnrenderedSubtree(
      `"${String(want)}" was not found, but this tree paints NO text this host can see, so ` +
        `the search cannot tell "absent" from "never rendered". Establish a positive ` +
        `control first - a control this host CAN read, carrying known text - and only ` +
        `then claim an absence.`,
      root,
    );
  }
  return true;
}

/**
 * The obligation an absence claim about a CONTROL carries - the
 * `provesTextAbsent` obligation, over a CONTROL rather than a string.
 *
 * `provesTextAbsent` answers a question about text, and it answers `false` -
 * "the text IS on the page" - the moment the label appears anywhere. The
 * reports page does exactly that on the one path where the claim matters: it
 * REPLACES the Export CSV button with a sentence naming the action, so
 * `Export CSV` is on screen precisely when the control is gone. A guard over
 * strings therefore cannot support a claim about controls, and using it anyway
 * produces a gate that is live in the source and dead in the run.
 *
 * `search` is the CALLER'S OWN reader, passed in rather than re-derived,
 * because the obligation is about the same read: `provesTextAbsent` reads
 * every prop while a typical control search reads `children` and requires a
 * handler, and two readers make "absence is evidence only if the same read can
 * also produce presence" unfalsifiable. `positiveControl` is a label `search`
 * is known to find; it is the proof that this search can produce presence on
 * THIS tree, and a control search that returns nothing is as uninformative as
 * one run against a blank page.
 */
export function provesControlAbsent(
  root: unknown,
  search: (label: string) => unknown,
  absent: string,
  positiveControl: string,
): void {
  if (!paintsText(root)) {
    throw new UnrenderedSubtree(
      `"${absent}" was not found, but this tree paints NO text this host can see, so the ` +
        `search cannot tell "absent" from "never rendered". Establish a positive control ` +
        `first - a control this host CAN read, carrying known text - and only then claim ` +
        `an absence.`,
      root,
    );
  }
  if (search(positiveControl) == null) {
    throw new UnrenderedSubtree(
      `"${absent}" was not found, and the positive control "${positiveControl}" was not ` +
        `found either, so this search proved nothing on this tree: it returns nothing for ` +
        `every label. Either the control under test is not the one the test means, or the ` +
        `page stopped rendering controls - and "it is absent" would be true of both.`,
      root,
    );
  }
}

/**
 * Whether ANY node in the tree carries text `nodeText` can read.
 *
 * Asked per element rather than over `allText(root)`, which joins its parts with
 * a `U+0001` separator: a tree whose every part is `""` still comes back as
 * `" \u0001 "`, and `U+0001` is a control character that `String.trim` does not
 * remove, so an emptiness test on the joined string answers "this tree paints
 * text" for a tree that paints none. That is the whole question this gate asks.
 */
function paintsText(root: unknown): boolean {
  if (nodeText(root).trim() !== "") return true;
  let found = false;
  walk(root, (el) => {
    if (found) return false;
    if (nodeText(el).trim() !== "") { found = true; return false; }
    return undefined;
  });
  return found;
}

/**
 * The component types (and render-prop children) inside `node` that this host
 * never invoked, named for the refusal message.
 *
 * A memo/forwardRef component is an OBJECT, not a function, so a bare
 * `typeof type === "function"` misses every HeroUI v3 export - which would make
 * the refusal silently vacuous on the exact library it exists for.
 *
 * AN EVENT HANDLER IS NOT A SKIPPED INVOCATION, and reading it as one is the
 * over-strict failure this discriminator exists to avoid. A browser paints
 * nothing for `onClick` either, so `<div onClick={fn}/>` is as fully accounted
 * for as `<div/>`, and refusing it refuses markup the host CAN prove. `step`
 * reaches every prop of every element, so the mistake is not confined to the
 * node under test: `<div><span onClick={fn}/></div>` was refused for a
 * descendant's handler, and with the handler's message ("a render-prop child
 * was never invoked") it refused provably-empty host markup for a reason that
 * is simply false. Measured over this repo's real pages that was 0 false
 * positives - the refusals there are all earned by a genuine component element
 * - which is exactly why it survived: the shape is only visible if a control
 * exists for it. It is decided by React's OWN naming convention rather than a
 * list of components or prop names, so it cannot drift with a library upgrade.
 *
 * A function that is NOT a handler stays refused, and that is the conservative
 * direction the module documents: `children` as a function is a render-prop
 * child, `renderEmptyState` produces a node, and a chart's `formatter` returns
 * the string the chart paints. All three are text this host never saw.
 */
function skippedComponents(node: unknown): string[] {
  const out: string[] = [];
  const seen = new Set<unknown>();
  const step = (n: unknown, isRoot: boolean) => {
    if (Array.isArray(n)) { n.forEach((c) => step(c, false)); return; }
    if (typeof n === "function") {
      // The root is not a render-prop child of anything, and a message that
      // names a relationship the tree does not have sends the reader looking
      // for a parent that was never passed.
      out.push(isRoot ? "the subtree's root, which is a function" : "a render-prop child");
      return;
    }
    if (!isEl(n) || seen.has(n)) return;
    seen.add(n);
    // A SYMBOL type is a React built-in - Fragment, Provider, Context, or the
    // deprecated memo/forwardRef markers - and every one of them is TRANSPARENT
    // for text: their output is exactly `props.children`, which this host's
    // walk already reads. Refusing an empty `<>{[]}</>` would be refusing a
    // subtree whose text is fully determined, which is the over-strict failure
    // that gets a guard switched off.
    if (typeof n.type !== "string" && typeof n.type !== "symbol") out.push(componentLabel(n.type));
    for (const key of Object.keys(n.props)) {
      if (EVENT_HANDLER_PROP.test(key)) continue;
      step((n.props as Record<string, unknown>)[key], false);
    }
  };
  step(node, true);
  return [...new Set(out)];
}

/** React's own event-handler naming convention: `on` + an uppercase letter. */
const EVENT_HANDLER_PROP = /^on[A-Z]/;

function componentLabel(type: unknown): string {
  const named = (t: unknown): string | undefined => {
    if (!t) return undefined;
    if (typeof t === "string") return t;
    if (typeof t === "object" || typeof t === "function") {
      const o = t as { displayName?: string; name?: string; render?: unknown; type?: unknown };
      return o.displayName || o.name || named(o.render) || named(o.type);
    }
    return undefined;
  };
  return `<${named(type) ?? "component"}>`;
}

/**
 * The search a text query becomes, with the state that would make it lie
 * removed.
 *
 * A caller-supplied `/g` or `/y` RegExp carries `lastIndex` between calls and
 * `.test()` ADVANCES it, so one object handed to `provesTextAbsent` three
 * times answers `false, true, false` for a string that never changed. A
 * boolean claim that alternates is worse than one that is always wrong,
 * because each answer looks like a measurement. The flag is dropped rather
 * than the index reset: a sticky search is positional and a global one is not,
 * and neither is wanted for "does this text appear in this string".
 */
function matcher(want: string | RegExp): RegExp {
  if (typeof want === "string") return new RegExp(escapeRe(want), "i");
  if (!want.global && !want.sticky) return want;
  return new RegExp(want.source, want.flags.replace(/[gy]/g, ""));
}

/** True when the tree contains the given text anywhere. */
export function hasText(root: unknown, text: string | RegExp): boolean {
  return matcher(text).test(nodeText(root));
}

/**
 * Text of the WHOLE tree, including nodes passed in slot props.
 *
 * `nodeText`/`hasText` descend `props.children` only, which is right for a
 * subtree but silently misses anything a page hands a component as a slot —
 * `<Card actions={<Button>Run audit now</Button>}>` has no such button under
 * `children`. `allText` walks every prop, so an assertion about a card action
 * or a tooltip does not have to be weakened into "the page's children".
 */
export function allText(root: unknown): string {
  const parts: string[] = [nodeText(root)];
  walk(root, (el) => { parts.push(nodeText(el)); });
  return parts.join(" \u0001 ");
}

/** `allText` + a match test. */
export function treeHasText(root: unknown, text: string | RegExp): boolean {
  return matcher(text).test(allText(root));
}

/**
 * The control that owns the given visible label: the nearest ancestor element
 * carrying an event handler. Lets a test drive the page's real control
 * (Select / Slider / SearchField) the way a click would, without depending on
 * the surrounding markup.
 */
export function controlForLabel(root: unknown, label: string): El | null {
  const parents = new Map<El, El | null>();
  walk(root, (el, parent) => { parents.set(el, parent); return undefined; });
  const labeled = findNode(root, (el) => nodeText(el).trim() === label);
  if (!labeled) return null;
  let cur: El | null = labeled;
  while (cur) {
    if (typeof cur.props.onChange === "function" || typeof cur.props.onSelectionChange === "function" || typeof cur.props.onValueChange === "function") return cur;
    cur = parents.get(cur) ?? null;
  }
  return null;
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/* ------------------------------------------------------------------ *
 * Host
 * ------------------------------------------------------------------ */

type Cell = Record<string, unknown> & { __kind: string };
type EffectCell = { __kind: "effect"; layout: boolean; deps: unknown[] | null; ran: boolean; cleanup?: () => void; fn?: () => unknown };
type EffectPhase = "all" | "layout" | "passive";

export type HookHostOptions = {
  /**
   * The one child component type that must also be executed, in its own hook
   * instance. `QueryParamsReader` is the production URL seam: it is an element
   * in the page's own output and is the only way the route's query set reaches
   * the page, so a test that never runs it would not be testing URL sync at
   * all. Everything else in the tree is left unrendered.
   */
  seam?: unknown;
  /** Ordered child component types to execute (for provider/consumer integration harnesses). */
  seams?: unknown[];
  /** Leave passive effects pending until flushPassiveEffects() is called. */
  manualPassiveEffects?: boolean;
};

/** `P` (the component's props type) is carried for call-site inference only. */
export type HookHost<P = unknown> = {
  /** Render + run pending effects until the tree stops changing. */
  render(): unknown;
  /** Run a real event handler, then settle. Returns the fresh tree. */
  act(fn: () => void): unknown;
  /** Flush passive effects (and any layout rerenders they cause) to quiescence. */
  flushPassiveEffects(): unknown;
  /** The component's latest real element tree. */
  tree(): unknown;
  /** The latest real output of one declared seam component. */
  seamTree(type: unknown): unknown;
  /** Unmount: every effect cleanup runs (asserted by the debounce tests). */
  unmount(): void;
  /** How many times the component function ran. */
  renders(): number;
};

export function createHookHost<P extends object>(
  Component: (props: P) => unknown,
  props: P,
  options: HookHostOptions = {},
): HookHost<P> {
  installDomStub();
  if (!internals) {
    throw new Error(
      "createHookHost: React's client internals slot is missing - this React build cannot host hooks in tests.",
    );
  }

  const currentProps: P = { ...props };
  const seamTypes = options.seams ?? (options.seam ? [options.seam] : []);
  const contextValues = new Map<unknown, unknown>();
  const seamTrees = new Map<unknown, unknown>();
  let tree: unknown = null;
  let dirty = false;
  let renderCount = 0;

  const makeDispatcher = (cells: Cell[]) => {
    let cursor = 0;
    // `any` here is deliberate and local: the dispatcher fakes React's hook
    // shapes, which have no honest static type. Nothing outside this file is
    // untyped.
    const cell = (init: () => any): any => {
      const i = cursor++;
      if (!cells[i]) cells[i] = init();
      return cells[i];
    };
    const dispatcher: any = {
      begin() { cursor = 0; },
      useState(initial: unknown) {
        const c = cell(() => ({
          __kind: "state",
          v: typeof initial === "function" ? (initial as () => unknown)() : initial,
          set: (next: unknown) => {
            const value = typeof next === "function" ? (next as (p: unknown) => unknown)(c.v) : next;
            if (Object.is(value, c.v)) return;
            c.v = value;
            dirty = true;
          },
        }));
        return [c.v, c.set];
      },
      useRef(initial: unknown) {
        return cell(() => ({ __kind: "ref", current: initial }));
      },
      useMemo<T>(fn: () => T, deps?: unknown[]): T {
        const c = cell(() => ({ __kind: "memo", deps: null, init: false, value: undefined }));
        if (c.init !== true || depsChanged(c.deps, deps)) {
          c.deps = deps ?? null;
          c.value = fn();
          c.init = true;
        }
        return c.value;
      },
      useCallback(fn: unknown, deps?: unknown[]) {
        return dispatcher.useMemo(() => fn, deps);
      },
      useEffect(fn: () => unknown, deps?: unknown[]) {
        const c = cell(() => ({ __kind: "effect", layout: false, deps: null, ran: false, fn: undefined, cleanup: undefined }));
        if (depsChanged(c.deps, deps)) {
          c.deps = deps ?? null;
          c.ran = false;
          c.fn = fn;
        }
      },
      // Provider elements rendered by a declared seam publish their value here,
      // so later seams consume the REAL React context rather than a mock hook.
      useContext: (context: unknown) => contextValues.get(context),
      useId: () => ":r0:",
      useDebugValue: () => undefined,
      useSyncExternalStore: (_sub: unknown, get: () => unknown) => get(),
      useTransition: () => [false, (fn: () => void) => fn()],
      useDeferredValue: (v: unknown) => v,
      useImperativeHandle: () => undefined,
      useInsertionEffect: () => undefined,
      useEffectEvent: (fn: unknown) => fn,
      useOptimistic: (v: unknown) => [v, () => undefined],
      useActionState: (_fn: unknown, init: unknown) => [init, () => undefined, false],
      use: (v: unknown) => v,
      startTransition: (fn: () => void) => fn(),
    };
    dispatcher.useLayoutEffect = (fn: () => unknown, deps?: unknown[]) => {
      const c = cell(() => ({ __kind: "effect", layout: true, deps: null, ran: false, fn: undefined, cleanup: undefined }));
      if (depsChanged(c.deps, deps)) {
        c.deps = deps ?? null;
        c.ran = false;
        c.fn = fn;
      }
    };
    return dispatcher;
  };

  const pageCells: Cell[] = [];
  const pageDispatcher = makeDispatcher(pageCells);
  const NO_SEAM_KEY = Symbol("no-seam-key");
  const seamStates = seamTypes.map(() => {
    const cells: Cell[] = [];
    return { cells, dispatcher: makeDispatcher(cells), key: NO_SEAM_KEY as unknown };
  });

  const renderOne = (
    dispatcher: ReturnType<typeof makeDispatcher>,
    fn: (() => unknown) | null,
    count: boolean,
  ): unknown => {
    if (!fn) return null;
    dispatcher.begin();
    const prev = internals!.H;
    internals!.H = dispatcher;
    try {
      if (count) renderCount++;
      return fn();
    } finally {
      internals!.H = prev;
    }
  };

  const runEffects = (cells: Cell[], phase: EffectPhase): boolean => {
    let ran = false;
    for (const c of cells) {
      if (!c || c.__kind !== "effect") continue;
      const e = c as EffectCell;
      if (e.ran || !e.fn) continue;
      if (phase !== "all" && (phase === "layout") !== e.layout) continue;
      e.ran = true;
      ran = true;
      if (typeof e.cleanup === "function") e.cleanup();
      e.cleanup = e.fn() as (() => void) | undefined;
    }
    return ran;
  };

  const collectContextValues = (root: unknown): void => {
    const visit = (node: unknown) => {
      if (!isEl(node)) return;
      const type = node.type as { $$typeof?: symbol } | null;
      if (type && typeof type === "object" && type.$$typeof === Symbol.for("react.context") && "value" in node.props) {
        contextValues.set(type, node.props.value);
      }
    };
    visit(root);
    walk(root, (element) => { visit(element); });
  };

  const runCleanups = (cells: Cell[]) => {
    for (const c of cells) {
      if (c && c.__kind === "effect") {
        const e = c as EffectCell;
        if (typeof e.cleanup === "function") e.cleanup();
        e.cleanup = undefined;
      }
    }
  };

  const effectPhase = (): EffectPhase => options.manualPassiveEffects ? "layout" : "all";

  const pass = (): unknown => {
    contextValues.clear();
    tree = renderOne(pageDispatcher, () => (Component as (p: P) => unknown)(currentProps), true);
    collectContextValues(tree);
    runEffects(pageCells, effectPhase());
    seamTypes.forEach((type, index) => {
      const element = (isEl(tree) && tree.type === type ? tree : findNode(tree, (candidate) => candidate.type === type)) as El | null;
      const state = seamStates[index];
      const nextKey = element?.key;
      if (state.key !== nextKey) {
        // React unmounts a keyed child and discards its hook cells before the
        // replacement paints. Mirror that here so an account boundary cannot
        // retain a prior session's state.
        runCleanups(state.cells);
        state.cells = [];
        state.dispatcher = makeDispatcher(state.cells);
        state.key = nextKey;
      }
      const seamTree = renderOne(
        state.dispatcher,
        element ? () => (element!.type as (p: unknown) => unknown)(element!.props) : null,
        false,
      );
      seamTrees.set(type, seamTree);
      collectContextValues(seamTree);
      runEffects(state.cells, effectPhase());
    });
    return tree;
  };

  const settle = (): unknown => {
    let out: unknown = null;
    for (let i = 0; i < 25; i++) {
      out = pass();
      if (!dirty) break;
      dirty = false;
      if (i === 24) {
        throw new Error(
          "createHookHost: the component did not settle after 25 render passes - " +
            "an effect is writing state on every render (an unstable dep, or a " +
            "mock returning a fresh object each call).",
        );
      }
    }
    dirty = false;
    return out;
  };

  const flushPassiveEffects = (): unknown => {
    for (let index = 0; index < 25; index++) {
      let ran = runEffects(pageCells, "passive");
      for (const state of seamStates) ran = runEffects(state.cells, "passive") || ran;
      if (!ran) break;
      const stateChanged = dirty;
      settle();
      // A no-deps passive effect is pending again after every render by design;
      // only a state update requires another passive generation.
      if (!stateChanged) break;
      if (index === 24) throw new Error("createHookHost: passive effects did not quiesce after 25 generations");
    }
    return tree;
  };

  return {
    render: settle,
    act(fn: () => void) {
      fn();
      dirty = true;
      return settle();
    },
    flushPassiveEffects,
    tree: () => tree,
    seamTree: (type: unknown) => seamTrees.get(type) ?? null,
    unmount() {
      runCleanups(pageCells);
      for (const state of seamStates) runCleanups(state.cells);
    },
    renders: () => renderCount,
  };
}
