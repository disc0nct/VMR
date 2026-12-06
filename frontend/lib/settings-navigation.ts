import { useEffect, useRef, useState } from "react";
import type { RefObject } from "react";

export const SECTIONS = [
  { id: "automation", label: "Automation" },
  { id: "scanning", label: "Scanning" },
  { id: "mirrors", label: "Mirrors" },
  { id: "platform", label: "Platform" },
  { id: "ai-assistant", label: "AI Assistant" },
  { id: "danger", label: "Danger zone" },
] as const;

const SECTION_ACTIVATION_OFFSET_PX = 96;

export function resolveScroller(el: Element | null): Element | null {
  return el?.closest("main") ?? null;
}

export function isAtBottom(metrics: { scrollTop: number; clientHeight: number; scrollHeight: number }, slack = 2): boolean {
  if (metrics.scrollHeight <= metrics.clientHeight + slack) return false;
  return metrics.scrollTop + metrics.clientHeight >= metrics.scrollHeight - slack;
}

export function pickActiveSection(tops: readonly { id: string; top: number }[], line: number, atBottom: boolean): string | null {
  if (tops.length === 0) return null;
  if (atBottom) return tops[tops.length - 1]!.id;
  let current = tops[0]!.id;
  for (const section of tops) if (section.top <= line) current = section.id;
  return current;
}

export function useSettingsNavigation(loading: boolean, scrollRootRef: RefObject<HTMLDivElement | null>) {
  const [activeSection, setActiveSection] = useState<string>(SECTIONS[0].id);
  const hashHandled = useRef<string | null>(null);
  const [hashVersion, setHashVersion] = useState(0);

  function scrollToSection(id: string) {
    setActiveSection(id);
    try {
      document.getElementById(id)?.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch {}
  }

  // Deep links such as /settings#ai-assistant arrive before the content exists:
  // the page renders skeletons while the settings/config reads are in flight.
  // Once loading clears, resolve the hash against the same SECTIONS registry the
  // rail uses, scroll it into view, and give it focus for keyboard readers.
  // A short retry covers a late-mounted card without racing an endless timer.
  useEffect(() => {
    const onHashChange = () => {
      hashHandled.current = null;
      setHashVersion((version) => version + 1);
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  useEffect(() => {
    if (loading) return;
    if (typeof window === "undefined") return;
    const rawHash = typeof window.location?.hash === "string" ? window.location.hash : "";
    const id = rawHash.replace(/^#/, "");
    if (!id || !SECTIONS.some((section) => section.id === id)) return;
    if (hashHandled.current === id) return;
    let cancelled = false;
    let attempts = 0;
    let userMoved = false;
    let settleTimers: Array<ReturnType<typeof setTimeout>> = [];
    const markUserMoved = () => { userMoved = true; };
    const revealTarget = (target: HTMLElement) => {
      target.scrollIntoView({ behavior: "auto", block: "start" });
      if (!target.hasAttribute("tabindex")) target.setAttribute("tabindex", "-1");
      const active = document.activeElement;
      if (!active || active === document.body) {
        target.focus({ preventScroll: true });
      }
    };
    const correct = () => {
      if (cancelled || userMoved) return;
      const target = document.getElementById(id);
      if (!target || typeof target.closest !== "function") return;
      const scroller = target.closest("main");
      if (!scroller) return;
      const targetTop = target.getBoundingClientRect().top;
      const scrollerTop = scroller.getBoundingClientRect().top;
      // Async card loads above this section can shrink the page after the
      // first scroll. Re-anchor only while it is materially out of place and
      // the reader has not started scrolling or interacting themselves.
      if (targetTop < scrollerTop + 4 || targetTop > scrollerTop + 180) {
        revealTarget(target);
      }
    };
    const reveal = () => {
      if (cancelled) return;
      const target = document.getElementById(id);
      if (!target) {
        if (attempts < 5) {
          attempts += 1;
          setTimeout(reveal, 50);
        }
        return;
      }
      hashHandled.current = id;
      revealTarget(target);
      const scroller = typeof target.closest === "function" ? target.closest("main") : null;
      if (scroller) {
        scroller.addEventListener("wheel", markUserMoved, { passive: true, once: true });
        scroller.addEventListener("touchstart", markUserMoved, { passive: true, once: true });
        scroller.addEventListener("keydown", markUserMoved, { once: true });
        document.addEventListener("pointerdown", markUserMoved, { capture: true, once: true });
        settleTimers = [150, 600, 1400].map((delay) => setTimeout(correct, delay));
      }
    };
    reveal();
    return () => {
      cancelled = true;
      for (const timer of settleTimers) clearTimeout(timer);
      document.removeEventListener("pointerdown", markUserMoved, true);
    };
  }, [loading, hashVersion]);

  useEffect(() => {
    const scroller = resolveScroller(scrollRootRef.current);
    if (!scroller) return;
    const elements = SECTIONS.map((section) => document.getElementById(section.id)).filter((el): el is HTMLElement => el !== null);
    if (elements.length === 0) return;
    const measure = () => {
      const rect = scroller.getBoundingClientRect();
      const line = rect.top + SECTION_ACTIVATION_OFFSET_PX;
      const next = pickActiveSection(elements.map((el) => ({ id: el.id, top: el.getBoundingClientRect().top })), line, isAtBottom(scroller));
      if (next) setActiveSection(next);
    };
    measure();
    scroller.addEventListener("scroll", measure, { passive: true });
    window.addEventListener("resize", measure);
    return () => {
      scroller.removeEventListener("scroll", measure);
      window.removeEventListener("resize", measure);
    };
  }, [loading, scrollRootRef]);

  return { activeSection, scrollToSection };
}
