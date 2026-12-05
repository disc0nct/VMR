import { useEffect, useState } from "react";
import type { RefObject } from "react";

export const SECTIONS = [
  { id: "automation", label: "Automation" },
  { id: "scanning", label: "Scanning" },
  { id: "mirrors", label: "Mirrors" },
  { id: "platform", label: "Platform" },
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

  function scrollToSection(id: string) {
    setActiveSection(id);
    try {
      document.getElementById(id)?.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch {}
  }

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
