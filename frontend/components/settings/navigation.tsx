import type { ReactNode } from "react";
import { Button } from "@heroui/react";
import { SECTIONS } from "../../lib/settings-navigation";

export function renderSettingsRail(activeSection: string, scrollToSection: (id: string) => void): ReactNode {
  return (
    <nav aria-label="Settings sections" className="hidden xl:block xl:w-48 xl:shrink-0 xl:sticky xl:top-4">
      <ul className="space-y-0.5 border-l border-[var(--border-default)]">
        {SECTIONS.map((section) => {
          const active = activeSection === section.id;
          return (
            <li key={section.id}>
              <button
                type="button"
                onClick={() => scrollToSection(section.id)}
                aria-current={active ? "true" : undefined}
                className={[
                  "w-full text-left px-3 py-1.5 text-sm -ml-px border-l-2 transition-colors",
                  active
                    ? "border-l-[var(--accent)] text-text-primary font-medium"
                    : "border-l-transparent text-text-secondary hover:text-text-primary hover:border-l-[var(--border-strong)]",
                ].join(" ")}
              >{section.label}</button>
            </li>
          );
        })}
      </ul>
    </nav>
  );
}

export function renderSettingsCompactNav(activeSection: string, scrollToSection: (id: string) => void): ReactNode {
  return (
    <div className="xl:hidden flex flex-wrap gap-2" role="navigation" aria-label="Settings sections (compact)">
      {SECTIONS.map((section) => (
        <Button key={section.id} variant={activeSection === section.id ? "secondary" : "outline"} size="sm" onPress={() => scrollToSection(section.id)} aria-label={`Go to ${section.label}`}>
          {section.label}
        </Button>
      ))}
    </div>
  );
}
