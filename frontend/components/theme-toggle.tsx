"use client";
import { useTheme } from "./theme-provider";

export function ThemeToggle({ compact = false }: { compact?: boolean }) {
  const { theme, toggle } = useTheme();
  const isDark = theme === "dark";
  return (
    <button
      onClick={toggle}
      aria-label={`Switch to ${isDark ? "light" : "dark"} mode`}
      title={isDark ? "Light theme — clean room (day audit)" : "Dark theme — war room (night ops)"}
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-1 text-xs mono transition
        ${isDark ? "border-slate2 bg-slate1 text-stone0 hover:bg-slate0" : "border-slate2 bg-white text-slate-600 hover:bg-slate-50"}
        focus-visible:ring-2 focus-visible:ring-teal0`}
    >
      <span className="relative flex h-3 w-3 items-center justify-center">
        {/* Sun / Moon — forensic, not cute */}
        {isDark ? (
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden>
            <circle cx="12" cy="12" r="5" />
            <path d="M12 1v2M12 21v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M1 12h2M21 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4" />
          </svg>
        ) : (
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden>
            <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
          </svg>
        )}
      </span>
      {!compact && <span>{isDark ? "Light" : "Dark"}</span>}
      <span className="sr-only">{isDark ? "Light" : "Dark"}</span>
    </button>
  );
}
