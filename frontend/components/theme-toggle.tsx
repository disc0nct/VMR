"use client";
import { Button as HeroButton } from "@heroui/react";
import { useTheme } from "./theme-provider";

export function ThemeToggle() {
  const { theme, toggle } = useTheme();
  // suppressHydrationWarning on the native wrapper (HeroUI Button props
  // reject it): the icon/aria-label depend on the mounted theme, which
  // legitimately differs from the SSR 'dark' default when the user saved
  // 'light' (fixed up post-mount by the provider, no flash).
  return (
    <span suppressHydrationWarning className="inline-flex">
    <HeroButton isIconOnly size="sm" variant="ghost" onPress={toggle}
      aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} mode`}
      className="text-text-muted hover:text-text-primary">
      {theme === "dark" ? (
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="12" cy="12" r="5"/><path d="M12 1v2M12 21v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M1 12h2M21 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4"/></svg>
      ) : (
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>
      )}
    </HeroButton>
    </span>
  );
}
