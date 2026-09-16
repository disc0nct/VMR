"use client";
import { createContext, useContext, useEffect, useState } from "react";

type Theme = "dark" | "light";
const Ctx = createContext<{ theme: Theme; toggle: () => void } | null>(null);

export function ThemeProvider({ children }: { children: React.ReactNode }) {
  const [theme, setTheme] = useState<Theme>("dark");
  useEffect(() => {
    const saved = localStorage.getItem("vmr-theme") as Theme | null;
    const prefersDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
    const initial = saved || (prefersDark ? "dark" : "light");
    apply(initial);
    setTheme(initial);
  }, []);
  function apply(t: Theme) {
    document.documentElement.classList.toggle("dark", t === "dark");
    document.documentElement.style.colorScheme = t;
    localStorage.setItem("vmr-theme", t);
  }
  function toggle() {
    // Functional update: rapid double-toggles otherwise race on the stale
    // `theme` closure (both flips read the same value, net no-op).
    setTheme((t) => {
      const next = t === "dark" ? "light" : "dark";
      apply(next);
      return next;
    });
  }
  return <Ctx.Provider value={{ theme, toggle }}>{children}</Ctx.Provider>;
}
export function useTheme() {
  const ctx = useContext(Ctx);
  if (!ctx) throw new Error("useTheme inside ThemeProvider");
  return ctx;
}
