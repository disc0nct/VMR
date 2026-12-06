import "./globals.css";
import Script from "next/script";
import { ThemeProvider } from "../components/theme-provider";
import { AuthProvider } from "../components/auth";
import { PageContextProvider } from "../components/page-context";
import { AiAssistant } from "../components/ai-assistant";
export const metadata = { title: "VMR — Vulnerability Management Console", description: "On-Prem Vulnerability Management & Remediation" };

// Pre-paint theme: applies the saved (or OS-preferred) theme BEFORE first
// paint so dark-mode users never see a light flash. Logic mirrors
// components/theme-provider.tsx exactly.
const themeInit = `(function(){try{var t=localStorage.getItem("vmr-theme");var d=t?t==="dark":window.matchMedia("(prefers-color-scheme: dark)").matches;if(d){document.documentElement.classList.add("dark");}document.documentElement.style.colorScheme=d?"dark":"light";var sc=localStorage.getItem("vmr-sidebar-collapsed");if(sc==="1"){document.documentElement.setAttribute("data-sb","collapsed");}}catch(e){}})();`;

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        {/* Runtime API-base override (/runtime-config.js): the origin must
            match the build-time CSP allowance; a new origin needs a rebuild
            or an explicit CSP change. beforeInteractive runs before page JS,
            so window.__VMR_API_URL is set when api.ts loads. */}
        <Script src="/runtime-config.js" strategy="beforeInteractive" />
        {/* Fonts are self-hosted (globals.css @font-face + public/fonts); the
            console must not need a CDN at runtime. */}
        {/* CSS-only no-FOUC: uses prefers-color-scheme, JS in ThemeProvider overrides after hydration */}
        <style>{`html:not(.dark):not([data-theme=dark]) { color-scheme: light; } html.dark { color-scheme: dark; }`}</style>
        <script dangerouslySetInnerHTML={{ __html: themeInit }} />
      </head>
      <body className="antialiased"><ThemeProvider><AuthProvider><PageContextProvider>{children}<AiAssistant /></PageContextProvider></AuthProvider></ThemeProvider></body>
    </html>
  );
}
