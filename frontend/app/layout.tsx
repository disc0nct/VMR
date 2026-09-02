import "./globals.css";
import { ThemeProvider } from "../components/theme-provider";
import { AuthProvider } from "../components/auth";
export const metadata = { title: "VMR — Vulnerability Management Console", description: "On-Prem Vulnerability Management & Remediation" };

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;600&family=Space+Grotesk:wght@500;700&display=swap" rel="stylesheet" />
        {/* CSS-only no-FOUC: uses prefers-color-scheme, JS in ThemeProvider overrides after hydration */}
        <style>{`html:not(.dark):not([data-theme=dark]) { color-scheme: light; } html.dark { color-scheme: dark; }`}</style>
      </head>
      <body className="antialiased"><ThemeProvider><AuthProvider>{children}</AuthProvider></ThemeProvider></body>
    </html>
  );
}
