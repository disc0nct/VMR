import "./globals.css";
import { ThemeProvider } from "../components/theme-provider";
export const metadata = { title: "VMR — Vulnerability Management Console", description: "On-Prem Vulnerability Management & Remediation" };

// Prevent FOUC — set theme before React hydrates, respects saved + prefers-color-scheme
const themeScript = `
(function(){
  try{
    var s=localStorage.getItem('vmr-theme');
    var d=window.matchMedia('(prefers-color-scheme: dark)').matches;
    var t=s||(d?'dark':'light');
    document.documentElement.classList.toggle('dark', t==='dark');
    document.documentElement.style.colorScheme=t;
  }catch(e){}
})();
`;

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;600&family=Space+Grotesk:wght@500;700&display=swap" rel="stylesheet" />
        <script dangerouslySetInnerHTML={{ __html: themeScript }} />
      </head>
      <body className="min-h-screen bg-slate0 text-stone0 antialiased">
        <ThemeProvider>{children}</ThemeProvider>
      </body>
    </html>
  );
}
