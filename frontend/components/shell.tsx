"use client";
import { useEffect, useState } from "react";
import Image from "next/image";
import { Button as HeroButton, ListBox, Label, Skeleton, Typography } from "@heroui/react";
import { PanelLeftClose, PanelLeftOpen } from "lucide-react";
import { PopupToast } from "./toast";
import logo from "./logo.png";
import { usePathname, useRouter } from "next/navigation";
import { ThemeToggle } from "./theme-toggle";
import { useAuth } from "./auth";
import { useRole } from "./rbac";
import { AccountModal } from "./account-modal";

// Visibility contract. ONE predicate decides it — `canViewPage(n.action)`
// from components/rbac.tsx — and BOTH the link list and the forbidden-page
// redirect below call that same predicate on the same `action` field, so the
// nav can never show a page the redirect would bounce or hide one it would
// let through.
//
// This used to be ten hand-written `roles: [...]` arrays on the entries
// below, two of them written out as the identical four-role array
// ["SuperAdmin","TenantAdmin","Analyst","Operator"] (and a third copy of that
// array inside app/posture/page.tsx). A per-link role array is the shape that
// cannot answer the question it stands in for — "which backend read gate is
// this page's data behind" — so those arrays were a hand-maintained mirror of
// the backend's per-route gates, and nothing compared the two: a PERM_MAP
// change moved the Users entry and left the other ten where they were. Every
// gate now lives in PERM_MAP (`view_lifecycle`, `view_audit`,
// `view_policies`, `view_integrations`, `view_settings`, `create_user`), each
// row naming the route it stands for.
//
// The per-role outcome is UNCHANGED by that move, and shell-nav-gates.test.tsx
// pins the exact visible set for all six roles so "unchanged" is evidence:
//
//   role         sees everything except
//   SuperAdmin   —
//   TenantAdmin  Users
//   Analyst      Users
//   Operator     Users
//   Auditor      Status, Users, Lifecycle, Policies, Integrations, Settings
//   Viewer       Status, Audit, Lifecycle, Policies, Integrations, Settings, Users
//
// Of the six rows above, only two are backend read gates: Users (main.ts
// mounts it `requireRole('SuperAdmin')`) and Lifecycle (every lifecycle-DATA
// GET is `requireRole(...Analyst)`; the MSU kb-fetch polls are narrower, see
// rbac.tsx). Audit is narrowed by the Audit PAGE itself, which redirects a
// role without `view_audit` — so the nav agreeing with it is two views of one
// table row, not a second rule. Policies, Integrations and Settings are a
// stated CONSOLE POLICY: the server serves all three to any authenticated role
// and the console still withholds them from a read-only one, because each is a
// configuration console whose every control is a write. PERM_MAP says that in
// those rows, in a place a reader can compare against the route, rather than
// in a comment above a role array nobody could check.
export type NavItem = {
  href: string;
  label: string;
  icon: string;
  count: null;
  /**
   * The PERM_MAP action gating this page, or `null` for "the backend gates
   * this page's reads to any authenticated role".
   *
   * REQUIRED, not optional: an absent gate used to mean "everyone", which is
   * how ten entries ended up encoding the same fact two different ways.
   * Spelling `null` out on every ungated page means a new nav entry has to
   * STATE which of the two it is, and an `action` that is not in PERM_MAP
   * fails closed at runtime rather than quietly widening.
   */
  action: string | null;
};
export const NAV: NavItem[] = [
  { href: "/", label: "Dashboard", icon: "M3 12l2-2m0 0l7-7 7 7M5 10v10a1 1 0 001 1h3m10-11l2 2m-2-2v10a1 1 0 01-1 1h-3m-6 0h6", count: null, action: null },
  { href: "/findings", label: "Findings", icon: "M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z", count: null, action: null },
  { href: "/remediations", label: "Remediations", icon: "M9 12l2 2 4-4m6 2a9 9 0 11-18 0 18 18 0 0118 0z", count: null, action: null },
  { href: "/posture", label: "Posture", icon: "M9 12l2 2 4-4M7.835 4.697a3.42 3.42 0 001.946-.806 3.42 3.42 0 014.438 0 3.42 3.42 0 001.946.806 3.42 3.42 0 013.138 3.138 3.42 3.42 0 00.806 1.946 3.42 3.42 0 010 4.438 3.42 3.42 0 00-.806 1.946 3.42 3.42 0 01-3.138 3.138 3.42 3.42 0 00-1.946.806 3.42 3.42 0 01-4.438 0 3.42 3.42 0 00-1.946-.806 3.42 3.42 0 01-3.138-3.138 3.42 3.42 0 00-.806-1.946 3.42 3.42 0 010-4.438 3.42 3.42 0 00.806-1.946 3.42 3.42 0 013.138-3.138z", count: null, action: null },
  { href: "/devices", label: "Devices", icon: "M9 3v2m6-2v2M9 19v2m6-2v2M5 9H3m2 6H3m18-6h-2m-2 6h2M7 19h10a2 2 0 002-2V7a2 2 0 00-2-2H7a2 2 0 00-2 2v10a2 2 0 002 2zM9 9h6v6H9z", count: null, action: null },
  { href: "/scans", label: "Scans", icon: "M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z", count: null, action: null },
  { href: "/status", label: "Status", icon: "M3 12h4l3-8 4 16 3-8h4", count: null, action: "view_status" },
  { href: "/eol", label: "Lifecycle", icon: "M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z", count: null, action: "view_lifecycle" },
  { href: "/policies", label: "Policies", icon: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z", count: null, action: "view_policies" },
  { href: "/users", label: "Users", icon: "M12 4.354a4 4 0 110 5.292M15 21H3v-1a6 6 0 0112 0v1zm0 0h6v-1a6 6 0 00-9-5.197M13 7a4 4 0 11-8 0 4 4 0 018 0z", count: null, action: "create_user" },
  { href: "/audit", label: "Audit", icon: "M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2m-6 9l2 2 4-4", count: null, action: "view_audit" },
  { href: "/reports", label: "Reports", icon: "M9 17v-2m3 2v-4m3 4v-6m2 10H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z", count: null, action: null },
  { href: "/integrations", label: "Integrations", icon: "M13 10V3L4 14h7v7l9-11h-7z", count: null, action: "view_integrations" },
  { href: "/settings", label: "Settings", icon: "M10.325 4.317c.426-1.756 2.924-1.756 3.35 0a1.724 1.724 0 002.573 1.066c1.543-.94 3.31.826 2.37 2.37a1.724 1.724 0 001.065 2.572c1.756.426 1.756 2.924 0 3.35a1.724 1.724 0 00-1.066 2.573c.94 1.543-.826 3.31-2.37 2.37a1.724 1.724 0 00-2.572 1.065c-.426 1.756-2.924 1.756-3.35 0a1.724 1.724 0 00-2.573-1.066c-1.543.94-3.31-.826-2.37-2.37a1.724 1.724 0 00-1.065-2.572c-1.756-.426-1.756-2.924 0-3.35a1.724 1.724 0 001.065-2.573c-.94-1.543.826-3.31 2.37-2.37.996.608 2.296.07 2.572-1.065z", count: null, action: "view_settings" },
];

/**
 * Auth-driven topbar user chip. Rendered with `mounted` gating so SSR HTML
 * (empty chip) always matches the first client render — no hydration mismatch.
 */
function UserChip({ signingOut }: { signingOut: boolean }) {
  const { user, loaded } = useAuth();
  const router = useRouter();
  const [mounted, setMounted] = useState(false);
  const [accountOpen, setAccountOpen] = useState(false);
  useEffect(() => setMounted(true), []);

  if (!mounted) {
    // Must match server HTML exactly: same fixed-width empty box
    return <div className="min-w-[160px] flex justify-end"><div className="w-7 h-7" /></div>;
  }
  return (
    <div className="min-w-[160px] flex justify-end">
      {user ? (
        <div className="flex items-center gap-3">
          {/* The chip was static: the API has MFA setup/enable/disable and the
              login form already prompts for a code, but there was no way to
              ENROLL from the console. This is that entry point. */}
          <button
            type="button"
            onClick={() => setAccountOpen(true)}
            title="Account security — MFA"
            className="flex items-center gap-3 rounded-full px-2 py-1 text-left hover:bg-[var(--bg-surface-hover)] focus:outline-none focus-visible:ring-2 focus-visible:ring-accent"
          >
            <span className="text-right hidden sm:block">
              <Typography type="body-xs" weight="medium" className="text-text-primary">{user.email}</Typography>{" "}
              <Typography type="code" className="text-accent text-2xs">{user.role}</Typography>
            </span>
            <span className="w-7 h-7 rounded-full bg-accent/20 border border-accent/40 flex items-center justify-center">
              <span className="text-xs font-bold text-accent">{user.email[0].toUpperCase()}</span>
            </span>
            <span className="sr-only">account security</span>
          </button>
          <AccountModal open={accountOpen} onClose={() => setAccountOpen(false)} />
        </div>
      ) : signingOut ? (
        <div className="w-7 h-7" aria-hidden />
      ) : loaded ? (
        <HeroButton size="sm" onPress={() => router.push("/login")}>Sign in</HeroButton>
      ) : (
        <div className="flex items-center gap-3" aria-hidden>
          <div className="hidden sm:block space-y-1">
            <Skeleton className="h-3 w-24" />
            <Skeleton className="h-2 w-12 ml-auto" />
          </div>
          <Skeleton className="h-7 w-7 rounded-full" />
        </div>
      )}
    </div>
  );
}

export function Shell({ children, active }: { children: React.ReactNode; active: string }) {
  const { user, loaded, logout } = useAuth();
  const { canPage } = useRole();
  const router = useRouter();
  const pathname = usePathname();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  // Single-toggle breakpoint source (fix #18): the header toggle opens the
  // drawer on mobile (<lg) and collapses the rail on desktop. Tracked via
  // matchMedia so the label/expanded-state follow resizes, not just presses.
  const [isMobile, setIsMobile] = useState(false);
  useEffect(() => {
    const mq = window.matchMedia("(max-width: 1023px)");
    const upd = () => setIsMobile(mq.matches);
    upd();
    mq.addEventListener("change", upd);
    return () => mq.removeEventListener("change", upd);
  }, []);
  // Desktop collapse lives on <html data-sb="collapsed"> (+ pre-paint in
  // layout.tsx), NOT in React state — each page remounts <Shell>, so state
  // here would reset on every tab click (expand-then-collapse flicker).
  const [collapsed, setCollapsed] = useState(false);
  useEffect(() => { setCollapsed(document.documentElement.getAttribute("data-sb") === "collapsed"); }, []);
  function toggleCollapsed() {
    const el = document.documentElement;
    const next = el.getAttribute("data-sb") === "collapsed" ? false : true;
    if (next) el.setAttribute("data-sb", "collapsed");
    else el.removeAttribute("data-sb");
    try { localStorage.setItem("vmr-sidebar-collapsed", next ? "1" : "0"); } catch {}
    setCollapsed(next);
  }
  // While logging out the auth context clears before the navigation lands,
  // which would re-render the "Sign in" pill here for a split second —
  // a bright rectangle flash in the topbar. Suppress it for this window.
  const [signingOut, setSigningOut] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  function handleLogout() {
    setSigningOut(true);
    logout();
    router.push("/login");
    router.refresh();
  }

  // Same gate the old nav list used, as booleans (for the redirect below).
  const activeItem = NAV.find(n => n.href === active);
  const activeAllowed = !activeItem || canPage(activeItem.action);

  // HeroUI nav: the SAME canViewPage gate the redirect above reads, evaluated
  // here (ListBox children must be Items — a gate component can't wrap them).
  // Settings lives pinned at the sidebar bottom; everything else scrolls.
  const visibleNav = NAV.filter(n => n.href !== "/settings" && canPage(n.action));
  const settingsNav = NAV.filter(n => n.href === "/settings" && canPage(n.action));

  function goNav(href: string) {
    setSidebarOpen(false);
    if (href !== pathname) router.push(href);
  }

  // Client-side guard: if middleware missed (e.g. dev or direct localStorage clear), push to login.
  // Role-aware redirect: an authenticated role landing on a forbidden page is
  // sent to / with a flash message instead of being stuck (e.g. Auditor on /users).
  useEffect(() => {
    if (!loaded) return;
    if (!user) {
      const next = encodeURIComponent(window.location.pathname + window.location.search);
      router.replace(`/login?next=${next}`);
      return;
    }
    if (activeItem && !activeAllowed) {
      try {
        sessionStorage.setItem("vmr_notice", `Access denied for ${activeItem.href} (${user.role}) — redirected to Dashboard.`);
      } catch { /* storage unavailable: redirect anyway */ }
      router.replace("/");
    }
  }, [loaded, user, activeItem, activeAllowed, router]);

  // Flash message set by the redirect above (or a login ?denied= handoff).
  useEffect(() => {
    let msg: string | null = null;
    try { msg = sessionStorage.getItem("vmr_notice"); sessionStorage.removeItem("vmr_notice"); } catch { msg = null; }
    if (msg) setNotice(msg);
  }, [pathname]);

  return (
    <div className="flex h-screen overflow-hidden">
      {/* Sidebar — width/labels driven by html[data-sb] (see globals.css);
          class names stay constant so tab navigation can't flicker it. */}
      <aside id="vmr-sidebar" className={`fixed inset-y-0 left-0 z-30 flex flex-col bg-sidebar transition-transform lg:translate-x-0 lg:static ${sidebarOpen ? "translate-x-0" : "-translate-x-full"}`}>
        {/* Logo */}
        <div className="brand-row h-14 flex items-center gap-2.5 px-4 shrink-0">
          <Image src={logo} alt="VMR" width={28} height={25} className="rounded-md shrink-0" priority />
          <span className="sidebar-brand-text display font-bold text-[15px] text-[var(--text-sidebar-active)] tracking-tight">VMR</span>
          <span className="sidebar-brand-text mono text-2xs mt-0.5 text-[var(--text-sidebar)]">v0.1</span>
        </div>

        {/* Nav — HeroUI ListBox (single-select mirrors the active route;
            onAction navigates via the Next router, so navigation stays
            client-side). Visibility is canViewPage(n.action) — the shared
            PERM_MAP gate, the same one the forbidden-page redirect above
            reads, so the link list and the redirect cannot disagree. */}
        <nav className="flex-1 px-2 py-3 overflow-y-auto relative">
          <ListBox
            aria-label="Primary navigation"
            selectionMode="none"
            onAction={(key) => goNav(String(key))}
            className="flex flex-col gap-0.5 w-full"
          >
            {visibleNav.map(item => {
              const isActive = activeItem?.href === item.href;
              return (
              <ListBox.Item
                key={item.href}
                id={item.href}
                textValue={item.label}
                data-slot="nav-item"
                // aria-current (not class-only): screen readers announce the
                // active route even though selectionMode is none (fix #16).
                aria-current={isActive ? "page" : undefined}
                className={`vmr-nav-row rounded-md py-[7px] text-[13px] ${isActive ? "nav-active text-[var(--text-sidebar-active)]" : "text-[var(--text-sidebar)]"}`}
              >
                <span className="nav-item-inner flex items-center gap-2.5" title={collapsed ? item.label : undefined}>
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" className="shrink-0"><path strokeLinecap="round" strokeLinejoin="round" d={item.icon}/></svg>
                  <Label className="nav-label text-[13px] text-current">{item.label}</Label>
                </span>
              </ListBox.Item>
              );
            })}
          </ListBox>
        </nav>

        {/* Bottom: Settings, Log out */}
        <div className="px-2 pb-2 shrink-0 flex flex-col gap-0.5">
          {settingsNav.length > 0 && (
            <ListBox
              aria-label="Bottom navigation"
              selectionMode="none"
              onAction={(key) => goNav(String(key))}
              className="flex flex-col gap-0.5 w-full"
            >
              {settingsNav.map(item => {
                const isActive = activeItem?.href === item.href;
                return (
                <ListBox.Item
                  key={item.href}
                  id={item.href}
                  textValue={item.label}
                  data-slot="nav-item"
                  // Same aria-current contract as the primary nav (fix #16).
                  aria-current={isActive ? "page" : undefined}
                  className={`vmr-nav-row rounded-md py-[7px] text-[13px] ${isActive ? "nav-active text-[var(--text-sidebar-active)]" : "text-[var(--text-sidebar)]"}`}
                >
                  <span className="nav-item-inner flex items-center gap-2.5" title={collapsed ? item.label : undefined}>
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" className="shrink-0"><path strokeLinecap="round" strokeLinejoin="round" d={item.icon}/></svg>
                    <Label className="nav-label text-[13px] text-current">{item.label}</Label>
                  </span>
                </ListBox.Item>
                );
              })}
            </ListBox>
          )}
          {user && (
            <div className="p-1 w-full">
              <HeroButton
                id="logout-row"
                variant="ghost"
                size="sm"
                fullWidth
                onPress={handleLogout}
                aria-label="Log out"
                className="vmr-nav-row rounded-md py-[7px] text-[13px] w-full justify-start font-normal text-[var(--text-sidebar)]"
              >
                <span className="nav-item-inner flex items-center gap-2.5">
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" className="shrink-0"><path strokeLinecap="round" strokeLinejoin="round" d="M15 12H3m0 0l4-4m-4 4l4 4m10 5h3a2 2 0 002-2V7a2 2 0 00-2-2h-3"/></svg>
                  <span className="nav-label">Log out</span>
                </span>
              </HeroButton>
            </div>
          )}
        </div>
      </aside>

      {/* Overlay for mobile */}
      {sidebarOpen && <div className="fixed inset-0 z-20 bg-black/50 lg:hidden" onClick={() => setSidebarOpen(false)} />}

      {/* Main */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* TopBar */}
        <header className="h-14 shrink-0 bg-surface flex items-center gap-3 px-4 lg:px-6 z-10">
          {/* Sidebar toggle — ONE control (fix #18, was two competing
              buttons: a desktop collapse + a redundant lg:hidden "Menu").
              Mobile (<lg): opens/closes the drawer. Desktop: collapses the
              rail. Label is breakpoint-aware; aria-expanded has a single
              target (drawer-open on mobile, rail-expanded on desktop).
              suppressHydrationWarning: isMobile resolves post-mount (native
              span wrapper — HeroUI Button props reject the flag). */}
          <span suppressHydrationWarning className="inline-flex">
          <HeroButton
            isIconOnly
            variant="ghost"
            size="sm"
            onPress={() => { if (isMobile) setSidebarOpen(!sidebarOpen); else toggleCollapsed(); }}
            aria-label={isMobile ? (sidebarOpen ? "Close sidebar" : "Open sidebar") : (collapsed ? "Expand sidebar" : "Collapse sidebar")}
            aria-expanded={isMobile ? sidebarOpen : !collapsed}
            className="text-text-secondary hover:text-text-primary"
          >
            <PanelLeftClose size={18} className="icon-when-expanded" />
            <PanelLeftOpen size={18} className="icon-when-collapsed" />
          </HeroButton>
          </span>
          <div className="flex-1" />
          <ThemeToggle />
          <UserChip signingOut={signingOut} />
        </header>

        {/* Content */}
        <main className="flex-1 overflow-y-auto bg-bg-app">
          {children}
        </main>
      </div>
      <PopupToast message={notice} status="warning" ttlMs={12000} onClose={() => setNotice(null)} />
    </div>
  );
}

/* Page header for sub-pages */
export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: string; actions?: React.ReactNode }) {
  return (
    <div className="px-6 pt-4 pb-2 flex items-center justify-between gap-4 flex-wrap shrink-0 bg-surface">
      <div>
        <Typography type="h4" weight="bold" className="text-text-primary">{title}</Typography>
        {subtitle && <Typography type="body-xs" color="muted" className="mt-0.5">{subtitle}</Typography>}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </div>
  );
}

/* Content wrapper with consistent padding */
export function Content({ children, className = "" }: { children: React.ReactNode; className?: string }) {
  return <div className={`p-4 lg:p-6 space-y-5 ${className}`}>{children}</div>;
}
