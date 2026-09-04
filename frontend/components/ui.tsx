"use client";
import { useState } from "react";

/* ── Button ── */
type BtnVariant = "primary" | "secondary" | "danger" | "ghost";
export function Button({ variant = "secondary", loading, children, className = "", ...props }: React.ButtonHTMLAttributes<HTMLButtonElement> & { variant?: BtnVariant; loading?: boolean }) {
  const base = "inline-flex items-center justify-center gap-1.5 rounded-md text-xs font-medium px-3 py-1.5 disabled:opacity-50 disabled:cursor-not-allowed focus-visible:ring-2 focus-visible:ring-accent";
  const variants: Record<BtnVariant, string> = {
    primary: "bg-accent text-white font-semibold hover:bg-[var(--accent-hover)] shadow-sm",
    secondary: "border border-[var(--border-default)] bg-surface font-medium text-text-primary hover:bg-surface-hover",
    danger: "bg-danger text-white hover:bg-[var(--danger-hover)]",
    ghost: "border border-[var(--border-default)] font-medium text-text-secondary hover:text-text-primary hover:bg-surface-hover",
  };
  return <button className={`${base} ${variants[variant]} ${className}`} disabled={loading || props.disabled} {...props}>
    {loading && <svg className="animate-spin h-3 w-3" viewBox="0 0 24 24" fill="none"><circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"/><path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"/></svg>}
    {children}
  </button>;
}

/* ── Badge ── */
export function Badge({ variant, children }: { variant: "success" | "warning" | "danger" | "info" | "neutral"; children: React.ReactNode }) {
  const styles = {
    success: "bg-accent/10 text-accent border-accent/30",
    warning: "bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/30",
    danger: "bg-danger/10 text-danger border-danger/30",
    info: "bg-info/10 text-info border-info/30",
    neutral: "bg-[var(--bg-code)] text-text-muted border-[var(--border-default)]",
  };
  return <span className={`inline-flex items-center px-1.5 py-0.5 rounded text-2xs font-mono font-medium border ${styles[variant]}`}>{children}</span>;
}

/* ── Card ── */
export function Card({ title, subtitle, actions, children, className = "", padding = "p-4" }: {
  title?: string; subtitle?: string; actions?: React.ReactNode; children: React.ReactNode; className?: string; padding?: string;
}) {
  return (
    <div className={`bg-surface border border-[var(--border-default)] rounded-lg shadow-sm ${className}`}>
      {(title || actions) && (
        <div className="flex items-center justify-between gap-3 px-4 py-3 border-b border-[var(--border-default)]">
          <div><div className="text-xs font-semibold text-text-primary uppercase tracking-wide">{title}</div>
          {subtitle && <div className="text-2xs text-text-muted mt-0.5">{subtitle}</div>}</div>
          {actions && <div className="flex items-center gap-2">{actions}</div>}
        </div>
      )}
      <div className={padding}>{children}</div>
    </div>
  );
}

/* ── Stat ── */
export function Stat({ label, value, sub, accent = "default", meter, valueColor }: {
  label: string; value: string | number; sub?: string;
  accent?: "default" | "accent" | "danger" | "warning";
  meter?: React.ReactNode; valueColor?: string;
}) {
  const color = accent === "danger" ? "text-danger" : accent === "accent" ? "text-accent" : accent === "warning" ? "text-amber-600 dark:text-amber-400" : "text-text-primary";
  return (
    <div className="bg-surface border border-[var(--border-default)] rounded-lg p-4 flex flex-col">
      <div className="text-2xs font-mono uppercase tracking-[0.08em] text-text-muted">{label}</div>
      <div className="display text-2xl font-bold mt-1" style={valueColor ? { color: valueColor } : undefined}>
        {!valueColor && <span className={color}>{value}</span>}
        {valueColor && <span>{value}</span>}
      </div>
      {sub && <div className="text-2xs text-text-muted mt-0.5">{sub}</div>}
      {meter && <div className="mt-auto pt-2">{meter}</div>}
    </div>
  );
}

/* ── Risk color: green → yellow → orange → red across 0–100 ── */
export function riskColor(value: number): string {
  const v = Math.max(0, Math.min(100, Number(value) || 0));
  const hue = 120 * Math.pow(1 - v / 100, 1.7);
  return `hsl(${Math.round(hue)}, 75%, 45%)`;
}

/* ── Meter: single fill bar (progress with dynamic color) ── */
export function Meter({ pct, color, trackColor, label }: {
  pct: number; color: string; trackColor?: string; label?: string;
}) {
  const p = Math.max(0, Math.min(100, Number(pct) || 0));
  return (
    <div className="h-1.5 rounded-full overflow-hidden" style={{ backgroundColor: trackColor || "var(--bg-code)" }}
      role="progressbar" aria-valuenow={Math.round(p)} aria-valuemin={0} aria-valuemax={100} aria-label={label}>
      <div className="h-full rounded-full transition-[width,background-color] duration-500" style={{ width: `${p}%`, backgroundColor: color }} />
    </div>
  );
}

/* ── Segments: stacked proportional bar (shares of a whole) ── */
export function Segments({ parts, label }: {
  parts: { value: number; color: string; name: string }[]; label?: string;
}) {
  const total = parts.reduce((n, p) => n + Math.max(0, p.value), 0);
  return (
    <div className="flex h-1.5 rounded-full overflow-hidden bg-[var(--bg-code)]" role="img" aria-label={label}>
      {total <= 0 ? null : parts.filter(p => p.value > 0).map((p, i) => (
        <div key={`${p.name}-${i}`} title={`${p.name}: ${p.value}`} className="h-full transition-[width] duration-500"
          style={{ width: `${(Math.max(0, p.value) / total) * 100}%`, backgroundColor: p.color }} />
      ))}
    </div>
  );
}

/* ── Empty State ── */
export function EmptyState({ icon, title, description, action }: { icon?: string; title: string; description: string; action?: React.ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center py-12 px-4 text-center">
      <div className="w-12 h-12 rounded-full bg-[var(--bg-code)] border border-[var(--border-default)] flex items-center justify-center mb-4">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="var(--text-muted)" strokeWidth="1.5">{icon && <path strokeLinecap="round" strokeLinejoin="round" d={icon}/>}</svg>
      </div>
      <div className="text-sm font-medium text-text-primary">{title}</div>
      <div className="text-xs text-text-secondary mt-1 max-w-sm">{description}</div>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

/* ── Skeleton ── */
export function Skeleton({ className = "h-4 w-full" }: { className?: string }) {
  return <div className={`animate-pulse rounded bg-[var(--border-default)] ${className}`} />;
}

/* ── Copy Button ── */
export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [state, setState] = useState<"idle" | "ok" | "fail">("idle");
  async function copy() {
    // Modern async clipboard first, execCommand textarea fallback (non-secure contexts / denied permission).
    try {
      await navigator.clipboard.writeText(text);
      setState("ok");
    } catch {
      try {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.setAttribute("readonly", "");
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand("copy");
        ta.remove();
        if (!ok) throw new Error("execCommand returned false");
        setState("ok");
      } catch {
        setState("fail");
      }
    }
    setTimeout(() => setState("idle"), 1500);
  }
  return (
    <button onClick={copy}
      className="text-xs text-accent hover:underline">
      {state === "ok" ? "Copied ✓" : state === "fail" ? "Copy failed" : label}
    </button>
  );
}

/* ── Section Label ── */
export function SectionLabel({ children }: { children: React.ReactNode }) {
  return <div className="text-2xs font-mono uppercase tracking-[0.08em] text-text-muted mb-2">{children}</div>;
}
