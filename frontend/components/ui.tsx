"use client";
import { useState } from "react";
import { Check, Copy, RefreshCw, RotateCcw, X } from "lucide-react";
import {
  Alert as HeroAlert,
  Button as HeroButton,
  Card as HeroCard,
  Chip,
  Meter as HeroMeter,
  Skeleton as HeroSkeleton,
  Spinner,
  Typography,
  type ButtonProps,
} from "@heroui/react";

/* VMR UI primitives — now backed by HeroUI v3.
   The export signatures match the pre-HeroUI API one-for-one so pages and
   tests keep compiling; underneath, every primitive renders genuine HeroUI
   components themed by the brand-mapped tokens in app/globals.css. */

/* ── Button ── HeroUI Button (RAC). Legacy `loading` maps to isPending +
   Spinner; native `disabled`/`type`/`onClick` pass through to the underlying
   button. NOTE: `title` is not a HeroUI prop — wrap in <span title> instead. */
type BtnVariant = "primary" | "secondary" | "danger" | "ghost";
const BTN_VARIANT_MAP: Record<BtnVariant, NonNullable<ButtonProps["variant"]>> = {
  primary: "primary",
  secondary: "outline",
  danger: "danger",
  ghost: "ghost",
};
export function Button({ variant = "secondary", loading, disabled, title, className = "", children, ...props }:
  Omit<ButtonProps, "variant" | "isDisabled" | "isPending"> & { variant?: BtnVariant; loading?: boolean; className?: string; disabled?: boolean; title?: string }) {
  // Legacy native `title` support: HeroUI's RAC button has no title prop, so
  // when one is provided we take over the underlying element via the
  // documented render prop (which renders a <button> by design — this is
  // HeroUI's own API, not a stock-component fallback).
  const render = title !== undefined
    ? (props: Parameters<NonNullable<ButtonProps["render"]>>[0]) => <button {...props} title={title} />
    : undefined;
  // Icon-only buttons (row actions) have a fixed square box: rendering the
  // spinner BESIDE the icon overflows and off-centers the animation. Show the
  // spinner alone there — the button's own flex centering keeps it centered.
  const iconOnly = (props as { isIconOnly?: boolean }).isIconOnly === true;
  return (
    <HeroButton
      variant={BTN_VARIANT_MAP[variant]}
      size="sm"
      isDisabled={disabled || loading || undefined}
      isPending={loading || undefined}
      className={className}
      render={render}
      {...props}
    >
      {loading ? (
        <>
          {!iconOnly && (children as React.ReactNode)}
          <Spinner size="sm" color="current" />
        </>
      ) : (children as React.ReactNode)}
    </HeroButton>
  );
}

/* ── RefreshButton ── the RefreshCw arrow itself spins inside the button
   while loading (no generic spinner) — the refresh affordance stays the
   same icon the user already knows.
   Press API: use onPress (HeroUI RAC semantics — pointer + keyboard).
   @deprecated onClick passthrough: kept only for unmigrated call sites;
   new call sites must use onPress. No behavior change. */
export function RefreshButton({ loading, onPress, onClick, label = "Refresh", className = "" }: {
  loading?: boolean; onPress?: () => void; onClick?: () => void; label?: string; className?: string;
}) {
  return (
    <HeroButton
      variant="secondary"
      size="sm"
      isPending={loading || undefined}
      isDisabled={loading || undefined}
      onPress={onPress}
      onClick={onClick}
      className={className}
      aria-label={loading ? "Refreshing" : label}
    >
      <RefreshCw size={14} className={`shrink-0 ${loading ? "vmr-spin" : ""}`} />
      {label}
    </HeroButton>
  );
}

/* ── Badge ── HeroUI Chip, soft variant. info→accent (brand blue). */
export function Badge({ variant, children }: { variant: "success" | "warning" | "danger" | "info" | "neutral"; children: React.ReactNode }) {
  const color = variant === "success" ? "success" : variant === "warning" ? "warning" : variant === "danger" ? "danger" : variant === "info" ? "accent" : "default";
  return <Chip color={color} variant="soft" size="sm" className="font-mono text-2xs">{children}</Chip>;
}

/* ── Card ── HeroUI Card (transparent variant; surfaces come from VMR tokens). */
export function Card({ title, subtitle, actions, children, className = "", padding = "p-4" }: {
  title?: string; subtitle?: string; actions?: React.ReactNode; children: React.ReactNode; className?: string; padding?: string;
}) {
  return (
    <HeroCard variant="transparent" className={`bg-surface border border-[var(--border-default)] shadow-sm ${className}`}>
      {(title || actions) && (
        <HeroCard.Header className="flex flex-row flex-wrap items-center justify-between gap-3 px-4 pt-3 pb-2">
          <div>
            {title && <HeroCard.Title className="text-xs font-semibold text-text-primary uppercase tracking-wide">{title}</HeroCard.Title>}
            {subtitle && <HeroCard.Description className="text-xs text-text-muted mt-0.5">{subtitle}</HeroCard.Description>}
          </div>
          {actions && <div className="flex items-center gap-2">{actions}</div>}
        </HeroCard.Header>
      )}
      <HeroCard.Content className={padding}>{children}</HeroCard.Content>
    </HeroCard>
  );
}

/* ── Stat ── KPI tile on a HeroUI Card. */
export function Stat({ label, value, sub, accent = "default", meter, valueColor }: {
  label: string; value: string | number; sub?: string;
  accent?: "default" | "accent" | "danger" | "warning";
  meter?: React.ReactNode; valueColor?: string;
}) {
  const color = accent === "danger" ? "text-danger" : accent === "accent" ? "text-accent" : accent === "warning" ? "text-amber-600 dark:text-amber-400" : "text-text-primary";
  return (
    <HeroCard variant="transparent" className="bg-surface border border-[var(--border-default)] p-4 flex flex-col">
      <div className="text-2xs font-mono uppercase tracking-[0.08em] text-text-muted">{label}</div>
      <div className="display text-2xl font-bold mt-1" style={valueColor ? { color: valueColor } : undefined}>
        {!valueColor && <span className={color}>{value}</span>}
        {valueColor && <span>{value}</span>}
      </div>
      {sub && <div className="text-2xs text-text-muted mt-0.5">{sub}</div>}
      {meter && <div className="mt-auto pt-2">{meter}</div>}
    </HeroCard>
  );
}

/* ── Risk color: green → yellow → orange → red across 0–100 ── */
export function riskColor(value: number): string {
  const v = Math.max(0, Math.min(100, Number(value) || 0));
  const hue = 120 * Math.pow(1 - v / 100, 1.7);
  return `hsl(${Math.round(hue)}, 75%, 45%)`;
}

/* ── Meter: HeroUI Meter (keeps the dynamic risk color via Fill style) ── */
export function Meter({ pct, color, trackColor, label }: {
  pct: number; color: string; trackColor?: string; label?: string;
}) {
  const p = Math.max(0, Math.min(100, Number(pct) || 0));
  return (
    <HeroMeter aria-label={label ?? "Progress"} value={p} minValue={0} maxValue={100}>
      <HeroMeter.Track style={trackColor ? { backgroundColor: trackColor } : undefined}>
        <HeroMeter.Fill style={{ backgroundColor: color }} />
      </HeroMeter.Track>
    </HeroMeter>
  );
}

/* ── Segments: stacked proportional bar (shares of a whole) ── */
export function Segments({ parts, label }: {
  parts: { value: number; color: string; name: string }[]; label?: string;
}) {
  const total = parts.reduce((n, p) => n + Math.max(0, p.value), 0);
  const text = parts.filter((p) => p.value > 0).map((p) => `${p.name}: ${p.value}`).join(", ");
  return (
    <div className="flex h-1.5 rounded-full overflow-hidden bg-[var(--bg-code)]" role="img" aria-label={label ? `${label} — ${text}` : text}>
      {total <= 0 ? null : parts.filter(p => p.value > 0).map((p, i) => (
        <div key={`${p.name}-${i}`} title={`${p.name}: ${p.value}`} className="h-full transition-[width] duration-500"
          style={{ width: `${(Math.max(0, p.value) / total) * 100}%`, backgroundColor: p.color }} />
      ))}
    </div>
  );
}

/* ── Error State ── the ONE shared error card (HeroUI Alert + retry Button).
    Pages must import this instead of copying the markup: HeroUI v3 compound
    components, no Provider; retry uses onPress (RAC pointer + keyboard). */
export function ErrorState({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <HeroAlert status="danger" className="flex-col items-center gap-2 py-5 text-center">
      <HeroAlert.Indicator />
      <HeroAlert.Content className="flex flex-col items-center text-center">
        <HeroAlert.Description className="mono text-xs">{message}</HeroAlert.Description>
        <div className="pt-2"><HeroButton variant="secondary" size="sm" onPress={onRetry}><RotateCcw size={14} className="shrink-0" />Retry</HeroButton></div>
      </HeroAlert.Content>
    </HeroAlert>
  );
}

/* ── Empty State ── HeroUI Card + Typography */
export function EmptyState({ icon, title, description, action }: { icon?: string; title: string; description: string; action?: React.ReactNode }) {
  return (
    <HeroCard variant="transparent" className="bg-surface border border-[var(--border-default)]">
      <HeroCard.Content className="flex flex-col items-center justify-center py-12 px-4 text-center">
        <div className="w-12 h-12 rounded-full bg-[var(--bg-code)] border border-[var(--border-default)] flex items-center justify-center mb-4">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="var(--text-muted)" strokeWidth="1.5">{icon && <path strokeLinecap="round" strokeLinejoin="round" d={icon}/>}</svg>
        </div>
        <Typography type="h6" weight="medium" className="text-text-primary">{title}</Typography>
        <Typography type="body-xs" color="muted" className="mt-1 max-w-sm">{description}</Typography>
        {action && <div className="mt-4">{action}</div>}
      </HeroCard.Content>
    </HeroCard>
  );
}

/* ── Skeleton ── HeroUI Skeleton (shimmer). */
export function Skeleton({ className = "h-4 w-full" }: { className?: string }) {
  return <HeroSkeleton className={`rounded ${className}`} />;
}

/* ── Copy Button ── */
export function CopyButton({ text, label = "Copy", compact = false }: { text: string; label?: string; compact?: boolean }) {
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
    <Button
      variant="ghost"
      size="sm"
      className="h-auto px-1"
      onPress={copy}
      aria-label={compact ? (state === "ok" ? `${label}: copied` : state === "fail" ? `${label}: failed` : label) : undefined}
      title={compact ? label : undefined}
    >
      <span className="inline-flex items-center gap-1">
        {state === "ok" ? <Check size={12} className="shrink-0" /> : state === "fail" ? <X size={12} className="shrink-0" /> : <Copy size={12} className="shrink-0" />}
        {!compact && (state === "ok" ? "Copied ✓" : state === "fail" ? "Copy failed" : label)}
      </span>
    </Button>
  );
}

/* ── Section Label ── HeroUI Typography */
export function SectionLabel({ children }: { children: React.ReactNode }) {
  return <Typography type="body-xs" color="muted" className="font-mono uppercase tracking-[0.08em] mb-2">{children}</Typography>;
}
