"use client";
import { useEffect } from "react";
import { Typography } from "@heroui/react";
import { Button } from "../components/ui";

/**
 * Root error boundary. Firefox throws "Permission denied to access property
 * 'nodeType'" when React's event delegation receives an event whose target
 * lives in another document (Next dev-overlay iframe, native date pickers,
 * browser-extension UI). The app itself is fine — the click just poisoned the
 * event system — so for that class of error we offer a one-click "Continue"
 * (reset) instead of a dead error screen. Real errors still show normally.
 */
export default function AppError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  const crossRealm = /Permission denied to access property/i.test(String(error?.message || ""));
  useEffect(() => {
    // Cross-realm noise is transient — auto-recover so a stray Firefox event
    // never leaves the console stuck.
    if (crossRealm) {
      const t = setTimeout(() => reset(), 400);
      return () => clearTimeout(t);
    }
  }, [crossRealm, reset]);

  return (
    <div className="min-h-[50vh] flex items-center justify-center p-6">
      <div className="max-w-md w-full border border-[var(--border-default)] rounded-lg bg-surface p-5 space-y-3">
        <Typography type="h5" weight="semibold" className="text-text-primary">{crossRealm ? "Ignored a stray browser event" : "Something went wrong"}</Typography>
        {crossRealm ? (
          <Typography type="body-xs" className="text-text-secondary">
            Firefox reported a cross-document event (dev overlay / native picker / extension). Nothing broke —
            recovering automatically. If the page stays stuck, click Continue.
          </Typography>
        ) : (
          <>
            <Typography type="code" className="text-xs break-words">{error?.message || "Unknown error"}</Typography>
            {error?.digest && <Typography type="body-xs" color="muted" className="mono">digest: {error.digest}</Typography>}
          </>
        )}
        <div className="flex gap-2">
          <Button variant="primary" onPress={reset}>{crossRealm ? "Continue" : "Retry"}</Button>
        </div>
      </div>
    </div>
  );
}
