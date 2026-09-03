"use client";
import { useEffect } from "react";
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
        <h2 className="font-semibold text-text-primary">{crossRealm ? "Ignored a stray browser event" : "Something went wrong"}</h2>
        {crossRealm ? (
          <p className="text-xs text-text-secondary">
            Firefox reported a cross-document event (dev overlay / native picker / extension). Nothing broke —
            recovering automatically. If the page stays stuck, click Continue.
          </p>
        ) : (
          <>
            <p className="text-xs text-text-secondary mono break-words">{error?.message || "Unknown error"}</p>
            {error?.digest && <p className="text-2xs text-text-muted mono">digest: {error.digest}</p>}
          </>
        )}
        <div className="flex gap-2">
          <Button variant="primary" onClick={reset}>{crossRealm ? "Continue" : "Retry"}</Button>
        </div>
      </div>
    </div>
  );
}
