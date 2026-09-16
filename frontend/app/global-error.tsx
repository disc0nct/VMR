"use client";
import { Button, Typography } from "@heroui/react";

/**
 * Last-resort boundary for the root layout itself. Same Firefox cross-realm
 * recognition as app/error.tsx; must render its own <html>/<body>.
 * Uses HeroUI Button (v3 needs no provider) so even the fatal screen stays
 * on the design system; inline styles only for the page scaffold.
 */
export default function GlobalError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  const crossRealm = /Permission denied to access property/i.test(String(error?.message || ""));
  return (
    <html>
      <body style={{ background: "#0b0f14", color: "#e6edf3", fontFamily: "ui-monospace, monospace", display: "flex", alignItems: "center", justifyContent: "center", minHeight: "100vh", margin: 0 }}>
        <div style={{ maxWidth: 420, border: "1px solid #2a313c", borderRadius: 10, padding: 20 }}>
          <Typography type="h5" weight="semibold" style={{ margin: "0 0 8px" }}>{crossRealm ? "Stray browser event ignored" : "Fatal UI error"}</Typography>
          <Typography type="body-xs" style={{ opacity: 0.75, margin: "0 0 14px" }}>
            {crossRealm ? "Firefox cross-document event (dev overlay / picker / extension). Click Continue to recover." : String(error?.message || "Unknown error")}
          </Typography>
          <Button onPress={reset}>
            {crossRealm ? "Continue" : "Reload"}
          </Button>
        </div>
      </body>
    </html>
  );
}
