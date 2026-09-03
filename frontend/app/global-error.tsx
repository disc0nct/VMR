"use client";

/**
 * Last-resort boundary for the root layout itself. Same Firefox cross-realm
 * recognition as app/error.tsx; must render its own <html>/<body>.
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
          <h2 style={{ fontSize: 15, margin: "0 0 8px" }}>{crossRealm ? "Stray browser event ignored" : "Fatal UI error"}</h2>
          <p style={{ fontSize: 12, opacity: 0.75, margin: "0 0 14px" }}>
            {crossRealm ? "Firefox cross-document event (dev overlay / picker / extension). Click Continue to recover." : String(error?.message || "Unknown error")}
          </p>
          <button onClick={reset} style={{ background: "#2f81f7", color: "#fff", border: 0, borderRadius: 6, padding: "8px 14px", fontSize: 13, cursor: "pointer" }}>
            {crossRealm ? "Continue" : "Reload"}
          </button>
        </div>
      </body>
    </html>
  );
}
