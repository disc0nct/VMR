"use client";
import { Suspense, useEffect, useState } from "react";
import Link from "next/link";
import Image from "next/image";
import logo from "../../components/logo.png";
import { useRouter, useSearchParams } from "next/navigation";
import { ThemeToggle } from "../../components/theme-toggle";
import { Button } from "../../components/ui";
import { Alert, Card, Form, Input, Label, TextField } from "@heroui/react";
import { notifyAuthChange, authHeaders, getToken } from "../../components/auth";
import { API as api } from "../../components/api";

/** Allow only in-app destinations: exactly one leading "/". Rejects
 * protocol-relative (//evil.com), absolute (https:...), backslash and
 * control-char tricks; falls back to "/". */
function safeNextPath(raw: string | null): string {
  if (!raw) return "/";
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(raw)) return "/"; // absolute URL / scheme
  if (!raw.startsWith("/") || raw.startsWith("//")) return "/";
  if (raw.includes("\\") || /[\r\n\t]/.test(raw)) return "/";
  return raw;
}

function LoginInner() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const nextPath = safeNextPath(searchParams.get("next") || "/");
  // No credential prefill: demo defaults must never ship in the bundle.
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [mfaRequired, setMfaRequired] = useState(false);
  const [msg, setMsg] = useState("");
  const [msgOk, setMsgOk] = useState(false);
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(false);
  // Hide "Back to console" when a session is stored: authed users clicking it
  // loop / -> proxy -> /login. It only shows for genuinely logged-out visitors.
  const [hasSession, setHasSession] = useState(false);
  // Jiggle: shakes the card on auth errors so the failure is felt, not just
  // read. Times out after the animation; no remount, no focus loss.
  const [jiggling, setJiggling] = useState(false);
  function jiggle() {
    setJiggling(false);
    // reflow so re-triggering mid-animation restarts cleanly
    requestAnimationFrame(() => setJiggling(true));
    setTimeout(() => setJiggling(false), 450);
  }

  // Never trust localStorage alone: validate a stored session against the
  // backend (GET /auth/me). Valid -> resume to nextPath. Definitive rejection
  // (!ok) -> clear storage and stay on login. Network error (backend down) ->
  // stay on login WITHOUT wiping (can't distinguish expired from unreachable)
  // and WITHOUT redirecting, so there is no flash loop either way.
  useEffect(() => {
    let cancelled = false;
    async function validate() {
      let storedUser: string | null = null;
      try { storedUser = localStorage.getItem("vmr_user"); } catch { storedUser = null; }
      if (!getToken() || !storedUser) return;
      if (!cancelled) setHasSession(true);
      setChecking(true);
      // Single API base (components/api.ts: build-time default, runtime
      // /runtime-config.js override) — never re-derived inline.
      try {
        const r = await fetch(`${api}/auth/me`, { headers: authHeaders(), credentials: "include" });
        if (cancelled) return;
        if (r.ok) { router.replace(nextPath); return; }
        try {
          localStorage.removeItem("vmr_token");
          localStorage.removeItem("vmr_user");
          document.cookie = "vmr_token=; path=/; max-age=0; SameSite=Lax";
        } catch { /* ignore */ }
        notifyAuthChange();
        setMsg("Session expired — please sign in again.");
      } catch {
        if (!cancelled) setMsg(`Cannot reach API at ${api} — is the backend running on :3001?`);
      } finally {
        if (!cancelled) setChecking(false);
      }
    }
    validate();
    return () => { cancelled = true; };
  }, [router, nextPath]);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true); setMsg("");
    try {
      const r = await fetch(`${api}/auth/login`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password, ...(mfaRequired && totpCode ? { totpCode } : {}) }),
        credentials: "include",
      });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) {
        if (j.mfaRequired) { setMfaRequired(true); setMsg("Enter the 6-digit code from your authenticator app"); return; }
        setMsg(j.error === "Invalid credentials" ? "Invalid credentials — check email and password" : `Error: ${typeof j.error === "string" ? j.error : JSON.stringify(j.error)}`);
        if (!r.status) setMsg(`Cannot reach API at ${api} — is the backend running on :3001?`);
        jiggle();
        return;
      }
      localStorage.setItem("vmr_token", j.token);
      localStorage.setItem("vmr_user", JSON.stringify(j.user));
      // No document.cookie write: the backend sets an HttpOnly vmr_token
      // cookie on login (XSS-proof session for the proxy gate); the token
      // above feeds the Authorization header only.
      notifyAuthChange();
      setMsgOk(true); setMsg(`Welcome, ${j.user.role} — taking you to the console…`);
      // Navigate at once (no dead pause), then enforce arrival: if a client-
      // router quirk ever swallows the push, fall back to a full reload so the
      // user can never be stuck staring at this form after a successful login.
      try { router.push(nextPath); } catch { window.location.assign(nextPath); }
      setTimeout(() => {
        try {
          if (window.location.pathname.startsWith("/login")) {
            console.warn("[login] router.push did not leave /login; falling back to full reload");
            window.location.assign(nextPath);
          }
        } catch { try { window.location.assign(nextPath); } catch {} }
      }, 1500);
    } catch { setMsg(`Network error — is the backend running on :3001?`); jiggle(); }
    finally { setLoading(false); }
  }

  return (
    <div className="min-h-screen bg-bg-app flex flex-col">
      <div className="flex justify-end p-4"><ThemeToggle /></div>
      <div className="flex-1 flex items-center justify-center p-4">
        <div className="w-full max-w-[360px]">
          <div className="flex flex-col items-center mb-8 text-center">
            <Image src={logo} alt="VMR" width={72} height={64} className="rounded-2xl" priority />
            <div className="display text-xl font-bold text-text-primary mt-4">VMR Console</div>
            <div className="text-2xs text-text-muted mt-1">Vulnerability Management & Remediation · On-prem</div>
          </div>

          <Form onSubmit={submit}>
            <Card
              variant="transparent"
              className="bg-surface border border-[var(--border-default)] rounded-lg shadow-sm p-6 space-y-4"
              data-jiggle={jiggling ? "true" : undefined}
            >
              <TextField value={email} onChange={setEmail} isRequired name="email" autoComplete="email" fullWidth>
                <Label className="block text-2xs font-mono uppercase tracking-[0.08em] text-text-muted mb-1.5">Email</Label>
                <Input placeholder="you@company.com"
                  className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-3 py-2 text-sm text-text-primary focus:border-accent outline-none" />
              </TextField>
              <TextField value={password} onChange={setPassword} isRequired name="password" autoComplete="current-password" fullWidth>
                <Label className="block text-2xs font-mono uppercase tracking-[0.08em] text-text-muted mb-1.5">Password</Label>
                <Input type="password"
                  className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-3 py-2 text-sm text-text-primary focus:border-accent outline-none" />
              </TextField>
              {mfaRequired && (
                <TextField value={totpCode} onChange={setTotpCode} name="totpCode" fullWidth>
                  <Label className="block text-2xs font-mono uppercase tracking-[0.08em] text-text-muted mb-1.5">MFA Code</Label>
                  <Input placeholder="000000" inputMode="numeric" maxLength={6}
                    className="w-full bg-[var(--bg-input)] border border-amber-500/40 rounded-md px-3 py-2 text-sm text-text-primary focus:border-accent outline-none tracking-[0.3em] text-center" />
                </TextField>
              )}
              <Button variant="primary" type="submit" loading={loading} disabled={checking} className="w-full !py-2">{checking ? "Checking session…" : loading ? "Signing in…" : "Sign in"}</Button>
              {msg && (
                <Alert status={msgOk ? "accent" : "danger"} className="text-xs">
                  <Alert.Indicator />
                  <Alert.Content>
                    <Alert.Description>{msg}</Alert.Description>
                  </Alert.Content>
                </Alert>
              )}
            </Card>
          </Form>

          {!hasSession && (
          <div className="mt-4 text-center">
            <Link href="/" className="text-xs text-accent hover:underline">← Back to console</Link>
          </div>
          )}

          {/* Demo credentials are a DEV convenience only: stripped from
              production bundles (NEXT_PUBLIC build has NODE_ENV=production). */}
          {process.env.NODE_ENV !== "production" && (
          <div className="mt-6 text-center text-2xs text-text-muted leading-relaxed">
            <div className="font-mono">admin@vmr.local / Admin123! (SuperAdmin)</div>
            <div className="font-mono">analyst@vmr.local / Analyst123! · operator@vmr.local / Operator123!</div>
            <div className="font-mono">auditor@vmr.local / Auditor123! · viewer@vmr.local / Viewer123!</div>
            <div className="mt-1 text-text-muted/60">Run <span className="mono">npx tsx src/seed.ts</span> in backend/ if login fails</div>
          </div>
          )}
        </div>
      </div>
    </div>
  );
}

export default function Login() {
  return <Suspense fallback={<div className="min-h-screen bg-bg-app" />}><LoginInner /></Suspense>;
}
