"use client";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { Alert, Chip, Input, Label, Modal, TextField } from "@heroui/react";
import { Button, CopyButton } from "./ui";
import { fetchApi } from "./api";

/**
 * Account security — the only self-service surface for a user's second factor.
 *
 * The API has had `/auth/mfa/{setup,enable,disable}` and a login form that
 * prompts for a code, but the console never exposed enrollment: the Users
 * table's MFA column could only ever read "—", and an operator who wanted a
 * second factor had to call the API by hand. This modal is that missing half.
 *
 * The secret is shown for manual entry (no QR, so no new dependency and no
 * external service); the otpauth URL is copyable for authenticator apps that
 * accept a URI. Enabling requires a valid code; disabling requires the
 * password, exactly as the API enforces.
 */
export function AccountModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [loading, setLoading] = useState(false);
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("");
  const [mfaEnabled, setMfaEnabled] = useState<boolean | null>(null);
  const [secret, setSecret] = useState("");
  const [otpauth, setOtpauth] = useState("");
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [ok, setOk] = useState("");
  const requestGeneration = useRef(0);
  const openRef = useRef(open);

  // Keep the synchronous guard aligned with committed prop changes. The effect
  // below also advances the generation, so a response from the previous open
  // cannot win even when close and reopen happen before it settles.
  useLayoutEffect(() => {
    openRef.current = open;
  }, [open]);

  useEffect(() => {
    const generation = ++requestGeneration.current;
    const current = () => openRef.current && requestGeneration.current === generation;

    // Enrollment is scoped to ONE opening of the modal. Never carry a seed,
    // code, password, message, or in-flight marker into a later opening.
    setSecret("");
    setOtpauth("");
    setCode("");
    setPassword("");
    setBusy("");
    setError("");
    setOk("");
    if (!open) {
      setLoading(false);
      return;
    }

    let alive = true;
    setMfaEnabled(null);
    setLoading(true);
    fetchApi("/auth/me")
      .then((me: any) => {
        if (!alive || !current()) return;
        setEmail(String(me?.email || ""));
        setRole(String(me?.role || ""));
        setMfaEnabled(me?.mfaEnabled === true);
      })
      .catch((e: any) => {
        if (!alive || !current()) return;
        setMfaEnabled(null);
        setError(String(e?.message || e).slice(0, 120));
      })
      .finally(() => { if (alive && current()) setLoading(false); });
    return () => { alive = false; };
  }, [open]);

  function closeModal() {
    requestGeneration.current += 1;
    openRef.current = false;
    onClose();
  }

  function beginMutation(kind: "setup" | "enable" | "disable"): number | null {
    if (!openRef.current) return null;
    const generation = ++requestGeneration.current;
    setBusy(kind);
    setError("");
    setOk("");
    return generation;
  }

  function mutationCurrent(generation: number): boolean {
    return openRef.current && requestGeneration.current === generation;
  }

  async function setup() {
    const generation = beginMutation("setup");
    if (generation === null) return;
    try {
      const j: any = await fetchApi("/auth/mfa/setup", { method: "POST", json: {} });
      if (!mutationCurrent(generation)) return;
      setSecret(String(j?.secret || ""));
      setOtpauth(String(j?.otpauthUrl || ""));
    } catch (e: any) {
      if (mutationCurrent(generation)) setError(String(e?.message || e).slice(0, 140));
    } finally {
      if (mutationCurrent(generation)) setBusy("");
    }
  }

  async function enable() {
    if (code.trim().length !== 6) return;
    const generation = beginMutation("enable");
    if (generation === null) return;
    try {
      await fetchApi("/auth/mfa/enable", { method: "POST", json: { code: code.trim() } });
      if (!mutationCurrent(generation)) return;
      setMfaEnabled(true);
      setSecret("");
      setOtpauth("");
      setCode("");
      setOk("MFA is on. You will be asked for a code at every sign-in.");
    } catch (e: any) {
      if (mutationCurrent(generation)) setError(String(e?.message || e).slice(0, 140));
    } finally {
      if (mutationCurrent(generation)) setBusy("");
    }
  }

  async function disable() {
    const generation = beginMutation("disable");
    if (generation === null) return;
    try {
      await fetchApi("/auth/mfa/disable", { method: "POST", json: { password } });
      if (!mutationCurrent(generation)) return;
      setMfaEnabled(false);
      setPassword("");
      setOk("MFA is off. Your password is the only factor again.");
    } catch (e: any) {
      if (mutationCurrent(generation)) setError(String(e?.message || e).slice(0, 140));
    } finally {
      if (mutationCurrent(generation)) setBusy("");
    }
  }

  return (
    <Modal.Backdrop isOpen={open} onOpenChange={(o) => { if (!o) closeModal(); }}>
      <Modal.Container>
        <Modal.Dialog aria-label="Account security" className="sm:max-w-lg">
          <Modal.CloseTrigger />
          <Modal.Header>
            <div>
              <div className="font-semibold">Account security</div>
              <div className="text-xs text-text-muted">{email || "—"} · {role || "—"}</div>
            </div>
          </Modal.Header>
          <Modal.Body>
            <div className="space-y-4">
              <div className="flex items-center justify-between gap-3">
                <div>
                  <div className="text-sm font-medium text-text-primary">Multi-factor authentication</div>
                  <div className="text-xs text-text-secondary">A time-based one-time code from an authenticator app.</div>
                </div>
                {loading || mfaEnabled === null ? (
                  <span className="text-2xs text-text-muted">checking…</span>
                ) : mfaEnabled ? (
                  <Chip color="success" variant="soft" size="sm">MFA ON</Chip>
                ) : (
                  <Chip color="default" variant="soft" size="sm">MFA OFF</Chip>
                )}
              </div>

              {!loading && mfaEnabled === false && !secret && (
                <div className="rounded-lg border border-[var(--border-default)] p-3 space-y-2">
                  <div className="text-xs text-text-secondary">
                    Turn on MFA to require a 6-digit code after your password. You will need an authenticator app
                    (Aegis, 1Password, Google Authenticator, …).
                  </div>
                  <Button variant="primary" size="sm" loading={busy === "setup"} onPress={setup}>Set up authenticator</Button>
                </div>
              )}

              {!loading && secret && (
                <div className="rounded-lg border border-[var(--border-default)] p-3 space-y-3">
                  <div className="text-xs text-text-secondary"><span className="font-semibold text-text-primary">1.</span> Add this secret to your authenticator app (manual entry).</div>
                  <div className="flex items-center gap-2 min-w-0">
                    <code className="block flex-1 min-w-0 break-all mono text-xs bg-[var(--bg-code)] border border-[var(--border-default)] rounded px-2 py-1.5">{secret}</code>
                    <CopyButton text={secret} label="Copy secret" compact />
                  </div>
                  {otpauth && (
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="text-2xs text-text-muted shrink-0">otpauth URI</span>
                      <span className="block flex-1 min-w-0 truncate mono text-2xs text-text-muted" title={otpauth}>{otpauth}</span>
                      <CopyButton text={otpauth} label="Copy otpauth URI" compact />
                    </div>
                  )}
                  <div>
                    <div className="text-xs text-text-secondary mb-1"><span className="font-semibold text-text-primary">2.</span> Enter the current 6-digit code to confirm.</div>
                    <div className="flex items-end gap-2">
                      <TextField value={code} onChange={setCode}>
                        <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Code</Label>
                        <Input
                          inputMode="numeric"
                          maxLength={6}
                          placeholder="123456"
                          className="mono text-sm w-32 tracking-[0.3em]"
                          aria-label="Authenticator code"
                        />
                      </TextField>
                      <Button
                        variant="primary"
                        size="sm"
                        loading={busy === "enable"}
                        disabled={code.trim().length !== 6}
                        onPress={enable}
                      >
                        Enable MFA
                      </Button>
                    </div>
                  </div>
                  <div className="text-2xs text-text-muted">The secret is stored by the server only after you confirm a code. If you lose the app before confirming, set up again.</div>
                </div>
              )}

              {!loading && mfaEnabled === true && (
                <div className="rounded-lg border border-[var(--border-default)] p-3 space-y-3">
                  <div className="text-xs text-text-secondary">
                    MFA is protecting this account. To turn it off, confirm your password. You will be signed out of your
                    authenticator only after the server persists the change.
                  </div>
                  <div className="flex items-end gap-2 flex-wrap">
                    <TextField value={password} onChange={setPassword}>
                      <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Password</Label>
                      <Input type="password" placeholder="Your current password" className="w-56" aria-label="Password to disable MFA" />
                    </TextField>
                    <Button
                      variant="secondary"
                      size="sm"
                      loading={busy === "disable"}
                      disabled={!password}
                      onPress={disable}
                    >
                      Disable MFA
                    </Button>
                  </div>
                </div>
              )}

              {error && (
                <Alert status="danger">
                  <Alert.Indicator />
                  <Alert.Content><Alert.Description className="text-xs">{error}</Alert.Description></Alert.Content>
                </Alert>
              )}
              {ok && (
                <Alert status="success">
                  <Alert.Indicator />
                  <Alert.Content><Alert.Description className="text-xs">{ok}</Alert.Description></Alert.Content>
                </Alert>
              )}
              <div className="mono text-2xs text-text-muted">MFA is enforced by the API on every sign-in; the console has no bypass.</div>
            </div>
          </Modal.Body>
          <Modal.Footer>
            <Button variant="secondary" size="sm" onPress={closeModal}>Close</Button>
          </Modal.Footer>
        </Modal.Dialog>
      </Modal.Container>
    </Modal.Backdrop>
  );
}
