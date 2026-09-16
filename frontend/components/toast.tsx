"use client";
import { useEffect, useRef } from "react";
import { Alert, CloseButton } from "@heroui/react";

export type ToastStatus = "success" | "danger" | "warning" | "accent";

/**
 * PopupToast — HeroUI Alert rendered as a bottom-right popup notification.
 * Transient feedback (saves, toggles, row actions, cross-page notices)
 * floats above the UI instead of shifting page content. Auto-dismisses
 * after `ttlMs` (default 5s success / 10s danger) and can include a manual
 * close button when `onClose` is provided. Status is explicit via `status`
 * or `ok`, or inferred from the message text.
 */
export function PopupToast({ message, status, ok, onClose, ttlMs }: {
  message: string | null;
  status?: ToastStatus;
  ok?: boolean;
  onClose?: () => void;
  ttlMs?: number;
}) {
  const closeRef = useRef<(() => void) | undefined>(undefined);
  useEffect(() => { closeRef.current = onClose; }, [onClose]);
  const inferred: ToastStatus = status
    ?? (ok === true ? "success"
      : ok === false ? "danger"
        : /fail|error|requires|network|invalid|refused|expired/i.test(message || "") ? "danger" : "success");
  const ttl = ttlMs ?? (inferred === "danger" ? 10000 : 5000);
  useEffect(() => {
    if (!message) return;
    const t = setTimeout(() => { closeRef.current?.(); }, ttl);
    return () => clearTimeout(t);
  }, [message, ttl]);
  if (!message) return null;
  // Assertive for failures (announced immediately), polite otherwise.
  // The Alert itself has no live region, so the wrapper carries it.
  const live = inferred === "danger" ? "assertive" : "polite";
  return (
    <div className="fixed bottom-4 right-4 z-50 w-full max-w-sm pointer-events-none" role="status" aria-live={live}>
      <Alert status={inferred} className="pointer-events-auto shadow-xl">
        <Alert.Indicator />
        <Alert.Content>
          <Alert.Description className="text-xs mono">{message}</Alert.Description>
        </Alert.Content>
        {onClose && <CloseButton aria-label="Dismiss notification" onPress={onClose} />}
      </Alert>
    </div>
  );
}
