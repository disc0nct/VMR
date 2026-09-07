"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { Alert, Modal } from "@heroui/react";
import { Calendar, DateField, DatePicker, Input, ListBox, Select, TextArea, TextField } from "@heroui/react";
import { parseDate } from "@internationalized/date";
import { Check } from "lucide-react";
import { Badge, Button } from "./ui";
import { authHeaders } from "./auth";

const API = (process.env.NEXT_PUBLIC_API_URL || "http://localhost:3001/api/v1").replace(/\/$/, "");

/* ── Shared human labels + badge variants for lifecycle states ───────────────
   Used by the /eol page, the device detail card, and the EolPosture widget so
   all three surfaces word the 6-state vocabulary identically. */
export const EOL_STATE_META: Record<string, { label: string; variant: "success" | "warning" | "danger" | "info" | "neutral" }> = {
  eol: { label: "End of life", variant: "danger" },
  approaching_eol: { label: "End of life soon", variant: "warning" },
  eol_grace: { label: "Grace period", variant: "warning" },
  extended_support: { label: "Extended support", variant: "info" },
  supported: { label: "Supported", variant: "success" },
  unknown: { label: "Unknown", variant: "neutral" },
};
export const EOL_STATES = Object.keys(EOL_STATE_META);

export function EolStateBadge({ state }: { state: string | null | undefined }) {
  const meta = (state && EOL_STATE_META[state]) || EOL_STATE_META.unknown;
  return <Badge variant={meta.variant}>{meta.label}</Badge>;
}

export const EXCEPTION_STATE_LABELS: Record<string, string> = {
  "accepted-risk": "Accepted risk",
  "compensated": "Compensated",
  "scheduled-replacement": "Scheduled replacement",
};
export function exceptionStateLabel(state: string | null | undefined): string {
  if (!state) return "—";
  return EXCEPTION_STATE_LABELS[state] || state;
}

/* The EOL date is not on the device payload — only daysSinceEol is. Deriving
   the calendar date from it is honest arithmetic (detector counts days past
   EOL from the release EOL date), surfaced with an "approx." hint in the UI.
   The arithmetic is only meaningful for states past EOL: supported/approaching
   rows carry daysSinceEol 0, which would render a false "EOL <today>" — those
   states get null and callers show the real date from horizons data instead. */
export function eolDateFromDaysSince(daysSinceEol: number | null | undefined): string | null {
  if (typeof daysSinceEol !== "number" || !Number.isFinite(daysSinceEol) || daysSinceEol < 0) return null;
  return new Date(Date.now() - daysSinceEol * 86400000).toISOString().slice(0, 10);
}

/* States whose daysSinceEol is a real "days past EOL" figure — only these may
   render the derived calendar date. Shared by the device card and the /eol
   inventory table + CSV so all three agree on when a date is shown. */
export const EOL_DATE_STATES = ["eol", "eol_grace", "extended_support"] as const;

const MAX_EXCEPTION_DAYS = 180; // mirrors backend MAX_EXCEPTION_DAYS
const DAY_MS = 86400000;

/* ── EOL exception request modal — shared by the /eol inventory rows and the
   device detail lifecycle card (single source for the request flow). ───────── */
export function EolExceptionModal({ deviceId, hostname, onClose, onDone }: {
  deviceId: string;
  hostname?: string;
  onClose: () => void;
  onDone: (exception: any) => void;
}) {
  const [state, setState] = useState("accepted-risk");
  const [reason, setReason] = useState("");
  const [owner, setOwner] = useState("");
  const [expiresAt, setExpiresAt] = useState(() => {
    const d = new Date(Date.now() + 90 * DAY_MS); // sensible default: 90 days out
    return d.toISOString().slice(0, 10);
  });
  const [err, setErr] = useState("");
  const [loading, setLoading] = useState(false);
  const reasonOk = reason.trim().length >= 20; // backend enforces ≥20 chars
  const ownerOk = owner.trim().length > 0;
  const maxDate = new Date(Date.now() + MAX_EXCEPTION_DAYS * DAY_MS).toISOString().slice(0, 10);
  const minDate = new Date(Date.now() + DAY_MS).toISOString().slice(0, 10);
  const expiryOk = !!expiresAt && expiresAt >= minDate && expiresAt <= maxDate;
  const canSubmit = reasonOk && ownerOk && expiryOk && !loading;

  // Esc closes the modal (house pattern: findings triage + device rollback)
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  async function handleSubmit() {
    setErr("");
    setLoading(true);
    const t = typeof window !== "undefined" ? localStorage.getItem("vmr_token") : null;
    try {
      const res = await fetch(`${API}/lifecycle/exceptions`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(t ? { Authorization: `Bearer ${t}` } : {}) },
        body: JSON.stringify({ deviceId, state, reason: reason.trim(), owner: owner.trim(), expiresAt: new Date(`${expiresAt}T23:59:59`).toISOString() }),
      });
      const j = await res.json().catch(() => ({}));
      if (!res.ok) {
        const msg = typeof j.error === "string" ? j.error : "";
        if (res.status === 403 && msg.includes("quorum")) {
          setErr("A second approver must confirm this exception — it has been recorded as pending.");
        } else if (res.status === 403) {
          setErr("Requires Operator role to request an EOL exception.");
        } else if (res.status === 409) {
          setErr("This device already has an active exception — request a new one after it expires.");
        } else {
          setErr(`Failed: ${msg || JSON.stringify(j.error || res.status).slice(0, 160)}`);
        }
        setLoading(false);
        return;
      }
      onDone(j.exception || null);
    } catch (e: any) {
      setErr(`Failed: ${String(e?.message || e).slice(0, 160)}`);
      setLoading(false);
    }
  }

  return (
    <Modal.Backdrop isOpen onOpenChange={(open) => { if (!open) onClose(); }}>
      <Modal.Container>
        <Modal.Dialog aria-label="Request EOL exception" className="sm:max-w-md">
          <Modal.Header className="flex items-center justify-between gap-3">
            <Modal.Heading className="font-semibold text-text-primary">Request EOL exception</Modal.Heading>
            <Modal.CloseTrigger aria-label="Close" />
          </Modal.Header>
          <Modal.Body className="space-y-3">
            <div className="text-xs text-text-secondary">
              {hostname ? <>Record why <span className="mono text-text-primary">{hostname}</span> keeps running past its end-of-life date. Accepted-risk exceptions need a second approver; the other types take effect immediately.</> : <>Record why this host keeps running past its end-of-life date.</>}
            </div>
            <div>
              <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Exception type</label>
              <Select
                value={state}
                onChange={v => setState(v == null ? "" : String(v))}
                className="w-full"
                aria-label="Exception type"
              >
                <Select.Trigger className="bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs text-text-primary">
                  <Select.Value />
                  <Select.Indicator />
                </Select.Trigger>
                <Select.Popover>
                  <ListBox>
                    {Object.entries(EXCEPTION_STATE_LABELS).map(([value, label]) => (
                      <ListBox.Item key={value} id={value} textValue={label}>
                        {label}
                        <ListBox.ItemIndicator />
                      </ListBox.Item>
                    ))}
                  </ListBox>
                </Select.Popover>
              </Select>
            </div>
            <div>
              <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Reason *</label>
              <TextField value={reason} onChange={setReason} className="w-full">
                <TextArea
                  rows={3}
                  placeholder="e.g. vendor patch scheduled for the October maintenance window — required"
                  className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs text-text-primary placeholder:text-text-muted focus:border-accent outline-none"
                />
              </TextField>
              <div className={`mono text-2xs mt-1 ${reasonOk ? "text-text-muted" : "text-amber-600 dark:text-amber-400"}`}>{reason.trim().length}/20 min characters</div>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Owner *</label>
                <TextField value={owner} onChange={setOwner} className="w-full">
                  <Input
                    placeholder="name or team"
                    className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs text-text-primary placeholder:text-text-muted focus:border-accent outline-none"
                  />
                </TextField>
              </div>
              <div>
                <label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Expires (max {MAX_EXCEPTION_DAYS}d)</label>
                <DatePicker
                  value={expiresAt ? parseDate(expiresAt) : null}
                  onChange={(v) => setExpiresAt(v ? v.toString() : "")}
                  minValue={parseDate(minDate)}
                  maxValue={parseDate(maxDate)}
                  className="w-full"
                  aria-label="Expires"
                >
                  <DateField.Group fullWidth className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs text-text-primary">
                    <DateField.Input>{(segment) => <DateField.Segment segment={segment} />}</DateField.Input>
                    <DateField.Suffix>
                      <DatePicker.Trigger>
                        <DatePicker.TriggerIndicator />
                      </DatePicker.Trigger>
                    </DateField.Suffix>
                  </DateField.Group>
                  <DatePicker.Popover>
                    <Calendar aria-label="Expiry date">
                      <Calendar.Header>
                        <Calendar.YearPickerTrigger>
                          <Calendar.YearPickerTriggerHeading />
                          <Calendar.YearPickerTriggerIndicator />
                        </Calendar.YearPickerTrigger>
                        <Calendar.NavButton slot="previous" />
                        <Calendar.NavButton slot="next" />
                      </Calendar.Header>
                      <Calendar.Grid>
                        <Calendar.GridHeader>
                          {(day) => <Calendar.HeaderCell>{day}</Calendar.HeaderCell>}
                        </Calendar.GridHeader>
                        <Calendar.GridBody>{(date) => <Calendar.Cell date={date} />}</Calendar.GridBody>
                      </Calendar.Grid>
                      <Calendar.YearPickerGrid>
                        <Calendar.YearPickerGridBody>
                          {({year}) => <Calendar.YearPickerCell year={year} />}
                        </Calendar.YearPickerGridBody>
                      </Calendar.YearPickerGrid>
                    </Calendar>
                  </DatePicker.Popover>
                </DatePicker>
              </div>
            </div>
            {err && (
              <Alert status={err.includes("Failed") || err.includes("must") ? "danger" : "success"}>
                <Alert.Indicator />
                <Alert.Content>
                  <Alert.Description className="text-xs">{err}</Alert.Description>
                </Alert.Content>
              </Alert>
            )}
          </Modal.Body>
          <Modal.Footer>
            <div className="flex justify-end gap-2 w-full">
              <Button variant="secondary" onClick={onClose}>Cancel</Button>
              <Button variant="primary" loading={loading} disabled={!canSubmit} onClick={handleSubmit}>
                <Check size={14} className="shrink-0" />Submit request
              </Button>
            </div>
          </Modal.Footer>
          <div className="px-6 pb-4 mono text-2xs text-text-muted">Audit: lifecycle.exception_created will be written with hash-chain • <Link href="/audit" className="text-accent hover:underline">Audit log</Link></div>
        </Modal.Dialog>
      </Modal.Container>
    </Modal.Backdrop>
  );
}
