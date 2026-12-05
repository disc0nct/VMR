import { Chip, Switch } from "@heroui/react";
import { unavailableReason } from "../../lib/unavailable-action";

export function Toggle({ k, label, desc, on, onToggle, disabled, reason }: {
  k: string;
  label: string;
  desc: string;
  on: boolean | null;
  onToggle: () => void;
  disabled?: boolean;
  reason?: string;
}) {
  void k;
  const unknown = on === null;
  const explained = Boolean(disabled && reason);
  return (
    <div className="flex items-start justify-between gap-4 py-3 border-b border-[var(--border-default)] last:border-0">
      <div className="flex-1 min-w-0">
        <div className="text-sm font-medium text-text-primary">{label}</div>
        <div className="text-xs text-text-secondary mt-1 leading-relaxed">{desc}</div>
        {disabled && reason && <div className="text-xs text-text-muted mt-1">{reason}</div>}
      </div>
      <div className="flex items-center gap-2 shrink-0 pt-0.5">
        <Chip color={unknown ? "warning" : on ? "success" : "default"} variant="soft" size="sm">{unknown ? "unknown" : on ? "ON" : "OFF"}</Chip>
        <Switch isSelected={on === true} onChange={() => onToggle()} isDisabled={disabled || unknown} aria-label={label} size="sm">
          <Switch.Content><Switch.Control><Switch.Thumb /></Switch.Control></Switch.Content>
        </Switch>
        {explained ? unavailableReason(label, String(reason)) : null}
      </div>
    </div>
  );
}
