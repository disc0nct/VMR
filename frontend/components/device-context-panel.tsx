"use client";
import { useEffect, useState } from "react";
import { Alert, Input, Label, ListBox, Modal, Select, TextField } from "@heroui/react";
import { Button } from "./ui";
import { fetchApi, type DeviceContextPayload, type DeviceContextUpdate } from "./api";

type InternetFacingChoice = "unknown" | "true" | "false";

function internetChoice(value: boolean | null | undefined): InternetFacingChoice {
  return value === true ? "true" : value === false ? "false" : "unknown";
}

function exposureExplanation(device: DeviceContextPayload) {
  const exposure = device.assetExposure;
  const model = device.riskModel?.enabled
    ? "Risk model v2 is active: criticality and internet-facing context are scored."
    : "Risk model v1 is active: context is saved for reporting but does not change scores.";
  if (!exposure) return <>{model} Exposure evidence is unavailable.</>;
  if (exposure.source === "operator") {
    return <>
      {model} Operator asserts this device is internet-facing. Exposure {exposure.exposure}/10 wins over observed listeners.
      The snapshot contains {exposure.listeningPorts} eligible listener(s) and {exposure.runningServices} running service(s); this does not assert internet reachability.
      Running services are reported but not scored.
    </>;
  }
  return <>
    {model} {exposure.listeningPorts > 0
      ? `Observed ${exposure.listeningPorts} fresh non-loopback TCP listener(s); exposure ${exposure.exposure}/10.`
      : `No fresh eligible non-loopback TCP listener evidence; exposure ${exposure.exposure}/10.`}
    This does not assert internet reachability. Running services are reported but not scored.
  </>;
}

/** Edit dialog only. The device page keeps its identity card and context
 * summary in its own output; this child owns fields, save feedback and payload. */
export function DeviceContextModal({
  isOpen,
  payload,
  canEdit,
  onClose,
  onSaved,
}: {
  isOpen: boolean;
  payload: DeviceContextPayload;
  canEdit: boolean;
  onClose: () => void;
  onSaved: (device: DeviceContextPayload) => void;
}) {
  const [criticality, setCriticality] = useState(payload.criticality || 2);
  const [group, setGroup] = useState(payload.group || "default");
  const [owner, setOwner] = useState(payload.owner || "");
  const [environment, setEnvironment] = useState(payload.environment || "");
  const [internetFacing, setInternetFacing] = useState<InternetFacingChoice>(internetChoice(payload.internetFacing));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [recomputeNote, setRecomputeNote] = useState("");

  useEffect(() => {
    if (!isOpen) return;
    setCriticality(payload.criticality || 2);
    setGroup(payload.group || "default");
    setOwner(payload.owner || "");
    setEnvironment(payload.environment || "");
    setInternetFacing(internetChoice(payload.internetFacing));
    setError("");
    setSuccess("");
    setRecomputeNote("");
  // Reset on open (or a different device), not when the parent merges the saved
  // payload while the dialog remains open; otherwise success/recompute feedback
  // would be erased by the very state update that confirms the save.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isOpen, payload.id]);

  const normalizedEnvironment = environment.trim().toLowerCase();
  const normalizedOwner = owner.trim() || null;
  const normalizedGroup = group.trim();
  const environmentValid = !normalizedEnvironment || /^[a-z0-9][a-z0-9._-]{0,31}$/.test(normalizedEnvironment);
  const ownerValid = owner.trim().length <= 120;
  const groupValid = normalizedGroup.length >= 1 && normalizedGroup.length <= 128;
  const dirty = criticality !== (payload.criticality || 2)
    || normalizedGroup !== (payload.group || "default")
    || normalizedOwner !== (payload.owner || null)
    || (normalizedEnvironment || null) !== (payload.environment || null)
    || internetFacing !== internetChoice(payload.internetFacing);
  // A no-op save has no operator meaning and is deliberately disabled.
  const canSubmit = canEdit && !busy && environmentValid && ownerValid && groupValid && dirty;

  async function save() {
    if (!canSubmit) return;
    const update: DeviceContextUpdate = {
      criticality,
      group: normalizedGroup,
      owner: normalizedOwner,
      environment: normalizedEnvironment || null,
      internetFacing: internetFacing === "unknown" ? null : internetFacing === "true",
    };
    setBusy(true);
    setError("");
    setSuccess("");
    setRecomputeNote("");
    try {
      const response = await fetchApi<{ device: DeviceContextPayload; riskRecompute?: any }>(`/devices/${encodeURIComponent(payload.id)}`, {
        method: "PUT",
        json: update,
      });
      setSuccess("Device details saved.");
      if (response.riskRecompute?.status === "failed") {
        setRecomputeNote(`Risk recompute failed: ${String(response.riskRecompute.error || "unknown error")}`);
      } else if (typeof response.riskRecompute?.updated === "number") {
        setRecomputeNote(`${response.riskRecompute.updated} finding(s) recomputed.`);
      }
      onSaved(response.device);
    } catch (e: any) {
      setError(e?.message ? String(e.message) : "Network error — check the API and try again.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal.Backdrop isOpen={isOpen} onOpenChange={(open) => { if (!open && !busy) onClose(); }} isDismissable={!busy}>
      <Modal.Container>
        <Modal.Dialog aria-label="Edit device details" className="sm:max-w-lg">
          <Modal.Header className="flex items-center justify-between gap-3">
            <Modal.Heading className="font-semibold text-text-primary">Edit device details</Modal.Heading>
            <Modal.CloseTrigger aria-label="Close" />
          </Modal.Header>
          <Modal.Body className="space-y-3">
            <div className="text-xs text-text-secondary">
              Record who owns <span className="mono text-text-primary">{payload.hostname || payload.id}</span>, where it runs, and whether an operator asserts internet exposure.
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <TextField value={owner} onChange={setOwner} isDisabled={!canEdit || busy} aria-label="Owner" className="w-full">
                <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Owner</Label>
                <Input maxLength={120} placeholder="name or team" className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs text-text-primary placeholder:text-text-muted focus:border-accent outline-none" />
              </TextField>
              <TextField value={environment} onChange={setEnvironment} isDisabled={!canEdit || busy} aria-label="Environment" isInvalid={!environmentValid} className="w-full">
                <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Environment</Label>
                <Input maxLength={32} pattern="[a-z0-9][a-z0-9._-]{0,31}" placeholder="prod, staging, lab" className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs text-text-primary placeholder:text-text-muted focus:border-accent outline-none" />
              </TextField>
              <TextField value={group} onChange={setGroup} isDisabled={!canEdit || busy} aria-label="Group" className="w-full">
                <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Group</Label>
                <Input maxLength={128} className="w-full bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs text-text-primary placeholder:text-text-muted focus:border-accent outline-none" />
              </TextField>
              <Select value={criticality} onChange={(value) => setCriticality(Number(value))} isDisabled={!canEdit || busy} aria-label="Criticality" className="w-full">
                <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Criticality</Label>
                <Select.Trigger className="bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs text-text-primary">
                  <Select.Value />
                  <Select.Indicator />
                </Select.Trigger>
                <Select.Popover>
                  <ListBox>
                    {[1, 2, 3, 4].map((tier) => <ListBox.Item key={tier} id={tier} textValue={`Tier ${tier}`}>Tier {tier}<ListBox.ItemIndicator /></ListBox.Item>)}
                  </ListBox>
                </Select.Popover>
              </Select>
              <Select value={internetFacing} onChange={(value) => setInternetFacing(value == null ? "unknown" : String(value) as InternetFacingChoice)} isDisabled={!canEdit || busy} aria-label="Internet-facing" className="w-full sm:col-span-2">
                <Label className="block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1">Internet-facing</Label>
                <Select.Trigger className="bg-[var(--bg-input)] border border-[var(--border-default)] rounded-md px-2.5 py-1.5 mono text-xs text-text-primary">
                  <Select.Value />
                  <Select.Indicator />
                </Select.Trigger>
                <Select.Popover>
                  <ListBox>
                    <ListBox.Item id="unknown" textValue="Unknown">Unknown — no operator assertion</ListBox.Item>
                    <ListBox.Item id="true" textValue="Yes">Yes — operator asserts internet-facing</ListBox.Item>
                    <ListBox.Item id="false" textValue="No">No — operator asserts not internet-facing</ListBox.Item>
                  </ListBox>
                </Select.Popover>
              </Select>
            </div>
            <div className="rounded-md border border-[var(--border-default)] bg-[var(--bg-code)] p-3 text-xs text-text-secondary" aria-label="Exposure explanation">
              {exposureExplanation(payload)}
            </div>
            {!environmentValid && <div className="text-xs text-danger">Use 1–32 lowercase letters, numbers, dots, underscores or hyphens; start with a letter or number.</div>}
            {error && <Alert status="danger"><Alert.Indicator /><Alert.Content><Alert.Title className="text-xs font-semibold">Could not save device details</Alert.Title><Alert.Description className="text-xs">{error}</Alert.Description></Alert.Content></Alert>}
            {success && <Alert status="success"><Alert.Indicator /><Alert.Content><Alert.Description className="text-xs">{success}</Alert.Description></Alert.Content></Alert>}
            {recomputeNote && <Alert status={recomputeNote.startsWith("Risk recompute failed") ? "warning" : "accent"}><Alert.Indicator /><Alert.Content><Alert.Description className="text-xs">{recomputeNote}</Alert.Description></Alert.Content></Alert>}
          </Modal.Body>
          <Modal.Footer>
            <div className="flex justify-end gap-2 w-full">
              <Button variant="secondary" onPress={onClose} disabled={busy}>Cancel</Button>
              <Button variant="primary" onPress={save} loading={busy} disabled={!canSubmit}>Save details</Button>
            </div>
          </Modal.Footer>
        </Modal.Dialog>
      </Modal.Container>
    </Modal.Backdrop>
  );
}
