/**
 * One-key edits to the policy-config JSON the create form edits.
 *
 * The typed fields (scan_freq, SLA, exclusion) read the config string and
 * merge one key back into it; this is that merge, pure and tested. Empty
 * values DELETE the key rather than storing `""` — a policy with
 * `"criticality": ""` would parse fine and then be rejected (or ignored) by
 * the evaluator, which is worse than omitting the optional field.
 */
export function patchPolicyConfig(config: string, patch: Record<string, unknown>): string {
  let base: Record<string, unknown> = {};
  try {
    const parsed = JSON.parse(config);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) base = parsed as Record<string, unknown>;
  } catch {
    // Invalid JSON is the operator's current draft; starting from {} lets the
    // typed field repair it instead of refusing to edit at all. The JSON
    // textarea still reports the parse error and Create stays disabled.
  }
  const next: Record<string, unknown> = { ...base, ...patch };
  for (const [key, value] of Object.entries(patch)) {
    if (value === "" || value === null || value === undefined) delete next[key];
  }
  return JSON.stringify(next, null, 2);
}
