/**
 * AG-024, the console's half: what the remediation table is allowed to RENDER
 * from an agent's output.
 *
 * THE ROW. `docs/audits/…-findings.md` AG-024: "A signed script, registry/config
 * action, package manager, or posture tool emits credentials, URLs, host details,
 * or operator code in stdout/stderr or task parameters", and the evidence block
 * names `frontend/app/remediations/page.tsx:1148-1155` as one of the three places
 * the untrusted text surfaces. Wave 2 closed the agent's share (an allow-listed
 * `summarizeCommandParams`); this file is the console's.
 *
 * WHAT WAS ACTUALLY THERE. The expanded row rendered
 * `String(rj.stdout).slice(0, 1500)` inside a `<pre>`. Three defects in one
 * expression, and the third is the one that matters:
 *
 *   1. NO REDACTION. The agent redacts its own capture before sending
 *      (`main.go:1104` runs the combined output through
 *      `redactDiagnosticText`), and the server persists what it receives - so
 *      the common path is already scrubbed. But the agent redacts against a
 *      SHARED vocabulary, and wave 2 measured that vocabulary's limit directly:
 *      a param named `apiToken` is not a member, so it renders verbatim. A
 *      tool that echoes a URL with a signed query, or an env var, or a
 *      credential in a shape nobody enumerated, reaches the screen as-is. The
 *      console is the LAST place that text can be scrubbed before an operator
 *      reads it, screenshots it, or pastes it into a ticket.
 *   2. THE CAP WAS A DISPLAY TRICK. `.slice(0, 1500)` is applied by the RENDERER,
 *      not by anything that records what was hidden. A reader cannot tell
 *      "this is the whole output" from "this is the first 1500 characters", and
 *      a diagnostic that stops mid-credential is worse than one that says it
 *      stopped.
 *   3. THE 4000-CHARACTER SPLIT IS NOT REPRESENTED. The agent sends up to 4000
 *      characters of combined stdout/stderr, and the server records
 *      `Truncated`/`DroppedByte` on the capture. The console read `rj.stdout`
 *      alone and ignored both, so a task whose output was cut AT THE AGENT
 *      rendered as a complete report.
 *
 * WHY THE REDACTOR IS IMPORTED AND NOT RESTATED. `redactDiagnosticText` lives in
 * `backend/src/lib/diagnostic-redaction.ts`, whose vocabulary is pinned against
 * the Go agent in BOTH directions by `agent/supervisor/redaction_contract_test.go`
 * (BE-039). This file is the ONE place in the console that reaches into
 * `backend/src/lib/`, exactly as `lib/finding-status.ts` is the one place that
 * reaches into `backend/src/lib/statuses`, and for the same reason: a second
 * copy of a secret list is a list that will drift, and this repository has been
 * bitten five times by a restated expression. The module is dependency-free -
 * no imports at all - so nothing server-side is dragged into the client bundle;
 * that was verified rather than assumed, and the check is in the test file.
 *
 * It is NOT a security boundary and this file says so. The credential is still
 * in the task row, still in the audit trail, and still in any export; this
 * closes the SCREEN, which is the only one of the three the console owns. The
 * server-side half of AG-024 is `backend/src/modules/remediation/routes.ts` and
 * `backend/src/modules/report/evidence.ts`, and neither is this file's to change.
 * Claiming the row closed on the strength of this would be a partial closure
 * reported as a full one.
 */
import { redactDiagnosticText, REDACTED } from "../../backend/src/lib/diagnostic-redaction";

/** The agent's combined-output cap (Go: maxOutputChars). */
export const AGENT_OUTPUT_CAP = 4000;

/** What the table shows. The cap is a RENDER budget, and it is stated on screen. */
export const DISPLAY_CAP = 1500;

export type SafeOutput = {
  /** Redacted, then bounded. Safe to render verbatim. */
  text: string;
  /** True when `text` is shorter than the agent actually sent. */
  truncated: boolean;
  /** Characters the agent itself dropped before the result was built. */
  droppedByAgent: number;
  /** How many `[redacted]` markers the console added. Zero is a real answer. */
  redactions: number;
  /** True when the agent's own capture says it was cut. */
  agentTruncated: boolean;
};

function countRedactions(s: string): number {
  let n = 0;
  let at = s.indexOf(REDACTED);
  while (at >= 0) {
    n += 1;
    at = s.indexOf(REDACTED, at + REDACTED.length);
  }
  return n;
}

/**
 * Everything the console knows about a task's output, in one shape.
 *
 * `preHash`/`postHash` are here because `proofSummary` reads them off the same
 * payload, so the two derivations agree about what a result is. The index
 * signature is deliberate: the server's `resultJson` is open-ended, and a closed
 * type here would make every future field a compile error in the console
 * instead of a question about whether it needs redacting.
 */
export type ResultPayload = {
  stdout?: unknown;
  stderr?: unknown;
  /** The agent's own capture flags, when the server carried them through. */
  truncated?: unknown;
  droppedBytes?: unknown;
  preHash?: unknown;
  postHash?: unknown;
  [key: string]: unknown;
} | null | undefined;

function textOf(v: unknown): string {
  if (v === null || v === undefined) return "";
  if (typeof v === "string") return v;
  try {
    return JSON.stringify(v) ?? "";
  } catch {
    return "";
  }
}

/**
 * Redact first, bound second, and report both.
 *
 * The ORDER is load-bearing and is the defect this function exists to remove.
 * Bounding first would cut a credential in half and leave the head of it on
 * screen - `token=AKIA-SENT…` redacts to nothing useful, because the pattern
 * needs the whole value. So the full (bounded-by-the-agent) text is redacted,
 * and only then is the DISPLAY cap applied to what is already safe.
 *
 * `truncated` is derived from the LENGTHS rather than from a flag, so it cannot
 * disagree with the string beside it. A `truncated: true` next to complete text
 * is the shape of an absence this repository has paid for.
 */
export function safeAgentOutput(rj: ResultPayload): SafeOutput {
  const raw = textOf(rj?.stdout);
  const stderr = textOf(rj?.stderr);
  // The agent combines stderr into stdout (runCmdFull), so a server that split
  // them would otherwise lose a credential the console could have scrubbed.
  const combined = raw || stderr;
  const redacted = redactDiagnosticText(combined);
  const redactions = countRedactions(redacted);
  const text = redacted.length > DISPLAY_CAP ? `${redacted.slice(0, DISPLAY_CAP)}…` : redacted;
  const dropped = rj?.droppedBytes;
  return {
    text,
    truncated: redacted.length > DISPLAY_CAP,
    droppedByAgent: typeof dropped === "number" && Number.isFinite(dropped) && dropped > 0 ? dropped : 0,
    redactions,
    agentTruncated: rj?.truncated === true,
  };
}

/**
 * The one sentence the table shows under the output.
 *
 * Every clause is a DIFFERENT fact, and conflating them is how "the log hides
 * it" gets read as "the task did not do it":
 *   - nothing at all        -> the task sent no output
 *   - redactions > 0        -> the console scrubbed something
 *   - agentTruncated        -> the AGENT cut it, at the host
 *   - truncated             -> the CONSOLE cut it, for display
 */
export function outputScopeNote(out: SafeOutput): string {
  if (!out.text) return "The agent reported no output for this task.";
  const notes: string[] = [];
  if (out.redactions > 0) {
    notes.push(`${out.redactions} value${out.redactions === 1 ? "" : "s"} hidden as ${REDACTED} before display`);
  }
  if (out.agentTruncated) {
    notes.push(
      out.droppedByAgent > 0
        ? `the agent stopped capturing after ${out.droppedByAgent} more byte${out.droppedByAgent === 1 ? "" : "s"}`
        : "the agent stopped capturing early",
    );
  }
  if (out.truncated) notes.push(`showing the first ${DISPLAY_CAP} characters`);
  return notes.length ? `${notes.join("; ")}.` : "Complete output, nothing removed.";
}

/** The hashes a reader needs to tell a fix from a claim. */
export function proofSummary(rj: ResultPayload): { pre: string; post: string } {
  const src = (rj || {}) as Record<string, unknown>;  const short = (v: unknown) => {
    const s = textOf(v);
    return s ? `${s.slice(0, 20)}…` : "—";
  };
  return { pre: short(src.preHash), post: short(src.postHash) };
}
