/**
 * AG-024, the console's half - behavioural, and it drives the real functions.
 *
 * The unit under test is `lib/remediation-output.ts`, which is what the
 * remediation table now calls. Nothing here reads the source of the page or
 * greps for a substring: `expect(src).toContain("slice(0, 1500)")` would prove
 * that a character sequence exists somewhere in a 92 KB file, and it is exactly
 * the instrument this repository has been bitten by.
 *
 * THE REVERT THIS FILE WAS WRITTEN AGAINST, and it is a real measurement, not a
 * story. The row rendered `String(rj.stdout).slice(0, 1500)`:
 *   - a credential sentinel survived to the rendered string;
 *   - a 4000-character capture rendered 1500 characters with nothing on screen
 *     saying so;
 *   - `truncated: true` from the agent rendered as if the output were complete.
 * All three are asserted below against the real derivation, and the first is
 * paired with a POSITIVE CONTROL in the same case: the same output with an
 * ordinary version string in it still renders that version, so "the sentinel is
 * gone" cannot be satisfied by a function that returns the empty string for
 * everything.
 */
import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import {
  safeAgentOutput,
  outputScopeNote,
  proofSummary,
  AGENT_OUTPUT_CAP,
  DISPLAY_CAP,
} from "./remediation-output";
import { redactDiagnosticText, REDACTED } from "../../backend/src/lib/diagnostic-redaction";

/** A value that must never reach an operator's screen, and is not in any list. */
const SENTINEL = "AKIA-SENTINEL-9f3c1d";

describe("AG-024 - the console renders only the safe part of an agent's output", () => {
  it("the imported redactor is the shared one, and it is dependency-free (so the bundle is)", () => {
    // The import is a claim about the CLIENT BUNDLE, so it is checked rather
    // than assumed: if `backend/src/lib/diagnostic-redaction.ts` ever grows an
    // import, this goes red before a Prisma client reaches a browser.
    const src = fs.readFileSync(
      path.resolve(import.meta.dirname, "..", "..", "backend", "src", "lib", "diagnostic-redaction.ts"),
      "utf8",
    );
    const imports = src.split(/\r?\n/).filter((l) => /^\s*import\s/.test(l));
    expect(imports, `the console imports this module, so it must stay dependency-free:\n${imports.join("\n")}`).toEqual([]);
    // And the console is using the SAME function the server would, not a copy.
    expect(redactDiagnosticText(`token=${SENTINEL}`)).not.toContain(SENTINEL);
  });

  it("a credential in the output never reaches the rendered string", () => {
    const out = safeAgentOutput({
      stdout: `Installing package...\nAuthorization: Bearer ${SENTINEL}\nDone in 3s`,
    });
    expect(out.text).not.toContain(SENTINEL);
    expect(out.text).toContain(REDACTED);
    // POSITIVE CONTROL, in the same case: the ordinary diagnostics survive, so
    // the assertion above is a redaction and not an empty return.
    expect(out.text).toContain("Installing package...");
    expect(out.text).toContain("Done in 3s");
    expect(out.redactions).toBe(1);
  });

  it("a signed query string is scrubbed - the shape a download URL takes", () => {
    const out = safeAgentOutput({
      stdout: `fetching https://mirror.test/pkg.deb?sig=${SENTINEL}&id=42`,
    });
    expect(out.text).not.toContain(SENTINEL);
    // The non-secret part of the same URL is still readable, which is the
    // property that keeps this from being over-redaction.
    expect(out.text).toContain("mirror.test");
  });

  it("bounds the DISPLAY and says so - the cap is not a silent one", () => {
    // A full-size agent capture: the case the old `.slice(0, 1500)` handled by
    // rendering a prefix and calling it the output.
    const big = "x".repeat(AGENT_OUTPUT_CAP);
    const out = safeAgentOutput({ stdout: big });
    expect(out.text.length).toBeLessThanOrEqual(DISPLAY_CAP + 1); // +1 for the ellipsis
    expect(out.truncated).toBe(true);
    expect(outputScopeNote(out)).toContain(`first ${DISPLAY_CAP} characters`);
    // And the control: a short capture is NOT reported as truncated, or the
    // note above would be decoration.
    const small = safeAgentOutput({ stdout: "ok" });
    expect(small.truncated).toBe(false);
    expect(outputScopeNote(small)).toBe("Complete output, nothing removed.");
  });

  it("a credential split by the DISPLAY cap is redacted BEFORE the cut, not after", () => {
    // THE ORDERING PROOF. The sentinel is pushed past the display cap, so a
    // redactor that ran on the already-truncated string would see only its head
    // - and `token=AKIA-SENT` is not the shape the pattern matches.
    const out = safeAgentOutput({
      stdout: `${"y".repeat(DISPLAY_CAP + 500)} token=${SENTINEL}`,
    });
    expect(out.text).not.toContain(SENTINEL);
    // It is reported as redacted, so the note says the console hid something
    // rather than that the output simply ended.
    expect(out.redactions).toBeGreaterThanOrEqual(1);
  });

  it("an agent-side truncation is reported as the AGENT's, separately from the console's", () => {
    // The third defect: the agent's own capture flags were ignored, so output
    // cut AT THE HOST rendered as a complete report. The two causes must be
    // distinguishable on screen, or "the console shortened this" gets read as
    // "the host produced all of it".
    const cut = safeAgentOutput({ stdout: "partial", truncated: true, droppedBytes: 1234 });
    expect(cut.agentTruncated).toBe(true);
    expect(cut.droppedByAgent).toBe(1234);
    expect(cut.truncated).toBe(false);
    expect(outputScopeNote(cut)).toContain("the agent stopped capturing after 1234 more bytes");

    const consoleCut = safeAgentOutput({ stdout: "z".repeat(DISPLAY_CAP + 10) });
    expect(consoleCut.agentTruncated).toBe(false);
    expect(consoleCut.truncated).toBe(true);

    // Both at once, and the note carries BOTH clauses rather than one of them.
    const both = safeAgentOutput({ stdout: "q".repeat(DISPLAY_CAP + 10), truncated: true, droppedBytes: 7 });
    const note = outputScopeNote(both);
    expect(note).toContain("the agent stopped capturing");
    expect(note).toContain(`first ${DISPLAY_CAP} characters`);
  });

  it("no output is its own answer, not an empty box", () => {
    for (const empty of [null, undefined, {}, { stdout: "" }, { stdout: null }]) {
      const out = safeAgentOutput(empty as never);
      expect(out.text).toBe("");
      expect(outputScopeNote(out)).toBe("The agent reported no output for this task.");
    }
  });

  it("a non-string payload is coerced, not rendered as [object Object]", () => {
    // A result whose stdout arrived as a parsed object (the server stores JSON
    // and the console parses it) must still be readable and still redacted.
    const out = safeAgentOutput({ stdout: { line: `token=${SENTINEL}`, code: 1 } } as never);
    expect(out.text).not.toContain(SENTINEL);
    expect(out.text).toContain(REDACTED);
  });

  it("the proof hashes are the ones an auditor needs, and '—' when absent", () => {
    const withHashes = proofSummary({ preHash: "a".repeat(64), postHash: "b".repeat(64) });
    expect(withHashes.pre).toBe(`${"a".repeat(20)}…`);
    expect(withHashes.post).toBe(`${"b".repeat(20)}…`);
    const none = proofSummary(null);
    expect(none.pre).toBe("—");
    expect(none.post).toBe("—");
  });
});
